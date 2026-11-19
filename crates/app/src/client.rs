//! The socket client (docs/protocol.md). One connection, kept by a manager
//! thread: it connects, reads one JSON object per line and hands each to
//! the app (`deliver`), and reconnects with backoff when the daemon drops
//! it (a client that stopped reading is dropped and gets a full snapshot on
//! reconnect). Writes go through a writer thread, so the main thread never
//! waits on the socket. The daemon pushes; nothing here polls it.

use celador_core::json::{self, J};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Longest line accepted from the daemon (its client buffer is 1 MB).
pub const MAX_LINE: usize = 4 << 20;

pub enum Incoming {
    Connected,
    /// A line and when the reader got it (for the ping's main-thread lateness).
    Line(J, Instant),
    Disconnected(String),
}

pub type Deliver = Arc<dyn Fn(Incoming) + Send + Sync>;

#[derive(Default)]
pub struct Conn {
    tx: Mutex<Option<Sender<String>>>,
}

impl Conn {
    /// Queue a line for the daemon; false when not connected.
    pub fn send(&self, line: String) -> bool {
        match &*self.tx.lock().unwrap() {
            Some(t) => t.send(line).is_ok(),
            None => false,
        }
    }
}

/// Read one line, refusing lines past `max`.
fn read_line(r: &mut BufReader<UnixStream>, buf: &mut Vec<u8>, max: usize) -> Result<bool, String> {
    buf.clear();
    loop {
        let avail = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        if avail.is_empty() {
            return Ok(false);
        }
        if let Some(i) = avail.iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&avail[..i]);
            r.consume(i + 1);
            if buf.len() > max {
                return Err(format!("a line from the daemon was longer than {max} bytes"));
            }
            return Ok(true);
        }
        let n = avail.len();
        buf.extend_from_slice(avail);
        r.consume(n);
        if buf.len() > max {
            return Err(format!("a line from the daemon was longer than {max} bytes"));
        }
    }
}

/// Start the manager thread. `keep_going` is asked before every connect
/// (the app exits instead when Celador is off).
pub fn spawn(sock: String, conn: Arc<Conn>, deliver: Deliver, keep_going: Arc<dyn Fn() -> bool + Send + Sync>) {
    std::thread::Builder::new()
        .name("celador-socket".into())
        .spawn(move || {
            let mut backoff = Duration::from_millis(500);
            loop {
                if !keep_going() {
                    return;
                }
                let s = match UnixStream::connect(&sock) {
                    Ok(s) => s,
                    Err(e) => {
                        deliver(Incoming::Disconnected(format!("no daemon at {sock}: {e}")));
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };
                let Ok(w) = s.try_clone() else {
                    std::thread::sleep(backoff);
                    continue;
                };
                let _ = w.set_write_timeout(Some(Duration::from_secs(5)));
                let (tx, rx) = channel::<String>();
                std::thread::Builder::new()
                    .name("celador-writer".into())
                    .spawn(move || {
                        let mut w = w;
                        while let Ok(l) = rx.recv() {
                            if w.write_all(l.as_bytes()).and_then(|_| w.write_all(b"\n")).is_err() {
                                let _ = w.shutdown(std::net::Shutdown::Both);
                                return;
                            }
                        }
                    })
                    .expect("writer thread");
                *conn.tx.lock().unwrap() = Some(tx);
                deliver(Incoming::Connected);
                let t_connected = Instant::now();
                let mut r = BufReader::with_capacity(64 * 1024, s);
                let mut buf = Vec::with_capacity(64 * 1024);
                let why = loop {
                    match read_line(&mut r, &mut buf, MAX_LINE) {
                        Ok(true) => {
                            let t = Instant::now();
                            if let Ok(v) = json::parse(String::from_utf8_lossy(&buf).trim()) {
                                deliver(Incoming::Line(v, t));
                            }
                        }
                        Ok(false) => break "the daemon closed the connection".to_string(),
                        Err(e) => break e,
                    }
                };
                // Dropping the sender ends the writer thread.
                *conn.tx.lock().unwrap() = None;
                let _ = r.get_ref().shutdown(std::net::Shutdown::Both);
                deliver(Incoming::Disconnected(why));
                // A connection that lasted resets the backoff.
                if t_connected.elapsed() > Duration::from_secs(10) {
                    backoff = Duration::from_millis(500);
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        })
        .expect("socket thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::channel;

    #[test]
    fn connects_reads_pushes_and_reconnects_after_a_drop() {
        let d = std::env::temp_dir().join(format!("celador-app-client-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("s.sock");
        let l = UnixListener::bind(&path).unwrap();
        let (tx, rx) = channel::<String>();
        let tx = Mutex::new(tx);
        let conn = Arc::new(Conn::default());
        let c2 = conn.clone();
        let deliver: Deliver = Arc::new(move |m| {
            let t = match m {
                Incoming::Connected => "connected".to_string(),
                Incoming::Line(v, _) => json::to_string(&v),
                Incoming::Disconnected(w) => format!("disconnected: {w}"),
            };
            let _ = tx.lock().unwrap().send(t);
        });
        spawn(path.to_str().unwrap().into(), conn.clone(), deliver, Arc::new(|| true));
        // First connection: the client says hello, the server pushes a
        // state, then drops it (as the daemon drops a slow client).
        let (mut s1, _) = l.accept().unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "connected");
        assert!(c2.send("{\"id\":1,\"cmd\":\"hello\",\"role\":\"app\"}".into()));
        let mut r1 = BufReader::new(s1.try_clone().unwrap());
        let mut got = String::new();
        r1.read_line(&mut got).unwrap();
        assert!(got.contains("hello"));
        writeln!(s1, "{{\"type\":\"state\",\"icon\":\"yellow\"}}").unwrap();
        let m = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(m.contains("\"icon\":\"yellow\""), "{m}");
        drop(r1);
        drop(s1);
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("disconnected"));
        // It comes back by itself.
        let (mut s2, _) = l.accept().unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "connected");
        writeln!(s2, "{{\"type\":\"ping\",\"seq\":3}}").unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap().contains("\"seq\":3"));
        drop(s2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_oversized_line_is_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut a = a;
        std::thread::spawn(move || {
            let big = vec![b'x'; 5000];
            let _ = a.write_all(&big);
            let _ = a.write_all(b"\n");
        });
        let mut r = BufReader::new(b);
        let mut buf = Vec::new();
        assert!(read_line(&mut r, &mut buf, 1000).is_err());
    }
}
