//! Non-blocking TCP for the gateway health check, driven by kqueue.

use std::mem::size_of;

/// Start a non-blocking connect to 127.0.0.1:`port`. Returns the fd; the
/// connect finishes when the fd becomes writable (check `so_error`).
pub fn connect_localhost(port: u16) -> Result<i32, i32> {
    // SAFETY: plain socket(2) call.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(errno());
    }
    super::sys::set_nonblocking(fd);
    // SAFETY: fcntl on our own fd.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    let addr = libc::sockaddr_in {
        sin_len: size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as u8,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be() },
        sin_zero: [0; 8],
    };
    // SAFETY: `addr` is a valid sockaddr_in of the stated length.
    let r = unsafe { libc::connect(fd, &addr as *const _ as *const libc::sockaddr, size_of::<libc::sockaddr_in>() as u32) };
    if r == 0 {
        return Ok(fd);
    }
    let e = errno();
    if e == libc::EINPROGRESS {
        Ok(fd)
    } else {
        super::sys::close(fd);
        Err(e)
    }
}

/// Pending error on a socket (0 = connected).
pub fn so_error(fd: i32) -> i32 {
    let mut e: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `e` is writable for `len` bytes.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, &mut e as *mut _ as *mut _, &mut len) };
    if r != 0 {
        errno()
    } else {
        e
    }
}

pub fn write(fd: i32, b: &[u8]) -> isize {
    // SAFETY: `b` is readable for its length.
    unsafe { libc::write(fd, b.as_ptr() as *const _, b.len()) }
}

pub fn read(fd: i32, b: &mut [u8]) -> isize {
    // SAFETY: `b` is writable for its length.
    unsafe { libc::read(fd, b.as_mut_ptr() as *mut _, b.len()) }
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn strerror(e: i32) -> String {
    std::io::Error::from_raw_os_error(e).to_string()
}

/// Wait up to `timeout_ms` for `events` (libc::POLLIN / POLLOUT) on one fd.
/// Returns the revents (0 on timeout). For tests and one-shot tools; the
/// daemon itself waits in kqueue.
pub fn poll_one(fd: i32, events: i16, timeout_ms: i32) -> i16 {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: one valid pollfd, count 1.
    let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    if r > 0 {
        p.revents
    } else {
        0
    }
}

/// One non-blocking HTTP status request to 127.0.0.1 (the gateway check).
/// The caller waits for the fd (kqueue in the daemon) and owns the deadline:
/// connect, then `on_writable` sends the request, then `on_readable` until
/// the status line arrives. Any HTTP status line is a response: the check
/// is "no HTTP response within 2 s", so a 503 still means the process
/// answered. The fd is closed on drop.
pub struct HttpProbe {
    pub fd: i32,
    connected: bool,
    path: String,
    buf: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub enum ProbeStep {
    /// The request is sent: wait for the fd to become readable.
    WantRead,
    /// Nothing complete yet: keep waiting.
    Pending,
    /// Ok(status line) or Err(why there is no HTTP response).
    Done(Result<String, String>),
}

impl HttpProbe {
    pub fn start(port: u16, path: &str) -> Result<HttpProbe, String> {
        let fd = connect_localhost(port).map_err(strerror)?;
        Ok(HttpProbe { fd, connected: false, path: path.to_string(), buf: Vec::with_capacity(512) })
    }

    pub fn on_writable(&mut self) -> ProbeStep {
        if self.connected {
            return ProbeStep::Pending;
        }
        let e = so_error(self.fd);
        if e != 0 {
            return ProbeStep::Done(Err(strerror(e)));
        }
        self.connected = true;
        let req = format!("GET {} HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: celador\r\n\r\n", self.path);
        if write(self.fd, req.as_bytes()) < 0 {
            return ProbeStep::Done(Err(format!("write failed: {}", strerror(errno()))));
        }
        ProbeStep::WantRead
    }

    pub fn on_readable(&mut self) -> ProbeStep {
        let mut b = [0u8; 512];
        let n = read(self.fd, &mut b);
        if n > 0 {
            self.buf.extend_from_slice(&b[..n as usize]);
            if self.buf.contains(&b'\n') || self.buf.len() > 4096 {
                let line = String::from_utf8_lossy(&self.buf).lines().next().unwrap_or("").trim().to_string();
                return ProbeStep::Done(if line.starts_with("HTTP/") { Ok(line) } else { Err(format!("answered `{}`, not HTTP", line.chars().take(60).collect::<String>())) });
            }
            ProbeStep::Pending
        } else if n == 0 {
            ProbeStep::Done(Err("connection closed without an HTTP response".into()))
        } else if errno() == libc::EAGAIN {
            ProbeStep::Pending
        } else {
            ProbeStep::Done(Err(strerror(errno())))
        }
    }
}

impl Drop for HttpProbe {
    fn drop(&mut self) {
        super::sys::close(self.fd);
    }
}

/// Run a probe to the end with poll(2), giving up after `timeout_ms`.
/// For tests and one-shot tools only (it blocks the caller).
pub fn probe_blocking(port: u16, path: &str, timeout_ms: u64) -> Result<String, String> {
    let mut p = HttpProbe::start(port, path)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut want = libc::POLLOUT;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now()).as_millis() as i32;
        if left <= 0 {
            return Err(format!("no HTTP response within {timeout_ms} ms"));
        }
        let rev = poll_one(p.fd, want, left);
        if rev == 0 {
            continue;
        }
        let step = if want == libc::POLLOUT { p.on_writable() } else { p.on_readable() };
        match step {
            ProbeStep::WantRead => want = libc::POLLIN,
            ProbeStep::Pending => {}
            ProbeStep::Done(r) => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn refused_or_pending_on_a_closed_port() {
        // Port 1 is not listening: either an immediate error or a pending
        // connect that fails; never a panic.
        match super::connect_localhost(1) {
            Ok(fd) => super::super::sys::close(fd),
            Err(e) => assert!(e != 0),
        }
    }

    /// A fixture listener on an ephemeral port. `answer` None: accept and
    /// never answer (a wedged gateway's socket still accepts). Stops when
    /// the test drops the returned sender, at most after 3 s.
    fn listener(answer: Option<&'static str>) -> (u16, mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else { return };
            if let Some(a) = answer {
                let mut b = [0u8; 256];
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = s.read(&mut b);
                let _ = s.write_all(a.as_bytes());
            }
            // Hold the connection open, never answering, until told or 3 s.
            let _ = rx.recv_timeout(Duration::from_secs(3));
            drop(s);
        });
        (port, tx, h)
    }

    #[test]
    fn a_listener_that_accepts_and_never_answers_is_no_http_response_and_the_probe_gives_up_on_time() {
        let (port, tx, h) = listener(None);
        let t = Instant::now();
        let r = super::probe_blocking(port, "/health", 300);
        let took = t.elapsed();
        assert!(r.as_ref().unwrap_err().contains("no HTTP response within 300 ms"), "{r:?}");
        assert!(took < Duration::from_millis(1500), "gave up on time: {took:?}");
        drop(tx);
        h.join().unwrap();
    }

    #[test]
    fn any_http_status_line_is_a_response() {
        for (ans, line) in [("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1 200 OK"), ("HTTP/1.1 503 Service Unavailable\r\n\r\n", "HTTP/1.1 503 Service Unavailable")] {
            let (port, tx, h) = listener(Some(ans));
            assert_eq!(super::probe_blocking(port, "/health", 1500).as_deref(), Ok(line));
            drop(tx);
            h.join().unwrap();
        }
        let (port, tx, h) = listener(Some("SSH-2.0-OpenSSH\r\n"));
        assert!(super::probe_blocking(port, "/health", 1500).unwrap_err().contains("not HTTP"));
        drop(tx);
        h.join().unwrap();
    }
}
