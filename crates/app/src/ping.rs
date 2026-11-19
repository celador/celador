//! The screen signal's answer (SPEC "Signals", docs/protocol.md "The ping").
//!
//! The daemon pings every app every `ping_s`. Before answering, the app
//! makes one small read-only query that only WindowServer can answer
//! (`CGWindowListCopyWindowInfo` for its own status-item window), off the
//! main thread, at most one at a time, with an 8 s timeout:
//!
//! - the reader thread notes when the ping arrived and hands it to the main
//!   thread; how late the main thread runs it is `main_late_ms`;
//! - the main thread calls `Pinger::on_main`: if a query is still out, the
//!   ping is not answered and no second query starts; otherwise the query
//!   thread gets the job;
//! - the query thread runs the query and sends the pong only if WindowServer
//!   answered within the timeout.
//!
//! So a stuck WindowServer makes the app miss pings without wedging the app,
//! and a late main thread with WindowServer answering shows up as
//! `main_late_ms` (Celador degraded), not as a missed ping.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(8);

/// The query: true when WindowServer answered. Gets the status item's
/// window number (0 before it has one).
pub type QueryFn = Box<dyn Fn(i64) -> bool + Send>;
/// Sends one protocol line to the daemon.
pub type SendFn = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    /// The query started; the pong follows if WindowServer answers in time.
    Started,
    /// A query is still out (since this many ms): this ping is not answered.
    Stuck(u64),
}

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub pings: u64,
    pub pongs: u64,
    pub skipped_stuck: u64,
    pub late_answers: u64,
    pub failed: u64,
    pub last_query_us: u64,
    pub max_query_us: u64,
    pub last_main_late_ms: u64,
}

struct Job {
    seq: u64,
    main_late_ms: u64,
}

struct Shared {
    /// When the query now out started.
    inflight: Mutex<Option<Instant>>,
    stats: Mutex<Stats>,
}

pub struct Pinger {
    shared: Arc<Shared>,
    tx: SyncSender<Job>,
    pub window: Arc<AtomicI64>,
    queries: Arc<AtomicU64>,
}

impl Pinger {
    pub fn new(query: QueryFn, send: SendFn, timeout: Duration) -> Pinger {
        let shared = Arc::new(Shared { inflight: Mutex::new(None), stats: Mutex::new(Stats::default()) });
        let window = Arc::new(AtomicI64::new(0));
        let queries = Arc::new(AtomicU64::new(0));
        // One slot: on_main never queues a second job while one is out.
        let (tx, rx) = sync_channel::<Job>(1);
        let sh = shared.clone();
        let win = window.clone();
        let q = queries.clone();
        std::thread::Builder::new()
            .name("celador-ws-query".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let t0 = Instant::now();
                    q.fetch_add(1, Ordering::Relaxed);
                    let ok = query(win.load(Ordering::Relaxed));
                    let took = t0.elapsed();
                    *sh.inflight.lock().unwrap() = None;
                    let mut st = sh.stats.lock().unwrap();
                    st.last_query_us = took.as_micros() as u64;
                    st.max_query_us = st.max_query_us.max(st.last_query_us);
                    if !ok {
                        st.failed += 1;
                    } else if took > timeout {
                        st.late_answers += 1;
                    } else {
                        st.pongs += 1;
                        drop(st);
                        send(celador_core::protocol::request(0, "pong", vec![("seq", celador_core::json::u(job.seq)), ("main_late_ms", celador_core::json::u(job.main_late_ms))]));
                    }
                }
            })
            .expect("query thread");
        Pinger { shared, tx, window, queries }
    }

    /// Called on the main thread for each ping, with how late it ran.
    pub fn on_main(&self, seq: u64, main_late_ms: u64) -> Outcome {
        let now = Instant::now();
        {
            let mut st = self.shared.stats.lock().unwrap();
            st.pings += 1;
            st.last_main_late_ms = main_late_ms;
        }
        let mut inflight = self.shared.inflight.lock().unwrap();
        if let Some(t) = *inflight {
            self.shared.stats.lock().unwrap().skipped_stuck += 1;
            return Outcome::Stuck(now.duration_since(t).as_millis() as u64);
        }
        *inflight = Some(now);
        drop(inflight);
        if self.tx.try_send(Job { seq, main_late_ms }).is_err() {
            // Can't happen while inflight is honoured; never block the main thread.
            *self.shared.inflight.lock().unwrap() = None;
            return Outcome::Stuck(0);
        }
        Outcome::Started
    }

    pub fn stats(&self) -> Stats {
        self.shared.stats.lock().unwrap().clone()
    }

    pub fn queries_started(&self) -> u64 {
        self.queries.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver};

    fn collector() -> (SendFn, Receiver<String>) {
        let (tx, rx) = channel::<String>();
        let tx = Mutex::new(tx);
        (Arc::new(move |l: String| tx.lock().unwrap().send(l).unwrap()), rx)
    }

    #[test]
    fn answers_after_windowserver_answers_with_the_main_threads_lateness() {
        let (send, rx) = collector();
        let p = Pinger::new(Box::new(|_| true), send, QUERY_TIMEOUT);
        assert_eq!(p.on_main(7, 12), Outcome::Started);
        let l = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(l.contains("\"cmd\":\"pong\"") && l.contains("\"seq\":7") && l.contains("\"main_late_ms\":12"), "{l}");
        // A late main thread with WindowServer answering: still answered,
        // with the lateness (the daemon marks Celador degraded, not a miss).
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(p.on_main(8, 3500), Outcome::Started);
        let l = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(l.contains("\"seq\":8") && l.contains("\"main_late_ms\":3500"), "{l}");
    }

    #[test]
    fn a_stuck_query_misses_pings_and_never_starts_a_second_one() {
        let (send, rx) = collector();
        // The test-only stand-in: blocks until released.
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let p = Pinger::new(
            Box::new(move |_| {
                let _ = release_rx.lock().unwrap().recv();
                true
            }),
            send,
            Duration::from_millis(200),
        );
        assert_eq!(p.on_main(1, 0), Outcome::Started);
        std::thread::sleep(Duration::from_millis(50));
        // The caller (the main thread) is never blocked by the stuck query.
        let t0 = Instant::now();
        for seq in 2..6 {
            assert!(matches!(p.on_main(seq, 0), Outcome::Stuck(_)));
        }
        assert!(t0.elapsed() < Duration::from_millis(100), "on_main must not wait for the query: {:?}", t0.elapsed());
        assert_eq!(p.queries_started(), 1, "no second query while one is stuck");
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "no pong while WindowServer doesn't answer");
        // It answers late (past the timeout): still no pong for that ping.
        release_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(rx.try_recv().is_err());
        let st = p.stats();
        assert_eq!((st.skipped_stuck, st.late_answers, st.pongs), (4, 1, 0));
        // Once it answers again, the next ping is answered.
        assert_eq!(p.on_main(9, 0), Outcome::Started);
        release_tx.send(()).unwrap();
        let l = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(l.contains("\"seq\":9"), "{l}");
        assert_eq!(p.queries_started(), 2);
    }

    #[test]
    fn a_failed_query_is_not_answered() {
        let (send, rx) = collector();
        let p = Pinger::new(Box::new(|_| false), send, QUERY_TIMEOUT);
        assert_eq!(p.on_main(3, 0), Outcome::Started);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        assert_eq!(p.stats().failed, 1);
    }
}
