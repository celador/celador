//! The Hermes gateway check (SPEC "Error": the gateway alive but not
//! responding). A wedged gateway's listening socket still accepts TCP
//! connections, so a connect proves nothing. Each account's gateway counts as
//! failing when either:
//!   (a) its HTTP status request (127.0.0.1:8642/health, the gateway's own API
//!       server; 9119 is the dashboard) gets no HTTP response within 2 s, or
//!   (b) its own heartbeat (`updated_at` in ~/.hermes/state/gateway.heartbeat,
//!       rewritten from the gateway's event loop every 30 s, so a frozen loop
//!       lets it age) is older than 90 s while the gateway process (pid in
//!       the same file) is alive. ~/.hermes/gateway_state.json is not used:
//!       its `updated_at` is re-stamped by a housekeeping thread every 60 s,
//!       which keeps running while the loop is wedged.
//! Checked every 60 s. Failing twice in a row opens the error "Hermes gateway
//! alive but not responding since HH:MM".
//! Sleep is not a stall (verify 2026-11-18, f60): a wake resets every
//! account, and a heartbeat written before the wake is only as old as the
//! awake time since the wake, so its age is judged only after
//! `gateway_heartbeat_max_s` awake (HTTP failures still count at once).
//! "since" and "recovered after" never reach back before the wake. It is never acted on and is not an
//! emergency signal. The daemon does the non-blocking HTTP request and the
//! I/O thread reads the heartbeat file; this module only decides.

use crate::config::Config;
use crate::findings::{Level, Observation};
use crate::json;
use std::collections::BTreeMap;

pub const CHECKS: &[&str] = &["gateway"];
/// Event-style findings (opened with a ttl, never reconciled away).
pub const EVENT_CHECKS: &[&str] = &["workers_lost"];

/// One account's heartbeat record, as read from disk.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Beat {
    pub uid: u32,
    /// The gateway's pid from the record (None: no record / unreadable).
    pub pid: Option<i32>,
    /// `updated_at`, ms since the epoch (None: missing or unparsable).
    pub updated_ms: Option<u64>,
    /// Why there is no usable record.
    pub error: String,
}

/// The heartbeat record: `{"pid": 1947, "updated_at": "2026-11-17T23:56:55.043865+00:00", "start_time": 1794943941.7, ...}`.
pub fn parse_state(uid: u32, text: &str) -> Beat {
    let mut b = Beat { uid, ..Default::default() };
    match json::parse(text) {
        Ok(v) => {
            b.pid = json::get_i64(&v, "pid").map(|p| p as i32);
            b.updated_ms = json::get_str(&v, "updated_at").and_then(parse_iso_ms);
            if b.updated_ms.is_none() {
                b.error = "no `updated_at` in the heartbeat record".into();
            }
        }
        Err(e) => b.error = format!("heartbeat record not valid JSON ({e})"),
    }
    b
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// "2026-11-17T22:37:17.953100+00:00" (or "Z", or "-05:00") -> epoch ms.
pub fn parse_iso_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let mut i = 19;
    let mut ms = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let frac = &s[st..i];
        let f3: String = frac.chars().chain("000".chars()).take(3).collect();
        ms = f3.parse().ok()?;
    }
    let mut off = 0i64;
    match b.get(i) {
        Some(b'Z') | None => {}
        Some(&c) if c == b'+' || c == b'-' => {
            let oh = n(i + 1..i + 3)?;
            let om = if b.get(i + 3) == Some(&b':') { n(i + 4..i + 6)? } else { n(i + 3..i + 5).unwrap_or(0) };
            off = (oh * 60 + om) * 60 * if c == b'-' { -1 } else { 1 };
        }
        _ => return None,
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off;
    if secs < 0 {
        return None;
    }
    Some(secs as u64 * 1000 + ms as u64)
}

#[derive(Default, Debug, Clone)]
pub struct Acct {
    pub fails: u64,
    pub down_since: u64,
    pub last_error: String,
    pub last_ok_ms: u64,
    pub last_beat_ms: Option<u64>,
    pub alive: bool,
}

#[derive(Default, Debug)]
pub struct GatewayCheck {
    pub accts: BTreeMap<u32, Acct>,
    /// Summary over the accounts (for status and doctor).
    pub fails: u64,
    pub last_error: String,
    pub last_ok_ms: u64,
    pub checked: bool,
    /// The last detected wake: (wall ms, uptime ms). 0: none since start.
    pub wake: (u64, u64),
}

pub enum GatewayNote {
    Recovered { uid: u32, secs: u64 },
    NotRunning { uid: u32 },
    Running { uid: u32 },
}

/// One check cycle's inputs for an account.
pub struct Cycle<'a> {
    pub beat: &'a Beat,
    /// Is the record's pid a live process of this account?
    pub alive: bool,
    /// The HTTP probe, when it belongs to this account's gateway: Ok or why not.
    pub http: Option<Result<(), String>>,
}

/// Is the record's pid this account's gateway, still running? The pid must
/// be in the process table with the record's user, and must have started no
/// later than the record's last heartbeat: pids wrap within minutes here
/// (about 600 new processes a second on 2026-11-17), so a pid reused after
/// the gateway died is a process started after its last heartbeat.
pub fn is_alive(beat: &Beat, table: &[crate::sample::Proc]) -> bool {
    let Some(pid) = beat.pid else { return false };
    let Ok(i) = table.binary_search_by_key(&pid, |p| p.pid) else { return false };
    let p = &table[i];
    if p.uid != beat.uid {
        return false;
    }
    match beat.updated_ms {
        Some(t) if p.start_us > 0 => p.start_us / 1000 <= t + 1000,
        _ => true,
    }
}

pub fn since_text(ms: u64) -> String {
    crate::util::fmt_hm(ms)
}

impl GatewayCheck {
    /// The Mac woke (the wall clock jumped past the uptime clock): nothing
    /// counted before the sleep carries over.
    pub fn on_wake(&mut self, now: u64, up: u64) {
        self.wake = (now, up);
        for a in self.accts.values_mut() {
            a.fails = 0;
            a.down_since = 0;
        }
        self.fails = 0;
    }

    /// The heartbeat's age without sleep: a beat from before the last wake
    /// is as old as the awake time since the wake (a lower bound; the
    /// gateway's loop can't beat while the Mac sleeps).
    fn beat_age_ms(&self, now: u64, up: u64, t: u64) -> u64 {
        let (wall, wup) = self.wake;
        if wall > 0 && t < wall {
            up.saturating_sub(wup).min(now.saturating_sub(t))
        } else {
            now.saturating_sub(t)
        }
    }

    /// `now`: wall clock ms; `up`: uptime ms (stops while the Mac sleeps).
    pub fn on_cycle(&mut self, now: u64, up: u64, cycles: &[Cycle], cfg: &Config) -> (Vec<Observation>, Vec<GatewayNote>) {
        let mut out = Vec::new();
        let mut notes = Vec::new();
        self.checked = true;
        let wake_wall = self.wake.0;
        let ages: Vec<Option<u64>> = cycles.iter().map(|c| c.beat.updated_ms.map(|t| self.beat_age_ms(now, up, t))).collect();
        for (c, age) in cycles.iter().zip(ages) {
            let uid = c.beat.uid;
            let a = self.accts.entry(uid).or_default();
            if c.alive != a.alive {
                notes.push(if c.alive { GatewayNote::Running { uid } } else { GatewayNote::NotRunning { uid } });
            }
            a.alive = c.alive;
            a.last_beat_ms = c.beat.updated_ms.or(a.last_beat_ms);
            if !c.alive {
                // Not running is not "alive but not responding".
                a.fails = 0;
                a.down_since = 0;
                a.last_error = if c.beat.pid.is_some() { "not running".into() } else { c.beat.error.clone() };
                continue;
            }
            let mut why = Vec::new();
            if let Some(Err(e)) = &c.http {
                why.push(format!("127.0.0.1:{}{}: {e}", cfg.gateway_port, cfg.gateway_path));
            }
            let stale = matches!((c.beat.updated_ms, age), (Some(_), Some(g)) if g > cfg.gateway_heartbeat_max_s * 1000);
            if let (true, Some(t), Some(g)) = (stale, c.beat.updated_ms, age) {
                let slept = if wake_wall > 0 && t < wake_wall { " awake" } else { "" };
                why.push(format!("heartbeat {}{slept} old (last {})", crate::util::fmt_duration(g / 1000), crate::util::fmt_time(t)));
            }
            if why.is_empty() {
                let was_down = a.fails >= cfg.gateway_failures;
                let since = a.down_since;
                a.fails = 0;
                a.down_since = 0;
                a.last_error.clear();
                a.last_ok_ms = now;
                if was_down {
                    notes.push(GatewayNote::Recovered { uid, secs: now.saturating_sub(since) / 1000 });
                }
                continue;
            }
            a.fails += 1;
            if a.down_since == 0 {
                // "since" is when it stopped: the last heartbeat if older,
                // but never before the wake (sleep is not a stall).
                a.down_since = match c.beat.updated_ms {
                    Some(t) if stale && t < now => t.max(wake_wall),
                    _ => now,
                };
            }
            a.last_error = why.join("; ");
            if a.fails >= cfg.gateway_failures {
                let mut o = Observation::new("gateway", "hermes-gateway", Level::Error, format!("Hermes gateway alive but not responding since {}", since_text(a.down_since)))
                    .detail(format!("pid {} · {} · {} checks in a row · nothing is force quit or suspended for this", c.beat.pid.unwrap_or(0), a.last_error, a.fails))
                    .lasting(now.saturating_sub(a.down_since) / 1000);
                o.uid = uid;
                if let Some(p) = c.beat.pid {
                    o.pid = p;
                }
                out.push(o);
            }
        }
        self.fails = self.accts.values().map(|a| a.fails).max().unwrap_or(0);
        self.last_error = self.accts.iter().filter(|(_, a)| !a.last_error.is_empty()).map(|(u, a)| format!("user {u}: {}", a.last_error)).collect::<Vec<_>>().join("; ");
        self.last_ok_ms = self.accts.values().map(|a| a.last_ok_ms).max().unwrap_or(0);
        (out, notes)
    }

    /// The latest heartbeat of any account (for the postmortem).
    pub fn last_heartbeat(&self) -> Option<(u32, u64)> {
        self.accts.iter().filter_map(|(u, a)| a.last_beat_ms.map(|t| (*u, t))).max_by_key(|x| x.1)
    }
}

/// Kanban workers lost (from the gateway's log): `Managed worker lost`.
pub const WORKER_LOST: &str = "Managed worker lost";

/// Kanban workers lost within one minute: info, with the time and how many.
/// The gateway's log names each lost worker; "every running worker" is read
/// as at least `workers_lost_min` (2) in the same minute (on 2026-11-17 all
/// three died at 16:21:17).
pub fn workers_lost(uid: u32, n: u64, minute_ms: u64, cfg: &Config) -> Option<Observation> {
    if n < cfg.workers_lost_min.max(1) {
        return None;
    }
    let mut o = Observation::new("workers_lost", "hermes-gateway", Level::Info, format!("{n} Hermes Kanban workers lost at {}", since_text(minute_ms)))
        .detail(format!("`{WORKER_LOST}` {n} times in the gateway's log within one minute"))
        .ttl(3600);
    o.uid = uid;
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beat(uid: u32, updated: Option<u64>) -> Beat {
        Beat { uid, pid: Some(1947), updated_ms: updated, error: String::new() }
    }

    #[test]
    fn iso_times() {
        assert_eq!(parse_iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso_ms("2026-11-17T22:37:17.953100+00:00"), Some(1_794_955_037_953));
        assert_eq!(parse_iso_ms("2026-11-17T17:37:17.953-05:00"), Some(1_794_955_037_953));
        assert_eq!(parse_iso_ms("garbage"), None);
        let b = parse_state(501, r#"{"pid":1947,"kind":"hermes-gateway","updated_at":"2026-11-17T22:37:17.953100+00:00"}"#);
        assert_eq!((b.pid, b.updated_ms), (Some(1947), Some(1_794_955_037_953)));
        assert!(!parse_state(501, "{").error.is_empty());
    }

    #[test]
    fn a_listener_that_never_answers_counts_as_failing_one_failure_opens_nothing_two_open_the_error() {
        let cfg = Config::default();
        let mut g = GatewayCheck::default();
        let t0 = 1_794_955_000_000;
        let b = beat(501, Some(t0 - 10_000));
        let timeout = || Some(Err("no HTTP response in 2 s".to_string()));
        let (o, _) = g.on_cycle(t0, t0, &[Cycle { beat: &b, alive: true, http: timeout() }], &cfg);
        assert!(o.is_empty(), "one failure opens nothing");
        let b = beat(501, Some(t0 + 50_000));
        let (o, _) = g.on_cycle(t0 + 60_000, t0 + 60_000, &[Cycle { beat: &b, alive: true, http: timeout() }], &cfg);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].level, Level::Error);
        assert!(o[0].title.starts_with("Hermes gateway alive but not responding since "), "{}", o[0].title);
        assert_eq!(o[0].uid, 501);
        let (o, notes) = g.on_cycle(t0 + 120_000, t0 + 120_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(o.is_empty());
        assert!(notes.iter().any(|n| matches!(n, GatewayNote::Recovered { uid: 501, .. })));
    }

    #[test]
    fn a_stale_heartbeat_while_alive_counts_as_failing_even_when_http_answers() {
        let cfg = Config::default();
        let mut g = GatewayCheck::default();
        let t0 = 1_794_955_000_000;
        let b = beat(501, Some(t0 - 91_000));
        g.on_cycle(t0, t0, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        let (o, _) = g.on_cycle(t0 + 60_000, t0 + 60_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert_eq!(o.len(), 1);
        assert!(o[0].detail.contains("heartbeat"));
        assert!(o[0].title.ends_with(&since_text(t0 - 91_000)), "since the last heartbeat: {}", o[0].title);
        // A fresh heartbeat (<= 90 s) is fine.
        let mut g = GatewayCheck::default();
        let b = beat(501, Some(t0 - 89_000));
        g.on_cycle(t0, t0, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(g.on_cycle(t0 + 1, t0 + 1, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg).0.is_empty());
    }

    #[test]
    fn a_gateway_that_is_not_running_is_not_alive_but_not_responding() {
        let cfg = Config::default();
        let mut g = GatewayCheck::default();
        let b = beat(502, Some(0));
        for k in 0..3 {
            let (o, _) = g.on_cycle(1_000_000 + k * 60_000, 1_000_000 + k * 60_000, &[Cycle { beat: &b, alive: false, http: Some(Err("refused".into())) }], &cfg);
            assert!(o.is_empty());
        }
    }

    #[test]
    fn every_kanban_worker_lost_within_a_minute_is_info() {
        let cfg = Config::default();
        assert!(workers_lost(501, 1, 0, &cfg).is_none());
        let o = workers_lost(501, 3, 1_794_950_477_000, &cfg).unwrap();
        assert_eq!(o.level, Level::Info);
        assert!(o.title.starts_with("3 Hermes Kanban workers lost at "));
    }

    #[test]
    fn a_fixture_listener_that_accepts_and_never_answers_opens_the_error_on_the_second_check() {
        use std::net::TcpListener;
        use std::time::Duration;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            // Accept both probes and never answer; stop when told or after 3 s.
            let _ = l.set_nonblocking(true);
            let mut held = Vec::new();
            let end = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < end && rx.try_recv().is_err() {
                if let Ok((s, _)) = l.accept() {
                    held.push(s);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let cfg = Config::default();
        let mut g = GatewayCheck::default();
        let t0 = 1_794_955_000_000;
        let b = beat(501, Some(t0 - 10_000));
        let http = || Some(crate::ffi::net::probe_blocking(port, "/health", 200).map(|_| ()));
        let first = http();
        assert!(first.as_ref().unwrap().is_err(), "accepted but never answered = no HTTP response");
        let (o, _) = g.on_cycle(t0, t0, &[Cycle { beat: &b, alive: true, http: first }], &cfg);
        assert!(o.is_empty(), "one failure opens nothing");
        let (o, _) = g.on_cycle(t0 + 60_000, t0 + 60_000, &[Cycle { beat: &b, alive: true, http: http() }], &cfg);
        assert_eq!(o.len(), 1);
        assert_eq!((o[0].check, o[0].level), ("gateway", Level::Error));
        assert!(o[0].title.starts_with("Hermes gateway alive but not responding since "));
        assert!(o[0].detail.contains("nothing is force quit or suspended"));
        let _ = tx.send(());
        h.join().unwrap();
    }

    #[test]
    fn alive_means_the_same_process_not_a_reused_pid() {
        use crate::sample::Proc;
        let t = 1_794_955_000_000u64;
        let mut gw = Proc::fake(1947, "python3");
        gw.uid = 501;
        gw.start_us = (t - 3_600_000) * 1000;
        let table = vec![gw.clone()];
        let b = beat(501, Some(t - 200_000));
        assert!(is_alive(&b, &table), "started before its last heartbeat: the gateway");
        let mut reused = gw.clone();
        reused.start_us = (t - 100_000) * 1000;
        assert!(!is_alive(&b, &[reused]), "a pid started after the last heartbeat is a reused pid");
        let mut other = gw.clone();
        other.uid = 502;
        assert!(!is_alive(&b, &[other]), "another account's process");
        assert!(!is_alive(&beat(501, Some(t)), &[]), "not in the table");
        let real = parse_state(501, r#"{"pid": 1947, "updated_at": "2026-11-17T23:56:55.043865+00:00", "monotonic": 15978.4, "start_time": 1794943941.725198, "loop_tick_socket": true, "loop_tick_tcp_port": null}"#);
        assert_eq!(real.pid, Some(1947));
        assert!(real.updated_ms.is_some() && real.error.is_empty(), "the real ~/.hermes/state/gateway.heartbeat shape");
    }

    #[test]
    fn sleep_between_two_cycles_is_not_a_stall_but_a_real_stall_awake_still_opens() {
        // Verify 2026-11-18 (f60): clamshell sleep with dark wakes; two
        // failing cycles ~60 s apart awake, 9m40s apart on the wall clock;
        // each ran seconds into a dark wake, before the 30 s heartbeat.
        let cfg = Config::default();
        let mut g = GatewayCheck::default();
        let t0 = 1_795_000_000_000u64; // wall
        let u0 = 50_000_000u64; // uptime
        // Last beat 20 s before the first cycle, then the Mac sleeps.
        let b = beat(501, Some(t0 - 20_000));
        let (o, _) = g.on_cycle(t0, u0, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(o.is_empty());
        // Asleep 4m40s; a dark wake 5 s old, the beat from before the sleep.
        let (w, wu) = (t0 + 300_000, u0 + 25_000);
        g.on_wake(w, wu);
        let (o, _) = g.on_cycle(w + 5_000, wu + 5_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(o.is_empty(), "5 s into a wake: the beat is not judged yet");
        assert_eq!(g.accts[&501].fails, 0);
        // Asleep again; the next dark wake, 2 s old: still nothing.
        let (w2, wu2) = (w + 290_000, wu + 30_000);
        g.on_wake(w2, wu2);
        let (o, _) = g.on_cycle(w2 + 2_000, wu2 + 2_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(o.is_empty(), "two cycles with sleep between them and a stale wall-clock heartbeat: no observation");
        // A failure counted before a sleep doesn't carry over the wake.
        let mut g = GatewayCheck::default();
        let fresh = beat(501, Some(t0 - 5_000));
        let err = || Some(Err("no HTTP response within 2000 ms".to_string()));
        g.on_cycle(t0, u0, &[Cycle { beat: &fresh, alive: true, http: err() }], &cfg);
        g.on_wake(t0 + 600_000, u0 + 61_000);
        let (o, _) = g.on_cycle(t0 + 601_000, u0 + 62_000, &[Cycle { beat: &fresh, alive: true, http: err() }], &cfg);
        assert!(o.is_empty(), "the wake resets the count");
        // HTTP failures still count right after a wake: two in a row open it.
        let (o, _) = g.on_cycle(t0 + 661_000, u0 + 122_000, &[Cycle { beat: &fresh, alive: true, http: err() }], &cfg);
        assert_eq!(o.len(), 1);
        assert!(o[0].title.ends_with(&since_text(t0 + 601_000)), "{}", o[0].title);
    }

    #[test]
    fn a_real_stall_awake_opens_and_since_never_reaches_back_before_the_wake() {
        let cfg = Config::default();
        // Awake the whole time: heartbeat stale, HTTP answers, 2 cycles.
        let mut g = GatewayCheck::default();
        let t0 = 1_795_000_000_000u64;
        let u0 = 50_000_000u64;
        let b = beat(501, Some(t0 - 120_000));
        g.on_cycle(t0, u0, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        let (o, _) = g.on_cycle(t0 + 60_000, u0 + 60_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert_eq!(o.len(), 1, "a real stall still opens");
        assert!(o[0].title.ends_with(&since_text(t0 - 120_000)));
        // After a wake, a beat that stays older than the wake opens once
        // gateway_heartbeat_max_s awake have passed; since = the wake, and
        // the age shown is awake time.
        let mut g = GatewayCheck::default();
        let (w, wu) = (t0 + 3_600_000, u0 + 100_000);
        g.on_wake(w, wu);
        let max = cfg.gateway_heartbeat_max_s * 1000;
        let (o, _) = g.on_cycle(w + max - 1_000, wu + max - 1_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert!(o.is_empty());
        g.on_cycle(w + max + 10_000, wu + max + 10_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        let (o, _) = g.on_cycle(w + max + 70_000, wu + max + 70_000, &[Cycle { beat: &b, alive: true, http: Some(Ok(())) }], &cfg);
        assert_eq!(o.len(), 1);
        assert!(o[0].title.ends_with(&since_text(w)), "since the wake, not the pre-sleep beat: {}", o[0].title);
        assert!(o[0].duration_s <= (max + 70_000) / 1000, "lasting excludes the sleep: {}", o[0].duration_s);
        assert!(o[0].detail.contains("awake old"), "{}", o[0].detail);
        // It recovers after the awake time only.
        let nb = beat(501, Some(w + max + 100_000));
        let (_, notes) = g.on_cycle(w + max + 130_000, wu + max + 130_000, &[Cycle { beat: &nb, alive: true, http: Some(Ok(())) }], &cfg);
        let secs = notes.iter().find_map(|n| if let GatewayNote::Recovered { secs, .. } = n { Some(*secs) } else { None }).unwrap();
        assert_eq!(secs, (max + 130_000) / 1000);
    }
}
