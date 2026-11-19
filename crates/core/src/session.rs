//! The daemon's session record (session.json) and the postmortem
//! classification at start (SPEC "Postmortem").
//!
//! Every start records the boot session (`kern.bootsessionuuid`), the boot
//! time, a daemon session id and start time, and keeps the session's state
//! current (running, paused, off, suspect, emergency). Celador's own quit or
//! update writes a clean-stop record; so does SIGTERM from launchd ("stopped
//! by launchd"). At the next start the previous record is compared with the
//! new boot session and the evidence, and the end is classified. The time
//! between the last sample and the boot is reported but decides nothing.

use crate::findings::Level;
use crate::json::{self, J};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Session {
    pub boot_session: String,
    pub boot_ms: u64,
    pub daemon_session: String,
    pub started_ms: u64,
    /// running, paused, off, suspect, emergency
    pub state: String,
    /// "quit", "update", "stopped by launchd", ... (empty: no clean stop)
    pub clean_stop: String,
    pub clean_stop_ms: u64,
    pub last_sample_ms: u64,
}

impl Session {
    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("boot_session", json::s(&self.boot_session)),
            ("boot_ms", json::u(self.boot_ms)),
            ("daemon_session", json::s(&self.daemon_session)),
            ("started_ms", json::u(self.started_ms)),
            ("state", json::s(&self.state)),
            ("clean_stop", json::s(&self.clean_stop)),
            ("clean_stop_ms", json::u(self.clean_stop_ms)),
            ("last_sample_ms", json::u(self.last_sample_ms)),
        ])
    }
    pub fn from_json(v: &J) -> Option<Session> {
        Some(Session {
            boot_session: json::get_str(v, "boot_session")?.to_string(),
            boot_ms: json::get_u64(v, "boot_ms").unwrap_or(0),
            daemon_session: json::get_str(v, "daemon_session").unwrap_or("").to_string(),
            started_ms: json::get_u64(v, "started_ms").unwrap_or(0),
            state: json::get_str(v, "state").unwrap_or("running").to_string(),
            clean_stop: json::get_str(v, "clean_stop").unwrap_or("").to_string(),
            clean_stop_ms: json::get_u64(v, "clean_stop_ms").unwrap_or(0),
            last_sample_ms: json::get_u64(v, "last_sample_ms").unwrap_or(0),
        })
    }
    pub fn load(path: &str) -> Option<Session> {
        let t = std::fs::read_to_string(path).ok()?;
        Session::from_json(&json::parse(&t).ok()?)
    }
}

/// What else is known at start about how the last session ended.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Evidence {
    /// A system shutdown record (utmpx) after the last sample.
    pub shutdown_record_ms: Option<u64>,
    /// New panic reports since the last sample (names).
    pub failure_reports: Vec<String>,
    /// New shutdownStall reports since the last sample (names). macOS writes
    /// one whenever processes are still exiting ~2 s into a shutdown, so a
    /// stall alone is a slow shutdown, not a failure. It is failure evidence
    /// only when nothing shows the shutdown finished (no clean-stop record,
    /// no system shutdown record).
    pub stall_reports: Vec<String>,
    /// New hang or Jetsam reports (context only, not decisive).
    pub other_reports: Vec<String>,
    /// The previous shutdown cause the system logged, when found.
    pub shutdown_cause: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndKind {
    FirstStart,
    DaemonRestart,
    DaemonUnexpected,
    CleanShutdown,
    UnexpectedEnd,
    Uncertain,
    OffOrPaused,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Classified {
    pub kind: EndKind,
    /// None: nothing beyond an event (first start, off or paused).
    pub level: Option<Level>,
    pub title: String,
    /// The evidence used, one item per line.
    pub evidence: Vec<String>,
    /// Write a postmortem file.
    pub postmortem: bool,
}

/// Shutdown causes macOS logs as "Previous shutdown cause: N". 5 is a
/// normal shutdown or restart; anything else is abnormal (3: hard shutdown,
/// 0 or negative: power loss, panic, thermal and other faults).
pub fn cause_is_abnormal(c: i64) -> bool {
    c != 5
}

pub fn classify(prev: Option<&Session>, boot_session: &str, ev: &Evidence) -> Classified {
    let Some(p) = prev else {
        return Classified { kind: EndKind::FirstStart, level: None, title: "Celador started (no earlier session on record)".into(), evidence: vec![], postmortem: false };
    };
    let mut evidence = vec![format!(
        "last session: started {}, state {}, last sample {}",
        crate::util::fmt_time(p.started_ms),
        p.state,
        if p.last_sample_ms > 0 { crate::util::fmt_time(p.last_sample_ms) } else { "none".into() }
    )];
    if !p.clean_stop.is_empty() {
        evidence.push(format!("clean-stop record: {} at {}", p.clean_stop, crate::util::fmt_time(p.clean_stop_ms)));
    } else {
        evidence.push("no clean-stop record".into());
    }
    let same_boot = p.boot_session == boot_session && !boot_session.is_empty();
    evidence.push(if same_boot { "same boot session".into() } else { format!("new boot session (was {})", if p.boot_session.is_empty() { "unknown" } else { &p.boot_session }) });
    if p.state == "off" || p.state == "paused" {
        return Classified { kind: EndKind::OffOrPaused, level: None, title: format!("Celador was {} when the last session ended; the gap is noted", p.state), evidence, postmortem: false };
    }
    if same_boot {
        return if !p.clean_stop.is_empty() {
            Classified { kind: EndKind::DaemonRestart, level: Some(Level::Info), title: "Celador restarted".into(), evidence, postmortem: false }
        } else {
            Classified {
                kind: EndKind::DaemonUnexpected,
                level: Some(Level::Warning),
                title: "Celador restarted after it stopped unexpectedly".into(),
                evidence,
                postmortem: false,
            }
        };
    }
    if let Some(t) = ev.shutdown_record_ms {
        evidence.push(format!("system shutdown record at {}", crate::util::fmt_time(t)));
    }
    for r in &ev.failure_reports {
        evidence.push(format!("failure report: {r}"));
    }
    for r in &ev.stall_reports {
        evidence.push(format!("shutdown stall report: {r}"));
    }
    for r in &ev.other_reports {
        evidence.push(format!("report: {r}"));
    }
    if let Some(c) = ev.shutdown_cause {
        evidence.push(format!("previous shutdown cause {c}{}", if cause_is_abnormal(c) { " (abnormal)" } else { " (normal)" }));
    } else {
        evidence.push("previous shutdown cause not found".into());
    }
    let failure = !ev.failure_reports.is_empty() || ev.shutdown_cause.is_some_and(cause_is_abnormal) || p.state == "emergency";
    if p.state == "emergency" {
        evidence.push("an emergency was open at the end".into());
    }
    if failure {
        return Classified { kind: EndKind::UnexpectedEnd, level: Some(Level::Error), title: "The Mac went down unexpectedly".into(), evidence, postmortem: true };
    }
    let clean = !p.clean_stop.is_empty() || ev.shutdown_record_ms.is_some_and(|t| t + 1000 >= p.last_sample_ms);
    let stalled = !ev.stall_reports.is_empty();
    if clean && stalled {
        // A shutdown that finished, slowly: keep the postmortem (it names
        // what was still running), but it is not a failure.
        return Classified { kind: EndKind::CleanShutdown, level: Some(Level::Info), title: "Mac restarted (the shutdown was slow)".into(), evidence, postmortem: true };
    }
    if clean {
        return Classified { kind: EndKind::CleanShutdown, level: Some(Level::Info), title: "Mac restarted".into(), evidence, postmortem: false };
    }
    if stalled {
        return Classified {
            kind: EndKind::UnexpectedEnd,
            level: Some(Level::Error),
            title: "The Mac went down during a stalled shutdown".into(),
            evidence,
            postmortem: true,
        };
    }
    let mut missing = Vec::new();
    if p.clean_stop.is_empty() {
        missing.push("no clean-stop record");
    }
    if ev.shutdown_record_ms.is_none() {
        missing.push("no system shutdown record");
    }
    Classified {
        kind: EndKind::Uncertain,
        level: Some(Level::Warning),
        title: format!("The last session ended without evidence either way ({})", missing.join(", ")),
        evidence,
        postmortem: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prev(boot: &str, clean: &str, state: &str) -> Session {
        Session {
            boot_session: boot.into(),
            boot_ms: 1_000,
            daemon_session: "d1".into(),
            started_ms: 2_000,
            state: state.into(),
            clean_stop: clean.into(),
            clean_stop_ms: if clean.is_empty() { 0 } else { 9_000 },
            last_sample_ms: 9_000,
        }
    }

    #[test]
    fn daemon_restart_and_unexpected_stop_in_the_same_boot() {
        let c = classify(Some(&prev("B1", "quit", "running")), "B1", &Evidence::default());
        assert_eq!((c.kind, c.level), (EndKind::DaemonRestart, Some(Level::Info)));
        let c = classify(Some(&prev("B1", "", "running")), "B1", &Evidence::default());
        assert_eq!((c.kind, c.level), (EndKind::DaemonUnexpected, Some(Level::Warning)));
        assert_eq!(c.title, "Celador restarted after it stopped unexpectedly");
    }

    #[test]
    fn clean_os_shutdown_short_gap_and_after_days_off() {
        let c = classify(Some(&prev("B1", "stopped by launchd", "running")), "B2", &Evidence { shutdown_cause: Some(5), ..Default::default() });
        assert_eq!((c.kind, c.level), (EndKind::CleanShutdown, Some(Level::Info)));
        let mut p = prev("B1", "", "running");
        p.last_sample_ms = 9_000;
        let ev = Evidence { shutdown_record_ms: Some(9_500), ..Default::default() };
        let c = classify(Some(&p), "B2", &ev);
        assert_eq!(c.kind, EndKind::CleanShutdown, "a utmpx shutdown record after the last sample, days later, is clean");
    }

    #[test]
    fn fast_reboot_after_a_panic_and_an_unfinished_stalled_shutdown_are_unexpected_ends() {
        let ev = Evidence { failure_reports: vec!["panic-full-2026-11-17.panic".into()], shutdown_record_ms: Some(9_100), ..Default::default() };
        let c = classify(Some(&prev("B1", "stopped by launchd", "running")), "B2", &ev);
        assert_eq!((c.kind, c.level), (EndKind::UnexpectedEnd, Some(Level::Error)));
        assert!(c.postmortem);
        let ev = Evidence { stall_reports: vec!["shutdown_stall_2026-11-17-163026_Mac.shutdownStall".into()], ..Default::default() };
        let c = classify(Some(&prev("B1", "", "running")), "B2", &ev);
        assert_eq!((c.kind, c.level), (EndKind::UnexpectedEnd, Some(Level::Error)), "a stall and no sign the shutdown finished");
        assert_eq!(c.title, "The Mac went down during a stalled shutdown");
        let c = classify(Some(&prev("B1", "", "running")), "B2", &Evidence { shutdown_cause: Some(3), ..Default::default() });
        assert_eq!(c.kind, EndKind::UnexpectedEnd, "an abnormal shutdown cause");
        let c = classify(Some(&prev("B1", "", "emergency")), "B2", &Evidence::default());
        assert_eq!(c.kind, EndKind::UnexpectedEnd, "an emergency open at the end");
    }

    #[test]
    fn a_slow_shutdown_that_finished_is_a_restart_with_a_postmortem() {
        // A real case: the owner shut down; launchd's SIGTERM and the utmpx
        // shutdown record were both written, and macOS wrote a stall report
        // 2 s in because ~70 processes (an agent gateway, Lima, codex) were still exiting.
        let ev = Evidence { stall_reports: vec!["shutdown_stall_2026-11-19-085612_Mac.shutdownStall".into()], shutdown_record_ms: Some(9_100), ..Default::default() };
        let c = classify(Some(&prev("B1", "stopped by launchd", "running")), "B2", &ev);
        assert_eq!((c.kind, c.level), (EndKind::CleanShutdown, Some(Level::Info)));
        assert_eq!(c.title, "Mac restarted (the shutdown was slow)");
        assert!(c.postmortem, "the postmortem still names what was running");
        assert!(c.evidence.iter().any(|e| e.starts_with("shutdown stall report: ")));
        // Either clean signal alone is enough.
        let ev = Evidence { stall_reports: vec!["s.shutdownStall".into()], ..Default::default() };
        assert_eq!(classify(Some(&prev("B1", "stopped by launchd", "running")), "B2", &ev).kind, EndKind::CleanShutdown);
        let ev = Evidence { stall_reports: vec!["s.shutdownStall".into()], shutdown_record_ms: Some(9_100), ..Default::default() };
        assert_eq!(classify(Some(&prev("B1", "", "running")), "B2", &ev).kind, EndKind::CleanShutdown);
        // A panic still wins over the clean signals.
        let ev = Evidence { stall_reports: vec!["s.shutdownStall".into()], failure_reports: vec!["p.panic".into()], shutdown_record_ms: Some(9_100), ..Default::default() };
        assert_eq!(classify(Some(&prev("B1", "stopped by launchd", "running")), "B2", &ev).kind, EndKind::UnexpectedEnd);
    }

    #[test]
    fn forced_power_off_with_no_records_is_uncertain_not_a_crash() {
        let c = classify(Some(&prev("B1", "", "running")), "B2", &Evidence::default());
        assert_eq!((c.kind, c.level), (EndKind::Uncertain, Some(Level::Warning)));
        assert!(c.title.contains("no clean-stop record") && c.title.contains("no system shutdown record"));
    }

    #[test]
    fn off_or_paused_at_the_end_is_only_a_note() {
        for st in ["off", "paused"] {
            let c = classify(Some(&prev("B1", "", st)), "B2", &Evidence::default());
            assert_eq!((c.kind, c.level), (EndKind::OffOrPaused, None));
        }
    }

    #[test]
    fn roundtrip() {
        let p = prev("B1", "quit", "running");
        assert_eq!(Session::from_json(&json::parse(&json::to_string(&p.to_json())).unwrap()), Some(p));
    }
}
