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

use crate::config::Config;
use crate::findings::{Finding, FindingStore, Level, Observation};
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

/// Read an unclean_end finding's detail back into what `classify` was
/// given: the previous session, the boot session to compare it with, and
/// the evidence. The detail is the evidence lines joined with "; ", then
/// ". Postmortem: <path>" when one was written. Times read back at second
/// precision (as shown). Report names are sorted again by what the current
/// code makes of them: before 5d03f79 a shutdownStall report was listed as
/// a "failure report". None when a line isn't one this code writes or a
/// needed line is missing (an older format): such a finding is left to its
/// ttl.
pub fn evidence_from_detail(detail: &str) -> Option<(Session, String, Evidence)> {
    let lines = match detail.rfind(". Postmortem: ") {
        Some(i) => &detail[..i],
        None => detail,
    };
    let time = |t: &str| crate::checks::reports::report_time_ms(t.trim());
    let mut p = Session { daemon_session: "restored".into(), ..Default::default() };
    let mut ev = Evidence::default();
    let (mut have_last, mut have_stop, mut boot, mut have_cause) = (false, false, None, false);
    for l in lines.split("; ") {
        if let Some(r) = l.strip_prefix("last session: started ") {
            let (started, rest) = r.split_once(", state ")?;
            let (state, last) = rest.split_once(", last sample ")?;
            p.started_ms = time(started)?;
            p.state = state.to_string();
            p.last_sample_ms = if last == "none" { 0 } else { time(last)? };
            have_last = true;
        } else if let Some(r) = l.strip_prefix("clean-stop record: ") {
            let (why, at) = r.rsplit_once(" at ")?;
            p.clean_stop = why.to_string();
            p.clean_stop_ms = time(at)?;
            have_stop = true;
        } else if l == "no clean-stop record" {
            have_stop = true;
        } else if l == "same boot session" {
            boot = Some(true);
        } else if let Some(r) = l.strip_prefix("new boot session (was ").and_then(|r| r.strip_suffix(')')) {
            p.boot_session = if r == "unknown" { String::new() } else { r.to_string() };
            boot = Some(false);
        } else if let Some(r) = l.strip_prefix("system shutdown record at ") {
            ev.shutdown_record_ms = Some(time(r)?);
        } else if let Some(r) = l.strip_prefix("failure report: ") {
            ev.failure_reports.push(r.to_string());
        } else if let Some(r) = l.strip_prefix("shutdown stall report: ") {
            ev.stall_reports.push(r.to_string());
        } else if let Some(r) = l.strip_prefix("report: ") {
            ev.other_reports.push(r.to_string());
        } else if l == "previous shutdown cause not found" {
            have_cause = true;
        } else if let Some(r) = l.strip_prefix("previous shutdown cause ") {
            ev.shutdown_cause = Some(r.split(' ').next()?.parse().ok()?);
            have_cause = true;
        } else if l == "an emergency was open at the end" {
            // Follows from the state ("emergency"), which classify reads.
        } else {
            return None;
        }
    }
    let same = boot?;
    if !have_last || !have_stop || (!same && !have_cause) {
        return None;
    }
    // A stall report listed as a failure by an older build.
    let (stall, failure): (Vec<String>, Vec<String>) = ev
        .failure_reports
        .drain(..)
        .partition(|r| crate::checks::reports::classify(r, "").is_some_and(|(k, _)| k == crate::checks::reports::Kind::ShutdownStall));
    ev.failure_reports = failure;
    ev.stall_reports.extend(stall);
    // The boot session classify compares with: the same, or another one.
    let now_boot = if same {
        p.boot_session = "restored".into();
        "restored".to_string()
    } else {
        format!("{}-next", p.boot_session)
    };
    Some((p, now_boot, ev))
}

/// What a restored error finding is now.
#[derive(Clone, Debug)]
pub struct Rejudged {
    /// The restored finding to close as `reclassified`.
    pub id: String,
    /// The current code's verdict, named in the close event.
    pub verdict: String,
    /// An info event to log in its place (an unclean_end the current code
    /// calls info is an event, as at a real start).
    pub info: Option<String>,
    /// An info finding to open in its place (a shutdown stall report), and
    /// the restored finding's last-seen time it keeps, so it ends when the
    /// restored one would have.
    pub finding: Option<(Observation, u64)>,
}

/// At start, re-judge unclean_end and shutdown_stall errors restored from
/// state.json (2026-11-19, f203/f204: an older build called the owner's
/// slow power-off an unexpected end and a stalled shutdown; the update that
/// calls that evidence info kept them as errors for their 24 h ttl). Each is
/// classified again with the current code from the evidence its detail
/// records: the clean-stop record, the system shutdown record, the stall
/// report, the boot session. Those the current code calls info are
/// returned. `first_line`: a report's first line (None if it's gone).
pub fn rejudge_restored(open: &[Finding], cfg: &Config, first_line: &dyn Fn(&str) -> Option<String>) -> Vec<Rejudged> {
    use crate::checks::reports;
    let mut out = Vec::new();
    for f in open.iter().filter(|f| f.level > Level::Info) {
        match f.check.as_str() {
            "unclean_end" => {
                let Some((p, boot, ev)) = evidence_from_detail(&f.detail) else { continue };
                let c = classify(Some(&p), &boot, &ev);
                if c.level.is_some_and(|l| l > Level::Info) {
                    continue;
                }
                // The gap the title showed, e.g. " (last sample 38s before this boot)".
                let gap = f.title.rfind(" (last sample ").filter(|_| f.title.ends_with(" before this boot)")).map(|i| &f.title[i..]).unwrap_or("");
                let pm = f.detail.rfind(". Postmortem: ").map(|i| &f.detail[i..]).unwrap_or("");
                let msg = if c.level.is_none() { format!("{}{gap}", c.title) } else { format!("{}{gap}. Evidence: {}{pm}", c.title, c.evidence.join("; ")) };
                out.push(Rejudged { id: f.id.clone(), verdict: format!("info, {}", c.title), info: Some(msg), finding: None });
            }
            "shutdown_stall" => {
                let Some(path) = reports::report_path(&f.detail) else { continue };
                let name = path.rsplit('/').next().unwrap_or(path);
                let Some((kind, program)) = reports::classify(name, &first_line(path).unwrap_or_default()) else { continue };
                let Some(t_ms) = reports::report_time_ms(&f.detail) else { continue };
                let r = reports::Report { kind, program, path: path.to_string(), t_ms, jetsam: None };
                let Some(o) = reports::ReportChecks::default().on_report(&r, cfg).into_iter().find(|o| o.check == "shutdown_stall") else { continue };
                if o.level > Level::Info {
                    continue;
                }
                out.push(Rejudged { id: f.id.clone(), verdict: format!("info, {}", o.title), info: None, finding: Some((o, f.seen_ms)) });
            }
            _ => {}
        }
    }
    out
}

/// Close a re-judged finding as `reclassified`; the close event names the
/// new verdict. The postmortem file is not rewritten.
pub fn close_rejudged(store: &mut FindingStore, now: u64, r: &Rejudged) -> Vec<crate::findings::Event> {
    let mut evs = store.close(&r.id, now, "reclassified");
    for e in evs.iter_mut().filter(|e| e.kind == "close") {
        e.msg.push_str(&format!(" (the current code calls it {})", r.verdict));
    }
    evs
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

    /// A finding store as state.json restores it at start.
    fn restored(obs: Vec<Observation>, at: u64) -> FindingStore {
        let mut s = FindingStore::new(&[]);
        s.add_events(at, obs, &crate::findings::NoCtx);
        let mut r = FindingStore::new(&[]);
        r.load_json(&json::parse(&json::to_string(&s.to_json())).unwrap());
        r
    }

    #[test]
    fn a_restored_unclean_end_with_clean_stop_shutdown_record_and_stall_report_closes_at_start_as_reclassified() {
        // f204 on 2026-11-19, as the build before 5d03f79 wrote it: the
        // owner's power-off at 08:56, launchd's SIGTERM, the utmpx shutdown
        // record, and a stall report it listed as a failure.
        let t = crate::util::fmt_time;
        let last = 1_795_089_362_000u64;
        let boot = last + 38_000;
        let pm = "/Library/Application Support/Celador/postmortems/2026-11-19-0856.md";
        let lines = [
            format!("last session: started {}, state running, last sample {}", t(last - 74_751_000), t(last)),
            format!("clean-stop record: stopped by launchd (SIGTERM) at {}", t(last + 1_000)),
            "new boot session (was D7079FF1-8578-4838-BF62-368EF59F427A)".to_string(),
            format!("system shutdown record at {}", t(last + 1_000)),
            "failure report: shutdown_stall_2026-11-19-085612_Nano.shutdownStall".to_string(),
            "previous shutdown cause not found".to_string(),
        ];
        let cfg = Config::default();
        let o = Observation::new("unclean_end", "session", Level::Error, "The Mac went down unexpectedly (last sample 38s before this boot)".into())
            .detail(format!("{}. Postmortem: {pm}", lines.join("; ")))
            .ttl(cfg.report_error_ttl_s);
        // Its stall report's finding, as the same build opened it.
        let stall = "/Library/Logs/DiagnosticReports/shutdown_stall_2026-11-19-085612_Nano.shutdownStall";
        let s = Observation::new("shutdown_stall", "shutdown", Level::Error, "Shutdown stalled".into()).detail(format!("{} · {stall}", t(last + 10_000))).ttl(cfg.report_error_ttl_s);
        // And one the current code still calls an error: a panic.
        let panic = Observation::new("unclean_end", "session", Level::Error, "The Mac went down unexpectedly".into())
            .detail(lines.join("; ").replace("failure report: shutdown_stall_2026-11-19-085612_Nano.shutdownStall", "failure report: panic-full-2026-11-19-085600.panic"));
        let panic = Observation { program: "session2".into(), ..panic };
        let mut store = restored(vec![o, s, panic], boot + 100_000);
        assert_eq!(store.open.len(), 3);
        let ids: Vec<String> = store.open.iter().map(|f| f.id.clone()).collect();
        let seen = store.open[1].seen_ms;

        let r = rejudge_restored(&store.open, &cfg, &|_| None);
        assert_eq!(r.iter().map(|x| x.id.clone()).collect::<Vec<_>>(), ids[..2].to_vec(), "the panic stays an error");
        let now = boot + 3_600_000;
        let mut evs = Vec::new();
        for x in &r {
            evs.extend(close_rejudged(&mut store, now, x));
        }
        assert_eq!(store.open.len(), 1);
        let end = store.closed.iter().find(|f| f.id == ids[0]).unwrap();
        assert_eq!((end.close_reason.as_str(), end.closed_ms), ("reclassified", now));
        assert_eq!(evs[0].kind, "close");
        assert!(evs[0].msg.starts_with("closed (reclassified) after "), "{}", evs[0].msg);
        assert!(evs[0].msg.ends_with("(the current code calls it info, Mac restarted (the shutdown was slow))"), "{}", evs[0].msg);
        // In its place, the info a real start logs today, with the gap and the
        // postmortem that stays as written.
        let info = r[0].info.as_deref().unwrap();
        assert!(info.starts_with("Mac restarted (the shutdown was slow) (last sample 38s before this boot). Evidence: last session: started "), "{info}");
        assert!(info.contains("; shutdown stall report: shutdown_stall_2026-11-19-085612_Nano.shutdownStall; ") && !info.contains("failure report"), "{info}");
        assert!(info.ends_with(&format!(". Postmortem: {pm}")), "{info}");
        // The stall: an info finding that ends when the restored one would have.
        assert!(evs[1].msg.ends_with("(the current code calls it info, Shutdown was slow (processes still exiting))"), "{}", evs[1].msg);
        let (o, keep) = r[1].finding.clone().unwrap();
        assert_eq!((o.check, o.level, keep), ("shutdown_stall", Level::Info, seen));
        assert!(o.detail.ends_with(stall));
    }

    #[test]
    fn an_unclean_end_whose_evidence_cant_be_read_back_is_left_to_its_ttl() {
        let t = crate::util::fmt_time;
        const T0: u64 = 1_795_000_000_000;
        let lines = |extra: &str| format!("last session: started {}, state running, last sample {}; clean-stop record: quit at {}; new boot session (was B1){extra}", t(T0), t(T0 + 8_000_000), t(T0 + 8_000_000));
        // No shutdown cause line (an older format), an unknown line, a time that isn't one.
        for d in [lines(""), lines("; previous shutdown cause not found; something new"), lines("; previous shutdown cause not found").replace(&t(T0), "yesterday")] {
            assert_eq!(evidence_from_detail(&d), None, "{d}");
        }
        let (p, boot, ev) = evidence_from_detail(&lines("; previous shutdown cause 5 (normal)")).unwrap();
        assert_eq!((p.clean_stop.as_str(), p.boot_session.as_str(), p.last_sample_ms, ev.shutdown_cause), ("quit", "B1", T0 + 8_000_000, Some(5)));
        assert_ne!(boot, p.boot_session);
        // What classify writes reads back to the same evidence.
        let c = classify(Some(&p), &boot, &ev);
        assert_eq!(evidence_from_detail(&c.evidence.join("; ")).map(|x| x.2), Some(ev));
        // An error unclean_end with such a detail is not re-judged.
        let o = Observation::new("unclean_end", "session", Level::Error, "The Mac went down unexpectedly".into()).detail(lines("")).ttl(86_400);
        let store = restored(vec![o], T0 + 9_000_000);
        assert!(rejudge_restored(&store.open, &Config::default(), &|_| None).is_empty());
    }
}
