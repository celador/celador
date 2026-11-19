//! Crash, hang, spin, panic, shutdown-stall and JetsamEvent reports in the
//! DiagnosticReports folders. Only the header line (or the file name) is
//! read: type, program, time.

use crate::config::Config;
use crate::findings::{Level, Observation};
use crate::json;
use crate::util::fmt_duration;
use std::collections::VecDeque;

pub const CHECKS: &[&str] = &["crash", "crash_loop", "jetsam", "jetsam_info", "hang", "panic", "shutdown_stall"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Crash,
    Jetsam,
    Hang,
    Spin,
    Panic,
    ShutdownStall,
    /// Resource diagnostics, simulated crashes, analytics: recorded at debug.
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub kind: Kind,
    pub program: String,
    pub path: String,
    pub t_ms: u64,
    /// JetsamEvent only: the kill reasons read from the body.
    pub jetsam: Option<JetsamKills>,
}

/// Kill reasons that mean the system as a whole ran short of memory (the
/// default of `jetsam_memory_reasons`). The reports on this Mac (Nov 12-17,
/// including Retired/) contain `low-swap`, `idle-exit` and
/// `per-process-limit`; the rest are the kernel's other system-wide reasons.
pub const SYSTEM_MEMORY_REASONS: &[&str] = &["low-swap", "vm-pageshortage", "vm-thrashing", "fc-thrashing", "vnode-limit", "zone-map-exhaustion", "vm-compressor-space-shortage"];
/// Never system memory pressure: a process over its own limit, or an idle
/// daemon reclaimed.
pub const NOT_DISTRESS_REASONS: &[&str] = &["per-process-limit", "idle-exit"];

const MAX_REASONS: usize = 16;
const MAX_NAMES_PER_REASON: usize = 20;

/// What a JetsamEvent report says was killed and why. Read on the I/O
/// thread without the config; which reasons are system memory kills is
/// decided later, against `jetsam_memory_reasons`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JetsamKills {
    /// (reason, count), in order of first appearance (at most 16 reasons).
    pub reasons: Vec<(String, u32)>,
    /// (reason, process name) of killed processes, at most 20 per reason.
    pub killed: Vec<(String, String)>,
    /// The body could not be read in full (size cap) or parsed.
    pub partial: bool,
}

impl JetsamKills {
    /// Kills for a system memory reason.
    pub fn system(&self, memory_reasons: &[String]) -> u32 {
        self.reasons.iter().filter(|(r, _)| memory_reasons.iter().any(|m| m == r)).map(|x| x.1).sum()
    }
    /// Names of processes killed for a system memory reason (capped).
    pub fn system_killed(&self, memory_reasons: &[String]) -> Vec<&str> {
        self.killed.iter().filter(|(r, _)| memory_reasons.iter().any(|m| m == r)).map(|(_, n)| n.as_str()).take(MAX_NAMES_PER_REASON).collect()
    }
    pub fn summary(&self) -> String {
        if self.reasons.is_empty() {
            return "no kills recorded".into();
        }
        self.reasons.iter().map(|(r, n)| format!("{n} {r}")).collect::<Vec<_>>().join(", ")
    }
}

/// Does this new report count as the emergency's reports signal? A hang or
/// spin of WindowServer or loginwindow, or a JetsamEvent with at least one
/// kill for a system memory reason. Per-process-limit and idle-exit kills
/// are not distress.
pub fn distress(kind: Kind, program: &str, name: &str, jetsam: Option<&JetsamKills>, cfg: &Config) -> Option<String> {
    let screen_prog = program == "WindowServer" || program == "loginwindow";
    match kind {
        Kind::Hang | Kind::Spin if screen_prog => Some(format!("new {} report for {program} ({name})", if kind == Kind::Hang { "hang" } else { "spin" })),
        Kind::Jetsam => jetsam.filter(|k| k.system(&cfg.jetsam_memory_reasons) > 0).map(|k| format!("new JetsamEvent report with system memory kills ({}; {name})", k.summary())),
        _ => None,
    }
}

/// Read the kill reasons from a JetsamEvent body: every `"reason" : "x"` key
/// (only killed entries in `processes[]` carry one; `"freeze_skip_reason:"`
/// is a different key) and the `"name"` of its process, which comes before
/// the reason in each process object. A plain scan, no full JSON parse: the
/// bodies are 0.4-2.5 MB here.
pub fn jetsam_kills(body: &str, partial: bool) -> JetsamKills {
    let mut s = JetsamScan { k: JetsamKills { partial, ..Default::default() }, last_name: None };
    s.feed(body);
    s.k
}

/// The same scan, fed a piece at a time (a report read line by line, so
/// a 2.5 MB report never sits in memory whole). A key and its value must
/// be in the same piece; the last process name carries over.
pub struct JetsamScan {
    pub k: JetsamKills,
    last_name: Option<String>,
}

impl JetsamScan {
    pub fn new(partial: bool) -> JetsamScan {
        JetsamScan { k: JetsamKills { partial, ..Default::default() }, last_name: None }
    }

    pub fn feed(&mut self, body: &str) {
    let k = &mut self.k;
    let last_name = &mut self.last_name;
    let mut i = 0;
    let b = body.as_bytes();
    let value_at = |from: usize| -> Option<(&str, usize)> {
        let rest = &body[from..];
        let c = rest.find(':')?;
        let after = &rest[c + 1..];
        let q = after.find('"')?;
        if after[..q].trim() != "" {
            return None;
        }
        let v = &after[q + 1..];
        let e = v.find('"')?;
        Some((&v[..e], from + c + 1 + q + 1 + e + 1))
    };
    while i < b.len() {
        let Some(j) = body[i..].find('"') else { break };
        let at = i + j;
        let key_end = match body[at + 1..].find('"') {
            Some(e) => at + 1 + e,
            None => break,
        };
        let key = &body[at + 1..key_end];
        i = key_end + 1;
        if key == "name" {
            if let Some((v, next)) = value_at(i) {
                *last_name = Some(v.to_string());
                i = next;
            }
        } else if key == "reason" {
            if let Some((v, next)) = value_at(i) {
                let n = match k.reasons.iter().position(|(r, _)| r == v) {
                    Some(x) => {
                        k.reasons[x].1 += 1;
                        Some(k.reasons[x].1)
                    }
                    None if k.reasons.len() < MAX_REASONS => {
                        k.reasons.push((v.to_string(), 1));
                        Some(1)
                    }
                    None => {
                        k.partial = true;
                        None
                    }
                };
                if let (Some(n), Some(name)) = (n, last_name.take()) {
                    if n as usize <= MAX_NAMES_PER_REASON {
                        k.killed.push((v.to_string(), name));
                    }
                }
                i = next;
            }
        }
    }
    }
}

/// Read a JetsamEvent report line by line (lines over 64 KB are skipped),
/// up to `cap` bytes.
pub fn jetsam_kills_file(path: &str, cap: u64) -> std::io::Result<JetsamKills> {
    use std::io::{BufRead, Read};
    let f = std::fs::File::open(path)?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut r = std::io::BufReader::with_capacity(16 * 1024, f.take(cap));
    let mut s = JetsamScan::new(len > cap);
    let mut line = Vec::with_capacity(512);
    loop {
        line.clear();
        let n = r.by_ref().take(64 * 1024).read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        s.feed(&String::from_utf8_lossy(&line));
    }
    Ok(s.k)
}

/// "Foo Helper_2026-11-17-100827_Mac.diag" -> "Foo Helper"
pub fn program_from_name(name: &str) -> String {
    let b = name.as_bytes();
    for i in 0..b.len() {
        if (b[i] == b'-' || b[i] == b'_') && b.len() >= i + 11 {
            let d = &b[i + 1..i + 11];
            let datey = d[0..2] == *b"20" && d[4] == b'-' && d[7] == b'-' && d.iter().enumerate().all(|(k, c)| k == 4 || k == 7 || c.is_ascii_digit());
            if datey {
                return name[..i].to_string();
            }
        }
    }
    name.split('.').next().unwrap_or(name).to_string()
}

/// Extensions of real diagnostic reports. Anything else in a report folder
/// (a report still being written as `.ips.part`, temp names, synced copies
/// `.ips.ca.synced`, stray JSON) is not a report, whatever its first line
/// says: a `bug_type` 309 header in such a file made it a crash before.
pub const REPORT_EXTS: &[&str] = &["ips", "crash", "hang", "spin", "panic", "shutdownstall", "diag"];

/// Classify a report from its file name and its first line. None for a
/// file that isn't a report (hidden, temp, or not a report extension).
pub fn classify(file_name: &str, first_line: &str) -> Option<(Kind, String)> {
    let lower = file_name.to_ascii_lowercase();
    if lower.starts_with('.') || lower.starts_with('~') {
        return None;
    }
    let (_, ext) = lower.rsplit_once('.')?;
    if !REPORT_EXTS.contains(&ext) {
        return None;
    }
    let mut program = program_from_name(file_name);
    let mut bug = String::new();
    let mut simulated = false;
    if first_line.starts_with('{') {
        if let Ok(v) = json::parse(first_line) {
            bug = json::get_str(&v, "bug_type").unwrap_or("").to_string();
            simulated = json::get_f64(&v, "is_simulated").unwrap_or(0.0) != 0.0;
            if let Some(n) = json::get_str(&v, "app_name").or_else(|| json::get_str(&v, "name")).filter(|s| !s.is_empty()) {
                program = n.to_string();
            }
        }
    }
    let kind = if lower.starts_with("jetsamevent") || bug == "298" {
        program = "memory".into();
        Kind::Jetsam
    } else if ext == "shutdownstall" || lower.starts_with("shutdown_stall") {
        program = "shutdown".into();
        Kind::ShutdownStall
    } else if ext == "panic" || bug == "210" {
        program = "kernel".into();
        Kind::Panic
    } else if ext == "hang" || bug == "409" {
        Kind::Hang
    } else if ext == "spin" {
        Kind::Spin
    } else if simulated || lower.starts_with("excuserfault") {
        Kind::Other
    } else if ext == "crash" || bug == "309" || bug == "109" {
        Kind::Crash
    } else if ext == "ips" && bug.is_empty() {
        Kind::Crash
    } else {
        Kind::Other
    };
    Some((kind, program))
}

#[derive(Default)]
pub struct ReportChecks {
    recent: VecDeque<(String, u64)>,
}

fn screen_note(program: &str) -> &'static str {
    match program {
        "WindowServer" | "loginwindow" => " (the login screen depends on it)",
        _ => "",
    }
}

impl ReportChecks {
    pub fn on_report(&mut self, r: &Report, cfg: &Config) -> Vec<Observation> {
        let mut out = Vec::new();
        let when = crate::util::fmt_time(r.t_ms);
        let ttl = cfg.report_error_ttl_s;
        match r.kind {
            Kind::Crash => {
                out.push(
                    Observation::new("crash", &r.program, Level::Info, format!("{} crashed{}", r.program, screen_note(&r.program)))
                        .detail(format!("{} · {}", when, r.path))
                        .ttl(cfg.crash_info_ttl_s),
                );
                let win = cfg.crash_loop_window_s * 1000;
                self.recent.push_back((r.program.clone(), r.t_ms));
                while self.recent.front().is_some_and(|(_, t)| r.t_ms.saturating_sub(*t) > win) {
                    self.recent.pop_front();
                }
                let n = self.recent.iter().filter(|(p, _)| *p == r.program).count() as u64;
                if n >= cfg.crash_loop_reports {
                    out.push(
                        Observation::new(
                            "crash_loop",
                            &r.program,
                            Level::Warning,
                            format!("{} crashed {} times in {}", r.program, n, fmt_duration(cfg.crash_loop_window_s)),
                        )
                        .metric(n as f64)
                        .detail(format!("latest {} · {}", when, r.path))
                        .ttl(cfg.crash_loop_window_s.max(3600)),
                    );
                }
            }
            Kind::Jetsam => {
                let k = r.jetsam.clone().unwrap_or(JetsamKills { partial: true, ..Default::default() });
                let n = k.system(&cfg.jetsam_memory_reasons);
                if n > 0 {
                    out.push(
                        Observation::new("jetsam", "memory", Level::Error, format!("The kernel killed {n} processes because the system ran out of memory (JetsamEvent)"))
                            .detail(format!("{} · {} · {} · killed: {}", when, k.summary(), r.path, k.system_killed(&cfg.jetsam_memory_reasons).join(", ")))
                            .ttl(ttl),
                    );
                } else {
                    // Only per-process-limit or idle-exit kills (or none): not distress.
                    out.push(
                        Observation::new("jetsam_info", "memory", Level::Info, format!("JetsamEvent with no system memory kills ({})", k.summary()))
                            .detail(format!("{} · {}{}", when, r.path, if k.partial { " · the report could not be read in full" } else { "" }))
                            .ttl(cfg.crash_info_ttl_s),
                    );
                }
            }
            Kind::Hang | Kind::Spin => out.push(
                Observation::new(
                    "hang",
                    &r.program,
                    Level::Error,
                    format!("{} {}{}", r.program, if r.kind == Kind::Hang { "hung" } else { "spun (beachball)" }, screen_note(&r.program)),
                )
                .detail(format!("{} · {}", when, r.path))
                .ttl(ttl),
            ),
            Kind::Panic => out.push(
                Observation::new("panic", "kernel", Level::Error, "Kernel panic".into()).detail(format!("{} · {}", when, r.path)).ttl(ttl),
            ),
            Kind::ShutdownStall => out.push(
                // Info: macOS writes this whenever a shutdown takes more than
                // ~2 s. Whether the shutdown finished is the postmortem's call
                // (session.rs), which raises the error when it didn't.
                Observation::new("shutdown_stall", "shutdown", Level::Info, "Shutdown was slow (processes still exiting)".into())
                    .detail(format!("{} · {}", when, r.path))
                    .ttl(ttl),
            ),
            Kind::Other => {}
        }
        out
    }
}

/// The report a crash or crash_loop finding came from: the detail's
/// " · "-separated part that is an absolute path ("<when> · <path>",
/// "latest <when> · <path>", plus whatever judging appended).
pub fn report_path(detail: &str) -> Option<&str> {
    detail.split(" · ").find(|p| p.starts_with('/'))
}

/// The report's time a crash or crash_loop finding shows (its mtime, as
/// local "YYYY-MM-DD HH:MM:SS" at the start of the detail, after "latest "
/// for a loop): for a report that has since been deleted.
pub fn report_time_ms(detail: &str) -> Option<u64> {
    let first = detail.split(" · ").next()?;
    let t = first.strip_prefix("latest ").unwrap_or(first);
    if t.len() != 19 {
        return None;
    }
    // Read as UTC, then shifted by the local offset at about that time.
    let naive = crate::checks::gateway::parse_iso_ms(&format!("{t}Z"))? as i64;
    let off = crate::ffi::sys::local_time(naive / 1000).6 * 1000;
    let off = crate::ffi::sys::local_time((naive - off) / 1000).6 * 1000;
    u64::try_from(naive - off).ok()
}

/// At start, re-judge crash and crash_loop findings restored from
/// state.json (verify 2026-11-18, f36/f37: a 2021 report from another Mac,
/// opened by the build before card 1d's fix, outlived the update that fixed
/// it for its 1 h ttl). A finding whose latest report's mtime (from the
/// file, else the time its detail shows) is more than the report window
/// (`crash_loop_window_s`) before this start can't be a current crash: the
/// ids to close as `stale`. A finding with neither is left alone (it
/// expires by itself).
pub fn stale_restored(open: &[crate::findings::Finding], started_ms: u64, cfg: &Config, mtime_ms: &dyn Fn(&str) -> Option<u64>) -> Vec<String> {
    let win = cfg.crash_loop_window_s * 1000;
    open.iter()
        .filter(|f| f.check == "crash" || f.check == "crash_loop")
        .filter(|f| report_path(&f.detail).and_then(mtime_ms).or_else(|| report_time_ms(&f.detail)).is_some_and(|m| m + win < started_ms))
        .map(|f| f.id.clone())
        .collect()
}

/// How much of an .ips report to read for its termination: the body's
/// `exception` and `termination` objects come before the thread backtraces,
/// within the first few KB of the reports on this Mac; 64 KB leaves room.
pub const TERMINATION_CAP: usize = 64 * 1024;

/// Read the start of a report (at most `cap` bytes) as text.
pub fn head(path: &str, cap: usize) -> String {
    use std::io::Read;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let _ = std::fs::File::open(path).and_then(|f| f.take(cap as u64).read_to_end(&mut buf));
    String::from_utf8_lossy(&buf).into_owned()
}

/// Is this "crash" report launchd stopping a service rather than the
/// service failing? launchd sends SIGTERM when it unloads a job (logout,
/// switching accounts, a session ending, the job being replaced) and
/// SIGKILLs it if it hasn't exited in time; macOS still writes an
/// `EXC_CRASH (SIGKILL)` report, with a termination of namespace `LIBXPC`,
/// indicator `XPC_EXIT_REASON_SIGTERM_TIMEOUT`. On this Mac (Nov 12-17)
/// those were most of the reports for tccd, assistantd, chronod, routined,
/// siriactionsd and nanoprefsyncd: bursts of 5-20 at once, each a session
/// change, which the crash-loop and chronic checks counted as crashes.
/// `head`: the report's start (header line and the body up to
/// `TERMINATION_CAP`).
pub fn sigterm_timeout(head: &str) -> bool {
    let Some(t) = head.find("\"termination\"") else { return false };
    let rest = &head[t..];
    let end = rest.find('}').unwrap_or(rest.len());
    rest[..end].contains("XPC_EXIT_REASON_SIGTERM_TIMEOUT")
}

/// Classify a crash report whose body says launchd stopped it on purpose
/// (`sigterm_timeout`) as `Other`: recorded at debug, never a crash.
pub fn not_a_crash(kind: Kind, file_name: &str, path: &str) -> Kind {
    if kind == Kind::Crash && file_name.to_ascii_lowercase().ends_with(".ips") && sigterm_timeout(&head(path, TERMINATION_CAP)) {
        Kind::Other
    } else {
        kind
    }
}

/// Read the first line of a report (at most 4 KB).
pub fn first_line(path: &str) -> String {
    use std::io::Read;
    let mut buf = [0u8; 4096];
    let n = std::fs::File::open(path).and_then(|mut f| f.read(&mut buf)).unwrap_or(0);
    let s = String::from_utf8_lossy(&buf[..n]);
    s.lines().next().unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_headers() {
        assert_eq!(program_from_name("Google Chrome Helper (Aperitif)_2026-11-17-011701_Mac.diag"), "Google Chrome Helper (Aperitif)");
        assert_eq!(program_from_name("AppIntentsLiveEntityService-2026-11-12-130948.ips"), "AppIntentsLiveEntityService");
        assert_eq!(program_from_name("shutdown_stall_2026-11-17-163026_Mac.shutdownStall"), "shutdown_stall");
        let jet = r#"{"bug_type":"298","timestamp":"2026-11-12 11:37:25.00 +0000","os_version":"macOS 27.2.1 (26B131)"}"#;
        assert_eq!(classify("JetsamEvent-2026-11-12-113725.ips", jet).unwrap().0, Kind::Jetsam);
        let sim = r#"{"is_simulated":1,"app_name":"launchservicesd","bug_type":"309","name":"launchservicesd"}"#;
        assert_eq!(classify("ExcUserFault_launchservicesd-2026-11-17-081044.ips", sim).unwrap().0, Kind::Other);
        let crash = r#"{"app_name":"tccd","bug_type":"309","name":"tccd"}"#;
        assert_eq!(classify("tccd-2026-11-17-100000.ips", crash).unwrap(), (Kind::Crash, "tccd".to_string()));
        // Only real report files: a partial or temp copy with a crash header
        // is not a crash (not_a_crash only reads names ending .ips).
        for name in ["tccd-2026-11-17-100000.ips.part", "tccd-2026-11-17-100000.ips.tmp", "tccd-2026-11-17-100000.ips.ca.synced", "tccd.json", "tccd-2026-11-17-100000", ".tccd-2026-11-17-100000.ips", "~tccd-2026-11-17-100000.ips"] {
            assert!(classify(name, crash).is_none(), "{name}");
        }
        assert_eq!(classify("tccd_2026-11-17-100000_Mac.crash", "").unwrap().0, Kind::Crash);
        assert_eq!(classify("Foo Helper_2026-11-17-100827_Mac.cpu_resource.diag", "").unwrap().0, Kind::Other);
        assert_eq!(classify("Foo-2026-11-17-100827.Hang", "").unwrap().0, Kind::Hang);
        assert_eq!(classify("Stall_2026-11-17-100827.shutdownStall", "").unwrap().0, Kind::ShutdownStall);
        assert_eq!(classify("shutdown_stall_2026-11-17-163026_Mac.shutdownStall", "Use spindump").unwrap().0, Kind::ShutdownStall);
        assert_eq!(classify("WindowServer_2026-11-17-162000_Mac.hang", "").unwrap(), (Kind::Hang, "WindowServer".to_string()));
        assert_eq!(classify("Cap_2026-11-17-100827_Mac.diag", "").unwrap().0, Kind::Other);
        assert_eq!(classify("panic-full-2026-11-17-100000.panic", "").unwrap().0, Kind::Panic);
    }

    // In the shape of the .ips reports macOS 27 writes: the header
    // line, then the body's start through `termination`.
    const TCCD_STOPPED: &str = concat!(
        r#"{"app_name":"tccd","timestamp":"2026-11-17 16:15:38.00 +0000","app_version":"","bug_type":"309","name":"tccd","os_version":"macOS 27.2.1 (26B131)"}"#,
        "\n{\n  \"uptime\" : 430000,\n  \"procName\" : \"tccd\",\n",
        "  \"exception\" : {\"codes\":\"0x0000000000000000, 0x0000000000000000\",\"rawCodes\":[0,0],\"type\":\"EXC_CRASH\",\"signal\":\"SIGKILL\"},\n",
        "  \"termination\" : {\"flags\":6,\"code\":4,\"namespace\":\"LIBXPC\",\"indicator\":\"XPC_EXIT_REASON_SIGTERM_TIMEOUT\"},\n",
        "  \"threads\" : [{\"frames\":[]}]\n}"
    );
    const INTELLIGENCE_TRAP: &str = concat!(
        r#"{"app_name":"intelligencetasksd","timestamp":"2026-11-15 09:00:19.00 +0000","bug_type":"309","name":"intelligencetasksd","os_version":"macOS 27.2.1 (26B131)"}"#,
        "\n{\n  \"exception\" : {\"type\":\"EXC_BREAKPOINT\",\"signal\":\"SIGTRAP\"},\n",
        "  \"termination\" : {\"flags\":0,\"code\":5,\"namespace\":\"SIGNAL\",\"indicator\":\"Trace/BPT trap: 5\",\"byProc\":\"exc handler\"},\n",
        "  \"threads\" : [{\"frames\":[{\"symbol\":\"XPC_EXIT_REASON_SIGTERM_TIMEOUT is only a string here\"}]}]\n}"
    );

    #[test]
    fn launchd_stopping_a_service_is_not_a_crash() {
        assert!(sigterm_timeout(TCCD_STOPPED));
        // A real crash, even with the words further down (outside `termination`).
        assert!(!sigterm_timeout(INTELLIGENCE_TRAP));
        assert!(!sigterm_timeout(""));
        assert!(!sigterm_timeout(r#"{"app_name":"tccd","bug_type":"309"}"#));
        // From files: an .ips crash with the launchd stop becomes Other; the
        // real crash stays a crash; a non-.ips name is not read for it.
        let dir = std::env::temp_dir().join(format!("celador-reports-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stopped = dir.join("tccd-2026-11-17-161538.ips");
        let trap = dir.join("intelligencetasksd-2026-11-15-090019.ips");
        std::fs::write(&stopped, TCCD_STOPPED).unwrap();
        std::fs::write(&trap, INTELLIGENCE_TRAP).unwrap();
        let p = |x: &std::path::Path| x.to_string_lossy().into_owned();
        let (k, prog) = classify("tccd-2026-11-17-161538.ips", &first_line(&p(&stopped))).unwrap();
        assert_eq!((k, prog.as_str()), (Kind::Crash, "tccd"));
        assert_eq!(not_a_crash(k, "tccd-2026-11-17-161538.ips", &p(&stopped)), Kind::Other);
        assert_eq!(not_a_crash(Kind::Crash, "intelligencetasksd-2026-11-15-090019.ips", &p(&trap)), Kind::Crash);
        assert_eq!(not_a_crash(Kind::Crash, "tccd_2026-11-17-161538.crash", &p(&stopped)), Kind::Crash);
        assert_eq!(not_a_crash(Kind::Hang, "tccd-2026-11-17-161538.ips", &p(&stopped)), Kind::Hang);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_crash_info_three_in_15_minutes_warning() {
        let cfg = Config::default();
        let mut c = ReportChecks::default();
        let r = |t: u64| Report { kind: Kind::Crash, program: "tccd".into(), path: "/x".into(), t_ms: t, jetsam: None };
        let o = c.on_report(&r(0), &cfg);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].level, Level::Info);
        assert!(o[0].ttl_s > 0);
        c.on_report(&r(60_000), &cfg);
        let o = c.on_report(&r(120_000), &cfg);
        assert!(o.iter().any(|x| x.check == "crash_loop" && x.level == Level::Warning));
        // Spread over more than 15 minutes: no loop.
        let mut c = ReportChecks::default();
        for k in 0..3u64 {
            let o = c.on_report(&r(k * 600_000), &cfg);
            assert!(!o.iter().any(|x| x.check == "crash_loop"));
        }
    }

    #[test]
    fn error_reports() {
        let cfg = Config::default();
        let mut c = ReportChecks::default();
        let low_swap = Some(jetsam_kills(body(NOV15), false));
        for (k, check) in [(Kind::Jetsam, "jetsam"), (Kind::Panic, "panic"), (Kind::Hang, "hang"), (Kind::Spin, "hang")] {
            let o = c.on_report(&Report { kind: k, program: "WindowServer".into(), path: "/p".into(), t_ms: 1, jetsam: low_swap.clone() }, &cfg);
            assert_eq!(o[0].check, check);
            assert_eq!(o[0].level, Level::Error);
        }
        // A stall report alone is a slow shutdown; the postmortem decides.
        let o = c.on_report(&Report { kind: Kind::ShutdownStall, program: "shutdown".into(), path: "/p".into(), t_ms: 1, jetsam: None }, &cfg);
        assert_eq!((o[0].check, o[0].level), ("shutdown_stall", Level::Info));
        let o = c.on_report(&Report { kind: Kind::Hang, program: "WindowServer".into(), path: "/p".into(), t_ms: 1, jetsam: None }, &cfg);
        assert!(o[0].title.contains("login screen"));
        assert!(c.on_report(&Report { kind: Kind::Other, program: "x".into(), path: "/p".into(), t_ms: 1, jetsam: None }, &cfg).is_empty());
    }

    // Synthetic reports in the shape macOS writes to
    // /Library/Logs/DiagnosticReports (and Retired/): header line and body,
    // a few processes, every id zeroed. See fixtures/jetsam/README.md.
    const NOV15: &str = include_str!("fixtures/jetsam/JetsamEvent-2026-11-15-174309.ips");
    const NOV12A: &str = include_str!("fixtures/jetsam/JetsamEvent-2026-11-12-113725.ips");
    const NOV12B: &str = include_str!("fixtures/jetsam/JetsamEvent-2026-11-12-140732.ips");
    const NOV12_RETIRED: &str = include_str!("fixtures/jetsam/Retired-JetsamEvent-2026-11-12-112715.ips");
    const NOV17: &str = include_str!("fixtures/jetsam/JetsamEvent-2026-11-17-184210.ips");

    fn body(report: &str) -> &str {
        report.split_once('\n').unwrap().1
    }

    #[test]
    fn jetsam_with_a_low_swap_kill_is_an_error_and_per_process_limit_only_is_info() {
        let cfg = Config::default();
        let mut c = ReportChecks::default();
        let (kind, program) = classify("JetsamEvent-2026-11-15-174309.ips", NOV15.lines().next().unwrap()).unwrap();
        assert_eq!((kind, program.as_str()), (Kind::Jetsam, "memory"));
        let k = jetsam_kills(body(NOV15), false);
        assert_eq!(k.reasons, vec![("low-swap".to_string(), 4), ("idle-exit".to_string(), 3), ("per-process-limit".to_string(), 1)]);
        assert_eq!(k.system(&cfg.jetsam_memory_reasons), 4);
        assert_eq!(k.system_killed(&cfg.jetsam_memory_reasons), vec!["healthappd", "chronod", "healthappd", "healthappd"]);
        let o = c.on_report(&Report { kind: Kind::Jetsam, program: "memory".into(), path: "/p".into(), t_ms: 1, jetsam: Some(k.clone()) }, &cfg);
        assert_eq!((o[0].check, o[0].level), ("jetsam", Level::Error));
        assert!(o[0].detail.contains("4 low-swap"));
        assert!(distress(Kind::Jetsam, "memory", "JetsamEvent-2026-11-15-174309.ips", Some(&k), &cfg).is_some(), "low-swap kills are the reports signal");

        for (name, report, ppl) in [("JetsamEvent-2026-11-12-113725.ips", NOV12A, 2), ("JetsamEvent-2026-11-12-140732.ips", NOV12B, 1), ("JetsamEvent-2026-11-12-112715.ips", NOV12_RETIRED, 1), ("JetsamEvent-2026-11-17-184210.ips", NOV17, 1)] {
            assert_eq!(classify(name, report.lines().next().unwrap()).unwrap().0, Kind::Jetsam);
            let k = jetsam_kills(body(report), false);
            assert_eq!(k.reasons, vec![("per-process-limit".to_string(), ppl)], "{name}");
            assert_eq!(k.system(&cfg.jetsam_memory_reasons), 0);
            assert!(distress(Kind::Jetsam, "memory", name, Some(&k), &cfg).is_none(), "{name}: per-process-limit only is not a signal");
            let o = c.on_report(&Report { kind: Kind::Jetsam, program: "memory".into(), path: "/p".into(), t_ms: 1, jetsam: Some(k) }, &cfg);
            assert_eq!((o[0].check, o[0].level), ("jetsam_info", Level::Info), "{name}");
            assert!(o[0].title.contains("per-process-limit"));
        }
        assert!(distress(Kind::Hang, "WindowServer", "x.hang", None, &cfg).is_some());
        assert!(distress(Kind::Hang, "Safari", "x.hang", None, &cfg).is_none());
    }

    #[test]
    fn idle_exit_only_is_info_and_the_reason_list_is_the_config() {
        let mut cfg = Config::default();
        let mut c = ReportChecks::default();
        // The Nov 15 copy without its low-swap kills: idle-exit and per-process-limit only.
        let idle_only = NOV15.replace("\"low-swap\"", "\"idle-exit\"");
        let k = jetsam_kills(body(&idle_only), false);
        assert_eq!(k.reasons, vec![("idle-exit".to_string(), 7), ("per-process-limit".to_string(), 1)]);
        let o = c.on_report(&Report { kind: Kind::Jetsam, program: "memory".into(), path: "/p".into(), t_ms: 1, jetsam: Some(k) }, &cfg);
        assert_eq!((o[0].check, o[0].level), ("jetsam_info", Level::Info));
        // An unreadable body is info, and says so.
        let o = c.on_report(&Report { kind: Kind::Jetsam, program: "memory".into(), path: "/p".into(), t_ms: 1, jetsam: None }, &cfg);
        assert!(o[0].level == Level::Info && o[0].detail.contains("could not be read in full"));
        // A reason added to the config counts from then on.
        let k = jetsam_kills(body(NOV17), false);
        cfg.jetsam_memory_reasons.push("some-new-reason".into());
        assert_eq!(k.system(&cfg.jetsam_memory_reasons), 0);
        let k = jetsam_kills(&body(NOV17).replace("per-process-limit", "some-new-reason"), false);
        assert_eq!(k.system(&cfg.jetsam_memory_reasons), 1);
    }

    #[test]
    fn the_default_reason_list_is_the_system_memory_list_and_never_the_benign_ones() {
        let cfg = Config::default();
        assert_eq!(cfg.jetsam_memory_reasons, SYSTEM_MEMORY_REASONS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(NOT_DISTRESS_REASONS.iter().all(|r| !cfg.jetsam_memory_reasons.iter().any(|m| m == r)));
    }

    #[test]
    fn the_scan_is_bounded() {
        let mut s = String::from("{\"processes\" : [");
        for i in 0..200 {
            s.push_str(&format!("{{\"name\" : \"p{i}\", \"reason\" : \"r{}\"}},", i % 40));
        }
        let k = jetsam_kills(&s, false);
        assert_eq!(k.reasons.len(), 16);
        assert!(k.partial, "reasons past the cap mark it partial");
        assert!(k.killed.len() <= 16 * 20);
    }

    #[test]
    fn restored_crash_findings_from_old_reports_are_stale_at_start() {
        use crate::findings::Finding;
        let cfg = Config::default();
        let started = 1_795_006_871_000u64; // 2026-11-18 09:01:11
        let f = |id: &str, check: &str, detail: &str| {
            let v = json::obj(vec![("id", json::s(id)), ("fingerprint", json::s(&format!("{check}|Adobe Illustrator|-|"))), ("check", json::s(check)), ("level", json::s("warning")), ("detail", json::s(detail)), ("ttl_s", json::u(3600))]);
            Finding::from_json(&v).unwrap()
        };
        let old = "/Users/alice/Library/Logs/DiagnosticReports/Adobe Illustrator_2021-05-20_16176_MacBook-Air.crash";
        let recent = "/Library/Logs/DiagnosticReports/tccd-2026-11-18-085900.ips";
        let open = vec![
            f("f37", "crash_loop", &format!("latest 2021-05-20 17:40:01 · {old}")),
            f("f36", "crash", &format!("2021-05-20 17:40:01 · {old} · chronic: usual here on 3 of 7 days")),
            f("f40", "crash", &format!("2026-11-18 08:59:00 · {recent}")),
            f("f41", "crash", "garbage · /gone.ips"),
            f("f42", "hang", &format!("2021-05-20 17:40:01 · {old}")),
            // Deleted reports: judged by the time the detail shows.
            f("f43", "crash_loop", "latest 2021-05-20 17:40:01 · /gone-2021.crash"),
            f("f44", "crash", &format!("{} · /gone-recent.ips", crate::util::fmt_time(started - 60_000))),
        ];
        let mtime = |p: &str| match p {
            p if p == old => Some(1_621_543_201_000u64),
            p if p == recent => Some(started - 132_000),
            _ => None,
        };
        assert_eq!(report_path(&open[1].detail), Some(old));
        let ids = stale_restored(&open, started, &cfg, &mtime);
        assert_eq!(ids, vec!["f37".to_string(), "f36".to_string(), "f43".to_string()], "old reports: stale; recent, unknown and non-crash findings stay");
        let t = report_time_ms(&format!("latest {} · /x", crate::util::fmt_time(started))).unwrap();
        assert_eq!(t, started / 1000 * 1000, "the detail's local time reads back as the same instant");
        // Exactly at the edge of the window it stays; past it, it's stale.
        let edge = |_: &str| Some(started - cfg.crash_loop_window_s * 1000);
        assert!(stale_restored(&open[2..3], started, &cfg, &edge).is_empty());
        let past = |_: &str| Some(started - cfg.crash_loop_window_s * 1000 - 1);
        assert_eq!(stale_restored(&open[2..3], started, &cfg, &past), vec!["f40".to_string()]);
    }
}
