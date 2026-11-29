//! launchd jobs that keep exiting non-zero and being relaunched (SPEC:
//! "a launchd job keeps exiting non-zero and relaunching").
//!
//! The job list comes from launch_msg (Label, PID, LastExitStatus); there is
//! no run counter in it. A failing job counts as relaunching only on
//! evidence that launchd started it again: two new pids seen within the
//! window, or launchd's own run counter (`runs = N` in `launchctl print`,
//! read on the helper thread for the few failing jobs that need it) grown
//! by at least 2 within the window (`launchd_stable_s`). A job that failed
//! once and sits in launchd's penalty box (`spawn failed`, runs unchanged)
//! is not a loop, and neither is a failing job that has been running
//! steadily. A job an open tier finding already covers (WTF: its program is
//! missing) gets no second finding: the tier finding is the one that stays.
//!
//! A job killed with SIGKILL may not have failed at all: macOS's jetsam
//! stops idle on-demand daemons to reclaim memory (`last exit reason =
//! JETSAM_REASON_MEMORY_IDLE_EXIT` in `launchctl print`), and launchd
//! starts them again on the next request. That churn is the system working
//! as designed, so a SIGKILL is only a failure once launchd's exit reason
//! has been read and it isn't an idle exit (or it couldn't be read).
//!
//! An Apple job (a `com.apple.` label from /System, which isn't in the
//! scanned launchd folders) that exits on SIGHUP is being told to reload:
//! `com.apple.mDNSResponderHelper.reloaded` does this on every network
//! change. Its loop is info, unless the label is in
//! `launchd_important_labels`.

use crate::config::Config;
use crate::ffi::launch::Job;
use crate::findings::{Level, Observation};
use crate::launchd::{describe_status, LaunchItem};
use crate::util::{basename, fmt_duration};
use std::collections::{HashMap, HashSet, VecDeque};

pub const CHECKS: &[&str] = &["launchd_loop"];

/// Run-counter reads per evaluation, at most.
const POLLS_PER_EVAL: usize = 4;
/// A job whose run counter didn't move over a whole window is read this
/// often (it reads again at every evaluation once the counter moves).
const SLOW_POLL_MS: u64 = 300_000;

#[derive(Clone, Debug, Default)]
struct JobState {
    fail_since: u64,
    pid: Option<i32>,
    pid_since: u64,
    changes: u32,
    last_change: u64,
    /// launchd's run counter: (time, runs), oldest first.
    runs: VecDeque<(u64, u64)>,
    next_poll: u64,
    awaiting: bool,
    /// First run-counter read of this failing stretch.
    polled_since: u64,
    /// For a SIGKILL: whether launchd said the last exit was jetsam's idle
    /// exit. None until first read; the last answer holds until the next.
    idle_exit: Option<bool>,
    /// The pid changed (a new exit) since the reason was last read.
    reason_stale: bool,
}

impl JobState {
    /// Runs launchd made within the window, from its counter.
    fn runs_in(&self, now: u64, window_ms: u64) -> u64 {
        let Some(&(_, last)) = self.runs.back() else { return 0 };
        let first = self.runs.iter().find(|(t, _)| now.saturating_sub(*t) <= window_ms).map(|x| x.1).unwrap_or(last);
        last.saturating_sub(first)
    }
}

#[derive(Default)]
pub struct JobChecks {
    st: HashMap<String, JobState>,
    /// Labels whose run counter the daemon should read now.
    polls: Vec<String>,
}

/// `runs = N` from `launchctl print <domain>/<label>` (the job's own block,
/// not a nested one).
pub fn parse_runs(text: &str) -> Option<u64> {
    own_field(text, "runs = ")?.parse().ok()
}

/// `last exit reason = X` from `launchctl print` (the job's own block).
pub fn parse_exit_reason(text: &str) -> Option<String> {
    own_field(text, "last exit reason = ").filter(|r| !r.is_empty()).map(str::to_string)
}

/// jetsam stopped the job because it was idle: not a failure.
pub fn is_idle_exit(reason: &str) -> bool {
    reason.starts_with("JETSAM_REASON_MEMORY_IDLE_EXIT")
}

fn own_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let t = l.strip_prefix('\t')?;
        if t.starts_with('\t') {
            return None;
        }
        Some(t.strip_prefix(key)?.trim())
    })
}

/// A wait status that is a SIGKILL (jetsam's only way to stop a process).
fn is_sigkill(status: i64) -> bool {
    status as i32 & 0x7f == 9
}

/// A wait status that is a SIGHUP (a reload request).
fn is_sighup(status: i64) -> bool {
    status as i32 & 0x7f == 1
}

/// An Apple job reloading on SIGHUP: a `com.apple.` label with no plist in
/// the scanned folders (Apple's own live under /System) or a plist under
/// /System, and not one of the important labels.
fn apple_reload(label: &str, status: i64, item: Option<&LaunchItem>, cfg: &Config) -> bool {
    is_sighup(status)
        && label.starts_with("com.apple.")
        && item.is_none_or(|i| i.plist.starts_with("/System/"))
        && !cfg.launchd_important_labels.iter().any(|l| l == label)
}

impl JobChecks {
    /// `covered`: labels an open tier finding is already about.
    pub fn eval(&mut self, now: u64, jobs: &[Job], items: &[LaunchItem], cfg: &Config, covered: &HashSet<String>) -> Vec<Observation> {
        let mut out = Vec::new();
        let mut alive: Vec<&str> = Vec::with_capacity(jobs.len());
        let window_ms = cfg.launchd_stable_s * 1000;
        self.polls.clear();
        for j in jobs {
            alive.push(&j.label);
            if j.last_exit == 0 {
                self.st.remove(&j.label);
                continue;
            }
            let s = self.st.entry(j.label.clone()).or_insert(JobState { fail_since: now, pid: j.pid, pid_since: now, ..Default::default() });
            if j.pid != s.pid {
                if j.pid.is_some() {
                    s.changes += 1;
                    s.last_change = now;
                }
                s.pid = j.pid;
                s.pid_since = now;
                s.reason_stale = true;
            }
            if covered.contains(&j.label) {
                continue;
            }
            let item = items.iter().find(|i| i.label == j.label);
            let keepalive = item.map(|i| i.keepalive).unwrap_or(false);
            let stable = j.pid.is_some() && now.saturating_sub(s.pid_since) / 1000 >= cfg.launchd_stable_s;
            if stable {
                continue;
            }
            let pid_relaunches = s.changes >= 2 && now.saturating_sub(s.last_change) < window_ms;
            let runs = s.runs_in(now, window_ms);
            // Ask for launchd's run counter while the pids alone don't show it.
            // And for a SIGKILL, launchd's exit reason (one read per exit).
            let need_reason = is_sigkill(j.last_exit) && (s.idle_exit.is_none() || s.reason_stale);
            let want_runs = !pid_relaunches && (keepalive || s.changes >= 1) && s.next_poll <= now;
            if (want_runs || need_reason) && !s.awaiting && self.polls.len() < POLLS_PER_EVAL {
                self.polls.push(j.label.clone());
            }
            // jetsam's idle exits (or a SIGKILL never yet explained) aren't failures.
            if is_sigkill(j.last_exit) && s.idle_exit != Some(false) {
                continue;
            }
            let failing_for = now.saturating_sub(s.fail_since) / 1000;
            if failing_for < cfg.launchd_fail_s || !(pid_relaunches || runs >= 2) {
                continue;
            }
            let program = item.map(|i| basename(&i.program).to_string()).filter(|p| !p.is_empty()).unwrap_or_else(|| j.label.clone());
            let how = if runs >= 2 { format!("launchd started it {runs} times in the last {}", fmt_duration(cfg.launchd_stable_s)) } else { format!("{} new pids, the last {} ago", s.changes, fmt_duration(now.saturating_sub(s.last_change) / 1000)) };
            let reload = apple_reload(&j.label, j.last_exit, item, cfg);
            let (level, what) = if reload { (Level::Info, "keeps relaunching after a reload") } else { (Level::Warning, "keeps failing") };
            let mut o = Observation::new("launchd_loop", &program, level, format!("launchd job {} {what} ({})", j.label, describe_status(j.last_exit)))
                .label(&j.label)
                .lasting(failing_for);
            if !reload {
                o = o.action("disable");
            }
            o = o.detail(format!(
                "failing for {} · {} · {} · plist {}",
                fmt_duration(failing_for),
                how,
                if j.pid.is_some() { "relaunching" } else { "not running between relaunches" },
                item.map(|i| i.plist.as_str()).unwrap_or("unknown")
            ));
            o.uid = u32::MAX;
            out.push(o);
        }
        self.st.retain(|k, _| alive.contains(&k.as_str()));
        out
    }

    /// The labels whose run counter to read now (from the last evaluation);
    /// each is awaited until `set_runs` or `runs_failed`.
    pub fn take_polls(&mut self) -> Vec<String> {
        let v = std::mem::take(&mut self.polls);
        for l in &v {
            if let Some(s) = self.st.get_mut(l) {
                s.awaiting = true;
            }
        }
        v
    }

    pub fn set_runs(&mut self, label: &str, now: u64, runs: u64, cfg: &Config) {
        let window_ms = cfg.launchd_stable_s * 1000;
        let Some(s) = self.st.get_mut(label) else { return };
        s.awaiting = false;
        let moved = s.runs.back().is_some_and(|&(_, r)| runs > r);
        if s.runs.is_empty() {
            s.polled_since = now;
        }
        s.runs.push_back((now, runs));
        while s.runs.len() > 64 || s.runs.len() > 1 && now.saturating_sub(s.runs[0].0) > 2 * window_ms {
            s.runs.pop_front();
        }
        let span = now.saturating_sub(s.polled_since);
        s.next_poll = if !moved && span >= window_ms && s.runs_in(now, window_ms) == 0 { now + SLOW_POLL_MS } else { 0 };
    }

    pub fn runs_failed(&mut self, label: &str, now: u64) {
        if let Some(s) = self.st.get_mut(label) {
            s.awaiting = false;
            s.next_poll = now + SLOW_POLL_MS;
            // Unreadable: judge a SIGKILL as a failure, as before.
            s.idle_exit.get_or_insert(false);
            s.reason_stale = false;
        }
    }

    /// The answer to a run-counter read: `launchctl print` output, or None
    /// when it failed. Records the exit reason, then the run counter.
    pub fn set_print(&mut self, label: &str, now: u64, text: Option<&str>, cfg: &Config) {
        if let (Some(s), Some(t)) = (self.st.get_mut(label), text) {
            s.idle_exit = Some(parse_exit_reason(t).is_some_and(|r| is_idle_exit(&r)));
            s.reason_stale = false;
        }
        match text.and_then(parse_runs) {
            Some(n) => self.set_runs(label, now, n, cfg),
            None => self.runs_failed(label, now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(label: &str, pid: Option<i32>, exit: i64) -> Job {
        Job { label: label.into(), pid, last_exit: exit }
    }
    fn item(label: &str, keepalive: bool) -> LaunchItem {
        LaunchItem {
            label: label.into(),
            plist: format!("/tmp/{label}.plist"),
            program: "/bin/false".into(),
            args: vec![],
            keepalive,
            run_at_load: true,
            stdout: String::new(),
            stderr: String::new(),
            domain: "gui/501".into(),
        }
    }

    fn none() -> HashSet<String> {
        HashSet::new()
    }

    /// One evaluation; the daemon's run-counter reads answer with `runs`.
    fn step(c: &mut JobChecks, now: u64, jobs: &[Job], items: &[LaunchItem], cfg: &Config, covered: &HashSet<String>, runs: &dyn Fn(&str) -> Option<u64>) -> Vec<Observation> {
        let o = c.eval(now, jobs, items, cfg, covered);
        for l in c.take_polls() {
            match runs(&l) {
                Some(n) => c.set_runs(&l, now + 50, n, cfg),
                None => c.runs_failed(&l, now + 50),
            }
        }
        o
    }

    #[test]
    fn keepalive_job_exiting_1_is_a_loop() {
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("t.fail", true)];
        // launchd relaunches it about every 10 s: its run counter grows.
        let mut last = vec![];
        for k in 0..=12u64 {
            let t = k * 15_000;
            last = step(&mut c, t, &[job("t.fail", None, 256)], &items, &cfg, &none(), &|_| Some(1 + t / 10_000));
        }
        assert_eq!(last.len(), 1);
        let o = &last;
        assert_eq!(o[0].label, "t.fail");
        assert_eq!(o[0].program, "false");
        assert!(o[0].title.contains("exit 1"));
        assert!(o[0].detail.contains("launchd started it"), "{}", o[0].detail);
        assert!(o[0].actions.contains(&"disable"));
        // Fixed: exit 0 clears it.
        assert!(c.eval(200_000, &[job("t.fail", Some(80), 0)], &items, &cfg, &none()).is_empty());
    }

    #[test]
    fn a_job_in_the_penalty_box_is_not_a_loop() {
        // dnsmasq on this Mac (verify 2026-11-17): KeepAlive, program
        // missing, `runs = 1`, `spawn failed`, exit 78. It isn't relaunching.
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("homebrew.mxcl.dnsmasq", true)];
        let reads = std::cell::Cell::new(0u32);
        for k in 0..120u64 {
            let o = step(&mut c, k * 15_000, &[job("homebrew.mxcl.dnsmasq", None, 78 << 8)], &items, &cfg, &none(), &|_| {
                reads.set(reads.get() + 1);
                Some(1)
            });
            assert!(o.is_empty(), "at {} s: {:?}", k * 15, o.first().map(|x| &x.title));
        }
        // 30 minutes: read at every evaluation for the first window, then
        // every 5 minutes.
        assert!(reads.get() >= 10 && reads.get() <= 60, "{} reads", reads.get());
        // Its run counter unreadable (another user's domain): no loop either.
        let mut c2 = JobChecks::default();
        for k in 0..60u64 {
            assert!(step(&mut c2, k * 15_000, &[job("x.y", None, 78 << 8)], &[item("x.y", true)], &cfg, &none(), &|_| None).is_empty());
        }
    }

    #[test]
    fn a_label_a_tier_finding_covers_gets_no_second_finding() {
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("homebrew.mxcl.dnsmasq", true)];
        let covered: HashSet<String> = ["homebrew.mxcl.dnsmasq".to_string()].into();
        let reads = std::cell::Cell::new(0u32);
        for k in 0..40u64 {
            let t = k * 15_000;
            let o = step(&mut c, t, &[job("homebrew.mxcl.dnsmasq", None, 78 << 8)], &items, &cfg, &covered, &|_| {
                reads.set(reads.get() + 1);
                Some(1 + t / 5_000)
            });
            assert!(o.is_empty());
        }
        assert_eq!(reads.get(), 0, "no launchctl for a covered label");
        // The same relaunching job without the tier finding is a loop.
        let mut last = vec![];
        for k in 40..60u64 {
            let t = k * 15_000;
            last = step(&mut c, t, &[job("homebrew.mxcl.dnsmasq", None, 78 << 8)], &items, &cfg, &none(), &|_| Some(1 + t / 5_000));
        }
        assert_eq!(last.len(), 1);
    }

    #[test]
    fn parses_the_run_counter() {
        let t = "system/homebrew.mxcl.dnsmasq = {\n\tactive count = 0\n\tstate = spawn scheduled\n\tevent triggers = {\n\t\truns = 9\n\t}\n\truns = 1\n\tlast exit code = 78: EX_CONFIG\n}\n";
        assert_eq!(parse_runs(t), Some(1));
        assert_eq!(parse_runs("Could not find service"), None);
    }

    #[test]
    fn parses_the_exit_reason() {
        // launchctl print system/com.apple.cloudd, 2026-11-19.
        let t = "system/com.apple.cloudd = {\n\tactive count = 1\n\truns = 3\n\tlast exit reason = JETSAM_REASON_MEMORY_IDLE_EXIT\n\tlast jetsam exit details = JETSAM_REASON_MEMORY_IDLE_EXIT\n\tendpoints = {\n\t\tlast exit reason = nested\n\t}\n}\n";
        assert_eq!(parse_exit_reason(t).as_deref(), Some("JETSAM_REASON_MEMORY_IDLE_EXIT"));
        assert!(is_idle_exit("JETSAM_REASON_MEMORY_IDLE_EXIT"));
        assert!(!is_idle_exit("JETSAM_REASON_MEMORY_HIGHWATER"));
        assert_eq!(parse_exit_reason("\tlast exit code = 1\n"), None);
    }

    /// One evaluation; reads answer with `launchctl print` text.
    fn step_print(c: &mut JobChecks, now: u64, jobs: &[Job], cfg: &Config, print: &dyn Fn(&str) -> Option<String>) -> (Vec<Observation>, usize) {
        let o = c.eval(now, jobs, &[], cfg, &none());
        let polls = c.take_polls();
        for l in &polls {
            c.set_print(l, now + 50, print(l).as_deref(), cfg);
        }
        (o, polls.len())
    }

    #[test]
    fn jetsam_idle_exits_are_not_a_loop() {
        // cloudd, dirhelper, deviceconfigurationd on 2026-11-19: on-demand
        // daemons jetsam stopped while idle (signal 9) and launchd restarted.
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let idle = |_: &str| Some("system/x = {\n\truns = 3\n\tlast exit reason = JETSAM_REASON_MEMORY_IDLE_EXIT\n}\n".to_string());
        let mut reads = 0;
        for k in 0..40u64 {
            let (o, n) = step_print(&mut c, k * 15_000, &[job("com.apple.cloudd", Some(100 + (k / 4) as i32), 9)], &cfg, &idle);
            assert!(o.is_empty(), "at {} s: {:?}", k * 15, o.first().map(|x| &x.title));
            reads += n;
        }
        assert!(reads >= 10, "the exit reason is read for every new pid: {reads} reads");
    }

    #[test]
    fn other_sigkills_are_still_a_loop() {
        let cfg = Config::default();
        for print in [
            Some("\truns = 3\n\tlast exit reason = JETSAM_REASON_MEMORY_HIGHWATER\n".to_string()),
            Some("\truns = 3\n".to_string()),
            None,
        ] {
            let mut c = JobChecks::default();
            let mut last = vec![];
            for k in 0..12u64 {
                last = step_print(&mut c, k * 15_000, &[job("killed", Some(100 + k as i32), 9)], &cfg, &|_| print.clone()).0;
            }
            assert_eq!(last.len(), 1, "{print:?}");
            assert!(last[0].title.contains("signal 9"));
        }
    }

    #[test]
    fn steadily_running_job_with_an_old_failure_is_left_alone() {
        // e.g. cloudflared: running, last exit was an error long ago.
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("cf", true)];
        for k in 0..60u64 {
            assert!(step(&mut c, k * 15_000, &[job("cf", Some(1915), 256)], &items, &cfg, &none(), &|_| Some(3)).is_empty());
        }
    }

    #[test]
    fn pid_churn_is_a_loop_even_without_keepalive_info() {
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let mut last = vec![];
        for k in 0..12u64 {
            last = c.eval(k * 15_000, &[job("churn", Some(100 + k as i32), 256)], &[], &cfg, &none());
        }
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].program, "churn");
    }

    #[test]
    fn an_apple_job_relaunching_on_sighup_is_info() {
        // com.apple.mDNSResponderHelper.reloaded on 2026-11-19/20: signal 1,
        // relaunched on network changes, opened a warning 4 times.
        let cfg = Config::default();
        let churn = |label: &str, status: i64, items: &[LaunchItem]| {
            let mut c = JobChecks::default();
            let mut last = vec![];
            for k in 0..12u64 {
                last = c.eval(k * 15_000, &[job(label, Some(100 + k as i32), status)], items, &cfg, &none());
            }
            assert_eq!(last.len(), 1, "{label} {status}");
            last.remove(0)
        };
        let o = churn("com.apple.mDNSResponderHelper.reloaded", 1, &[]);
        assert_eq!(o.level, Level::Info);
        assert!(o.title.contains("signal 1") && o.title.contains("reload"), "{}", o.title);
        assert!(!o.actions.contains(&"disable"));
        assert_eq!(o.fingerprint(), "launchd_loop|com.apple.mDNSResponderHelper.reloaded|-|com.apple.mDNSResponderHelper.reloaded");
        // A plist under /System is Apple's too.
        let mut sys = item("com.apple.x", true);
        sys.plist = "/System/Library/LaunchDaemons/com.apple.x.plist".into();
        assert_eq!(churn("com.apple.x", 1, &[sys]).level, Level::Info);
        // Still a warning: an important Apple job, any other exit, a job
        // that isn't Apple's, and a com.apple. label from a scanned folder.
        assert_eq!(churn("com.apple.mDNSResponder", 1, &[]).level, Level::Warning);
        assert_eq!(churn("com.apple.mDNSResponderHelper.reloaded", 1 << 8, &[]).level, Level::Warning);
        assert_eq!(churn("com.apple.mDNSResponderHelper.reloaded", 15, &[]).level, Level::Warning);
        assert_eq!(churn("org.example.agent", 1, &[]).level, Level::Warning);
        assert_eq!(churn("com.apple.fake", 1, &[item("com.apple.fake", true)]).level, Level::Warning);
    }

    #[test]
    fn not_running_without_keepalive_is_not_a_loop() {
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("once", false)];
        for k in 0..20u64 {
            assert!(step(&mut c, k * 15_000, &[job("once", None, 256)], &items, &cfg, &none(), &|_| Some(1)).is_empty());
        }
    }
}
