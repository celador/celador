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
    text.lines().find_map(|l| {
        let t = l.strip_prefix('\t')?;
        if t.starts_with('\t') {
            return None;
        }
        t.strip_prefix("runs = ")?.trim().parse().ok()
    })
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
            if !pid_relaunches && (keepalive || s.changes >= 1) && !s.awaiting && s.next_poll <= now && self.polls.len() < POLLS_PER_EVAL {
                self.polls.push(j.label.clone());
            }
            let failing_for = now.saturating_sub(s.fail_since) / 1000;
            if failing_for < cfg.launchd_fail_s || !(pid_relaunches || runs >= 2) {
                continue;
            }
            let program = item.map(|i| basename(&i.program).to_string()).filter(|p| !p.is_empty()).unwrap_or_else(|| j.label.clone());
            let how = if runs >= 2 { format!("launchd started it {runs} times in the last {}", fmt_duration(cfg.launchd_stable_s)) } else { format!("{} new pids, the last {} ago", s.changes, fmt_duration(now.saturating_sub(s.last_change) / 1000)) };
            let mut o = Observation::new(
                "launchd_loop",
                &program,
                Level::Warning,
                format!("launchd job {} keeps failing ({})", j.label, describe_status(j.last_exit)),
            )
            .label(&j.label)
            .lasting(failing_for)
            .action("disable")
            .detail(format!(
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
    fn not_running_without_keepalive_is_not_a_loop() {
        let cfg = Config::default();
        let mut c = JobChecks::default();
        let items = vec![item("once", false)];
        for k in 0..20u64 {
            assert!(step(&mut c, k * 15_000, &[job("once", None, 256)], &items, &cfg, &none(), &|_| Some(1)).is_empty());
        }
    }
}
