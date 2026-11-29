//! One finding per process (SPEC "Check catalog"): a profile check and a
//! fixed check that say the same thing about the same process open one
//! finding, not two. `unusual_cpu` covers `runaway_cpu`; `unusual_memory`
//! covers `hog` and `leak`. (Why: on 2026-11-20 PerfPowerServices opened
//! "188% CPU for 10m, far past its own normal" and "182% CPU for 10m" two
//! seconds apart, three times in a day.)
//!
//! For each process (program, user, launchd label, pid) seen by both:
//! - a check whose finding is already open for that program and pid stays
//!   the finding (the other doesn't open a second one);
//! - otherwise the profile check does: it only fires when the profile has a
//!   normal for the program, so its wording carries more;
//! - a higher level always wins over the preference, so folding never
//!   lowers what the owner sees.
//!
//! The survivor's detail names what it absorbed ("also runaway_cpu: …").
//! Closing follows the survivor: while its finding is open and only the
//! folded check still fires for that process, that observation keeps the
//! survivor open (it takes the survivor's check), so it closes when neither
//! fires instead of handing over to a second finding.
//!
//! `hog` and `leak` both firing stays two findings: a big process and a
//! growing one are different news, and both are fixed checks.

use crate::findings::{Finding, Observation};

/// (profile check, the fixed checks it covers)
pub const PAIRS: &[(&str, &[&str])] = &[("unusual_cpu", &["runaway_cpu"]), ("unusual_memory", &["hog", "leak"])];

fn partners(check: &str) -> Vec<&'static str> {
    let mut v = Vec::new();
    for (p, fixed) in PAIRS {
        if *p == check {
            v.extend_from_slice(fixed);
        } else if fixed.contains(&check) {
            v.push(*p);
        }
    }
    v
}

/// The process an observation is about.
fn same_proc(a: &Observation, b: &Observation) -> bool {
    a.pid != 0 && a.pid == b.pid && a.program == b.program && a.uid == b.uid && a.label == b.label
}

/// An open finding of `check` about `o`'s process.
fn open_for(open: &[Finding], check: &str, o: &Observation) -> bool {
    open.iter().any(|f| f.is_open() && f.check == check && f.program == o.program && f.uid == o.uid && f.label == o.label && f.pid == o.pid)
}

/// Fold overlapping observations of one tick. `fixed` are the process
/// checks' observations (reconciled with `process::CHECKS`), `prof` the
/// profile checks' (reconciled with `profile::CHECKS`); `open` is the
/// store's open findings. Call it after verdicts and ignores have been
/// applied, so a suppressed check never hides one the owner still sees.
/// An observation that changes check moves to the list whose reconcile
/// runs that check.
pub fn fold(fixed: &mut Vec<Observation>, prof: &mut Vec<Observation>, open: &[Finding]) {
    let mut all: Vec<(bool, Observation)> = fixed.drain(..).map(|o| (false, o)).chain(prof.drain(..).map(|o| (true, o))).collect();
    let mut gone = vec![false; all.len()];
    for i in 0..all.len() {
        if gone[i] {
            continue;
        }
        let ps = partners(all[i].1.check);
        if ps.is_empty() {
            continue;
        }
        for j in 0..all.len() {
            if i == j || gone[j] || gone[i] || !ps.contains(&all[j].1.check) || !same_proc(&all[i].1, &all[j].1) {
                continue;
            }
            let (a, b) = (&all[i].1, &all[j].1);
            // Does `a` survive over `b`?
            let a_wins = if a.level != b.level {
                a.level > b.level
            } else {
                match (open_for(open, a.check, a), open_for(open, b.check, b)) {
                    (true, false) => true,
                    (false, true) => false,
                    _ => all[i].0, // the profile check
                }
            };
            let (w, l) = if a_wins { (i, j) } else { (j, i) };
            let note = format!(" · also {}: {}", all[l].1.check, all[l].1.title);
            all[w].1.detail.push_str(&note);
            gone[l] = true;
        }
    }
    // Closing follows the survivor: a lone observation of one check keeps
    // its partner's open finding about the same process open.
    let prof_checks: Vec<&str> = PAIRS.iter().map(|(p, _)| *p).collect();
    for k in 0..all.len() {
        if gone[k] {
            continue;
        }
        let o = &all[k].1;
        if open_for(open, o.check, o) {
            continue;
        }
        let Some(s) = partners(o.check).into_iter().find(|c| open_for(open, c, o)) else { continue };
        let note = format!(" · now {} only; it keeps the {s} finding open", o.check);
        let o = &mut all[k];
        o.1.detail.push_str(&note);
        o.1.check = s;
        o.0 = prof_checks.contains(&s);
    }
    for ((is_prof, o), g) in all.into_iter().zip(gone) {
        if g {
            continue;
        }
        if is_prof {
            prof.push(o);
        } else {
            fixed.push(o);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{FindingStore, Level, NoCtx};

    fn proc_o(check: &'static str, name: &str, pid: i32, title: &str) -> Observation {
        Observation::new(check, name, Level::Warning, title.to_string()).with_proc(pid, 1, 0).detail(format!("pid {pid}"))
    }
    fn unusual(pid: i32) -> Observation {
        proc_o("unusual_cpu", "PerfPowerServices", pid, "PerfPowerServices using 188% CPU for 10m, far past its own normal (high end 0.8%)")
    }
    fn runaway(pid: i32) -> Observation {
        proc_o("runaway_cpu", "PerfPowerServices", pid, "PerfPowerServices using 182% CPU for 10m")
    }
    /// One tick as the daemon runs it: fold, then each list's reconcile.
    fn tick(s: &mut FindingStore, now: u64, mut fixed: Vec<Observation>, mut prof: Vec<Observation>) -> Vec<crate::findings::Event> {
        fold(&mut fixed, &mut prof, &s.open);
        let mut ev = s.reconcile(now, fixed, crate::checks::process::CHECKS, &NoCtx);
        ev.extend(s.reconcile(now, prof, crate::checks::profile::CHECKS, &NoCtx));
        ev
    }

    #[test]
    fn a_process_past_both_cpu_bars_is_one_unusual_cpu_observation() {
        let (mut fixed, mut prof) = (vec![runaway(2627)], vec![unusual(2627)]);
        fold(&mut fixed, &mut prof, &[]);
        assert!(fixed.is_empty(), "{fixed:?}");
        assert_eq!(prof.len(), 1);
        assert_eq!(prof[0].check, "unusual_cpu");
        assert!(prof[0].title.contains("far past its own normal"));
        assert!(prof[0].detail.ends_with(" · also runaway_cpu: PerfPowerServices using 182% CPU for 10m"), "{}", prof[0].detail);
    }

    #[test]
    fn the_real_checks_on_a_process_past_both_bars_give_one_unusual_cpu_observation() {
        use crate::config::Config;
        use crate::profile::model::tests::day as fixture_day;
        use crate::profile::{DayAcc, Exclusions, Opts};
        use crate::sample::Proc;
        use std::sync::Arc;
        const T0: u64 = 1_800_000_000_000;
        // Normal: 1% CPU, 50 MB, three days of it. Now: 188% for 10 minutes.
        let ds: Vec<DayAcc> = (0..3).map(|i| fixture_day(20261101 + i, &[("/usr/libexec/PerfPowerServices", 0, 1.0, 50.0, 24.0)])).collect();
        let dates: Vec<u32> = ds.iter().map(|d| d.date).collect();
        let load = move |dt: u32| ds.iter().find(|d| d.date == dt).map(|d| d.snapshot());
        let prof = crate::profile::model::recompute(&dates, &load, None, &|_, _, _| false, &Opts::default());
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut p = Proc::fake(2627, "PerfPowerServices");
        p.path = Arc::from("/usr/libexec/PerfPowerServices");
        p.uid = 0;
        p.ppid = 1;
        p.cpu_pct = 188.0;
        p.rates = true;
        p.footprint = 50 << 20;
        p.start_us = (T0 - 7_200_000) * 1000;
        let mut t = vec![p];
        let cfg = Config::default();
        let known = crate::classify::KnownServices::default();
        let jobs = std::collections::HashSet::new();
        let ctx = crate::checks::process::ProcCtx { known: &known, job_pids: &jobs, self_pid: 99_999 };
        let mut pc = crate::checks::process::ProcChecks::default();
        let cpu = |o: &Observation| o.check.ends_with("_cpu");
        let (mut fixed, mut prof_obs) = (vec![], vec![]);
        for k in 0..=40 {
            let now = T0 + k * 15_000;
            fixed = pc.eval(now, &mut t, &cfg, &ctx);
            day.fold_procs(now, 15.0, &mut t, &[], &Exclusions::default(), &|_, _, _| false);
            day.relink(&|path: &str, uid: u32| prof.find(path, uid));
            prof_obs = crate::checks::profile::eval(now, &mut t, &mut day, &prof, &cfg, &[], 0);
        }
        fixed.retain(cpu);
        prof_obs.retain(cpu);
        assert_eq!((fixed.len(), prof_obs.len()), (1, 1), "both bars passed: {fixed:?} {prof_obs:?}");
        fold(&mut fixed, &mut prof_obs, &[]);
        assert!(fixed.is_empty(), "{fixed:?}");
        assert_eq!(prof_obs.len(), 1);
        let o = &prof_obs[0];
        assert_eq!((o.check, o.pid, o.uid), ("unusual_cpu", 2627, 0));
        assert!(o.title.contains("far past its own normal"), "{}", o.title);
        assert!(o.detail.contains("also runaway_cpu: PerfPowerServices using 188% CPU for 10m"), "{}", o.detail);
    }

    #[test]
    fn without_a_normal_the_runaway_stands_alone() {
        let (mut fixed, mut prof) = (vec![runaway(2627)], vec![]);
        fold(&mut fixed, &mut prof, &[]);
        assert_eq!(fixed.len(), 1);
        assert_eq!(fixed[0].check, "runaway_cpu");
        assert_eq!(fixed[0].detail, "pid 2627");
    }

    #[test]
    fn a_process_past_hog_leak_and_its_own_memory_normal_is_one_unusual_memory_observation() {
        let mut fixed = vec![proc_o("hog", "big", 7, "big holds 7.0 GB of memory"), proc_o("leak", "big", 7, "big grew 2.0 GB in 30m (4.0 GB/hour)")];
        let mut prof = vec![proc_o("unusual_memory", "big", 7, "big using 7.0 GB memory for 10m, far past its own normal (high end 900 MB)")];
        fold(&mut fixed, &mut prof, &[]);
        assert!(fixed.is_empty(), "{fixed:?}");
        assert_eq!(prof.len(), 1);
        assert_eq!(prof[0].check, "unusual_memory");
        assert!(prof[0].detail.contains("also hog: big holds 7.0 GB"), "{}", prof[0].detail);
        assert!(prof[0].detail.contains("also leak: big grew 2.0 GB"), "{}", prof[0].detail);
        // Without a profile normal, hog and leak stay two findings.
        let mut fixed = vec![proc_o("hog", "big", 7, "h"), proc_o("leak", "big", 7, "l")];
        fold(&mut fixed, &mut vec![], &[]);
        assert_eq!(fixed.len(), 2);
    }

    #[test]
    fn other_processes_and_other_checks_are_untouched() {
        let mut fixed = vec![runaway(1), proc_o("io", "PerfPowerServices", 2, "io")];
        let mut prof = vec![unusual(2), proc_o("unusual_io", "PerfPowerServices", 1, "uio")];
        fold(&mut fixed, &mut prof, &[]);
        assert_eq!(fixed.iter().map(|o| (o.check, o.pid)).collect::<Vec<_>>(), vec![("runaway_cpu", 1), ("io", 2)]);
        assert_eq!(prof.iter().map(|o| (o.check, o.pid)).collect::<Vec<_>>(), vec![("unusual_cpu", 2), ("unusual_io", 1)]);
        let (mut fixed, mut prof) = (vec![runaway(1)], vec![proc_o("unusual_cpu", "other", 1, "u")]);
        fold(&mut fixed, &mut prof, &[]);
        assert_eq!((fixed.len(), prof.len()), (1, 1), "a different program is a different process");
    }

    #[test]
    fn a_higher_level_survives_whatever_the_preference() {
        let mut r = runaway(5);
        r.level = Level::Error;
        let (mut fixed, mut prof) = (vec![r], vec![unusual(5)]);
        fold(&mut fixed, &mut prof, &[]);
        assert!(prof.is_empty());
        assert_eq!(fixed[0].check, "runaway_cpu");
        assert!(fixed[0].detail.contains("also unusual_cpu: "));
    }

    #[test]
    fn the_incident_opens_one_finding_and_closing_follows_it() {
        let mut s = FindingStore::new(&[]);
        let ev = tick(&mut s, 0, vec![runaway(2627)], vec![unusual(2627)]);
        assert_eq!(ev.iter().filter(|e| e.kind == "open").count(), 1, "{ev:?}");
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].check, "unusual_cpu");
        let id = s.open[0].id.clone();
        // The process drops under its own limit but holds the runaway: the
        // same finding stays open, no runaway_cpu opens.
        let ev = tick(&mut s, 60_000, vec![runaway(2627)], vec![]);
        assert!(ev.iter().all(|e| e.kind != "open" && e.kind != "close"), "{ev:?}");
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].id, id);
        assert!(s.open[0].detail.contains("now runaway_cpu only"), "{}", s.open[0].detail);
        // Neither fires: it closes after the grace period, once.
        assert!(tick(&mut s, 75_000, vec![], vec![]).is_empty());
        let ev = tick(&mut s, 90_000, vec![], vec![]);
        assert_eq!(ev.iter().filter(|e| e.kind == "close").count(), 1, "{ev:?}");
        assert_eq!((s.closed[0].id.as_str(), s.closed[0].check.as_str(), s.closed[0].close_reason.as_str()), (id.as_str(), "unusual_cpu", "cleared"));
        assert!(s.open.is_empty());
    }

    #[test]
    fn an_open_runaway_stays_the_finding_when_the_profile_check_fires_later() {
        let mut s = FindingStore::new(&[]);
        tick(&mut s, 0, vec![runaway(9)], vec![]);
        assert_eq!(s.open[0].check, "runaway_cpu");
        let ev = tick(&mut s, 15_000, vec![runaway(9)], vec![unusual(9)]);
        assert!(ev.iter().all(|e| e.kind != "open"), "{ev:?}");
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].check, "runaway_cpu");
        assert!(s.open[0].detail.contains("also unusual_cpu: "), "{}", s.open[0].detail);
        // Only the profile check still fires: it keeps the runaway open.
        let ev = tick(&mut s, 60_000, vec![], vec![unusual(9)]);
        assert!(ev.iter().all(|e| e.kind != "open" && e.kind != "close"), "{ev:?}");
        assert_eq!((s.open.len(), s.open[0].check.as_str()), (1, "runaway_cpu"));
    }
}
