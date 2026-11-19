//! Checks that judge a program against its own normal (SPEC "How it is
//! used"): well above its high end (the 95th percentile times a factor), by
//! an amount that matters (an absolute floor), for a sustained time, opens
//! a warning. Threads and open files growing far past their normal are the
//! same rule with their own factor and floors. Programs with under 24 hours
//! of samples are provisional and get the fixed thresholds only (the other
//! checks). A program never seen before that runs over an hour with real
//! CPU or memory use is info. The owner's "Not normal" on a profile entry makes
//! it a finding again.

use crate::config::Config;
use crate::findings::{Level, Observation};
use crate::profile::day::*;
use crate::profile::report::fmt_metric;
use crate::profile::{DayAcc, Profile};
use crate::sample::Proc;
use crate::util::fmt_duration;

pub const CHECKS: &[&str] = &["unusual_cpu", "unusual_memory", "unusual_io", "thread_growth", "fd_growth", "new_program", "not_normal"];

const NAMES: [&str; NI] = ["unusual_cpu", "unusual_memory", "thread_growth", "fd_growth", "unusual_io"];

/// The owner's "Not normal" on a profile entry: this program's metric at or
/// above half its learned typical value is a warning again.
#[derive(Clone, Debug, PartialEq)]
pub struct NotNormal {
    pub path: String,
    pub uid: u32,
    pub metric: u8,
    pub bound: f64,
    pub id: String,
}

fn since(slot: &mut u64, hot: bool, now: u64) -> u64 {
    if hot {
        if *slot == 0 {
            *slot = now.max(1);
        }
        now.saturating_sub(*slot) / 1000
    } else {
        *slot = 0;
        0
    }
}

fn factor_floor(m: usize, cfg: &Config) -> (f64, f64) {
    match m {
        0 => (cfg.profile_factor, cfg.profile_cpu_floor_pct),
        1 => (cfg.profile_factor, cfg.profile_mem_floor_mb as f64),
        2 => (cfg.growth_factor, cfg.thread_growth_floor as f64),
        3 => (cfg.growth_factor, cfg.fd_growth_floor as f64),
        _ => (cfg.profile_factor, cfg.profile_io_floor_mb_s),
    }
}

/// The limit for metric `m` of a program whose high end is `p95`: above
/// the high end by the factor, and by at least the absolute floor.
pub fn limit(m: usize, p95: f64, cfg: &Config) -> f64 {
    let (factor, floor) = factor_floor(m, cfg);
    (p95 * factor).max(p95 + floor)
}

fn value(p: &Proc, m: usize) -> Option<f64> {
    match m {
        0 => p.rates.then_some(p.cpu_pct),
        1 => Some(p.footprint as f64 / 1_048_576.0),
        2 => (p.threads > 0).then_some(p.threads as f64),
        3 => (p.fds > 0).then_some(p.fds as f64),
        _ => p.rates.then_some(p.disk_bps / 1_048_576.0),
    }
}

pub fn eval(now: u64, table: &mut [Proc], day: &DayAcc, prof: &Profile, cfg: &Config, not_normal: &[NotNormal], self_pid: i32) -> Vec<Observation> {
    let mut out = Vec::new();
    let have_days = !prof.days.is_empty();
    for p in table.iter_mut() {
        if p.restricted || p.pid == self_pid {
            continue;
        }
        let acc = if p.st.prof != 0 && p.st.prof_gen == day.gen { day.progs.get((p.st.prof - 1) as usize) } else { None };
        let Some(acc) = acc.filter(|a| a.norm != UNLINKED) else { continue };
        let norm = if acc.norm == NOT_IN_PROFILE { None } else { prof.get(acc.norm) };
        if let Some(n) = norm.filter(|n| !n.provisional) {
            for m in 0..NI {
                let (Some(v), Some(p95)) = (value(p, m), n.m[m].p95) else {
                    p.st.unusual_since[m] = 0;
                    continue;
                };
                let lim = limit(m, p95 as f64, cfg);
                let hot = v > lim;
                if m == 2 || m == 3 {
                    // Growth: read threads and open files every sample while
                    // past the limit (normally every 40th).
                    p.st.detail_hot = hot || (p.st.detail_hot && v > lim * 0.8);
                }
                let sustain = if m == 2 || m == 3 { cfg.growth_s } else { cfg.profile_sustain_s };
                let d = since(&mut p.st.unusual_since[m], hot, now);
                if hot && d >= sustain {
                    let typ = n.m[m].p50.map(|x| fmt_metric(m, x)).unwrap_or_else(|| "unknown".into());
                    let what = if m == 2 || m == 3 { "grew to" } else { "using" };
                    let mut o = crate::checks::process::proc_obs(
                        NAMES[m],
                        p,
                        Level::Warning,
                        format!("{} {what} {} {} for {}, far past its own normal (high end {})", p.name, fmt_metric(m, v as f32), METRIC_NAMES[m], fmt_duration(d), fmt_metric(m, p95)),
                    )
                    .metric(v)
                    .lasting(d);
                    let (factor, floor) = factor_floor(m, cfg);
                    o.detail = format!(
                        "{} · typical {typ}, high end {} over {:.0} h of samples ({} day(s)); limit {}: the larger of {factor}x the high end and the high end + {}",
                        o.detail,
                        fmt_metric(m, p95),
                        n.m[m].hours,
                        n.days_seen,
                        fmt_metric(m, lim as f32),
                        fmt_metric(m, floor as f32),
                    );
                    out.push(o);
                }
            }
        } else {
            p.st.unusual_since = [0; 5];
            p.st.detail_hot = false;
        }
        // Never seen before (once there is at least one complete day).
        // Apple's own daemons arrive with OS updates: not news.
        if have_days && norm.is_none() && !crate::classify::is_system_path(&p.path) {
            let age = p.age_s(now);
            if age >= cfg.new_program_age_s {
                let cpu = p.cpu_hour(now);
                let mb = p.footprint as f64 / 1_048_576.0;
                if cpu >= cfg.new_program_cpu_pct || mb >= cfg.new_program_mb as f64 {
                    let name = crate::util::program_name(&p.name, &p.path).to_string();
                    let mut o = crate::checks::process::proc_obs(
                        "new_program",
                        p,
                        Level::Info,
                        format!("New program {name} (never seen here before) running for {}, {} and {:.0}% CPU", fmt_duration(age), fmt_metric(1, mb as f32), cpu),
                    )
                    .lasting(age)
                    .metric(mb);
                    o.program = name;
                    out.push(o);
                }
            }
        }
        for nn in not_normal.iter().filter(|x| x.uid == p.uid && *x.path == *p.path) {
            let m = nn.metric as usize;
            if let Some(v) = value(p, m.min(NI - 1)) {
                if v >= nn.bound * 0.5 {
                    out.push(
                        crate::checks::process::proc_obs(
                            "not_normal",
                            p,
                            Level::Warning,
                            format!("{} {} at {}: You marked this as not normal ({})", p.name, METRIC_NAMES[m], fmt_metric(m, v as f32), nn.id),
                        )
                        .label(METRIC_NAMES[m])
                        .metric(v),
                    );
                }
            }
        }
    }
    out
}

/// Celador's own launchd jobs: the daemon and the configured menu bar app
/// agent. They are never "new startup items" (verify 2026-11-18, f38: the
/// install added ai.elier.celador-tray and Celador warned about itself).
pub fn is_celador_job(label: &str, cfg: &Config) -> bool {
    label == "ai.elier.celador" || label == cfg.tray_label
}

/// Startup items and launchd jobs that weren't there yesterday: a warning
/// each, for `new_item_ttl_s` after first seen. `known`: what the profile
/// has seen (with when); `items`: the current scan.
pub fn new_items(known: &[crate::profile::report::KnownItem], items: &[crate::launchd::LaunchItem], now: u64, cfg: &Config) -> Vec<Observation> {
    let ttl = cfg.new_item_ttl_s * 1000;
    let mut obs = Vec::new();
    for k in known.iter().filter(|k| !k.seeded && now.saturating_sub(k.first_seen_ms) < ttl && !is_celador_job(&k.label, cfg)) {
        let Some(it) = items.iter().find(|i| i.label == k.label && i.plist == k.plist) else { continue };
        let prog = if it.program.is_empty() { it.label.clone() } else { crate::util::basename(&it.program).to_string() };
        let mut o = Observation::new("new_item", &prog, Level::Warning, format!("New startup item {} (wasn't there yesterday)", it.label))
            .label(&it.label)
            .detail(format!("{} · runs {} · first seen {}{}", it.plist, if it.program.is_empty() { "?" } else { &it.program }, crate::util::fmt_time(k.first_seen_ms), if it.run_at_load { " · starts at load" } else { "" }))
            .ttl(((k.first_seen_ms + ttl).saturating_sub(now) / 1000).max(1))
            .action("disable");
        o.uid = it.domain.strip_prefix("gui/").and_then(|u| u.parse().ok()).unwrap_or(u32::MAX);
        o.path = it.program.clone();
        obs.push(o);
    }
    obs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::model::tests::day as fixture_day;
    use crate::profile::{Exclusions, Opts};
    use std::sync::Arc;

    const T0: u64 = 1_800_000_000_000;

    fn profile(days: usize) -> Profile {
        // "quiet": 1% CPU, 50 MB. "heavy": 300% CPU, 4 GB, every day.
        let ds: Vec<DayAcc> = (0..days).map(|i| fixture_day(20261101 + i as u32, &[("/opt/bin/quiet", 501, 1.0, 50.0, 24.0), ("/opt/bin/heavy", 501, 300.0, 4096.0, 24.0)])).collect();
        let dates: Vec<u32> = ds.iter().map(|d| d.date).collect();
        let load = move |dt: u32| ds.iter().find(|d| d.date == dt).map(|d| d.snapshot());
        crate::profile::model::recompute(&dates, &load, None, &|_, _, _| false, &Opts::default())
    }

    fn proc(pid: i32, path: &str, cpu: f64, mb: u64) -> Proc {
        let mut p = Proc::fake(pid, crate::util::basename(path));
        p.path = Arc::from(path);
        p.cpu_pct = cpu;
        p.rates = true;
        p.footprint = mb << 20;
        p.start_us = (T0 - 7_200_000) * 1000;
        p
    }

    fn run(prof: &Profile, day: &mut DayAcc, t: &mut [Proc], now: u64) -> Vec<Observation> {
        day.fold_procs(now, 15.0, t, &[], &Exclusions::default(), &|_, _, _| false);
        let find = |path: &str, uid: u32| prof.find(path, uid);
        day.relink(&find);
        eval(now, t, day, prof, &Config::default(), &[], 0)
    }

    #[test]
    fn far_above_its_own_normal_warns_while_heavy_but_usual_does_not() {
        let prof = profile(3);
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut t = vec![proc(10, "/opt/bin/quiet", 300.0, 50), proc(11, "/opt/bin/heavy", 300.0, 4096)];
        let mut last = vec![];
        for k in 0..=40 {
            last = run(&prof, &mut day, &mut t, T0 + k * 15_000);
        }
        let w: Vec<&Observation> = last.iter().filter(|o| o.check == "unusual_cpu").collect();
        assert_eq!(w.len(), 1, "{last:?}");
        assert_eq!(w[0].program, "quiet");
        assert_eq!(w[0].level, Level::Warning);
        assert!(w[0].title.contains("far past its own normal"));
        // Not before it was sustained for profile_sustain_s.
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut t = vec![proc(10, "/opt/bin/quiet", 300.0, 50)];
        let o = run(&prof, &mut day, &mut t, T0);
        assert!(o.is_empty());
    }

    #[test]
    fn the_absolute_floor_keeps_small_changes_quiet() {
        let prof = profile(3);
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        // 50 MB usual; 140 MB is ~3x but under +1 GB: not news.
        let mut t = vec![proc(10, "/opt/bin/quiet", 1.0, 140)];
        let mut last = vec![];
        for k in 0..=50 {
            last = run(&prof, &mut day, &mut t, T0 + k * 15_000);
        }
        assert!(last.iter().all(|o| o.check != "unusual_memory"), "{last:?}");
    }

    #[test]
    fn provisional_programs_get_fixed_thresholds_only() {
        let ds = vec![fixture_day(20261101, &[("/opt/bin/quiet", 501, 1.0, 50.0, 10.0)])];
        let load = move |dt: u32| ds.iter().find(|d| d.date == dt).map(|d| d.snapshot());
        let prof = crate::profile::model::recompute(&[20261101], &load, None, &|_, _, _| false, &Opts::default());
        assert!(prof.progs[0].provisional);
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut t = vec![proc(10, "/opt/bin/quiet", 300.0, 50)];
        let mut last = vec![];
        for k in 0..=50 {
            last = run(&prof, &mut day, &mut t, T0 + k * 15_000);
        }
        assert!(last.iter().all(|o| !o.check.starts_with("unusual")), "{last:?}");
    }

    #[test]
    fn a_never_seen_program_running_over_an_hour_is_info() {
        let prof = profile(2);
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut t = vec![proc(12, "/opt/bin/brandnew", 1.0, 600)];
        let o = run(&prof, &mut day, &mut t, T0);
        let n: Vec<&Observation> = o.iter().filter(|x| x.check == "new_program").collect();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].level, Level::Info);
        // Not on day 1 (no complete day yet): everything is new then.
        let empty = Profile::default();
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        assert!(run(&empty, &mut day, &mut t, T0).iter().all(|x| x.check != "new_program"));
        // A file named only by its version is named after its folder
        // (a real case: Claude Code's binary is named "2.1.326").
        let mut t = vec![proc(14, "/Users/bob/.local/share/claude/versions/2.1.326", 1.0, 600)];
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let o = run(&prof, &mut day, &mut t, T0);
        let n = o.iter().find(|x| x.check == "new_program").expect("new program");
        assert!(n.title.starts_with("New program claude (never seen here before)"), "{}", n.title);
        assert_eq!(n.program, "claude");
        assert_eq!(n.path, "/Users/bob/.local/share/claude/versions/2.1.326");
        assert_eq!(crate::util::program_name("2.1.326", "/opt/x/bin/2.1.326"), "x");
        assert_eq!(crate::util::program_name("python3.14", "/usr/bin/python3.14"), "python3.14");
        assert_eq!(crate::util::program_name("1.2", "1.2"), "1.2");
        // Not when young or idle.
        let mut t = vec![proc(13, "/opt/bin/idle", 0.0, 20)];
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        assert!(run(&prof, &mut day, &mut t, T0).is_empty());
    }

    #[test]
    fn thread_growth_reads_details_every_sample_while_past_the_limit() {
        let mut ds = vec![];
        for i in 0..3 {
            let mut d = fixture_day(20261101 + i, &[("/opt/bin/svc", 501, 1.0, 50.0, 24.0)]);
            d.progs[0].h.add(THREADS, crate::profile::hist::bin_of(20.0, 1.0), (86_400.0 * 16.0) as u32);
            ds.push(d);
        }
        let load = move |dt: u32| ds.iter().find(|d| d.date == dt).map(|d| d.snapshot());
        let prof = crate::profile::model::recompute(&[20261101, 20261102, 20261103], &load, None, &|_, _, _| false, &Opts::default());
        let mut day = DayAcc::new(20261105, T0, 512, 0);
        let mut p = proc(10, "/opt/bin/svc", 1.0, 50);
        p.threads = 900;
        let mut t = vec![p];
        let o = run(&prof, &mut day, &mut t, T0);
        assert!(o.is_empty());
        assert!(t[0].st.detail_hot, "watched closely while past the limit");
        let mut last = vec![];
        for k in 1..=41 {
            last = run(&prof, &mut day, &mut t, T0 + k * 15_000);
        }
        assert!(last.iter().any(|o| o.check == "thread_growth" && o.level == Level::Warning), "{last:?}");
    }

    #[test]
    fn celadors_own_jobs_are_never_new_startup_items() {
        use crate::launchd::LaunchItem;
        use crate::profile::report::KnownItem;
        let cfg = Config::default();
        let now = 1_795_000_000_000u64;
        let item = |label: &str, plist: &str, prog: &str, domain: &str| LaunchItem { label: label.into(), plist: plist.into(), program: prog.into(), run_at_load: true, domain: domain.into(), ..Default::default() };
        let items = vec![
            item("ai.elier.celador-tray", "/Library/LaunchAgents/ai.elier.celador-tray.plist", "/Applications/Celador.app/Contents/MacOS/Celador", "gui/501"),
            item("ai.elier.celador", "/Library/LaunchDaemons/ai.elier.celador.plist", "/usr/local/libexec/celadord", "system"),
            item("com.example.updater", "/Users/alice/Library/LaunchAgents/com.example.updater.plist", "/opt/x/updater", "gui/501"),
        ];
        let known: Vec<KnownItem> = items.iter().map(|i| KnownItem { label: i.label.clone(), plist: i.plist.clone(), first_seen_ms: now - 60_000, seeded: false }).collect();
        let o = new_items(&known, &items, now, &cfg);
        assert_eq!(o.iter().map(|x| x.label.as_str()).collect::<Vec<_>>(), vec!["com.example.updater"], "only the foreign job");
        assert_eq!((o[0].level, o[0].uid), (Level::Warning, 501));
        // A configured tray label counts as Celador's own; a lookalike doesn't.
        let mut c2 = cfg.clone();
        c2.tray_label = "ai.elier.celador-tray2".into();
        assert!(is_celador_job("ai.elier.celador-tray2", &c2));
        assert!(!is_celador_job("ai.elier.celador.test.ghost", &cfg));
    }
}
