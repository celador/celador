//! System-wide checks on every system sample: memory pressure, load, swap
//! growth and swap-out rate, free disk on the boot volume, thermal
//! pressure. Swap is never judged as a percentage: macOS allocates it on
//! demand, so its "total" is not a limit.

use crate::config::Config;
use crate::findings::{Level, Observation};
use crate::sample::SysSample;
use crate::util::{fmt_bytes, fmt_duration};

pub const CHECKS: &[&str] = &["memory_pressure", "load", "swap_growth", "disk", "thermal", "low_power_load"];

/// A few (time, value) points, spaced at least `step` apart, newest last.
#[derive(Clone, Copy, Debug)]
pub struct Hist<const N: usize> {
    pub t: [u64; N],
    pub v: [u64; N],
    pub n: usize,
}

impl<const N: usize> Default for Hist<N> {
    fn default() -> Self {
        Hist { t: [0; N], v: [0; N], n: 0 }
    }
}

impl<const N: usize> Hist<N> {
    pub fn push(&mut self, t: u64, v: u64, step: u64) {
        if self.n > 0 && t.saturating_sub(self.t[self.n - 1]) < step {
            return;
        }
        if self.n == N {
            self.t.copy_within(1..N, 0);
            self.v.copy_within(1..N, 0);
            self.n -= 1;
        }
        self.t[self.n] = t;
        self.v[self.n] = v;
        self.n += 1;
    }
    pub fn clear(&mut self) {
        self.n = 0;
    }
    /// Smallest value seen within `window` ms before `now`.
    pub fn min_since(&self, now: u64, window: u64) -> Option<u64> {
        (0..self.n).filter(|&i| now.saturating_sub(self.t[i]) <= window).map(|i| self.v[i]).min()
    }
    /// The newest point that is at least `window` ms old, if history is that long.
    pub fn at_least(&self, now: u64, window: u64) -> Option<(u64, u64)> {
        (0..self.n).rev().find(|&i| now.saturating_sub(self.t[i]) >= window).map(|i| (self.t[i], self.v[i]))
    }
}

#[derive(Default, Debug, Clone)]
pub struct SystemChecks {
    warn_since: u64,
    load_since: u64,
    /// Low Power Mode on battery with load above the core count, since.
    lpm_since: u64,
    /// swap used, one point a minute, 32 minutes
    pub swap: Hist<33>,
    /// cumulative swap-outs, one point every 20 s, 6 minutes
    pub swapouts: Hist<19>,
}

/// Result of one evaluation: findings, plus checks whose inputs couldn't be
/// read (they are unknown, never ok).
#[derive(Default, Debug)]
pub struct SysEval {
    pub obs: Vec<Observation>,
    pub unknown: Vec<(&'static str, String)>,
}

impl SystemChecks {
    /// Swap used over ~5 min: "rising", "falling" or "steady".
    pub fn swap_trend(&self, now: u64) -> &'static str {
        let (Some((_, old)), true) = (self.swap.at_least(now, 240_000), self.swap.n > 0) else { return "steady" };
        let cur = self.swap.v[self.swap.n - 1];
        if cur > old + (256 << 20) {
            "rising"
        } else if cur + (256 << 20) < old {
            "falling"
        } else {
            "steady"
        }
    }

    /// Forget sustained timers (after sleep/wake or a pause).
    pub fn reset_timers(&mut self) {
        self.warn_since = 0;
        self.load_since = 0;
        self.swap.clear();
        self.swapouts.clear();
    }

    /// `notes` collects debug-level near-misses.
    pub fn eval(&mut self, s: &SysSample, cfg: &Config, notes: &mut Vec<String>) -> SysEval {
        let now = s.t_ms;
        let mut ev = SysEval::default();

        // Memory pressure
        match s.pressure {
            None => {
                self.warn_since = 0;
                ev.unknown.push(("memory_pressure", "kern.memorystatus_vm_pressure_level could not be read".into()));
            }
            Some(4) => {
                self.warn_since = 0;
                ev.obs.push(Observation::new("memory_pressure", "memory", Level::Error, "Memory pressure is critical".into()).detail(format!(
                    "swap used {}, compressed {}",
                    s.swap_used.map(fmt_bytes).unwrap_or_else(|| "unknown".into()),
                    s.mem_compressed.map(fmt_bytes).unwrap_or_else(|| "unknown".into())
                )));
            }
            Some(2) => {
                if self.warn_since == 0 {
                    self.warn_since = now.max(1);
                }
                let d = now.saturating_sub(self.warn_since) / 1000;
                if d >= cfg.pressure_warn_s {
                    ev.obs.push(Observation::new("memory_pressure", "memory", Level::Warning, format!("Memory pressure at warn for {}", fmt_duration(d))).lasting(d));
                } else {
                    notes.push(format!("memory pressure warn for {}", fmt_duration(d)));
                }
            }
            Some(_) => self.warn_since = 0,
        }

        // Low Power Mode on battery while the 1-minute load stays above the
        // core count: info (the 2026-11-17 incident ran like this).
        match (s.power, s.low_power, s.load1()) {
            (Some(2), Some(true), Some(l1)) if l1 > cfg.low_power_load_factor * s.ncpu as f64 => {
                if self.lpm_since == 0 {
                    self.lpm_since = now.max(1);
                }
                let d = now.saturating_sub(self.lpm_since) / 1000;
                if d >= cfg.low_power_load_s {
                    ev.obs.push(
                        Observation::new("low_power_load", "power", Level::Info, format!("Low Power Mode on battery with load {:.0} on {} cores for {}", l1, s.ncpu, fmt_duration(d)))
                            .lasting(d)
                            .detail("Low Power Mode slows the CPU; with this much work queued, agents, builds and simulators run slowly. Plug in or turn Low Power Mode off.".into()),
                    );
                }
            }
            (None, _, _) | (_, None, _) => {
                self.lpm_since = 0;
                ev.unknown.push(("low_power_load", "the power source or Low Power Mode could not be read".into()));
            }
            _ => self.lpm_since = 0,
        }

        // Load: a warning only (heavy builds here legitimately do this).
        match s.load1() {
            None => {
                self.load_since = 0;
                ev.unknown.push(("load", "the load average could not be read".into()));
            }
            Some(l1) => {
                let lim = cfg.load_warn_factor * s.ncpu as f64;
                if l1 > lim {
                    if self.load_since == 0 {
                        self.load_since = now.max(1);
                    }
                    let d = now.saturating_sub(self.load_since) / 1000;
                    if d >= cfg.load_warn_s {
                        let l = s.load.unwrap_or_default();
                        // High load on its own is info: heavy builds here do
                        // this. With memory pressure at warn or worse it is a
                        // warning.
                        let pressured = matches!(s.pressure, Some(2) | Some(4));
                        let (level, tail) = if pressured { (Level::Warning, format!(" with memory pressure {}", s.pressure_name())) } else { (Level::Info, String::new()) };
                        ev.obs.push(
                            Observation::new("load", "load", level, format!("Load {:.0} on {} cores for {}{tail}", l1, s.ncpu, fmt_duration(d)))
                                .metric(l1)
                                .lasting(d)
                                .detail(format!("1/5/15-minute load {:.1} / {:.1} / {:.1}; warning above {:.0}", l[0], l[1], l[2], lim)),
                        );
                    } else {
                        notes.push(format!("load {l1:.1} above {lim:.0} for {}", fmt_duration(d)));
                    }
                } else {
                    self.load_since = 0;
                    if l1 > lim * 0.75 {
                        notes.push(format!("load {l1:.1} near the warning level {lim:.0}"));
                    }
                }
            }
        }

        // Free disk on the boot volume (also what swap needs to grow).
        let disk = s.disk_free_pct();
        match disk {
            None => ev.unknown.push(("disk", "statfs on the boot volume failed".into())),
            Some(df) => {
                let title = || format!("Free disk {:.1}% ({} left)", df, s.disk_free.map(fmt_bytes).unwrap_or_default());
                if df < cfg.disk_error_pct {
                    ev.obs.push(Observation::new("disk", "disk", Level::Error, title()).metric(df));
                } else if df < cfg.disk_warn_pct {
                    ev.obs.push(Observation::new("disk", "disk", Level::Warning, title()).metric(df));
                }
            }
        }

        // Swap growth and swap-out rate, while memory pressure is warn or worse.
        match (s.swap_used, s.swapouts) {
            (Some(used), Some(outs)) => {
                self.swap.push(now, used, 60_000);
                self.swapouts.push(now, outs, 20_000);
                let grew = self.swap.min_since(now, cfg.swap_growth_s * 1000).map(|m| used.saturating_sub(m)).unwrap_or(0);
                let rate = self.swapouts.at_least(now, cfg.swapout_s * 1000).map(|(t, v)| outs.saturating_sub(v) as f64 / ((now - t) as f64 / 1000.0));
                let pressured = matches!(s.pressure, Some(2) | Some(4));
                let growing = grew as f64 > cfg.swap_growth_gb * (1u64 << 30) as f64;
                let swapping = rate.is_some_and(|r| r > cfg.swapout_pages_per_s);
                if pressured && (growing || swapping) {
                    let low_disk = disk.is_some_and(|d| d < cfg.disk_warn_pct);
                    let what = if growing {
                        format!("Swap grew {} in {}", fmt_bytes(grew), fmt_duration(cfg.swap_growth_s))
                    } else {
                        format!("Swapping out {:.0} pages/s", rate.unwrap_or(0.0))
                    };
                    let level = if low_disk { Level::Error } else { Level::Warning };
                    let title = if low_disk { format!("{what} with free disk low") } else { what };
                    ev.obs.push(
                        Observation::new("swap_growth", "swap", level, title).metric(grew as f64 / (1u64 << 30) as f64).detail(format!(
                            "swap used {}; swap-outs {}; memory pressure {}; free disk {}",
                            fmt_bytes(used),
                            rate.map(|r| format!("{r:.0} pages/s")).unwrap_or_else(|| "not enough history yet".into()),
                            s.pressure_name(),
                            disk.map(|d| format!("{d:.1}%")).unwrap_or_else(|| "unknown".into())
                        )),
                    );
                } else if growing || swapping {
                    notes.push(format!("swap: grew {} / swap-outs {:.0} pages/s, memory pressure normal", fmt_bytes(grew), rate.unwrap_or(0.0)));
                }
            }
            _ => {
                self.swap.clear();
                self.swapouts.clear();
                ev.unknown.push(("swap_growth", "swap usage or swap-out counts could not be read".into()));
            }
        }

        // Thermal pressure (notify key; 2 heavy = serious, 3+ = critical)
        match s.thermal {
            None => ev.unknown.push(("thermal", "com.apple.system.thermalpressurelevel could not be read".into())),
            Some(t) if t >= 3 => ev.obs.push(Observation::new("thermal", "thermal", Level::Error, format!("Thermal pressure {}", s.thermal_name()))),
            Some(2) => ev.obs.push(Observation::new("thermal", "thermal", Level::Warning, "Thermal pressure serious".into())),
            Some(1) => notes.push("thermal pressure moderate".into()),
            Some(_) => {}
        }
        ev
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const T: u64 = 1_800_000_000_000;
    const GB: u64 = 1 << 30;

    pub fn quiet(t: u64) -> SysSample {
        SysSample {
            t_ms: t,
            load: Some([2.0, 2.0, 2.0]),
            ncpu: 18,
            pressure: Some(1),
            thermal: Some(0),
            swap_used: Some(GB),
            swapouts: Some(1000),
            page_size: 16384,
            mem_total: 64 * GB,
            mem_used: Some(30 * GB),
            mem_available: Some(30 * GB),
            mem_compressed: Some(GB),
            disk_free: Some(500 * GB),
            disk_total: Some(1000 * GB),
            power: Some(1),
            low_power: Some(false),
            ..Default::default()
        }
    }

    fn levels(o: &SysEval, check: &str) -> Vec<Level> {
        o.obs.iter().filter(|x| x.check == check).map(|x| x.level).collect()
    }

    #[test]
    fn low_power_mode_on_battery_under_load_is_info_after_5_minutes() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let s = |t: u64, power: u8, lpm: bool, l: f64| SysSample { power: Some(power), low_power: Some(lpm), load: Some([l, l, l]), ..quiet(t) };
        for k in 0..60u64 {
            let o = c.eval(&s(T + k * 5000, 2, true, 20.0), &cfg, &mut vec![]);
            assert!(levels(&o, "low_power_load").is_empty(), "not before 5 minutes");
        }
        let o = c.eval(&s(T + 300_000, 2, true, 20.0), &cfg, &mut vec![]);
        assert_eq!(levels(&o, "low_power_load"), vec![Level::Info]);
        // On AC, or with Low Power Mode off, or load under the cores: nothing.
        for (p, l, ld) in [(1u8, true, 20.0), (2, false, 20.0), (2, true, 10.0)] {
            let mut c = SystemChecks::default();
            c.eval(&s(T, p, l, ld), &cfg, &mut vec![]);
            assert!(levels(&c.eval(&s(T + 400_000, p, l, ld), &cfg, &mut vec![]), "low_power_load").is_empty());
        }
        // The factor is the config's: at 1.5x the cores, load 20 on 18 cores is not enough.
        let mut cfg = Config::default();
        cfg.low_power_load_factor = 1.5;
        let mut c = SystemChecks::default();
        c.eval(&s(T, 2, true, 20.0), &cfg, &mut vec![]);
        assert!(levels(&c.eval(&s(T + 400_000, 2, true, 20.0), &cfg, &mut vec![]), "low_power_load").is_empty());
        // Unknown power state is unknown, not ok.
        let mut c = SystemChecks::default();
        let o = c.eval(&SysSample { power: None, low_power: None, load: Some([20.0; 3]), ..quiet(T) }, &Config::default(), &mut vec![]);
        assert!(o.unknown.iter().any(|(k, _)| *k == "low_power_load"));
    }

    #[test]
    fn quiet_machine_is_ok_and_known() {
        let mut c = SystemChecks::default();
        let e = c.eval(&quiet(T), &Config::default(), &mut vec![]);
        assert!(e.obs.is_empty() && e.unknown.is_empty(), "{e:?}");
    }

    #[test]
    fn unreadable_inputs_are_unknown_never_ok() {
        let mut c = SystemChecks::default();
        let s = SysSample { t_ms: T, ncpu: 18, mem_total: 64 * GB, ..Default::default() };
        let e = c.eval(&s, &Config::default(), &mut vec![]);
        assert!(e.obs.is_empty());
        let names: Vec<&str> = e.unknown.iter().map(|u| u.0).collect();
        for check in CHECKS {
            assert!(names.contains(check), "{check} should be unknown: {names:?}");
        }
    }

    #[test]
    fn memory_pressure_levels() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        let mut s = quiet(T);
        s.pressure = Some(4);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "memory_pressure"), vec![Level::Error]);
        s.pressure = Some(2);
        assert!(levels(&c.eval(&s, &cfg, &mut n), "memory_pressure").is_empty(), "warn needs 5 minutes");
        assert!(!n.is_empty(), "near-miss noted at debug");
        s.t_ms = T + 299_000;
        assert!(levels(&c.eval(&s, &cfg, &mut n), "memory_pressure").is_empty());
        s.t_ms = T + 300_000;
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "memory_pressure"), vec![Level::Warning]);
    }

    #[test]
    fn high_load_alone_is_info_and_a_warning_only_with_memory_pressure() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        let mut s = quiet(T);
        s.load = Some([90.0, 80.0, 60.0]); // 5x cores: a heavy build
        assert!(levels(&c.eval(&s, &cfg, &mut n), "load").is_empty());
        s.t_ms = T + 120_000;
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "load"), vec![Level::Info], "high load alone is info");
        s.pressure = Some(2);
        s.t_ms = T + 122_000;
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "load"), vec![Level::Warning], "with pressure at warn it is a warning");
        s.pressure = Some(1);
        s.load = Some([30.0, 30.0, 30.0]);
        s.t_ms = T + 125_000;
        assert!(levels(&c.eval(&s, &cfg, &mut n), "load").is_empty());
    }

    #[test]
    fn swap_total_growing_alone_opens_nothing() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        // 1 GB -> 20 GB over 30 minutes with pressure normal and plenty of disk.
        for k in 0..=30u64 {
            let mut s = quiet(T + k * 60_000);
            s.swap_used = Some(GB + k * (19 * GB / 30));
            s.swapouts = Some(1000 + k * 60 * 5000);
            let e = c.eval(&s, &cfg, &mut n);
            assert!(e.obs.is_empty(), "{:?}", e.obs);
        }
    }

    #[test]
    fn swap_growth_under_pressure_warns_and_low_disk_makes_it_an_error() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        let mut last = SysEval::default();
        for k in 0..=30u64 {
            let mut s = quiet(T + k * 60_000);
            s.pressure = Some(2);
            s.swap_used = Some(GB + k * (GB / 5)); // +6 GB in 30 min
            last = c.eval(&s, &cfg, &mut n);
        }
        assert_eq!(levels(&last, "swap_growth"), vec![Level::Warning]);
        let mut s = quiet(T + 31 * 60_000);
        s.pressure = Some(2);
        s.swap_used = Some(GB + 31 * (GB / 5));
        s.disk_free = Some(120 * GB); // 12%: below 15%
        let e = c.eval(&s, &cfg, &mut n);
        assert_eq!(levels(&e, "swap_growth"), vec![Level::Error]);
        assert_eq!(levels(&e, "disk"), vec![Level::Warning]);
    }

    #[test]
    fn swapout_rate_needs_five_minutes_of_history() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        let mut seen = None;
        for k in 0..=20u64 {
            let mut s = quiet(T + k * 20_000);
            s.pressure = Some(4);
            s.swapouts = Some(k * 20 * 3000); // 3000 pages/s
            let e = c.eval(&s, &cfg, &mut n);
            if !levels(&e, "swap_growth").is_empty() && seen.is_none() {
                seen = Some(k);
            }
        }
        assert_eq!(seen, Some(15), "after 300 s of history");
    }

    #[test]
    fn disk_and_thermal() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut n = vec![];
        let mut s = quiet(T);
        s.disk_free = Some(140 * GB);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "disk"), vec![Level::Warning]);
        s.disk_free = Some(90 * GB);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "disk"), vec![Level::Error]);
        s.disk_free = Some(500 * GB);
        s.thermal = Some(2);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "thermal"), vec![Level::Warning]);
        s.thermal = Some(3);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "thermal"), vec![Level::Error]);
    }
}
