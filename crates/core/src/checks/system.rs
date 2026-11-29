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
    /// The level free disk is reported at (hysteresis: it clears only
    /// `disk_clear_points` above the level that opened it).
    disk_level: Option<Level>,
    /// Thermal pressure serious or worse, since (0: below serious).
    thermal_since: u64,
    /// Thermal pressure below serious while reported, since.
    thermal_below: u64,
    /// The thermal finding being reported: its level and pressure name.
    thermal_on: Option<(Level, &'static str)>,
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
        self.thermal_since = 0;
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
                // Hysteresis: a level opens below its threshold and holds
                // until free disk is `disk_clear_points` above it.
                let (prev, clear) = (self.disk_level, cfg.disk_clear_points);
                self.disk_level = if df < cfg.disk_error_pct || prev == Some(Level::Error) && df < cfg.disk_error_pct + clear {
                    Some(Level::Error)
                } else if df < cfg.disk_warn_pct || prev.is_some() && df < cfg.disk_warn_pct + clear {
                    Some(Level::Warning)
                } else {
                    None
                };
                if let Some(level) = self.disk_level {
                    let at = if level == Level::Error { cfg.disk_error_pct } else { cfg.disk_warn_pct };
                    ev.obs.push(
                        Observation::new("disk", "disk", level, format!("Free disk {:.1}% ({} left)", df, s.disk_free.map(fmt_bytes).unwrap_or_default()))
                            .metric(df)
                            .detail(format!("opens below {at:.0}% free, clears above {:.0}%", at + clear)),
                    );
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

        // Thermal pressure (notify key; 2 heavy = serious, 3+ = critical).
        // It opens once serious or critical has lasted `thermal_open_s`, and
        // holds until it has been below serious for `thermal_close_s`: the
        // level moves with the load, and opening on each blip was noise.
        match s.thermal {
            None => {
                (self.thermal_since, self.thermal_below, self.thermal_on) = (0, 0, None);
                ev.unknown.push(("thermal", "com.apple.system.thermalpressurelevel could not be read".into()));
            }
            Some(t) if t >= 2 => {
                self.thermal_below = 0;
                if self.thermal_since == 0 {
                    self.thermal_since = now.max(1);
                }
                let d = now.saturating_sub(self.thermal_since) / 1000;
                let now_at = if t >= 3 { (Level::Error, "critical") } else { (Level::Warning, "serious") };
                if self.thermal_on.is_some() || d >= cfg.thermal_open_s {
                    self.thermal_on = Some(now_at);
                } else {
                    notes.push(format!("thermal pressure {} for {}", now_at.1, fmt_duration(d)));
                }
            }
            Some(t) => {
                self.thermal_since = 0;
                if t == 1 {
                    notes.push("thermal pressure moderate".into());
                }
                if self.thermal_on.is_some() {
                    if self.thermal_below == 0 {
                        self.thermal_below = now.max(1);
                    }
                    if now.saturating_sub(self.thermal_below) / 1000 >= cfg.thermal_close_s {
                        self.thermal_on = None;
                    }
                }
            }
        }
        if let Some((level, name)) = self.thermal_on {
            let mut o = Observation::new("thermal", "thermal", level, format!("Thermal pressure {name}"));
            if self.thermal_below != 0 {
                // Below serious now: held as a warning until it has stayed down.
                o.level = Level::Warning;
                o.detail = format!(
                    "now {} for {}; clears after {} below serious",
                    s.thermal_name(),
                    fmt_duration(now.saturating_sub(self.thermal_below) / 1000),
                    fmt_duration(cfg.thermal_close_s)
                );
            }
            ev.obs.push(o);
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
        assert!(levels(&c.eval(&s, &cfg, &mut n), "disk").is_empty());
        s.thermal = Some(2);
        assert!(levels(&c.eval(&s, &cfg, &mut n), "thermal").is_empty(), "serious needs 2 minutes");
        s.t_ms = T + 120_000;
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "thermal"), vec![Level::Warning]);
        s.thermal = Some(3);
        assert_eq!(levels(&c.eval(&s, &cfg, &mut n), "thermal"), vec![Level::Error]);
    }

    /// Free disk on 2026-11-20 hovered at the 15.0% warning level and opened
    /// three findings in 30 minutes (14.9%, 15.0%, 15.0%).
    #[test]
    fn disk_hovering_at_the_warning_level_opens_once_and_closes_once() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut store = crate::findings::FindingStore::new(&[]);
        let mut events = vec![];
        let pcts = [15.1, 14.9, 15.0, 15.1, 14.95, 16.9, 15.2, 16.9, 17.1, 17.1, 17.5];
        for (k, pct) in pcts.iter().enumerate() {
            let t = T + k as u64 * 60_000;
            let s = SysSample { disk_free: Some((pct * 10.0 * GB as f64) as u64), ..quiet(t) };
            let e = c.eval(&s, &cfg, &mut vec![]);
            events.extend(store.reconcile(t, e.obs, CHECKS, &crate::findings::NoCtx));
        }
        let kinds: Vec<&str> = events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec!["open", "close"], "{events:?}");
        assert!(events[0].msg.starts_with("Free disk 14.9%"));
        // It closed on the first sample above 17% (the 17.1% one), past the grace.
        assert_eq!(events[1].t_ms, T + 8 * 60_000);
        // The error level holds the same way: 9.9% opens it, 10.4% keeps it,
        // 12.1% lowers it to the warning.
        let mut c = SystemChecks::default();
        let lv = |c: &mut SystemChecks, pct: f64| levels(&c.eval(&SysSample { disk_free: Some((pct * 10.0 * GB as f64) as u64), ..quiet(T) }, &cfg, &mut vec![]), "disk");
        assert_eq!(lv(&mut c, 9.9), vec![Level::Error]);
        assert_eq!(lv(&mut c, 10.4), vec![Level::Error]);
        assert_eq!(lv(&mut c, 12.1), vec![Level::Warning]);
        assert_eq!(lv(&mut c, 16.0), vec![Level::Warning]);
        assert!(lv(&mut c, 17.1).is_empty());
        // The margin is the config's.
        let mut cfg0 = Config::default();
        cfg0.disk_clear_points = 0.0;
        let mut c = SystemChecks::default();
        c.eval(&SysSample { disk_free: Some(149 * GB), ..quiet(T) }, &cfg0, &mut vec![]);
        assert!(levels(&c.eval(&SysSample { disk_free: Some(151 * GB), ..quiet(T) }, &cfg0, &mut vec![]), "disk").is_empty());
    }

    #[test]
    fn a_thermal_blip_under_two_minutes_opens_nothing() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let th = |t: u64, level: u8| SysSample { thermal: Some(level), ..quiet(t) };
        // Serious for 115 s, then nominal, a few times over: nothing.
        for round in 0..4u64 {
            let t0 = T + round * 600_000;
            for k in 0..=23u64 {
                assert!(levels(&c.eval(&th(t0 + k * 5000, 2), &cfg, &mut vec![]), "thermal").is_empty(), "round {round} at {} s", k * 5);
            }
            assert!(levels(&c.eval(&th(t0 + 120_000, 0), &cfg, &mut vec![]), "thermal").is_empty());
        }
        // Critical for under 2 minutes is a blip too.
        assert!(levels(&c.eval(&th(T + 3_000_000, 3), &cfg, &mut vec![]), "thermal").is_empty());
        assert!(levels(&c.eval(&th(T + 3_100_000, 3), &cfg, &mut vec![]), "thermal").is_empty());
        assert!(levels(&c.eval(&th(T + 3_110_000, 1), &cfg, &mut vec![]), "thermal").is_empty());
    }

    #[test]
    fn thermal_opens_after_two_minutes_and_closes_after_five_below() {
        let cfg = Config::default();
        let mut c = SystemChecks::default();
        let mut store = crate::findings::FindingStore::new(&[]);
        let mut events = vec![];
        // 2026-11-20 shape: serious with short dips to moderate, for 40 minutes.
        for k in 0..470u64 {
            let t = T + k * 5000;
            let level = if k % 60 < 50 { 2 } else { 1 };
            let e = c.eval(&SysSample { thermal: Some(level), ..quiet(t) }, &cfg, &mut vec![]);
            if k == 23 {
                assert!(levels(&e, "thermal").is_empty(), "not before 2 minutes");
            }
            if k == 24 {
                assert_eq!(levels(&e, "thermal"), vec![Level::Warning]);
            }
            events.extend(store.reconcile(t, e.obs, CHECKS, &crate::findings::NoCtx));
        }
        assert_eq!(events.iter().map(|e| e.kind).collect::<Vec<_>>(), vec!["open"], "dips under 5 minutes keep it open");
        // Below serious: held for 5 minutes, then it clears.
        let t1 = T + 470 * 5000;
        let e = c.eval(&SysSample { thermal: Some(0), ..quiet(t1) }, &cfg, &mut vec![]);
        let o = e.obs.iter().find(|o| o.check == "thermal").expect("held");
        assert!(o.detail.contains("clears after 5m"), "{}", o.detail);
        assert_eq!(levels(&c.eval(&SysSample { thermal: Some(0), ..quiet(t1 + 299_000) }, &cfg, &mut vec![]), "thermal"), vec![Level::Warning]);
        assert!(levels(&c.eval(&SysSample { thermal: Some(0), ..quiet(t1 + 300_000) }, &cfg, &mut vec![]), "thermal").is_empty());
    }
}
