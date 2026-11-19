//! The computed profile: recomputed once a day from the last 28 digests
//! (and, on day 1 before any digest exists, from today's first hours,
//! labelled provisional). Typical and high end are the 50th and 95th
//! percentiles of the pooled, time-weighted histograms of the kept days:
//! estimates accurate to about one bin. A day whose own 95th percentile for
//! a program and metric is more than 3x the median of that program's daily
//! 95th percentiles is left out for that program and metric, and listed.

use super::codec::{R, W};
use super::day::*;
use super::hist::{bin_value, quantile, sparse_quantile, Sparse};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Normal {
    pub p50: Option<f32>,
    pub p95: Option<f32>,
    /// Hours of samples behind it.
    pub hours: f32,
    pub max: f32,
    pub mean: Option<f32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgNormal {
    pub path: Arc<str>,
    pub name: Arc<str>,
    pub uid: u32,
    /// Weighted hours present over the kept days.
    pub hours: f32,
    pub days_seen: u16,
    pub first_date: u32,
    pub last_date: u32,
    pub m: [Normal; NI],
    pub copies: Normal,
    /// Lifetime of copies that exited (seconds).
    pub life: Normal,
    pub exits: u32,
    pub unknown_hours: f32,
    pub restarts_per_day: f32,
    pub crashes_per_day: f32,
    /// Share of the watched time it was running (0..1).
    pub presence: f32,
    pub oldest_start_us: u64,
    /// Hours and maximum kept out while a finding was open, per metric.
    pub uf: [(f32, f32); NI],
    /// Under 24 hours of samples: fixed thresholds only.
    pub provisional: bool,
}

impl ProgNormal {
    pub fn id(&self) -> String {
        short_id('p', &format!("{}|{}", self.path, self.uid))
    }
    pub fn long_running(&self) -> bool {
        self.presence >= 0.9 && (self.exits == 0 || self.life.p50.is_some_and(|l| l > 86_400.0))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogNormal {
    pub key: String,
    pub display: String,
    pub label: String,
    pub uid: u32,
    pub per_min: f32,
    pub minutes: f32,
    pub days: u16,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Chronic {
    pub fp: String,
    pub check: String,
    pub program: String,
    pub uid: u32,
    pub label: String,
    pub path: String,
    pub title: String,
    pub level: u8,
    pub days: u16,
    pub of_days: u16,
    /// Median of the daily maximum of the finding's metric.
    pub typical: f32,
    /// "profile", or the macOS history it was seeded from.
    pub source: String,
    pub machine: bool,
}

impl Chronic {
    pub fn id(&self) -> String {
        short_id('c', &self.fp)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dropped {
    pub program: String,
    pub uid: u32,
    pub metric: u8,
    pub date: u32,
    pub p95: f32,
    pub median_p95: f32,
}

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub computed_ms: u64,
    /// The dates kept (complete days), oldest first.
    pub days: Vec<u32>,
    /// Today's first hours were included (no complete day yet).
    pub provisional_today: bool,
    pub machine_hours: f32,
    pub progs: Vec<ProgNormal>,
    index: HashMap<(Arc<str>, u32), u32>,
    pub machine: [[Normal; NMM]; 4],
    pub logs: Vec<LogNormal>,
    pub chronic: Vec<Chronic>,
    pub dropped: Vec<Dropped>,
    /// Programs dropped at the cap (over the kept days and at recompute).
    pub evicted: u32,
    /// Free disk trend, percentage points a day (negative: shrinking).
    pub disk_trend: Option<f32>,
}

pub const PROFILE_MAGIC: &[u8; 8] = b"CELPROF1";
pub const PROFILE_VERSION: u32 = 1;

#[derive(Clone, Debug)]
pub struct Opts {
    pub cap: usize,
    pub keep_days: usize,
    pub outlier_factor: f64,
    pub chronic_min_days: u32,
    pub chronic_frac: f64,
    pub chronic_crashes_per_day: f64,
    pub provisional_h: f64,
    pub now_ms: u64,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { cap: 512, keep_days: 28, outlier_factor: 3.0, chronic_min_days: 3, chronic_frac: 0.6, chronic_crashes_per_day: 3.0, provisional_h: 24.0, now_ms: 0 }
    }
}

/// A short stable id: a letter and 8 hex digits of FNV-1a.
pub fn short_id(prefix: char, s: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    format!("{prefix}{h:08x}")
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 })
}

/// Pooled sparse histogram with f64 weights (28 days can pass u32).
#[derive(Default, Clone)]
struct Pool {
    keys: Vec<u16>,
    w: Vec<f64>,
}

impl Pool {
    fn add(&mut self, s: &Sparse, metric: u8, as_metric: u8) {
        for (b, w) in s.metric(metric) {
            let k = Sparse::key(as_metric, b);
            match self.keys.binary_search(&k) {
                Ok(i) => self.w[i] += w as f64,
                Err(i) => {
                    self.keys.insert(i, k);
                    self.w.insert(i, w as f64);
                }
            }
        }
    }
    fn normal(&self, metric: u8, min: f64, hours: f64, max: f32, mean: Option<f64>) -> Normal {
        let lo = self.keys.partition_point(|&k| (k >> 8) < metric as u16);
        let hi = self.keys.partition_point(|&k| (k >> 8) <= metric as u16);
        let it = (lo..hi).map(|i| ((self.keys[i] & 0xff) as u8, self.w[i]));
        let q = |x: f64| quantile(it.clone(), x).map(|b| bin_value(b, min) as f32);
        Normal { p50: q(0.5), p95: q(0.95), hours: hours as f32, max, mean: mean.map(|m| m as f32) }
    }
}

#[derive(Default)]
struct KeyInfo {
    name: Arc<str>,
    present_s: f64,
    days: u16,
    p95: [Vec<(u16, f64)>; NI],
}

#[derive(Default)]
struct KeyPool {
    h: Pool,
    st: [Stats; NI],
    uf: [Stats; NI],
    unknown_s: f64,
    restarts: Vec<f64>,
    exits: u32,
    first: u32,
    last: u32,
    oldest: u64,
}

#[derive(Default)]
struct FpPool {
    c: Chronic,
    maxes: Vec<f64>,
}

/// Recompute from the given days (oldest first). `load` reads one day's
/// digest; each is read twice (once for the outlier rule, once to pool),
/// one at a time, so memory stays bounded. `keep` protects programs from
/// the cap (open finding, verdict, chronic entry).
pub fn recompute(dates: &[u32], load: &dyn Fn(u32) -> Option<DayAcc>, today: Option<&DayAcc>, keep: &dyn Fn(&str, &str, u32) -> bool, o: &Opts) -> Profile {
    let mut dates: Vec<u32> = dates.to_vec();
    dates.sort_unstable();
    dates.dedup();
    if dates.len() > o.keep_days {
        dates.drain(..dates.len() - o.keep_days);
    }
    let get = |i: usize| -> Option<DayAcc> {
        if i < dates.len() {
            load(dates[i])
        } else {
            today.map(|t| t.snapshot())
        }
    };
    let n_days = dates.len() + today.is_some() as usize;
    // Pass 1: daily 95th percentiles and presence.
    let mut keys: HashMap<(Arc<str>, u32), KeyInfo> = HashMap::new();
    let mut evicted = 0u32;
    let mut have = vec![false; n_days];
    for (i, h) in have.iter_mut().enumerate() {
        let Some(d) = get(i) else { continue };
        *h = true;
        evicted += d.evicted;
        for p in &d.progs {
            let k = keys.entry((p.path.clone(), p.uid)).or_insert_with(|| KeyInfo { name: p.name.clone(), ..Default::default() });
            k.present_s += p.present_s;
            k.days += 1;
            for m in 0..NI {
                if let Some(b) = sparse_quantile(&p.h, m as u8, 0.95) {
                    k.p95[m].push((i as u16, bin_value(b, MIN[m])));
                }
            }
        }
    }
    // The cap: drop the least present programs nothing protects.
    if keys.len() > o.cap {
        // Least presence first; among equals (many daemons run all day) the
        // smallest memory high end, then the path, so the choice is stable.
        let mut order: Vec<((Arc<str>, u32), f64, bool, f64)> = keys
            .iter()
            .map(|(k, v)| {
                let mem = v.p95[MEM as usize].iter().map(|x| x.1).fold(0.0, f64::max);
                (k.clone(), (v.present_s / 3600.0).floor(), keep(&k.0, &v.name, k.1), mem)
            })
            .collect();
        order.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal).then(a.3.partial_cmp(&b.3).unwrap_or(std::cmp::Ordering::Equal)).then(a.0.cmp(&b.0)));
        let mut over = keys.len() - o.cap;
        for (k, _, kept, _) in order {
            if over == 0 {
                break;
            }
            if !kept {
                keys.remove(&k);
                evicted += 1;
                over -= 1;
            }
        }
    }
    // Outlier days per program and metric.
    let mut dropped: Vec<Dropped> = Vec::new();
    let mut out_days: HashMap<((Arc<str>, u32), usize), Vec<u16>> = HashMap::new();
    for (k, v) in &keys {
        for m in 0..NI {
            let mut ps: Vec<f64> = v.p95[m].iter().map(|x| x.1).collect();
            let Some(med) = median(&mut ps) else { continue };
            for &(di, p) in &v.p95[m] {
                if med > 0.0 && p > o.outlier_factor * med {
                    out_days.entry((k.clone(), m)).or_default().push(di);
                    if dropped.len() < 200 {
                        let date = dates.get(di as usize).copied().unwrap_or_else(|| today.map(|t| t.date).unwrap_or(0));
                        dropped.push(Dropped { program: v.name.to_string(), uid: k.1, metric: m as u8, date, p95: p as f32, median_p95: med as f32 });
                    }
                }
            }
        }
    }
    // Pass 2: pool.
    let mut pools: HashMap<(Arc<str>, u32), KeyPool> = HashMap::new();
    let mut machine = Pool::default();
    let mut mst: [[Stats; NMM]; 4] = Default::default();
    let mut machine_s = 0.0;
    let mut logs: HashMap<String, LogNormal> = HashMap::new();
    let mut log_lines: HashMap<String, f64> = HashMap::new();
    let mut fps: HashMap<String, FpPool> = HashMap::new();
    let mut crashes: HashMap<(String, u32), Vec<f64>> = HashMap::new();
    let mut disk: Vec<(f64, f64)> = Vec::new();
    let mut real_days = 0u16;
    for (i, h) in have.iter().enumerate() {
        if !h {
            continue;
        }
        let Some(d) = get(i) else { continue };
        real_days += 1;
        machine_s += d.machine_s;
        for part in 0..4u8 {
            for m in 0..NMM as u8 {
                machine.add(&d.machine, part * 8 + m, part * 8 + m);
                mst[part as usize][m as usize].merge(&d.mst[part as usize][m as usize]);
            }
        }
        let dsum: (f64, f64) = (0..4).fold((0.0, 0.0), |a, p| (a.0 + d.mst[p][M_DISK as usize].sum, a.1 + d.mst[p][M_DISK as usize].w));
        if dsum.1 > 0.0 {
            disk.push((date_days(d.date) as f64, dsum.0 / dsum.1));
        }
        for p in &d.progs {
            let key = (p.path.clone(), p.uid);
            if !keys.contains_key(&key) {
                continue;
            }
            let kp = pools.entry(key.clone()).or_insert_with(|| KeyPool { first: u32::MAX, oldest: u64::MAX, ..Default::default() });
            for m in 0..NI {
                let out = out_days.get(&(key.clone(), m)).is_some_and(|v| v.contains(&(i as u16)));
                if !out {
                    kp.h.add(&p.h, m as u8, m as u8);
                    kp.st[m].merge(&p.st[m]);
                }
                kp.uf[m].merge(&p.uf[m]);
            }
            kp.h.add(&p.h, COPIES, COPIES);
            kp.h.add(&p.h, LIFE, LIFE);
            kp.unknown_s += p.unknown_s;
            kp.restarts.push(p.restarts as f64);
            kp.exits += p.exits;
            kp.first = kp.first.min(d.date);
            kp.last = kp.last.max(d.date);
            kp.oldest = kp.oldest.min(p.oldest_start_us);
        }
        for l in &d.logs {
            let e = logs.entry(l.key.clone()).or_insert_with(|| LogNormal { key: l.key.clone(), display: l.display.clone(), label: l.label.clone(), uid: l.uid, ..Default::default() });
            e.minutes += l.minutes as f32;
            e.days += 1;
            *log_lines.entry(l.key.clone()).or_default() += l.lines as f64;
        }
        for f in &d.fps {
            let e = fps.entry(f.fp.clone()).or_insert_with(|| FpPool {
                c: Chronic { fp: f.fp.clone(), check: f.check.clone(), program: f.program.clone(), uid: f.uid, label: f.label.clone(), path: f.path.clone(), source: "profile".into(), ..Default::default() },
                maxes: vec![],
            });
            e.c.days += 1;
            e.c.title = f.title.clone();
            e.c.level = e.c.level.max(f.level);
            e.maxes.push(f.max_metric as f64);
        }
        for c in &d.crashes {
            crashes.entry((c.name.clone(), c.uid)).or_default().push(c.count as f64);
        }
    }
    // Programs.
    let total_proc_s: f64 = machine_s.max(1.0);
    let mut progs: Vec<ProgNormal> = Vec::with_capacity(pools.len());
    for (key, kp) in pools {
        let info = &keys[&key];
        let mut pn = ProgNormal {
            path: key.0.clone(),
            name: info.name.clone(),
            uid: key.1,
            hours: (info.present_s / 3600.0) as f32,
            days_seen: info.days,
            first_date: kp.first,
            last_date: kp.last,
            exits: kp.exits,
            unknown_hours: (kp.unknown_s / 3600.0) as f32,
            presence: (info.present_s / total_proc_s).min(1.0) as f32,
            oldest_start_us: kp.oldest,
            provisional: info.present_s < o.provisional_h * 3600.0,
            ..Default::default()
        };
        for m in 0..NI {
            pn.m[m] = kp.h.normal(m as u8, MIN[m], kp.st[m].w / 3600.0, kp.st[m].max, kp.st[m].mean());
            pn.uf[m] = ((kp.uf[m].w / 3600.0) as f32, kp.uf[m].max);
        }
        pn.copies = kp.h.normal(COPIES, MIN[COPIES as usize], info.present_s / 3600.0, 0.0, None);
        pn.life = kp.h.normal(LIFE, MIN[LIFE as usize], 0.0, 0.0, None);
        let mut r = kp.restarts.clone();
        pn.restarts_per_day = median(&mut r).unwrap_or(0.0) as f32;
        let base = crate::util::basename(&key.0);
        if let Some(c) = crashes.get(&(base.to_string(), key.1)).or_else(|| crashes.get(&(info.name.to_string(), key.1))) {
            pn.crashes_per_day = c.iter().sum::<f64>() as f32 / real_days.max(1) as f32;
        }
        progs.push(pn);
    }
    progs.sort_by(|a, b| b.hours.partial_cmp(&a.hours).unwrap_or(std::cmp::Ordering::Equal).then(a.path.cmp(&b.path)));
    // Machine by part of day.
    let mut mach: [[Normal; NMM]; 4] = Default::default();
    for part in 0..4u8 {
        for m in 0..NMM {
            let st = &mst[part as usize][m];
            mach[part as usize][m] = machine.normal(part * 8 + m as u8, MMIN[m], st.w / 3600.0, st.max, st.mean());
        }
    }
    // Logs: errors a minute, over the minutes each source was followed.
    let mut logs: Vec<LogNormal> = logs
        .into_values()
        .map(|mut l| {
            l.per_min = if l.minutes > 0.0 { (log_lines[&l.key] / l.minutes as f64) as f32 } else { 0.0 };
            l
        })
        .collect();
    logs.sort_by(|a, b| a.key.cmp(&b.key));
    // Chronic: a warning or error open on most of the kept days.
    let mut chronic: Vec<Chronic> = Vec::new();
    for (_, mut f) in fps {
        let need = (o.chronic_min_days as f64).max(o.chronic_frac * real_days as f64);
        if f.c.level >= 2 && f.c.days as f64 >= need && !matches!(f.c.check.as_str(), "celador_health" | "celador_restart" | "unclean_end") {
            f.c.of_days = real_days;
            f.c.typical = median(&mut f.maxes).unwrap_or(0.0) as f32;
            f.c.machine = f.c.uid == u32::MAX && f.c.label.is_empty() && f.c.path.is_empty() && is_machine_check(&f.c.check);
            chronic.push(f.c);
        }
    }
    // Chronic crashes: a program that crashes about N times every day.
    for ((name, uid), counts) in &crashes {
        let days_with = counts.iter().filter(|&&c| c > 0.0).count() as u32;
        let mut c = counts.clone();
        let med = median(&mut c).unwrap_or(0.0);
        if days_with >= o.chronic_min_days && days_with as f64 >= o.chronic_frac * real_days as f64 && med >= o.chronic_crashes_per_day {
            let fp = format!("crash_loop|{name}|{}|", crate::findings::user_key(*uid));
            if !chronic.iter().any(|x| x.fp == fp) {
                chronic.push(Chronic {
                    fp,
                    check: "crash_loop".into(),
                    program: name.clone(),
                    uid: *uid,
                    title: format!("{name} crashes about {med:.0} times a day"),
                    level: 2,
                    days: days_with as u16,
                    of_days: real_days,
                    typical: med as f32,
                    source: "profile".into(),
                    ..Default::default()
                });
            }
        }
    }
    chronic.sort_by(|a, b| b.days.cmp(&a.days).then(a.fp.cmp(&b.fp)));
    // Free-disk trend (least squares over the daily means).
    let disk_trend = if disk.len() >= 2 {
        let n = disk.len() as f64;
        let (mx, my) = (disk.iter().map(|x| x.0).sum::<f64>() / n, disk.iter().map(|x| x.1).sum::<f64>() / n);
        let sxx: f64 = disk.iter().map(|x| (x.0 - mx).powi(2)).sum();
        (sxx > 0.0).then(|| (disk.iter().map(|x| (x.0 - mx) * (x.1 - my)).sum::<f64>() / sxx) as f32)
    } else {
        None
    };
    let mut p = Profile {
        computed_ms: o.now_ms,
        days: dates.iter().enumerate().filter(|(i, _)| have[*i]).map(|(_, d)| *d).collect(),
        provisional_today: today.is_some(),
        machine_hours: (machine_s / 3600.0) as f32,
        progs,
        index: HashMap::new(),
        machine: mach,
        logs,
        chronic,
        dropped,
        evicted,
        disk_trend,
    };
    p.reindex();
    p
}

/// Checks about the machine's own state (never quieted as chronic and never
/// covered by a program verdict).
pub fn is_machine_check(check: &str) -> bool {
    matches!(
        check,
        "memory_pressure" | "load" | "swap_growth" | "disk" | "thermal" | "low_power_load" | "jetsam" | "jetsam_info" | "hang" | "panic" | "shutdown_stall" | "emergency" | "possible_hang" | "screen_hang" | "gateway" | "workers_lost" | "unclean_end"
    )
}

impl Profile {
    pub fn reindex(&mut self) {
        self.index = self.progs.iter().enumerate().map(|(i, p)| ((p.path.clone(), p.uid), i as u32)).collect();
    }
    pub fn find(&self, path: &str, uid: u32) -> Option<u32> {
        self.index.get(&(Arc::from(path), uid)).copied()
    }
    pub fn get(&self, i: u32) -> Option<&ProgNormal> {
        self.progs.get(i as usize)
    }
    /// Days of data it rests on (complete days, plus today when provisional).
    pub fn days_of_data(&self) -> usize {
        self.days.len()
    }
    pub fn is_empty(&self) -> bool {
        self.progs.is_empty() && self.days.is_empty()
    }
    pub fn chronic_for(&self, fp: &str) -> Option<&Chronic> {
        self.chronic.iter().find(|c| c.fp == fp)
    }
    pub fn log_rate(&self, key: &str, min_minutes: f32) -> Option<f32> {
        self.logs.iter().find(|l| l.key == key && l.minutes >= min_minutes).map(|l| l.per_min)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new(PROFILE_MAGIC, PROFILE_VERSION);
        w.u64(self.computed_ms);
        w.u32(self.days.len() as u32);
        for d in &self.days {
            w.u32(*d);
        }
        w.u8(self.provisional_today as u8);
        w.f32(self.machine_hours);
        w.u32(self.evicted);
        w.of32(self.disk_trend);
        let wn = |w: &mut W, n: &Normal| {
            w.of32(n.p50);
            w.of32(n.p95);
            w.f32(n.hours);
            w.f32(n.max);
            w.of32(n.mean);
        };
        for part in &self.machine {
            for n in part {
                wn(&mut w, n);
            }
        }
        w.u32(self.progs.len() as u32);
        for p in &self.progs {
            w.str(&p.path);
            w.str(&p.name);
            w.u32(p.uid);
            w.f32(p.hours);
            w.u16(p.days_seen);
            w.u32(p.first_date);
            w.u32(p.last_date);
            for n in p.m.iter().chain([&p.copies, &p.life]) {
                wn(&mut w, n);
            }
            w.u32(p.exits);
            w.f32(p.unknown_hours);
            w.f32(p.restarts_per_day);
            w.f32(p.crashes_per_day);
            w.f32(p.presence);
            w.u64(p.oldest_start_us);
            for (h, m) in &p.uf {
                w.f32(*h);
                w.f32(*m);
            }
            w.u8(p.provisional as u8);
        }
        w.u32(self.logs.len() as u32);
        for l in &self.logs {
            w.str(&l.key);
            w.str(&l.display);
            w.str(&l.label);
            w.u32(l.uid);
            w.f32(l.per_min);
            w.f32(l.minutes);
            w.u16(l.days);
        }
        w.u32(self.chronic.len() as u32);
        for c in &self.chronic {
            for s in [&c.fp, &c.check, &c.program, &c.label, &c.path, &c.title, &c.source] {
                w.str(s);
            }
            w.u32(c.uid);
            w.u8(c.level);
            w.u16(c.days);
            w.u16(c.of_days);
            w.f32(c.typical);
            w.u8(c.machine as u8);
        }
        w.u32(self.dropped.len() as u32);
        for d in &self.dropped {
            w.str(&d.program);
            w.u32(d.uid);
            w.u8(d.metric);
            w.u32(d.date);
            w.f32(d.p95);
            w.f32(d.median_p95);
        }
        w.b
    }

    pub fn decode(b: &[u8]) -> Option<Profile> {
        let (mut r, v) = R::new(b, PROFILE_MAGIC)?;
        if v != PROFILE_VERSION {
            return None;
        }
        let rn = |r: &mut R| -> Option<Normal> { Some(Normal { p50: r.of32()?, p95: r.of32()?, hours: r.f32()?, max: r.f32()?, mean: r.of32()? }) };
        let mut p = Profile { computed_ms: r.u64()?, ..Default::default() };
        let n = r.count(10_000)?;
        for _ in 0..n {
            p.days.push(r.u32()?);
        }
        p.provisional_today = r.u8()? != 0;
        p.machine_hours = r.f32()?;
        p.evicted = r.u32()?;
        p.disk_trend = r.of32()?;
        for part in p.machine.iter_mut() {
            for n in part.iter_mut() {
                *n = rn(&mut r)?;
            }
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            let mut x = ProgNormal { path: Arc::from(r.str()?.as_str()), name: Arc::from(r.str()?.as_str()), uid: r.u32()?, hours: r.f32()?, days_seen: r.u16()?, first_date: r.u32()?, last_date: r.u32()?, ..Default::default() };
            for m in 0..NI {
                x.m[m] = rn(&mut r)?;
            }
            x.copies = rn(&mut r)?;
            x.life = rn(&mut r)?;
            x.exits = r.u32()?;
            x.unknown_hours = r.f32()?;
            x.restarts_per_day = r.f32()?;
            x.crashes_per_day = r.f32()?;
            x.presence = r.f32()?;
            x.oldest_start_us = r.u64()?;
            for m in 0..NI {
                x.uf[m] = (r.f32()?, r.f32()?);
            }
            x.provisional = r.u8()? != 0;
            p.progs.push(x);
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            p.logs.push(LogNormal { key: r.str()?, display: r.str()?, label: r.str()?, uid: r.u32()?, per_min: r.f32()?, minutes: r.f32()?, days: r.u16()? });
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            let (fp, check, program, label, path, title, source) = (r.str()?, r.str()?, r.str()?, r.str()?, r.str()?, r.str()?, r.str()?);
            p.chronic.push(Chronic { fp, check, program, label, path, title, source, uid: r.u32()?, level: r.u8()?, days: r.u16()?, of_days: r.u16()?, typical: r.f32()?, machine: r.u8()? != 0 });
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            p.dropped.push(Dropped { program: r.str()?, uid: r.u32()?, metric: r.u8()?, date: r.u32()?, p95: r.f32()?, median_p95: r.f32()? });
        }
        p.reindex();
        Some(p)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::profile::hist::W_PER_S;

    pub fn day(date: u32, progs: &[(&str, u32, f64, f64, f64)]) -> DayAcc {
        DayAcc::fixture(date, progs)
    }

    fn run(days: Vec<DayAcc>) -> Profile {
        let dates: Vec<u32> = days.iter().map(|d| d.date).collect();
        let load = move |dt: u32| days.iter().find(|d| d.date == dt).map(|d| d.snapshot());
        recompute(&dates, &load, None, &|_, _, _| false, &Opts::default())
    }

    #[test]
    fn typical_and_high_end_from_the_pooled_histogram() {
        let mut days = Vec::new();
        for i in 0..10 {
            // 20 h at 2% and 4 h at 60% every day
            let mut d = day(20261101 + i, &[("/bin/a", 501, 2.0, 100.0, 20.0)]);
            let a = &mut d.progs[0];
            a.h.add(CPU, crate::profile::hist::bin_of(60.0, 0.01), (4.0 * 3600.0 * W_PER_S) as u32);
            a.present_s += 4.0 * 3600.0;
            days.push(d);
        }
        let p = run(days);
        let a = &p.progs[0];
        assert!((a.m[0].p50.unwrap() / 2.0 - 1.0).abs() < 0.06);
        assert!((a.m[0].p95.unwrap() / 60.0 - 1.0).abs() < 0.06, "{:?}", a.m[0]);
        assert!(!a.provisional);
        assert_eq!(a.days_seen, 10);
        assert_eq!(p.days.len(), 10);
    }

    #[test]
    fn an_outlier_day_is_left_out_for_that_program_and_metric_and_listed() {
        let mut days: Vec<DayAcc> = (0..7).map(|i| day(20261101 + i, &[("/bin/a", 501, 5.0, 100.0, 24.0)])).collect();
        days.push(day(20261108, &[("/bin/a", 501, 400.0, 110.0, 24.0)]));
        let p = run(days);
        let a = &p.progs[0];
        assert!(a.m[0].p95.unwrap() < 6.0, "the 400% day doesn't move the high end: {:?}", a.m[0]);
        assert!(a.m[1].p95.unwrap() > 100.0, "memory that day was not an outlier and counts");
        assert_eq!(p.dropped.len(), 1);
        assert_eq!((p.dropped[0].date, p.dropped[0].metric), (20261108, CPU));
    }

    #[test]
    fn provisional_under_24_hours() {
        let p = run(vec![day(20261101, &[("/bin/a", 501, 5.0, 100.0, 23.0), ("/bin/b", 501, 5.0, 100.0, 24.0)])]);
        let a = p.progs.iter().find(|x| &*x.path == "/bin/a").unwrap();
        let b = p.progs.iter().find(|x| &*x.path == "/bin/b").unwrap();
        assert!(a.provisional && !b.provisional);
    }

    #[test]
    fn the_cap_drops_the_least_present_and_never_a_kept_one() {
        let progs: Vec<(String, f64)> = (0..10).map(|i| (format!("/bin/p{i}"), (i + 1) as f64)).collect();
        let refs: Vec<(&str, u32, f64, f64, f64)> = progs.iter().map(|(p, h)| (p.as_str(), 501, 1.0, 10.0, *h)).collect();
        let d = day(20261101, &refs);
        let keep = |path: &str, _: &str, _: u32| path == "/bin/p0";
        let load = |_: u32| Some(d.snapshot());
        let o = Opts { cap: 5, ..Default::default() };
        let p = recompute(&[20261101], &load, None, &keep, &o);
        let names: Vec<&str> = p.progs.iter().map(|x| &*x.path).collect();
        assert_eq!(p.progs.len(), 5, "{names:?}");
        assert!(names.contains(&"/bin/p0"), "a program with a verdict is never dropped");
        for k in 6..10 {
            assert!(names.contains(&format!("/bin/p{k}").as_str()));
        }
        assert_eq!(p.evicted, 5);
    }

    #[test]
    fn chronic_from_findings_open_on_most_days() {
        let mut days = Vec::new();
        for i in 0..7 {
            let mut d = day(20261101 + i, &[("/bin/mlx", 501, 1.0, 18_000.0, 24.0)]);
            d.fps.push(FpDay { fp: "hog|mlx|501|".into(), check: "hog".into(), program: "mlx".into(), uid: 501, level: 2, open_s: 80_000, max_metric: 18_700.0, title: "mlx holds 18.7 GB".into(), ..Default::default() });
            if i < 2 {
                d.fps.push(FpDay { fp: "runaway_cpu|x|501|".into(), check: "runaway_cpu".into(), program: "x".into(), uid: 501, level: 2, open_s: 600, max_metric: 99.0, ..Default::default() });
            }
            d.crashes.push(CrashDay { name: "flaky".into(), uid: 0, count: 15, uf: 0 });
            days.push(d);
        }
        let p = run(days);
        let c = p.chronic_for("hog|mlx|501|").expect("chronic hog");
        assert_eq!((c.days, c.of_days), (7, 7));
        assert!((c.typical - 18_700.0).abs() < 1.0);
        assert!(p.chronic_for("runaway_cpu|x|501|").is_none(), "2 of 7 days is not chronic");
        let f = p.chronic_for("crash_loop|flaky|0|").expect("a service crashing 15 times every day");
        assert!(f.title.contains("15 times a day"));
    }

    #[test]
    fn profile_roundtrip() {
        let mut d = day(20261101, &[("/bin/a", 501, 5.0, 100.0, 30.0)]);
        d.fps.push(FpDay { fp: "hog|a|501|".into(), check: "hog".into(), program: "a".into(), uid: 501, level: 2, ..Default::default() });
        let mut days = vec![d];
        for i in 1..4 {
            let mut x = day(20261101 + i, &[("/bin/a", 501, 5.0, 100.0, 30.0)]);
            x.fps = days[0].fps.clone();
            days.push(x);
        }
        let p = run(days);
        let q = Profile::decode(&p.encode()).unwrap();
        assert_eq!(q.progs, p.progs);
        assert_eq!(q.chronic, p.chronic);
        assert_eq!(q.days, p.days);
        assert_eq!(q.find("/bin/a", 501), Some(0));
        assert!(Profile::decode(b"CELPROF1\x09\0\0\0").is_none());
    }
}
