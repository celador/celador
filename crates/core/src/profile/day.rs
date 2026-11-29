//! Today's accumulator: every process on every process-table sample folded
//! into a small per-program, per-user record (time-weighted histograms,
//! mean, maximum), the machine by part of day, log error counts, finding
//! time and crash counts. At the day's end it is written as that day's
//! digest. Bounded: at most `cap` programs (512); when full, the program
//! with the least presence today that nothing protects is dropped and the
//! drop is counted.

use super::codec::{R, W};
use super::hist::{bin_of, Sparse, W_PER_S};
use crate::findings::{Finding, Level};
use crate::sample::{Proc, SysSample};
use std::collections::HashMap;
use std::sync::Arc;

// Per-program metrics (ids in the sparse histogram).
pub const CPU: u8 = 0;
pub const MEM: u8 = 1;
pub const THREADS: u8 = 2;
pub const FDS: u8 = 3;
pub const IO: u8 = 4;
pub const COPIES: u8 = 5;
pub const LIFE: u8 = 6;
/// Metrics read from each process (CPU .. IO).
pub const NI: usize = 5;
pub const NM: usize = 7;
/// Units: % of one core, MB, count, count, MB/s, count, seconds.
pub const MIN: [f64; NM] = [0.01, 0.1, 1.0, 1.0, 0.001, 1.0, 1.0];
pub const METRIC_NAMES: [&str; NM] = ["CPU", "memory", "threads", "open files", "disk I/O", "copies", "lifetime"];

// Machine metrics, per part of day (id = part * 8 + metric).
pub const M_LOAD: u8 = 0;
pub const M_PRESSURE: u8 = 1;
pub const M_SWAP: u8 = 2;
pub const M_SWAPOUT: u8 = 3;
pub const M_NPROCS: u8 = 4;
pub const M_DISK: u8 = 5;
pub const NMM: usize = 6;
/// Units: load, pressure level (1 normal, 2 warn, 4 critical), MB, pages/s,
/// count, % free.
pub const MMIN: [f64; NMM] = [0.01, 1.0, 1.0, 0.1, 1.0, 0.1];
pub const MACHINE_NAMES: [&str; NMM] = ["load", "memory pressure", "swap used", "swap-outs", "processes", "free disk"];
pub const PARTS: [&str; 4] = ["night", "morning", "afternoon", "evening"];

/// Night 0-6, morning 6-12, afternoon 12-18, evening 18-24 (local).
pub fn part_of_day(hour: u32) -> u8 {
    (hour.min(23) / 6) as u8
}

/// Which metric a finding's check is about, for leaving its samples out.
pub fn metric_of_check(check: &str) -> Option<u8> {
    Some(match check {
        "runaway_cpu" | "unusual_cpu" => CPU,
        "hog" | "leak" | "unusual_memory" => MEM,
        "thread_growth" => THREADS,
        "fd_growth" => FDS,
        "io" | "unusual_io" => IO,
        _ => return None,
    })
}

/// Which machine metrics a machine-level finding is about.
pub fn machine_metrics_of_check(check: &str) -> &'static [u8] {
    match check {
        "memory_pressure" => &[M_PRESSURE],
        "load" | "low_power_load" => &[M_LOAD],
        "swap_growth" => &[M_SWAP, M_SWAPOUT],
        "disk" => &[M_DISK],
        _ => &[],
    }
}

/// Samples left out of the profile: open findings, by program name and
/// user (what a finding's fingerprint names), with a metric mask; and the
/// machine metrics with an open machine-level finding.
#[derive(Clone, Debug, Default)]
pub struct Exclusions {
    pub progs: Vec<(String, u32, u8)>,
    pub machine: u8,
}

impl Exclusions {
    pub fn from_findings(open: &[Finding]) -> Exclusions {
        let mut e = Exclusions::default();
        for f in open {
            if let Some(m) = metric_of_check(&f.check) {
                match e.progs.iter_mut().find(|x| x.0 == f.program && x.1 == f.uid) {
                    Some(x) => x.2 |= 1 << m,
                    None => e.progs.push((f.program.clone(), f.uid, 1 << m)),
                }
            }
            for &m in machine_metrics_of_check(&f.check) {
                e.machine |= 1 << m;
            }
        }
        e
    }
    fn mask(&self, name: &str, uid: u32) -> u8 {
        if self.progs.is_empty() {
            return 0;
        }
        self.progs.iter().filter(|x| x.1 == uid && x.0 == name).fold(0, |a, x| a | x.2)
    }
    pub fn restarts_excluded(&self, name: &str, uid: u32) -> bool {
        self.progs.iter().any(|x| x.1 == uid && x.0 == name)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    /// Weighted time, seconds.
    pub w: f64,
    /// Sum of value x seconds (mean = sum / w).
    pub sum: f64,
    pub max: f32,
}

impl Stats {
    pub fn add(&mut self, v: f64, w: f64) {
        self.w += w;
        self.sum += v * w;
        if v as f32 > self.max {
            self.max = v as f32;
        }
    }
    pub fn mean(&self) -> Option<f64> {
        (self.w > 0.0).then(|| self.sum / self.w)
    }
    fn write(&self, w: &mut W) {
        w.f64(self.w);
        w.f64(self.sum);
        w.f32(self.max);
    }
    fn read(r: &mut R) -> Option<Stats> {
        Some(Stats { w: r.f64()?, sum: r.f64()?, max: r.f32()? })
    }
    pub fn merge(&mut self, o: &Stats) {
        self.w += o.w;
        self.sum += o.sum;
        self.max = self.max.max(o.max);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProgAcc {
    pub path: Arc<str>,
    pub name: Arc<str>,
    pub uid: u32,
    /// Weighted time at least one copy was running, seconds.
    pub present_s: f64,
    /// Weighted process time whose values couldn't be read (unknown, not 0).
    pub unknown_s: f64,
    /// Histograms of CPU..LIFE.
    pub h: Sparse,
    pub st: [Stats; NI],
    /// Samples kept out while a finding was open ("under finding").
    pub uf: [Stats; NI],
    pub restarts: u32,
    pub uf_restarts: u32,
    pub exits: u32,
    pub first_ms: u64,
    pub last_ms: u64,
    /// The oldest copy's start (unix µs): how long it has been running.
    pub oldest_start_us: u64,
    // transient
    pub seq: u64,
    pub copies: u16,
    /// Index into the computed profile; UNLINKED (not looked up yet) or
    /// NOT_IN_PROFILE.
    pub norm: u32,
}

impl ProgAcc {
    fn new(path: Arc<str>, name: Arc<str>, uid: u32, now: u64) -> ProgAcc {
        ProgAcc {
            path,
            name,
            uid,
            present_s: 0.0,
            unknown_s: 0.0,
            h: Sparse::default(),
            st: Default::default(),
            uf: Default::default(),
            restarts: 0,
            uf_restarts: 0,
            exits: 0,
            first_ms: now,
            last_ms: now,
            oldest_start_us: u64::MAX,
            seq: 0,
            copies: 0,
            norm: UNLINKED,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogAcc {
    pub key: String,
    pub display: String,
    pub label: String,
    pub uid: u32,
    pub lines: u64,
    /// Lines counted while a log-spike finding was open for this source.
    pub uf_lines: u64,
    /// Minutes this source was followed.
    pub minutes: f64,
}

/// One finding's time open today (for the Chronic list).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FpDay {
    pub fp: String,
    pub check: String,
    pub program: String,
    pub uid: u32,
    pub label: String,
    pub path: String,
    pub title: String,
    pub level: u8,
    pub open_s: u32,
    pub max_metric: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CrashDay {
    pub name: String,
    pub uid: u32,
    pub count: u32,
    pub uf: u32,
}

pub const UNLINKED: u32 = u32::MAX;
pub const NOT_IN_PROFILE: u32 = u32::MAX - 1;

pub const FP_CAP: usize = 256;
pub const LOG_CAP: usize = 512;
pub const CRASH_CAP: usize = 256;
pub const NEW_SEEN_CAP: usize = 1024;

/// A program reported as never seen before (`new_program`), with the one
/// process that was reported. Once a (path, user) is here it is never
/// "new" again: another process of it opens nothing (verify 2026-11-19:
/// ghostty for 502 opened six times in 20 min). Kept in today's record (so
/// a daemon restart keeps it) and carried into the next day until the
/// profile has the program.
#[derive(Clone, Debug, PartialEq)]
pub struct NewSeen {
    pub path: String,
    pub uid: u32,
    pub pid: i32,
    pub start_us: u64,
}

pub struct DayAcc {
    /// Local date, yyyymmdd.
    pub date: u32,
    pub start_ms: u64,
    pub end_ms: u64,
    pub progs: Vec<ProgAcc>,
    index: HashMap<(Arc<str>, u32), u32>,
    /// Bumped whenever an index into `progs` may have changed.
    pub gen: u32,
    pub cap: usize,
    /// Machine histograms by part of day (id = part * 8 + metric).
    pub machine: Sparse,
    pub mst: [[Stats; NMM]; 4],
    pub muf: [Stats; NMM],
    /// Total weighted time of system samples and process samples, seconds.
    pub machine_s: f64,
    pub proc_s: f64,
    pub logs: Vec<LogAcc>,
    pub fps: Vec<FpDay>,
    pub crashes: Vec<CrashDay>,
    /// Programs reported as never seen before (see `NewSeen`).
    pub new_seen: Vec<NewSeen>,
    /// Programs dropped at the cap today.
    pub evicted: u32,
    last_swap: Option<(u64, u64)>,
    seq: u64,
    scratch: Vec<u32>,
}

pub const DAY_MAGIC: &[u8; 8] = b"CELDAY01";
pub const DAY_VERSION: u32 = 1;

impl DayAcc {
    pub fn new(date: u32, now: u64, cap: usize, gen: u32) -> DayAcc {
        DayAcc {
            date,
            start_ms: now,
            end_ms: now,
            progs: Vec::with_capacity(cap.min(1024)),
            index: HashMap::with_capacity(cap.min(1024)),
            gen,
            cap: cap.max(1),
            machine: Sparse::default(),
            mst: Default::default(),
            muf: Default::default(),
            machine_s: 0.0,
            proc_s: 0.0,
            logs: Vec::new(),
            fps: Vec::new(),
            crashes: Vec::new(),
            new_seen: Vec::new(),
            evicted: 0,
            last_swap: None,
            seq: 0,
            scratch: Vec::with_capacity(2048),
        }
    }

    /// The program's `new_program` record, when it has been reported.
    pub fn new_seen(&self, path: &str, uid: u32) -> Option<&NewSeen> {
        self.new_seen.iter().find(|s| s.uid == uid && s.path == path)
    }

    /// Remember a program reported as never seen before (the oldest record
    /// goes at the cap).
    pub fn mark_new_seen(&mut self, path: &str, uid: u32, pid: i32, start_us: u64) {
        if self.new_seen(path, uid).is_some() {
            return;
        }
        if self.new_seen.len() >= NEW_SEEN_CAP {
            self.new_seen.remove(0);
        }
        self.new_seen.push(NewSeen { path: path.to_string(), uid, pid, start_us });
    }

    pub fn lookup(&self, path: &str, uid: u32) -> Option<usize> {
        // HashMap<(Arc<str>, u32)> can't be queried by (&str, u32) directly.
        self.index.get(&(Arc::from(path), uid)).map(|&i| i as usize)
    }

    fn lookup_arc(&self, path: &Arc<str>, uid: u32) -> Option<u32> {
        self.index.get(&(path.clone(), uid)).copied()
    }

    /// Find or add the record for a program. When full, drop the one with
    /// the least presence today that isn't kept (an open finding, a verdict,
    /// a chronic entry) and wasn't seen in this sample. None when nothing
    /// can be dropped.
    fn slot(&mut self, path: &Arc<str>, name: &Arc<str>, uid: u32, now: u64, keep: &dyn Fn(&str, &str, u32) -> bool) -> Option<u32> {
        if let Some(i) = self.lookup_arc(path, uid) {
            return Some(i);
        }
        if self.progs.len() >= self.cap {
            let seq = self.seq;
            let victim = self
                .progs
                .iter()
                .enumerate()
                .filter(|(_, p)| p.seq != seq && !keep(&p.path, &p.name, p.uid))
                .min_by(|a, b| a.1.present_s.partial_cmp(&b.1.present_s).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(i, _)| i)?;
            self.remove_at(victim);
            self.evicted += 1;
        }
        let i = self.progs.len() as u32;
        self.progs.push(ProgAcc::new(path.clone(), name.clone(), uid, now));
        self.index.insert((path.clone(), uid), i);
        Some(i)
    }

    fn remove_at(&mut self, v: usize) {
        let last = self.progs.len() - 1;
        let gone = self.progs.swap_remove(v);
        self.index.remove(&(gone.path.clone(), gone.uid));
        if v != last {
            let moved = &self.progs[v];
            self.index.insert((moved.path.clone(), moved.uid), v as u32);
            for x in self.scratch.iter_mut() {
                if *x == last as u32 {
                    *x = v as u32;
                }
            }
        }
        self.gen = self.gen.wrapping_add(1);
    }

    /// Fold one process-table sample. `dt_s`: the time this sample stands
    /// for. `previous`: the table before this one (processes that exited
    /// since give their lifetime). Values a process couldn't be measured
    /// for are unknown, never zero.
    pub fn fold_procs(&mut self, now: u64, dt_s: f64, table: &mut [Proc], previous: &[Proc], ex: &Exclusions, keep: &dyn Fn(&str, &str, u32) -> bool) {
        if dt_s <= 0.0 {
            return;
        }
        self.seq += 1;
        let seq = self.seq;
        self.end_ms = now;
        self.proc_s += dt_s;
        let gen = self.gen;
        self.scratch.clear();
        // Pass 1: find each process's record and count copies.
        for p in table.iter() {
            let idx = if p.st.prof != 0 && p.st.prof_gen == self.gen {
                Some(p.st.prof - 1)
            } else {
                let path: Arc<str> = if p.path.is_empty() { p.name.clone() } else { p.path.clone() };
                self.slot(&path, &p.name, p.uid, now, keep)
            };
            let idx = idx.unwrap_or(u32::MAX);
            self.scratch.push(idx);
            if let Some(a) = self.progs.get_mut(idx as usize) {
                if a.seq != seq {
                    a.seq = seq;
                    a.copies = 0;
                }
                a.copies = a.copies.saturating_add(1);
                a.last_ms = now;
                a.oldest_start_us = a.oldest_start_us.min(p.start_us);
            }
        }
        let _ = gen;
        let wu = (dt_s * W_PER_S).round().max(1.0) as u32;
        // Pass 2: values.
        for (k, p) in table.iter_mut().enumerate() {
            let idx = self.scratch[k];
            let Some(a) = self.progs.get_mut(idx as usize) else { continue };
            p.st.prof = idx + 1;
            p.st.prof_gen = self.gen;
            if p.restricted {
                a.unknown_s += dt_s;
                continue;
            }
            let mask = ex.mask(&p.name, p.uid);
            let vals: [Option<f64>; NI] = [
                if p.rates { Some(p.cpu_pct) } else { None },
                Some(p.footprint as f64 / 1_048_576.0),
                (p.threads > 0).then_some(p.threads as f64),
                (p.fds > 0).then_some(p.fds as f64),
                if p.rates { Some(p.disk_bps / 1_048_576.0) } else { None },
            ];
            for (m, v) in vals.iter().enumerate() {
                let Some(v) = *v else { continue };
                if mask & (1 << m) != 0 {
                    a.uf[m].add(v, dt_s);
                } else {
                    a.st[m].add(v, dt_s);
                    a.h.add(m as u8, bin_of(v, MIN[m]), wu);
                }
            }
        }
        // Presence and copies, once per program per sample.
        for a in self.progs.iter_mut().filter(|a| a.seq == seq) {
            a.present_s += dt_s;
            a.h.add(COPIES, bin_of(a.copies as f64, MIN[COPIES as usize]), wu);
        }
        // Lifetimes of the processes that exited since the last sample.
        if !previous.is_empty() {
            for q in previous {
                let still = table.binary_search_by_key(&q.pid, |p| p.pid).is_ok_and(|i| table[i].start_us == q.start_us);
                if still {
                    continue;
                }
                let idx = if q.st.prof != 0 && q.st.prof_gen == self.gen { Some((q.st.prof - 1) as usize) } else { None };
                let idx = idx.or_else(|| self.lookup(if q.path.is_empty() { &q.name } else { &q.path }, q.uid));
                if let Some(a) = idx.and_then(|i| self.progs.get_mut(i)) {
                    let life = (now * 1000).saturating_sub(q.start_us) as f64 / 1e6;
                    a.exits += 1;
                    a.h.add(LIFE, bin_of(life, MIN[LIFE as usize]), W_PER_S as u32);
                }
            }
        }
    }

    /// Fold one system sample into its part of day.
    pub fn fold_sys(&mut self, s: &SysSample, dt_s: f64, part: u8, ex: &Exclusions) {
        if dt_s <= 0.0 {
            return;
        }
        self.end_ms = self.end_ms.max(s.t_ms);
        self.machine_s += dt_s;
        let swapout = match (s.swapouts, self.last_swap) {
            (Some(n), Some((p, t))) if s.t_ms > t && n >= p => Some((n - p) as f64 / ((s.t_ms - t) as f64 / 1000.0)),
            _ => None,
        };
        self.last_swap = s.swapouts.map(|n| (n, s.t_ms));
        let vals: [Option<f64>; NMM] = [
            s.load1(),
            s.pressure.map(|p| p as f64),
            s.swap_used.map(|u| u as f64 / 1_048_576.0),
            swapout,
            (s.nprocs > 0).then_some(s.nprocs as f64),
            s.disk_free_pct(),
        ];
        let wu = (dt_s * W_PER_S).round().max(1.0) as u32;
        let part = part.min(3);
        for (m, v) in vals.iter().enumerate() {
            let Some(v) = *v else { continue };
            if ex.machine & (1 << m) != 0 {
                self.muf[m].add(v, dt_s);
                continue;
            }
            self.mst[part as usize][m].add(v, dt_s);
            self.machine.add(part * 8 + m as u8, bin_of(v, MMIN[m]), wu);
        }
    }

    /// One minute of a log source (error lines counted that minute).
    pub fn fold_log(&mut self, key: &str, display: &str, label: &str, uid: Option<u32>, lines: u64, minutes: f64, under_finding: bool) {
        let i = match self.logs.iter().position(|l| l.key == key) {
            Some(i) => i,
            None if self.logs.len() < LOG_CAP => {
                self.logs.push(LogAcc { key: key.into(), display: display.into(), label: label.into(), uid: uid.unwrap_or(u32::MAX), ..Default::default() });
                self.logs.len() - 1
            }
            None => return,
        };
        let l = &mut self.logs[i];
        l.minutes += minutes;
        if under_finding {
            l.uf_lines += lines;
        } else {
            l.lines += lines;
        }
    }

    /// Time the open findings were open (called once a minute).
    pub fn fold_findings(&mut self, open: &[Finding], secs: u32, now: u64) {
        for f in open {
            if matches!(f.check.as_str(), "celador_health" | "possible_hang") {
                continue;
            }
            let i = match self.fps.iter().position(|x| x.fp == f.fp) {
                Some(i) => i,
                None if self.fps.len() < FP_CAP => {
                    self.fps.push(FpDay {
                        fp: f.fp.clone(),
                        check: f.check.clone(),
                        program: f.program.clone(),
                        uid: f.uid,
                        label: f.label.clone(),
                        path: f.path.clone(),
                        title: f.title.clone(),
                        level: f.level as u8,
                        ..Default::default()
                    });
                    self.fps.len() - 1
                }
                None => continue,
            };
            let x = &mut self.fps[i];
            x.open_s = x.open_s.saturating_add(secs);
            x.max_metric = x.max_metric.max(f.metric as f32);
            x.level = x.level.max(f.original_level() as u8);
            x.title = f.title.clone();
        }
        self.end_ms = self.end_ms.max(now);
    }

    pub fn on_crash(&mut self, name: &str, uid: u32, under_finding: bool) {
        let i = match self.crashes.iter().position(|c| c.name == name && c.uid == uid) {
            Some(i) => i,
            None if self.crashes.len() < CRASH_CAP => {
                self.crashes.push(CrashDay { name: name.into(), uid, ..Default::default() });
                self.crashes.len() - 1
            }
            None => return,
        };
        if under_finding {
            self.crashes[i].uf += 1;
        } else {
            self.crashes[i].count += 1;
        }
    }

    pub fn on_restart(&mut self, path: &str, uid: u32, under_finding: bool) {
        if let Some(i) = self.lookup(path, uid) {
            if under_finding {
                self.progs[i].uf_restarts += 1;
            } else {
                self.progs[i].restarts += 1;
            }
        }
    }

    // ---------------- encoding ----------------

    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new(DAY_MAGIC, DAY_VERSION);
        w.u32(self.date);
        w.u64(self.start_ms);
        w.u64(self.end_ms);
        w.u32(self.evicted);
        w.f64(self.machine_s);
        w.f64(self.proc_s);
        write_sparse(&mut w, &self.machine);
        for part in &self.mst {
            for s in part {
                s.write(&mut w);
            }
        }
        for s in &self.muf {
            s.write(&mut w);
        }
        w.u32(self.progs.len() as u32);
        for p in &self.progs {
            w.str(&p.path);
            w.str(&p.name);
            w.u32(p.uid);
            w.f64(p.present_s);
            w.f64(p.unknown_s);
            write_sparse(&mut w, &p.h);
            for s in p.st.iter().chain(p.uf.iter()) {
                s.write(&mut w);
            }
            w.u32(p.restarts);
            w.u32(p.uf_restarts);
            w.u32(p.exits);
            w.u64(p.first_ms);
            w.u64(p.last_ms);
            w.u64(p.oldest_start_us);
        }
        w.u32(self.logs.len() as u32);
        for l in &self.logs {
            w.str(&l.key);
            w.str(&l.display);
            w.str(&l.label);
            w.u32(l.uid);
            w.u64(l.lines);
            w.u64(l.uf_lines);
            w.f64(l.minutes);
        }
        w.u32(self.fps.len() as u32);
        for f in &self.fps {
            for s in [&f.fp, &f.check, &f.program, &f.label, &f.path, &f.title] {
                w.str(s);
            }
            w.u32(f.uid);
            w.u8(f.level);
            w.u32(f.open_s);
            w.f32(f.max_metric);
        }
        w.u32(self.crashes.len() as u32);
        for c in &self.crashes {
            w.str(&c.name);
            w.u32(c.uid);
            w.u32(c.count);
            w.u32(c.uf);
        }
        // Appended after the crashes: older readers stop before it.
        w.u32(self.new_seen.len() as u32);
        for n in &self.new_seen {
            w.str(&n.path);
            w.u32(n.uid);
            w.u32(n.pid as u32);
            w.u64(n.start_us);
        }
        w.b
    }

    pub fn decode(b: &[u8], cap: usize, gen: u32) -> Option<DayAcc> {
        let (mut r, v) = R::new(b, DAY_MAGIC)?;
        if v != DAY_VERSION {
            return None;
        }
        let date = r.u32()?;
        let start = r.u64()?;
        let mut d = DayAcc::new(date, start, cap, gen);
        d.end_ms = r.u64()?;
        d.evicted = r.u32()?;
        d.machine_s = r.f64()?;
        d.proc_s = r.f64()?;
        d.machine = read_sparse(&mut r)?;
        for part in d.mst.iter_mut() {
            for s in part.iter_mut() {
                *s = Stats::read(&mut r)?;
            }
        }
        for s in d.muf.iter_mut() {
            *s = Stats::read(&mut r)?;
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            let path: Arc<str> = Arc::from(r.str()?.as_str());
            let name: Arc<str> = Arc::from(r.str()?.as_str());
            let uid = r.u32()?;
            let mut p = ProgAcc::new(path, name, uid, start);
            p.present_s = r.f64()?;
            p.unknown_s = r.f64()?;
            p.h = read_sparse(&mut r)?;
            for s in p.st.iter_mut() {
                *s = Stats::read(&mut r)?;
            }
            for s in p.uf.iter_mut() {
                *s = Stats::read(&mut r)?;
            }
            p.restarts = r.u32()?;
            p.uf_restarts = r.u32()?;
            p.exits = r.u32()?;
            p.first_ms = r.u64()?;
            p.last_ms = r.u64()?;
            p.oldest_start_us = r.u64()?;
            let i = d.progs.len() as u32;
            d.index.insert((p.path.clone(), p.uid), i);
            d.progs.push(p);
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            d.logs.push(LogAcc { key: r.str()?, display: r.str()?, label: r.str()?, uid: r.u32()?, lines: r.u64()?, uf_lines: r.u64()?, minutes: r.f64()? });
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            let (fp, check, program, label, path, title) = (r.str()?, r.str()?, r.str()?, r.str()?, r.str()?, r.str()?);
            d.fps.push(FpDay { fp, check, program, label, path, title, uid: r.u32()?, level: r.u8()?, open_s: r.u32()?, max_metric: r.f32()? });
        }
        let n = r.count(100_000)?;
        for _ in 0..n {
            d.crashes.push(CrashDay { name: r.str()?, uid: r.u32()?, count: r.u32()?, uf: r.u32()? });
        }
        // Files from builds before the new_program record end here.
        if !r.at_end() {
            let n = r.count(NEW_SEEN_CAP)?;
            for _ in 0..n {
                d.new_seen.push(NewSeen { path: r.str()?, uid: r.u32()?, pid: r.u32()? as i32, start_us: r.u64()? });
            }
        }
        Some(d)
    }

    /// A copy without the transient lookup state (for the report and for
    /// saving on the I/O thread).
    pub fn snapshot(&self) -> DayAcc {
        let mut d = DayAcc::new(self.date, self.start_ms, self.cap, self.gen);
        d.end_ms = self.end_ms;
        d.progs = self.progs.clone();
        d.index = self.index.clone();
        d.machine = self.machine.clone();
        d.mst = self.mst.clone();
        d.muf = self.muf.clone();
        d.machine_s = self.machine_s;
        d.proc_s = self.proc_s;
        d.logs = self.logs.clone();
        d.fps = self.fps.clone();
        d.crashes = self.crashes.clone();
        d.new_seen = self.new_seen.clone();
        d.evicted = self.evicted;
        d
    }

    /// Relink each record to the computed profile (after a recompute).
    pub fn relink(&mut self, find: &dyn Fn(&str, u32) -> Option<u32>) {
        for p in self.progs.iter_mut() {
            p.norm = find(&p.path, p.uid).unwrap_or(NOT_IN_PROFILE);
        }
        // A program the profile now has is never new again anyway.
        self.new_seen.retain(|s| find(&s.path, s.uid).is_none());
    }

    pub fn level_name(l: u8) -> &'static str {
        match l {
            0 => Level::Debug.name(),
            1 => Level::Info.name(),
            2 => Level::Warning.name(),
            _ => Level::Error.name(),
        }
    }
}

impl DayAcc {
    /// A fixture digest for tests and the live test harness: (program path,
    /// uid, CPU %, memory MB, hours) each at a constant value, on a day of
    /// 24 hours of samples.
    pub fn fixture(date: u32, progs: &[(&str, u32, f64, f64, f64)]) -> DayAcc {
        let mut d = DayAcc::new(date, 0, 4096, 0);
        d.machine_s = 86_400.0;
        d.proc_s = 86_400.0;
        for &(path, uid, cpu, mb, hours) in progs {
            let mut a = fixture_prog(path, uid);
            let s = hours * 3600.0;
            a.present_s = s;
            for (m, v) in [(CPU, cpu), (MEM, mb)] {
                a.st[m as usize].add(v, s);
                a.h.add(m, crate::profile::hist::bin_of(v, MIN[m as usize]), (s * crate::profile::hist::W_PER_S) as u32);
            }
            d.progs.push(a);
        }
        d
    }
}

/// An empty record for `path` (fixtures).
pub fn fixture_prog(path: &str, uid: u32) -> ProgAcc {
    let mut d = DayAcc::new(0, 0, 4, 0);
    let mut p = crate::sample::Proc::fake(1, crate::util::basename(path));
    p.path = Arc::from(path);
    p.rates = false;
    p.restricted = true;
    p.uid = uid;
    let mut t = vec![p];
    d.fold_procs(1000, 1.0, &mut t, &[], &Exclusions::default(), &|_, _, _| false);
    let mut a = d.progs.remove(0);
    a.present_s = 0.0;
    a.unknown_s = 0.0;
    a.h = Sparse::default();
    a
}

impl Clone for DayAcc {
    fn clone(&self) -> Self {
        self.snapshot()
    }
}

impl std::fmt::Debug for DayAcc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DayAcc {{ date: {}, programs: {}, machine_s: {:.0}, proc_s: {:.0} }}", self.date, self.progs.len(), self.machine_s, self.proc_s)
    }
}

fn write_sparse(w: &mut W, s: &Sparse) {
    w.u32(s.keys.len() as u32);
    for (k, x) in s.keys.iter().zip(&s.w) {
        w.u16(*k);
        w.u32(*x);
    }
}

fn read_sparse(r: &mut R) -> Option<Sparse> {
    let n = r.count(65_536)?;
    let mut s = Sparse { keys: Vec::with_capacity(n), w: Vec::with_capacity(n) };
    let mut last: Option<u16> = None;
    for _ in 0..n {
        let k = r.u16()?;
        if last.is_some_and(|l| l >= k) {
            return None; // must be sorted
        }
        last = Some(k);
        s.keys.push(k);
        s.w.push(r.u32()?);
    }
    Some(s)
}

/// yyyymmdd of a unix ms in local time.
pub fn local_date(ms: u64) -> u32 {
    let (y, m, d, ..) = crate::ffi::sys::local_time((ms / 1000) as i64);
    y as u32 * 10_000 + m * 100 + d
}

/// Days since 1970-01-01 of a yyyymmdd date (proleptic Gregorian).
pub fn date_days(date: u32) -> i64 {
    let (y, m, d) = ((date / 10_000) as i64, ((date / 100) % 100) as i64, (date % 100) as i64);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The yyyymmdd date of a day number (inverse of `date_days`).
pub fn days_date(z: i64) -> u32 {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y * 10_000 + m * 100 + d) as u32
}

/// "2026-11-17" for a yyyymmdd date.
pub fn fmt_date(date: u32) -> String {
    format!("{:04}-{:02}-{:02}", date / 10_000, (date / 100) % 100, date % 100)
}

/// Parse "2026-11-17" (a digest file name) to yyyymmdd.
pub fn parse_date(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: u32 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some(y * 10_000 + m * 100 + d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::hist::{bin_value, sparse_quantile};

    fn proc(pid: i32, name: &str, cpu: f64, mb: u64) -> Proc {
        let mut p = Proc::fake(pid, name);
        p.cpu_pct = cpu;
        p.footprint = mb << 20;
        p.rates = true;
        p
    }
    fn keep_none(_: &str, _: &str, _: u32) -> bool {
        false
    }

    #[test]
    fn day_numbers_round_trip() {
        for d in [19700101, 20240229, 20261117, 20261231, 20270101] {
            assert_eq!(days_date(date_days(d)), d);
        }
        assert_eq!(days_date(date_days(20270101) - 1), 20261231);
    }

    #[test]
    fn time_weighting_with_mixed_2s_and_15s_samples() {
        // 60 s at 10% in 2 s samples, then 60 s at 50% in 15 s samples: each
        // minute counts the same, so the median is between them and the mean
        // is 30%, not pulled toward the 2 s samples (30 of them vs 4).
        let mut d = DayAcc::new(20261117, 0, 512, 0);
        let ex = Exclusions::default();
        let mut t = vec![proc(10, "x", 10.0, 100)];
        for k in 0..30 {
            d.fold_procs(k * 2000, 2.0, &mut t, &[], &ex, &keep_none);
        }
        t[0].cpu_pct = 50.0;
        for k in 0..4 {
            d.fold_procs(60_000 + k * 15_000, 15.0, &mut t, &[], &ex, &keep_none);
        }
        let a = &d.progs[0];
        assert!((a.st[CPU as usize].w - 120.0).abs() < 1e-9);
        assert!((a.st[CPU as usize].mean().unwrap() - 30.0).abs() < 1e-9);
        assert!((a.present_s - 120.0).abs() < 1e-9);
        let p25 = bin_value(sparse_quantile(&a.h, CPU, 0.25).unwrap(), MIN[0]);
        let p75 = bin_value(sparse_quantile(&a.h, CPU, 0.75).unwrap(), MIN[0]);
        assert!((p25 / 10.0 - 1.0).abs() < 0.06 && (p75 / 50.0 - 1.0).abs() < 0.06, "{p25} {p75}");
    }

    #[test]
    fn exclusion_is_per_program_and_per_metric_and_goes_to_under_finding() {
        let mut d = DayAcc::new(20261117, 0, 512, 0);
        let mut t = vec![proc(10, "node", 300.0, 4000), proc(11, "other", 300.0, 50)];
        let ex = Exclusions { progs: vec![("node".into(), 501, 1 << MEM)], machine: 0 };
        d.fold_procs(15_000, 15.0, &mut t, &[], &ex, &keep_none);
        let node = &d.progs[d.lookup("/usr/local/bin/node", 501).unwrap()];
        assert_eq!(node.st[MEM as usize].w, 0.0, "node's memory kept out");
        assert_eq!(node.uf[MEM as usize].w, 15.0, "...into the under-finding record");
        assert_eq!(node.uf[MEM as usize].max, 4000.0);
        assert_eq!(node.st[CPU as usize].w, 15.0, "node's CPU still counts");
        assert_eq!(node.h.total(MEM), 0);
        let other = &d.progs[d.lookup("/usr/local/bin/other", 501).unwrap()];
        assert_eq!(other.st[MEM as usize].w, 15.0, "other programs unaffected");
        // The same name in the other account is a different program.
        let ex = Exclusions { progs: vec![("node".into(), 502, 1 << MEM)], machine: 0 };
        d.fold_procs(30_000, 15.0, &mut t, &[], &ex, &keep_none);
        let node = &d.progs[d.lookup("/usr/local/bin/node", 501).unwrap()];
        assert_eq!(node.st[MEM as usize].w, 15.0);
    }

    #[test]
    fn unknown_values_are_not_zeros() {
        let mut d = DayAcc::new(20261117, 0, 512, 0);
        let mut r = Proc::fake(10, "rootd");
        r.restricted = true;
        r.footprint = 0;
        let mut fresh = proc(11, "fresh", 0.0, 20);
        fresh.rates = false; // first sight: no CPU rate yet
        let mut t = vec![r, fresh];
        d.fold_procs(15_000, 15.0, &mut t, &[], &Exclusions::default(), &keep_none);
        let a = &d.progs[d.lookup("/usr/local/bin/rootd", 501).unwrap()];
        assert_eq!(a.unknown_s, 15.0);
        assert_eq!(a.present_s, 15.0, "present, values unknown");
        assert!(a.st.iter().all(|s| s.w == 0.0) && a.h.total(MEM) == 0 && a.h.total(CPU) == 0);
        let f = &d.progs[d.lookup("/usr/local/bin/fresh", 501).unwrap()];
        assert_eq!(f.st[CPU as usize].w, 0.0, "no CPU rate is unknown CPU, not 0%");
        assert_eq!(f.st[MEM as usize].w, 15.0);
        // Unknown machine values are left out too.
        let s = SysSample { t_ms: 1000, ..Default::default() };
        d.fold_sys(&s, 5.0, 2, &Exclusions::default());
        assert!(d.machine.is_empty());
        assert!(d.mst[2].iter().all(|x| x.w == 0.0));
    }

    #[test]
    fn copies_and_lifetimes() {
        let mut d = DayAcc::new(20261117, 0, 512, 0);
        let ex = Exclusions::default();
        let mut a = proc(10, "w", 1.0, 10);
        a.start_us = 0;
        let mut b = proc(11, "w", 1.0, 10);
        b.start_us = 0;
        let mut t = vec![a.clone(), b];
        d.fold_procs(60_000, 15.0, &mut t, &[], &ex, &keep_none);
        let prev = t.clone();
        let mut t2 = vec![a];
        d.fold_procs(75_000, 15.0, &mut t2, &prev, &ex, &keep_none);
        let w = &d.progs[0];
        assert_eq!(w.exits, 1);
        let life = bin_value(sparse_quantile(&w.h, LIFE, 0.5).unwrap(), 1.0);
        assert!((life / 75.0 - 1.0).abs() < 0.06, "lifetime {life} (75 s, within a bin)");
        assert_eq!(sparse_quantile(&w.h, COPIES, 0.0), Some(bin_of(1.0, 1.0)));
        assert_eq!(sparse_quantile(&w.h, COPIES, 1.0), Some(bin_of(2.0, 1.0)));
    }

    #[test]
    fn the_cap_drops_the_least_present_unprotected_program() {
        let mut d = DayAcc::new(20261117, 0, 3, 0);
        let ex = Exclusions::default();
        let keep = |_: &str, n: &str, _: u32| n == "kept";
        let mut t = vec![proc(1, "kept", 1.0, 1), proc(2, "big", 1.0, 1), proc(3, "small", 1.0, 1)];
        for k in 0..4 {
            d.fold_procs(k * 15_000, 15.0, &mut t[..if k < 1 { 3 } else { 2 }], &[], &ex, &keep);
        }
        // kept and small each 15 s.. kept is protected; small (15 s) < big (60 s)
        let mut t2 = vec![proc(4, "new", 1.0, 1)];
        d.fold_procs(90_000, 15.0, &mut t2, &[], &ex, &keep);
        let names: Vec<&str> = d.progs.iter().map(|p| &*p.name).collect();
        assert!(names.contains(&"kept") && names.contains(&"big") && names.contains(&"new"), "{names:?}");
        assert!(!names.contains(&"small"));
        assert_eq!(d.evicted, 1);
        for (i, p) in d.progs.iter().enumerate() {
            assert_eq!(d.lookup(&p.path, p.uid), Some(i), "index stays right after the drop");
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let mut d = DayAcc::new(20261117, 5, 512, 0);
        let mut t = vec![proc(10, "x", 12.0, 300), proc(11, "y", 0.5, 20)];
        d.fold_procs(15_000, 15.0, &mut t, &[], &Exclusions::default(), &keep_none);
        let s = SysSample { t_ms: 1000, load: Some([3.0, 2.0, 1.0]), pressure: Some(1), swap_used: Some(1 << 30), swapouts: Some(10), nprocs: 900, disk_free: Some(50), disk_total: Some(100), ..Default::default() };
        d.fold_sys(&s, 5.0, 1, &Exclusions::default());
        d.fold_log("file:/a.log", "a.log", "", Some(501), 7, 1.0, false);
        d.on_crash("Foo", 501, false);
        d.on_restart("/usr/local/bin/x", 501, true);
        let b = d.encode();
        let e = DayAcc::decode(&b, 512, 0).unwrap();
        assert_eq!(e.date, 20261117);
        assert_eq!(e.progs, d.progs.iter().map(|p| ProgAcc { seq: 0, copies: 0, ..p.clone() }).collect::<Vec<_>>());
        assert_eq!(e.machine, d.machine);
        assert_eq!(e.logs, d.logs);
        assert_eq!(e.crashes, d.crashes);
        assert_eq!(e.progs[e.lookup("/usr/local/bin/x", 501).unwrap()].uf_restarts, 1);
        assert!(DayAcc::decode(&b[..b.len() - 3], 512, 0).is_none(), "a truncated file is refused");
    }

    #[test]
    fn dates() {
        assert_eq!(date_days(19700101), 0);
        assert_eq!(date_days(20261117) - date_days(20261110), 7);
        assert_eq!(date_days(20260301) - date_days(20260228), 1);
        assert_eq!(parse_date("2026-11-17"), Some(20261117));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(fmt_date(20260105), "2026-01-05");
        assert_eq!(part_of_day(0), 0);
        assert_eq!(part_of_day(13), 2);
        assert_eq!(part_of_day(23), 3);
    }
}
