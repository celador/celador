//! Sampling: system stats and the process table, read through kernel APIs
//! only. Buffers are reused, so a warmed-up sample allocates nothing except
//! for processes that are new since the last sample.

use crate::ffi::{notify::Thermal, proc as kp, sys};
use std::sync::Arc;

/// One system sample. `None` means the value couldn't be read: it is
/// unknown, never zero or healthy.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SysSample {
    pub t_ms: u64,
    pub up_ns: u64,
    pub load: Option<[f64; 3]>,
    pub ncpu: u32,
    /// 1 normal, 2 warn, 4 critical
    pub pressure: Option<u8>,
    /// 0 nominal, 1 moderate, 2 heavy (serious), 3+ critical
    pub thermal: Option<u8>,
    pub swap_used: Option<u64>,
    /// Cumulative pages swapped out since boot.
    pub swapouts: Option<u64>,
    pub page_size: u64,
    pub mem_total: u64,
    pub mem_used: Option<u64>,
    /// Free + inactive + speculative + purgeable, bytes.
    pub mem_available: Option<u64>,
    pub mem_compressed: Option<u64>,
    pub disk_free: Option<u64>,
    pub disk_total: Option<u64>,
    pub nprocs: u32,
    /// How late the sampling timer fired, ms (uptime clock).
    pub late_ms: u32,
    /// 1 AC, 2 battery, 3 UPS (None: unknown).
    pub power: Option<u8>,
    pub low_power: Option<bool>,
    /// New processes per second, from the latest process-table sample.
    pub new_per_s: Option<f64>,
}

impl SysSample {
    pub fn load1(&self) -> Option<f64> {
        self.load.map(|l| l[0])
    }
    pub fn disk_free_pct(&self) -> Option<f64> {
        match (self.disk_free, self.disk_total) {
            (Some(f), Some(t)) if t > 0 => Some(f as f64 * 100.0 / t as f64),
            _ => None,
        }
    }
    pub fn pressure_name(&self) -> &'static str {
        match self.pressure {
            Some(p) => pressure_name(p),
            None => "unknown",
        }
    }
    pub fn thermal_name(&self) -> &'static str {
        match self.thermal {
            None => "unknown",
            Some(0) => "nominal",
            Some(1) => "fair",
            Some(2) => "serious",
            Some(_) => "critical",
        }
    }
    /// The menu's one status line ("unknown" for anything unreadable).
    /// `swap_trend` is "rising", "steady" or "falling".
    pub fn status_line(&self, swap_trend: &str) -> String {
        let load = self.load1().map(|l| format!("{l:.1}")).unwrap_or_else(|| "unknown".into());
        let swap = self.swap_used.map(|u| format!("{} {swap_trend}", crate::util::fmt_bytes(u))).unwrap_or_else(|| "unknown".into());
        let disk = self.disk_free_pct().map(|d| format!("{d:.0}% free")).unwrap_or_else(|| "unknown".into());
        format!("load {load} · memory {} · swap {swap} · disk {disk}", self.pressure_name())
    }
}

pub fn pressure_name(p: u8) -> &'static str {
    match p {
        4 => "critical",
        2 => "warn",
        1 => "normal",
        _ => "unknown",
    }
}

pub struct SysReader {
    thermal: Thermal,
    ncpu: u32,
    mem_total: u64,
    disk_path: String,
}

impl SysReader {
    pub fn new(disk_path: &str) -> SysReader {
        SysReader { thermal: Thermal::new(), ncpu: sys::ncpu(), mem_total: sys::memsize(), disk_path: disk_path.into() }
    }

    pub fn thermal_available(&self) -> bool {
        self.thermal.available()
    }

    pub fn read(&self, t_ms: u64, up_ns: u64, late_ms: u32, nprocs: u32) -> SysSample {
        let vm = sys::vm_pages();
        let sw = sys::swap_usage_opt();
        let disk = sys::disk_space(&self.disk_path);
        let l = sys::loadavg();
        let ps = vm.page_size;
        SysSample {
            t_ms,
            up_ns,
            load: if l == [0.0; 3] { None } else { Some(l) },
            ncpu: self.ncpu,
            pressure: sys::memory_pressure_opt(),
            thermal: if self.thermal.available() { Some(self.thermal.level()) } else { None },
            swap_used: sw.map(|s| s.used),
            swapouts: if vm.ok { Some(vm.swapouts) } else { None },
            page_size: ps,
            mem_total: self.mem_total,
            mem_used: if vm.ok { Some(((vm.active + vm.wired + vm.compressed) * ps).min(self.mem_total)) } else { None },
            mem_available: if vm.ok { Some((vm.free + vm.inactive + vm.speculative + vm.purgeable) * ps) } else { None },
            mem_compressed: if vm.ok { Some(vm.compressed * ps) } else { None },
            disk_free: disk.map(|d| d.0),
            disk_total: disk.map(|d| d.1),
            nprocs,
            late_ms,
            power: None,
            low_power: None,
            new_per_s: None,
        }
    }
}

/// Points of a process's memory footprint over time, for the leak check.
/// Compact on purpose (it lives in every process entry): seconds since the
/// epoch and megabytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct LeakHist {
    pub t: [u32; 8],
    pub mem: [u32; 8],
    pub n: u8,
}

impl LeakHist {
    /// Keep at most 8 points spaced at least `step_ms` apart.
    pub fn push(&mut self, t_ms: u64, mem: u64, step_ms: u64) {
        let t = (t_ms / 1000) as u32;
        let mem = (mem >> 20).min(u32::MAX as u64) as u32;
        let n = self.n as usize;
        if n > 0 && (t.saturating_sub(self.t[n - 1]) as u64) * 1000 < step_ms {
            return;
        }
        if n == 8 {
            self.t.copy_within(1..8, 0);
            self.mem.copy_within(1..8, 0);
            self.t[7] = t;
            self.mem[7] = mem;
        } else {
            self.t[n] = t;
            self.mem[n] = mem;
            self.n += 1;
        }
    }
    pub fn clear(&mut self) {
        self.n = 0;
    }
}

/// Per-process state the checks carry from one sample to the next.
#[derive(Clone, Debug, Default)]
pub struct ProcState {
    pub cpu_hot_since: u64,
    pub io_hot_since: u64,
    pub wake_hot_since: u64,
    pub leak: LeakHist,
    /// Command line, read lazily (only when a check needs it).
    pub args: Option<Arc<str>>,
    /// Is this a launchd service? Decided once per process.
    pub known: Option<bool>,
    /// Counted once as a restart of its program.
    pub restart_counted: bool,
    /// CPU-time anchors (seconds, ns) for "CPU over the last 60 s".
    pub cpu_a: (u32, u64),
    pub cpu_b: (u32, u64),
    /// The same, an hour apart (leftover rule: CPU over the last hour).
    pub cpu_ha: (u32, u64),
    pub cpu_hb: (u32, u64),
    /// CPU time anchors a day apart (the idle-holder suggestion).
    pub cpu_da: (u32, u64),
    pub cpu_db: (u32, u64),
    /// Machine profile: index + 1 of this program's record in today's
    /// accumulator, valid while `prof_gen` matches the accumulator's.
    pub prof: u32,
    pub prof_gen: u32,
    /// Read threads and open files on every sample (a growth check is
    /// watching this process); otherwise every `detail_every` samples.
    pub detail_hot: bool,
    /// When each profile check's condition started (CPU, memory, threads,
    /// open files, disk I/O), unix ms; 0 = not above.
    pub unusual_since: [u64; 5],
}

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub start_us: u64,
    pub has_tty: bool,
    /// Session id and process group (any user's process).
    pub sid: i32,
    pub pgid: i32,
    /// It ignores SIGHUP (the mark nohup leaves).
    pub hup_ignored: bool,
    /// Resource coalition (contributor groups), read once per process.
    pub coalition: Option<u64>,
    /// The process macOS holds responsible for this one, read once.
    pub responsible: Option<i32>,
    pub path: Arc<str>,
    pub name: Arc<str>,
    /// The kernel refused rusage for this process (another user's, while we
    /// run unprivileged). CPU/memory/threads/fds are unknown, not zero.
    pub restricted: bool,
    pub cpu_ns: u64,
    pub footprint: u64,
    pub disk_bytes: u64,
    pub wakeups: u64,
    pub threads: u32,
    pub fds: u32,
    pub cpu_pct: f64,
    pub disk_bps: f64,
    pub wakeups_ps: f64,
    /// cpu_pct, disk_bps and wakeups_ps are measured (the process was in
    /// the previous sample); false on first sight: unknown, not zero.
    pub rates: bool,
    pub st: ProcState,
}

impl Proc {
    /// Command line (cached after the first read). Empty when the kernel
    /// refuses it (another user's process while unprivileged).
    pub fn args(&mut self) -> Arc<str> {
        if let Some(a) = &self.st.args {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(kp::args(self.pid, 1024).unwrap_or_default().as_str());
        self.st.args = Some(a.clone());
        a
    }
    pub fn age_s(&self, now_ms: u64) -> u64 {
        (now_ms * 1000).saturating_sub(self.start_us) / 1_000_000
    }
    /// Key used for baselines and fingerprints: the program path, or the
    /// name when the path is unknown.
    pub fn program(&self) -> &str {
        if self.path.is_empty() {
            &self.name
        } else {
            &self.path
        }
    }
    /// Average CPU (percent of one core) over the last 60-120 s, once
    /// there is that much history; else None.
    pub fn cpu_60s(&self, now_ms: u64) -> Option<f64> {
        let (t, c) = self.st.cpu_a;
        let now_s = (now_ms / 1000) as u32;
        if t == 0 || now_s.saturating_sub(t) < 60 {
            return None;
        }
        Some(self.cpu_ns.saturating_sub(c) as f64 / ((now_s - t) as f64 * 1e9) * 100.0)
    }
    /// Average CPU (percent of one core) over the last hour once there is
    /// that much history; before that, over the process's whole life.
    pub fn cpu_hour(&self, now_ms: u64) -> f64 {
        let (t, c) = self.st.cpu_ha;
        let now_s = (now_ms / 1000) as u32;
        if t != 0 && now_s.saturating_sub(t) >= 3600 {
            return self.cpu_ns.saturating_sub(c) as f64 / ((now_s - t) as f64 * 1e9) * 100.0;
        }
        let age = self.age_s(now_ms).max(1);
        self.cpu_ns as f64 / (age as f64 * 1e9) * 100.0
    }
    /// Average CPU (% of one core) over at least the last `secs`, or None
    /// when this process hasn't been watched that long.
    pub fn cpu_over(&self, now_ms: u64, secs: u64) -> Option<f64> {
        let (t, c) = self.st.cpu_da;
        let now_s = (now_ms / 1000) as u32;
        if t == 0 || (now_s.saturating_sub(t) as u64) < secs {
            return None;
        }
        Some(self.cpu_ns.saturating_sub(c) as f64 / ((now_s - t) as f64 * 1e9) * 100.0)
    }
    pub fn in_app_bundle(&self) -> bool {
        self.path.contains(".app/")
    }
    /// A synthetic process for tests.
    pub fn fake(pid: i32, name: &str) -> Proc {
        Proc {
            pid,
            ppid: 1,
            uid: 501,
            start_us: 1_700_000_000_000_000 + pid as u64,
            has_tty: false,
            sid: pid,
            pgid: pid,
            hup_ignored: false,
            coalition: None,
            responsible: None,
            path: Arc::from(format!("/usr/local/bin/{name}").as_str()),
            name: Arc::from(name),
            restricted: false,
            cpu_ns: 0,
            footprint: 10 << 20,
            disk_bytes: 0,
            wakeups: 0,
            threads: 4,
            fds: 10,
            cpu_pct: 0.0,
            disk_bps: 0.0,
            wakeups_ps: 0.0,
            rates: false,
            st: ProcState::default(),
        }
    }
}

pub struct ProcSampler {
    kinfo: kp::KinfoBuf,
    pub prev: Vec<Proc>,
    cur: Vec<Proc>,
    pathbuf: Box<[u8; 4096]>,
    fdbuf: Vec<libc::proc_fdinfo>,
    tb: (u32, u32),
    last_up_ns: u64,
    pub restricted: u32,
    empty: Arc<str>,
    /// Threads and open files are read every `detail_every` samples.
    pub detail_every: u32,
    samples: u64,
    root: bool,
    /// The newest process seen (start time, pid) and when, for the
    /// new-process rate.
    newest: Option<(u64, i32, u64)>,
    /// New processes per second since the previous sample (a lower bound:
    /// see `pid_advance`). None on the first sample.
    pub new_per_s: Option<f64>,
}

/// macOS hands out pids in order up to PID_MAX (99,999), then starts again
/// at 100. How far pids advanced from `prev` to `cur`, given that `cur` was
/// started after `prev`.
pub const PID_MAX: i32 = 99_999;
pub fn pid_advance(prev: i32, cur: i32) -> u32 {
    if cur >= prev {
        (cur - prev) as u32
    } else {
        ((PID_MAX - prev) + (cur - 100).max(0) + 1) as u32
    }
}

impl ProcSampler {
    pub fn new() -> ProcSampler {
        ProcSampler {
            kinfo: kp::KinfoBuf::new(),
            prev: Vec::with_capacity(1024),
            cur: Vec::with_capacity(1024),
            pathbuf: Box::new([0u8; 4096]),
            fdbuf: vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 4096],
            tb: sys::timebase(),
            last_up_ns: 0,
            restricted: 0,
            empty: Arc::from(""),
            // Thread and open-file counts feed only the record's top list
            // until card 1b's growth checks; reading them for every process
            // is the slowest part of a sample.
            detail_every: 40,
            samples: 0,
            root: sys::geteuid() == 0,
            newest: None,
            new_per_s: None,
        }
    }

    /// Take a process table sample. Returns the table, sorted by pid.
    /// `leak_step_ms`: spacing of leak-history points.
    pub fn sample(&mut self, now_ms: u64, up_ns: u64, leak_step_ms: u64) -> &[Proc] {
        let n = self.kinfo.refresh();
        let dt_ns = if self.last_up_ns == 0 { 0 } else { up_ns.saturating_sub(self.last_up_ns) };
        self.last_up_ns = up_ns;
        self.cur.clear();
        self.restricted = 0;
        self.samples += 1;
        let detail = self.samples % self.detail_every.max(1) as u64 == 1 || self.detail_every <= 1;
        for i in 0..n {
            let k = self.kinfo.get(i);
            if k.pid <= 0 || k.zombie {
                if k.pid == 0 {
                    // kernel_task: visible as pid 0, never measured here.
                }
                continue;
            }
            let prev = match self.prev.binary_search_by_key(&k.pid, |p| p.pid) {
                Ok(j) if self.prev[j].start_us == k.start_us => Some(j),
                _ => None,
            };
            // Unprivileged, another user's process stays unmeasurable for
            // its whole life: don't ask the kernel again every sample.
            let known_restricted = !self.root && prev.is_some_and(|j| self.prev[j].restricted);
            let (path, name, st, sid, coal, resp) = match prev {
                Some(j) => {
                    let p = &mut self.prev[j];
                    (p.path.clone(), p.name.clone(), std::mem::take(&mut p.st), p.sid, p.coalition, p.responsible)
                }
                None => {
                    let comm = kp::comm_str(&k.comm);
                    let sid = kp::sid(k.pid).unwrap_or(0);
                    let coal = kp::coalition(k.pid);
                    let resp = kp::responsible(k.pid).filter(|&r| r != k.pid);
                    match kp::path(k.pid, &mut self.pathbuf) {
                        Some(p) => {
                            let path: Arc<str> = Arc::from(p);
                            let name: Arc<str> = Arc::from(crate::util::basename(p));
                            (path, name, ProcState::default(), sid, coal, resp)
                        }
                        None => (self.empty.clone(), Arc::from(comm), ProcState::default(), sid, coal, resp),
                    }
                }
            };
            let mut p = Proc {
                pid: k.pid,
                ppid: k.ppid,
                uid: k.uid,
                start_us: k.start_us,
                has_tty: k.has_tty,
                sid,
                pgid: k.pgid,
                hup_ignored: k.ignores_hup(),
                coalition: coal,
                responsible: resp,
                path,
                name,
                restricted: true,
                cpu_ns: 0,
                footprint: 0,
                disk_bytes: 0,
                wakeups: 0,
                threads: 0,
                fds: 0,
                cpu_pct: 0.0,
                disk_bps: 0.0,
                wakeups_ps: 0.0,
                rates: false,
                st,
            };
            let usage = if known_restricted { None } else { kp::rusage(k.pid, self.tb) };
            if let Some(u) = usage {
                p.restricted = false;
                p.cpu_ns = u.cpu_ns;
                p.footprint = u.footprint;
                p.disk_bytes = u.disk_bytes;
                p.wakeups = u.wakeups;
                match prev {
                    Some(j) if !detail && !p.st.detail_hot && !self.prev[j].restricted => {
                        p.threads = self.prev[j].threads;
                        p.fds = self.prev[j].fds;
                    }
                    _ => {
                        p.threads = kp::threads(k.pid).unwrap_or(0);
                        p.fds = kp::fd_count(k.pid, &mut self.fdbuf).unwrap_or(0);
                    }
                }
                if let (Some(j), true) = (prev, dt_ns > 0) {
                    let q = &self.prev[j];
                    if !q.restricted {
                        let secs = dt_ns as f64 / 1e9;
                        p.cpu_pct = p.cpu_ns.saturating_sub(q.cpu_ns) as f64 / dt_ns as f64 * 100.0;
                        p.disk_bps = p.disk_bytes.saturating_sub(q.disk_bytes) as f64 / secs;
                        p.wakeups_ps = p.wakeups.saturating_sub(q.wakeups) as f64 / secs;
                        p.rates = true;
                    }
                }
                p.st.leak.push(now_ms, p.footprint, leak_step_ms);
                let now_s = (now_ms / 1000) as u32;
                if p.st.cpu_b.0 == 0 {
                    p.st.cpu_a = (now_s, p.cpu_ns);
                    p.st.cpu_b = (now_s, p.cpu_ns);
                } else if now_s.saturating_sub(p.st.cpu_b.0) >= 60 {
                    p.st.cpu_a = p.st.cpu_b;
                    p.st.cpu_b = (now_s, p.cpu_ns);
                }
                if p.st.cpu_hb.0 == 0 {
                    p.st.cpu_ha = (now_s, p.cpu_ns);
                    p.st.cpu_hb = (now_s, p.cpu_ns);
                } else if now_s.saturating_sub(p.st.cpu_hb.0) >= 3600 {
                    p.st.cpu_ha = p.st.cpu_hb;
                    p.st.cpu_hb = (now_s, p.cpu_ns);
                }
                if p.st.cpu_db.0 == 0 {
                    p.st.cpu_da = (now_s, p.cpu_ns);
                    p.st.cpu_db = (now_s, p.cpu_ns);
                } else if now_s.saturating_sub(p.st.cpu_db.0) >= 86_400 {
                    p.st.cpu_da = p.st.cpu_db;
                    p.st.cpu_db = (now_s, p.cpu_ns);
                }
            } else {
                self.restricted += 1;
            }
            self.cur.push(p);
        }
        self.cur.sort_unstable_by_key(|p| p.pid);
        // New-process rate: how far pids advanced, read from the newest
        // process alive now. Processes that started and exited between two
        // samples are counted as long as a later one is still alive.
        if let Some(n) = self.cur.iter().max_by_key(|p| (p.start_us, p.pid)).map(|p| (p.start_us, p.pid)) {
            if let Some((ps, pp, pt)) = self.newest {
                let dt = now_ms.saturating_sub(pt) as f64 / 1000.0;
                let adv = if n.0 > ps { pid_advance(pp, n.1) } else { 0 };
                self.new_per_s = if dt > 0.0 { Some(adv as f64 / dt) } else { None };
                if n.0 >= ps {
                    self.newest = Some((n.0, n.1, now_ms));
                }
            } else {
                self.newest = Some((n.0, n.1, now_ms));
            }
        }
        std::mem::swap(&mut self.prev, &mut self.cur);
        &self.prev
    }

    pub fn table(&self) -> &[Proc] {
        &self.prev
    }

    pub fn table_mut(&mut self) -> &mut [Proc] {
        &mut self.prev
    }

    /// The table before the latest one (processes that exited since still
    /// have their state here).
    pub fn previous(&self) -> &[Proc] {
        &self.cur
    }

    /// The latest table and the one before it, for the profile's fold.
    pub fn tables_mut(&mut self) -> (&mut [Proc], &[Proc]) {
        (&mut self.prev, &self.cur)
    }


    /// Drop the previous table so CPU deltas restart (after a pause).
    pub fn reset(&mut self) {
        self.prev.clear();
        self.last_up_ns = 0;
    }
}

impl Default for ProcSampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod pid_tests {
    use super::*;
    #[test]
    fn new_process_rate_across_the_pid_wrap() {
        assert_eq!(pid_advance(1000, 1600), 600);
        assert_eq!(pid_advance(99_900, 99_999), 99);
        // 99,950 -> wrap to 100 -> 650: 49 + 1 + 550 = 600
        assert_eq!(pid_advance(99_950, 650), 600);
        assert_eq!(pid_advance(99_999, 100), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_samples_give_cpu_for_own_process() {
        let mut s = ProcSampler::new();
        let me = std::process::id() as i32;
        s.sample(sys::now_ms(), sys::uptime_ns(), 1000);
        let t0 = std::time::Instant::now();
        let mut x = 0u64;
        while t0.elapsed().as_millis() < 300 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        }
        std::hint::black_box(x);
        let t = s.sample(sys::now_ms(), sys::uptime_ns(), 1000);
        let p = t.iter().find(|p| p.pid == me).unwrap();
        assert!(!p.restricted);
        assert!(p.cpu_pct > 20.0, "cpu {}", p.cpu_pct);
        assert!(p.footprint > 0 && p.threads > 0 && p.fds > 0);
        assert!(t.windows(2).all(|w| w[0].pid < w[1].pid));
        if sys::geteuid() != 0 {
            let l = t.iter().find(|p| p.pid == 1).unwrap();
            assert!(l.restricted, "launchd should be restricted unprivileged");
            assert_eq!(&*l.path, "/sbin/launchd");
            assert!(s.restricted > 0);
        }
    }

    #[test]
    fn sys_sample_is_sane() {
        let r = SysReader::new("/");
        let s = r.read(sys::now_ms(), sys::uptime_ns(), 0, 100);
        assert!(s.ncpu >= 1 && s.mem_total > 0 && s.disk_total.unwrap() > 0);
        assert!(s.mem_used.unwrap() <= s.mem_total);
        let d = s.disk_free_pct().unwrap();
        assert!(d > 0.0 && d <= 100.0);
        assert!(s.pressure.is_some() && s.swap_used.is_some() && s.swapouts.is_some() && s.load.is_some());
    }

    #[test]
    fn unreadable_values_are_unknown_not_zero() {
        let s = SysSample::default();
        assert_eq!(s.disk_free_pct(), None);
        assert_eq!(s.pressure_name(), "unknown");
        assert!(s.status_line("steady").contains("load unknown"));
        assert!(s.status_line("steady").contains("swap unknown"));
        assert!(s.status_line("steady").contains("disk unknown"));
    }

    #[test]
    fn leak_hist_keeps_spacing_and_last_eight() {
        let mut h = LeakHist::default();
        for i in 0..20u64 {
            h.push(i * 500_000, i << 20, 1_000_000);
        }
        assert_eq!(h.n, 8);
        assert!(h.t.windows(2).all(|w| w[1] - w[0] >= 1000));
        assert_eq!(h.t[7], 9000);
        assert_eq!(h.mem[7], 18);
    }
}
