//! ring.bin: the sample record. A fixed-size file with two rings, one for
//! system samples and one for the top processes, sized for `ring_hours` at
//! the normal sampling rate. Records go to the page cache as they are taken
//! and the file is flushed to the disk itself every 15 s, so it survives a
//! hard power-off.

use crate::sample::{Proc, SysSample};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

const MAGIC: &[u8; 8] = b"CELRING1";
const HEADER: u64 = 4096;
pub const SYS_SLOT: usize = 64;
pub const PROC_SLOT: usize = 1600;
pub const PROC_ENTRY: usize = 48;
pub const PROC_MAX: usize = 32;
const NAME_LEN: usize = 24;

/// One system sample on disk. Unknown values are stored as sentinels:
/// NaN for floats, u32::MAX for counters, 0 for pressure, 255 for thermal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SysRec {
    pub t_ms: u64,
    pub load: [f32; 3],
    pub pressure: u8,
    pub thermal: u8,
    /// bit 0: alert sampling, bit 1: emergency suspected, bit 2: confirmed
    pub flags: u8,
    pub swap_used_mb: u32,
    /// Cumulative swap-outs (pages, low 32 bits).
    pub swapouts: u32,
    pub mem_used_mb: u32,
    pub mem_total_mb: u32,
    pub disk_free_mb: u32,
    pub disk_free_pct: f32,
    pub nprocs: u16,
    pub ncpu: u16,
    pub late_ms: u32,
    pub mem_available_mb: u32,
    /// bits 0-1: power source (0 unknown, 1 AC, 2 battery, 3 UPS); bit 2:
    /// Low Power Mode known; bit 3: Low Power Mode on.
    pub power: u8,
    /// New processes per second x10 (UNKNOWN32: unknown).
    pub new_x10: u32,
}

pub const UNKNOWN32: u32 = u32::MAX;

impl Default for SysRec {
    fn default() -> Self {
        SysRec {
            t_ms: 0,
            load: [f32::NAN; 3],
            pressure: 0,
            thermal: 255,
            flags: 0,
            swap_used_mb: UNKNOWN32,
            swapouts: UNKNOWN32,
            mem_used_mb: UNKNOWN32,
            mem_total_mb: 0,
            disk_free_mb: UNKNOWN32,
            disk_free_pct: f32::NAN,
            nprocs: 0,
            ncpu: 0,
            late_ms: 0,
            mem_available_mb: UNKNOWN32,
            power: 0,
            new_x10: UNKNOWN32,
        }
    }
}

fn mb(v: Option<u64>) -> u32 {
    v.map(|x| ((x >> 20).min(UNKNOWN32 as u64 - 1)) as u32).unwrap_or(UNKNOWN32)
}

pub fn known(v: u32) -> Option<u32> {
    if v == UNKNOWN32 {
        None
    } else {
        Some(v)
    }
}

impl SysRec {
    pub fn from_sample(s: &SysSample, flags: u8) -> SysRec {
        let l = s.load.unwrap_or([f64::NAN; 3]);
        SysRec {
            t_ms: s.t_ms,
            load: [l[0] as f32, l[1] as f32, l[2] as f32],
            pressure: s.pressure.unwrap_or(0),
            thermal: s.thermal.unwrap_or(255),
            flags,
            swap_used_mb: mb(s.swap_used),
            swapouts: s.swapouts.map(|x| (x & 0xffff_fffe) as u32).unwrap_or(UNKNOWN32),
            mem_used_mb: mb(s.mem_used),
            mem_total_mb: (s.mem_total >> 20) as u32,
            disk_free_mb: mb(s.disk_free),
            disk_free_pct: s.disk_free_pct().map(|x| x as f32).unwrap_or(f32::NAN),
            nprocs: s.nprocs.min(65535) as u16,
            ncpu: s.ncpu as u16,
            late_ms: s.late_ms,
            mem_available_mb: mb(s.mem_available),
            power: s.power.unwrap_or(0).min(3) | match s.low_power {
                Some(true) => 0b1100,
                Some(false) => 0b0100,
                None => 0,
            },
            new_x10: s.new_per_s.map(|r| (r * 10.0).round().min((UNKNOWN32 - 1) as f64) as u32).unwrap_or(UNKNOWN32),
        }
    }

    pub fn encode(&self, b: &mut [u8; SYS_SLOT]) {
        b.fill(0);
        b[0..8].copy_from_slice(&self.t_ms.to_le_bytes());
        for i in 0..3 {
            b[8 + i * 4..12 + i * 4].copy_from_slice(&self.load[i].to_le_bytes());
        }
        b[20] = self.pressure;
        b[21] = self.thermal;
        b[22] = self.flags;
        b[24..28].copy_from_slice(&self.swap_used_mb.to_le_bytes());
        b[28..32].copy_from_slice(&self.swapouts.to_le_bytes());
        b[32..36].copy_from_slice(&self.mem_used_mb.to_le_bytes());
        b[36..40].copy_from_slice(&self.mem_total_mb.to_le_bytes());
        b[40..44].copy_from_slice(&self.disk_free_mb.to_le_bytes());
        b[44..48].copy_from_slice(&self.disk_free_pct.to_le_bytes());
        b[48..50].copy_from_slice(&self.nprocs.to_le_bytes());
        b[50..52].copy_from_slice(&self.ncpu.to_le_bytes());
        b[52..56].copy_from_slice(&self.late_ms.to_le_bytes());
        b[56..60].copy_from_slice(&self.mem_available_mb.to_le_bytes());
        b[23] = self.power;
        b[60..64].copy_from_slice(&self.new_x10.to_le_bytes());
    }

    pub fn power_source(&self) -> Option<u8> {
        Some(self.power & 3).filter(|&p| p != 0)
    }
    pub fn low_power(&self) -> Option<bool> {
        (self.power & 0b100 != 0).then_some(self.power & 0b1000 != 0)
    }
    pub fn new_per_s(&self) -> Option<f64> {
        known(self.new_x10).map(|v| v as f64 / 10.0)
    }

    pub fn decode(b: &[u8]) -> SysRec {
        SysRec {
            t_ms: u64le(b, 0),
            load: [f32le(b, 8), f32le(b, 12), f32le(b, 16)],
            pressure: b[20],
            thermal: b[21],
            flags: b[22],
            swap_used_mb: u32le(b, 24),
            swapouts: u32le(b, 28),
            mem_used_mb: u32le(b, 32),
            mem_total_mb: u32le(b, 36),
            disk_free_mb: u32le(b, 40),
            disk_free_pct: f32le(b, 44),
            nprocs: u16le(b, 48),
            ncpu: u16le(b, 50),
            late_ms: u32le(b, 52),
            mem_available_mb: u32le(b, 56),
            power: b[23],
            // Records written before this field existed hold 0 there.
            new_x10: u32le(b, 60),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcEntry {
    pub pid: i32,
    pub uid: u32,
    pub cpu_pct: f32,
    pub threads: u16,
    pub mem_mb: u32,
    pub disk_kbps: u32,
    pub wakeups: u16,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcRec {
    pub t_ms: u64,
    pub restricted: u16,
    pub procs: Vec<ProcEntry>,
}

fn u64le(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn i32le(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn f32le(b: &[u8], o: usize) -> f32 {
    f32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Choose the processes worth recording: top 15 by CPU, by memory and by
/// disk I/O, merged (at most 32). Writes indexes into `out` (reused).
pub fn pick_top(table: &[Proc], scratch: &mut Vec<usize>, out: &mut Vec<usize>) {
    out.clear();
    let measured = |p: &Proc| !p.restricted;
    for key in 0..3 {
        scratch.clear();
        scratch.extend((0..table.len()).filter(|&i| measured(&table[i])));
        let score = |i: usize| -> f64 {
            let p = &table[i];
            match key {
                0 => p.cpu_pct,
                1 => p.footprint as f64,
                _ => p.disk_bps,
            }
        };
        let k = 15.min(scratch.len());
        if k == 0 {
            continue;
        }
        scratch.select_nth_unstable_by(k - 1, |&a, &b| score(b).partial_cmp(&score(a)).unwrap_or(std::cmp::Ordering::Equal));
        for &i in &scratch[..k] {
            if key == 2 && table[i].disk_bps <= 0.0 {
                continue;
            }
            if key == 0 && table[i].cpu_pct <= 0.0 {
                continue;
            }
            if !out.contains(&i) && out.len() < PROC_MAX {
                out.push(i);
            }
        }
    }
}

pub fn encode_proc(t_ms: u64, restricted: u32, table: &[Proc], idx: &[usize], b: &mut [u8; PROC_SLOT]) {
    b.fill(0);
    b[0..8].copy_from_slice(&t_ms.to_le_bytes());
    let n = idx.len().min(PROC_MAX);
    b[8..10].copy_from_slice(&(n as u16).to_le_bytes());
    b[10..12].copy_from_slice(&(restricted.min(65535) as u16).to_le_bytes());
    for (k, &i) in idx.iter().take(n).enumerate() {
        let p = &table[i];
        let o = 16 + k * PROC_ENTRY;
        b[o..o + 4].copy_from_slice(&p.pid.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&p.uid.to_le_bytes());
        b[o + 8..o + 12].copy_from_slice(&(p.cpu_pct as f32).to_le_bytes());
        b[o + 12..o + 14].copy_from_slice(&(p.threads.min(65535) as u16).to_le_bytes());
        b[o + 14..o + 18].copy_from_slice(&((p.footprint >> 20) as u32).to_le_bytes());
        b[o + 18..o + 22].copy_from_slice(&((p.disk_bps / 1024.0) as u32).to_le_bytes());
        b[o + 22..o + 24].copy_from_slice(&(p.wakeups_ps.min(65535.0) as u16).to_le_bytes());
        let name = p.name.as_bytes();
        let l = name.len().min(NAME_LEN);
        b[o + 24..o + 24 + l].copy_from_slice(&name[..l]);
    }
}

pub fn decode_proc(b: &[u8]) -> ProcRec {
    let n = (u16le(b, 8) as usize).min(PROC_MAX);
    let mut procs = Vec::with_capacity(n);
    for k in 0..n {
        let o = 16 + k * PROC_ENTRY;
        let nb = &b[o + 24..o + 24 + NAME_LEN];
        let end = nb.iter().position(|&x| x == 0).unwrap_or(NAME_LEN);
        procs.push(ProcEntry {
            pid: i32le(b, o),
            uid: u32le(b, o + 4),
            cpu_pct: f32le(b, o + 8),
            threads: u16le(b, o + 12),
            mem_mb: u32le(b, o + 14),
            disk_kbps: u32le(b, o + 18),
            wakeups: u16le(b, o + 22),
            name: String::from_utf8_lossy(&nb[..end]).into_owned(),
        });
    }
    ProcRec { t_ms: u64le(b, 0), restricted: u16le(b, 10), procs }
}

pub struct Ring {
    file: File,
    sys_slots: u64,
    proc_slots: u64,
    sys_head: u64,
    proc_head: u64,
    last_sys_t: u64,
    sysbuf: [u8; SYS_SLOT],
    procbuf: Box<[u8; PROC_SLOT]>,
    pub dirty: bool,
}

impl Ring {
    pub fn slots_for(hours: u64, sys_interval: u64, proc_interval: u64) -> (u64, u64) {
        (hours * 3600 / sys_interval.max(1), hours * 3600 / proc_interval.max(1))
    }

    pub fn open(path: &str, sys_slots: u64, proc_slots: u64) -> std::io::Result<Ring> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let size = HEADER + sys_slots * SYS_SLOT as u64 + proc_slots * PROC_SLOT as u64;
        let mut hdr = [0u8; 32];
        let ok = file.read_exact_at(&mut hdr, 0).is_ok()
            && &hdr[0..8] == MAGIC
            && u64le(&hdr, 8) == sys_slots
            && u64le(&hdr, 16) == proc_slots;
        if !ok {
            file.set_len(0)?;
            file.set_len(size)?;
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(MAGIC);
            h[8..16].copy_from_slice(&sys_slots.to_le_bytes());
            h[16..24].copy_from_slice(&proc_slots.to_le_bytes());
            file.write_all_at(&h, 0)?;
        }
        let mut r = Ring {
            file,
            sys_slots,
            proc_slots,
            sys_head: 0,
            proc_head: 0,
            last_sys_t: 0,
            sysbuf: [0u8; SYS_SLOT],
            procbuf: Box::new([0u8; PROC_SLOT]),
            dirty: false,
        };
        let (h, t) = r.find_head(HEADER, sys_slots, SYS_SLOT);
        r.sys_head = h;
        r.last_sys_t = t;
        r.proc_head = r.find_head(HEADER + sys_slots * SYS_SLOT as u64, proc_slots, PROC_SLOT).0;
        Ok(r)
    }

    /// The slot after the newest record, and the newest timestamp.
    fn find_head(&self, base: u64, slots: u64, size: usize) -> (u64, u64) {
        let mut best = (0u64, 0u64);
        let mut ts = [0u8; 8];
        for i in 0..slots {
            if self.file.read_exact_at(&mut ts, base + i * size as u64).is_err() {
                break;
            }
            let t = u64::from_le_bytes(ts);
            if t > best.1 {
                best = ((i + 1) % slots, t);
            }
        }
        best
    }

    fn sys_off(&self, i: u64) -> u64 {
        HEADER + i * SYS_SLOT as u64
    }
    fn proc_off(&self, i: u64) -> u64 {
        HEADER + self.sys_slots * SYS_SLOT as u64 + i * PROC_SLOT as u64
    }

    pub fn push_sys(&mut self, r: &SysRec) {
        r.encode(&mut self.sysbuf);
        let off = self.sys_off(self.sys_head);
        let _ = self.file.write_all_at(&self.sysbuf, off);
        self.sys_head = (self.sys_head + 1) % self.sys_slots;
        self.last_sys_t = r.t_ms;
        self.dirty = true;
    }

    pub fn push_proc(&mut self, t_ms: u64, restricted: u32, table: &[Proc], idx: &[usize]) {
        encode_proc(t_ms, restricted, table, idx, &mut self.procbuf);
        let off = self.proc_off(self.proc_head);
        let _ = self.file.write_all_at(&self.procbuf[..], off);
        self.proc_head = (self.proc_head + 1) % self.proc_slots;
        self.dirty = true;
    }

    /// Write a process slot that was encoded elsewhere (the event thread
    /// encodes, the I/O thread writes).
    pub fn push_proc_slot(&mut self, b: &[u8; PROC_SLOT]) {
        let off = self.proc_off(self.proc_head);
        let _ = self.file.write_all_at(&b[..], off);
        self.proc_head = (self.proc_head + 1) % self.proc_slots;
        self.dirty = true;
    }

    /// Push the page cache to the disk itself. Returns false on failure.
    pub fn flush_checked(&mut self) -> bool {
        if self.dirty {
            let ok = crate::ffi::sys::full_fsync(self.file.as_raw_fd());
            self.dirty = !ok;
            return ok;
        }
        true
    }

    /// Push the page cache to the disk itself.
    pub fn flush(&mut self) {
        if self.dirty {
            crate::ffi::sys::full_fsync(self.file.as_raw_fd());
            self.dirty = false;
        }
    }

    pub fn last_sys_t(&self) -> u64 {
        self.last_sys_t
    }

    /// System records with from <= t <= to, oldest first.
    pub fn read_sys(&self, from: u64, to: u64) -> Vec<SysRec> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; SYS_SLOT * 1024];
        let total = self.sys_slots;
        let mut i = 0;
        while i < total {
            let n = (total - i).min(1024);
            let len = n as usize * SYS_SLOT;
            if self.file.read_exact_at(&mut buf[..len], self.sys_off(i)).is_err() {
                break;
            }
            for k in 0..n as usize {
                let b = &buf[k * SYS_SLOT..(k + 1) * SYS_SLOT];
                let t = u64le(b, 0);
                if t != 0 && t >= from && t <= to {
                    out.push(SysRec::decode(b));
                }
            }
            i += n;
        }
        out.sort_by_key(|r| r.t_ms);
        out
    }

    /// Process records with from <= t <= to, oldest first.
    pub fn read_proc(&self, from: u64, to: u64) -> Vec<ProcRec> {
        let mut out = Vec::new();
        let mut ts = [0u8; 8];
        let mut slot = vec![0u8; PROC_SLOT];
        for i in 0..self.proc_slots {
            let off = self.proc_off(i);
            if self.file.read_exact_at(&mut ts, off).is_err() {
                break;
            }
            let t = u64::from_le_bytes(ts);
            if t != 0 && t >= from && t <= to && self.file.read_exact_at(&mut slot, off).is_ok() {
                out.push(decode_proc(&slot));
            }
        }
        out.sort_by_key(|r| r.t_ms);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("celador-ring-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        d.to_string_lossy().into_owned()
    }

    #[test]
    fn wraps_and_reopens_at_the_right_head() {
        let path = tmp("wrap");
        {
            let mut r = Ring::open(&path, 10, 4).unwrap();
            for i in 1..=25u64 {
                let s = SysRec { t_ms: i * 1000, load: [i as f32, 0.0, 0.0], ..Default::default() };
                r.push_sys(&s);
            }
            r.flush();
        }
        let r = Ring::open(&path, 10, 4).unwrap();
        assert_eq!(r.last_sys_t(), 25_000);
        let all = r.read_sys(0, u64::MAX);
        assert_eq!(all.len(), 10);
        assert_eq!(all[0].t_ms, 16_000);
        assert_eq!(all[9].load[0], 25.0);
        let some = r.read_sys(20_000, 22_000);
        assert_eq!(some.len(), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proc_records_roundtrip_top_processes() {
        let path = tmp("proc");
        let mut table = Vec::new();
        for i in 0..40 {
            let mut p = Proc::fake(100 + i, &format!("prog{i}"));
            p.cpu_pct = i as f64;
            p.footprint = (40 - i as u64) << 20;
            table.push(p);
        }
        let mut scratch = Vec::new();
        let mut idx = Vec::new();
        pick_top(&table, &mut scratch, &mut idx);
        assert!(idx.len() <= PROC_MAX && idx.len() >= 15);
        assert!(idx.iter().any(|&i| table[i].name.as_ref() == "prog39")); // top cpu
        assert!(idx.iter().any(|&i| table[i].name.as_ref() == "prog0")); // top memory
        let mut r = Ring::open(&path, 10, 4).unwrap();
        r.push_proc(5000, 3, &table, &idx);
        let recs = r.read_proc(0, u64::MAX);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].restricted, 3);
        assert_eq!(recs[0].procs.len(), idx.len());
        let top = recs[0].procs.iter().find(|e| e.name == "prog39").unwrap();
        assert_eq!(top.cpu_pct, 39.0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ring_size_for_72_hours() {
        let (s, p) = Ring::slots_for(72, 5, 15);
        assert_eq!((s, p), (51840, 17280));
    }
}
