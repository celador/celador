//! Reports built from the record: top processes, the record as JSON or
//! markdown, and the postmortem.

use crate::events::read_events;
use crate::findings::{Event, Finding, Level};
use crate::json::{self, J};
use crate::ring::{ProcRec, Ring, SysRec};
use crate::util::{fmt_hm, fmt_time};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
pub struct TopRow {
    pub name: String,
    pub pid: i32,
    pub uid: u32,
    pub avg_cpu: f64,
    pub max_cpu: f64,
    pub max_mem_mb: u64,
    pub samples: u32,
}

/// Aggregate process records: (by CPU, by memory), each at most `n` rows.
pub fn top(recs: &[ProcRec], n: usize) -> (Vec<TopRow>, Vec<TopRow>) {
    let mut m: HashMap<(i32, String), TopRow> = HashMap::new();
    let total = recs.len().max(1) as f64;
    for r in recs {
        for e in &r.procs {
            let row = m.entry((e.pid, e.name.clone())).or_insert(TopRow {
                name: e.name.clone(),
                pid: e.pid,
                uid: e.uid,
                avg_cpu: 0.0,
                max_cpu: 0.0,
                max_mem_mb: 0,
                samples: 0,
            });
            row.avg_cpu += e.cpu_pct as f64 / total;
            row.max_cpu = row.max_cpu.max(e.cpu_pct as f64);
            row.max_mem_mb = row.max_mem_mb.max(e.mem_mb as u64);
            row.samples += 1;
        }
    }
    let rows: Vec<TopRow> = m.into_values().collect();
    let mut by_cpu = rows.clone();
    by_cpu.sort_by(|a, b| b.avg_cpu.partial_cmp(&a.avg_cpu).unwrap_or(std::cmp::Ordering::Equal));
    by_cpu.truncate(n);
    let mut by_mem = rows;
    by_mem.sort_by_key(|r| std::cmp::Reverse(r.max_mem_mb));
    by_mem.truncate(n);
    (by_cpu, by_mem)
}

pub fn top_row_json(r: &TopRow) -> J {
    json::obj(vec![
        ("name", json::s(&r.name)),
        ("pid", json::i(r.pid as i64)),
        ("uid", json::u(r.uid as u64)),
        ("avg_cpu", json::n((r.avg_cpu * 10.0).round() / 10.0)),
        ("max_cpu", json::n((r.max_cpu * 10.0).round() / 10.0)),
        ("max_mem_mb", json::u(r.max_mem_mb)),
        ("samples", json::u(r.samples as u64)),
    ])
}

fn opt_f(x: f32) -> J {
    if x.is_nan() {
        J::Null
    } else {
        json::n(((x as f64) * 100.0).round() / 100.0)
    }
}

fn opt_u(x: u32) -> J {
    match crate::ring::known(x) {
        Some(v) => json::u(v as u64),
        None => J::Null,
    }
}

/// Swap-out rate (pages/s) between two records, when both are known.
pub fn swapout_rate(a: &SysRec, b: &SysRec) -> Option<f64> {
    let (x, y) = (crate::ring::known(a.swapouts)?, crate::ring::known(b.swapouts)?);
    let dt = b.t_ms.checked_sub(a.t_ms)? as f64 / 1000.0;
    if dt <= 0.0 || y < x {
        return None;
    }
    Some((y - x) as f64 / dt)
}

/// One system record as JSON; unknown values are null.
pub fn sys_json(r: &SysRec) -> J {
    json::obj(vec![
        ("t", json::u(r.t_ms)),
        ("load", json::arr(r.load.iter().map(|x| opt_f(*x)).collect())),
        ("pressure", json::s(crate::sample::pressure_name(r.pressure))),
        ("thermal", if r.thermal == 255 { J::Null } else { json::u(r.thermal as u64) }),
        ("swap_used_mb", opt_u(r.swap_used_mb)),
        ("swapouts", opt_u(r.swapouts)),
        ("mem_used_mb", opt_u(r.mem_used_mb)),
        ("mem_available_mb", opt_u(r.mem_available_mb)),
        ("disk_free_pct", opt_f(r.disk_free_pct)),
        ("nprocs", json::u(r.nprocs as u64)),
        ("late_ms", json::u(r.late_ms as u64)),
        ("flags", json::u(r.flags as u64)),
        ("power", json::s(crate::ffi::power::source_name(r.power_source()))),
        ("low_power", r.low_power().map(json::b).unwrap_or(J::Null)),
        ("new_procs_per_s", r.new_per_s().map(json::n).unwrap_or(J::Null)),
    ])
}

fn cell_f(x: f32, digits: usize) -> String {
    if x.is_nan() {
        "unknown".into()
    } else {
        format!("{x:.digits$}")
    }
}

fn cell_mb(x: u32) -> String {
    crate::ring::known(x).map(|v| format!("{v} MB")).unwrap_or_else(|| "unknown".into())
}

/// Keep at most `max` records, evenly spaced.
pub fn downsample<T: Clone>(v: &[T], max: usize) -> Vec<T> {
    if v.len() <= max || max == 0 {
        return v.to_vec();
    }
    let step = v.len() as f64 / max as f64;
    (0..max).map(|i| v[(i as f64 * step) as usize].clone()).collect()
}

pub fn record_json(ring: &Ring, from: u64, to: u64) -> J {
    let sys = ring.read_sys(from, to);
    let procs = ring.read_proc(from, to);
    let (cpu, mem) = top(&procs, 15);
    json::obj(vec![
        ("from", json::u(from)),
        ("to", json::u(to)),
        ("samples", json::u(sys.len() as u64)),
        ("system", json::arr(downsample(&sys, 360).iter().map(sys_json).collect())),
        ("top_cpu", json::arr(cpu.iter().map(top_row_json).collect())),
        ("top_mem", json::arr(mem.iter().map(top_row_json).collect())),
    ])
}

/// The last hour (or `from`..) as two short series for the menu bar app's
/// graphs (`top`'s `series`): `sys`, system records evenly downsampled to
/// at most `max` points (load, memory used and total, swap used, free disk;
/// null when unknown), and `cpu`, each process record's recorded processes'
/// CPU summed, as a percent of all cores (`ncpu` from the system records;
/// null when no record says how many cores there are). The record keeps the
/// top 15 processes by CPU, memory and disk I/O, so `cpu` is what those
/// used: close to the machine's total when it is busy, a little under it
/// when the load is spread over many small processes.
pub fn series_json(sys: &[SysRec], procs: &[ProcRec], max: usize) -> J {
    let ncpu = sys.iter().rev().map(|r| r.ncpu).find(|&n| n > 0);
    let opt_mb = |x: u32| crate::ring::known(x).map(|v| json::u(v as u64)).unwrap_or(J::Null);
    let sysj: Vec<J> = downsample(sys, max)
        .iter()
        .map(|r| {
            json::obj(vec![
                ("t", json::u(r.t_ms)),
                ("load", opt_f(r.load[0])),
                ("mem_used_mb", opt_mb(r.mem_used_mb)),
                ("mem_total_mb", opt_mb(r.mem_total_mb)),
                ("swap_used_mb", opt_mb(r.swap_used_mb)),
                ("disk_free_mb", opt_mb(r.disk_free_mb)),
                ("disk_free_pct", opt_f(r.disk_free_pct)),
            ])
        })
        .collect();
    let cpuj: Vec<J> = downsample(procs, max)
        .iter()
        .map(|r| {
            let sum: f64 = r.procs.iter().map(|e| e.cpu_pct as f64).filter(|c| c.is_finite()).sum();
            let pct = ncpu.map(|n| json::n((sum / n as f64 * 10.0).round() / 10.0)).unwrap_or(J::Null);
            json::obj(vec![("t", json::u(r.t_ms)), ("pct", pct)])
        })
        .collect();
    json::obj(vec![("ncpu", ncpu.map(|n| json::u(n as u64)).unwrap_or(J::Null)), ("sys", json::arr(sysj)), ("cpu", json::arr(cpuj))])
}

fn md_sys_table(sys: &[SysRec], rows: usize) -> String {
    let mut s = String::from("| time | load 1/5/15 | memory | swap used | swap-outs/s | available RAM | free disk | processes | new procs/s | power | timer late |\n|---|---|---|---|---|---|---|---|---|---|---|\n");
    let picked = downsample(sys, rows);
    for (i, r) in picked.iter().enumerate() {
        let rate = if i > 0 { swapout_rate(&picked[i - 1], r) } else { None };
        s.push_str(&format!(
            "| {} | {} / {} / {} | {} | {} | {} | {} | {}% | {} | {} | {} | {} ms |\n",
            fmt_time(r.t_ms),
            cell_f(r.load[0], 1),
            cell_f(r.load[1], 1),
            cell_f(r.load[2], 1),
            crate::sample::pressure_name(r.pressure),
            cell_mb(r.swap_used_mb),
            rate.map(|x| format!("{x:.0}")).unwrap_or_else(|| "unknown".into()),
            cell_mb(r.mem_available_mb),
            cell_f(r.disk_free_pct, 1),
            r.nprocs,
            r.new_per_s().map(|x| format!("{x:.0}")).unwrap_or_else(|| "unknown".into()),
            power_cell(r),
            r.late_ms
        ));
    }
    s
}

fn power_cell(r: &SysRec) -> String {
    let src = crate::ffi::power::source_name(r.power_source());
    match r.low_power() {
        Some(true) => format!("{src}, Low Power"),
        Some(false) => src.to_string(),
        None => format!("{src}, LPM unknown"),
    }
}

fn md_top(procs: &[ProcRec]) -> String {
    let (cpu, mem) = top(procs, 10);
    let mut s = String::from("### By CPU (average over the window)\n\n| program | pid | user | avg CPU | peak CPU | peak memory |\n|---|---|---|---|---|---|\n");
    for r in &cpu {
        s.push_str(&format!("| {} | {} | {} | {:.1}% | {:.0}% | {} MB |\n", r.name, r.pid, r.uid, r.avg_cpu, r.max_cpu, r.max_mem_mb));
    }
    s.push_str("\n### By memory (peak)\n\n| program | pid | user | peak memory | avg CPU |\n|---|---|---|---|---|\n");
    for r in &mem {
        s.push_str(&format!("| {} | {} | {} | {} MB | {:.1}% |\n", r.name, r.pid, r.uid, r.max_mem_mb, r.avg_cpu));
    }
    s
}

fn md_findings(f: &[&Finding]) -> String {
    if f.is_empty() {
        return "None.\n".into();
    }
    let mut s = String::new();
    for x in f {
        s.push_str(&format!("- **{}** [{}] {} — since {} (`{}`)\n", x.level.name(), x.id, x.title, fmt_time(x.opened_ms), x.fp));
        if let Some(t) = crate::who::part_of(&x.detail) {
            s.push_str(&format!("  - {t}\n"));
        }
    }
    s
}

/// Who held the pressured resource last, as the record has it: the newest
/// "Top memory: …" / "Top CPU: …" in an event (a possible hang, a confirmed
/// emergency), else in an open finding's detail (load, memory pressure, swap
/// growth).
fn last_top(ev: &[Event], open: &[&Finding]) -> Option<String> {
    if let Some((t, x)) = ev.iter().rev().find_map(|e| crate::who::part_of(&e.msg).map(|x| (e.t_ms, x))) {
        return Some(format!("{x} (at {})", fmt_hm(t)));
    }
    open.iter()
        .filter_map(|f| crate::who::part_of(&f.detail).map(|x| (f.seen_ms, x, f.check.as_str())))
        .max_by_key(|x| x.0)
        .map(|(t, x, check)| format!("{x} (at {}, {check})", fmt_hm(t)))
}

/// The "Open record, last 30 minutes" report.
pub fn record_md(ring: &Ring, events_path: &str, open: &[&Finding], from: u64, to: u64) -> String {
    let sys = ring.read_sys(from, to);
    let procs = ring.read_proc(from, to);
    let ev = read_events(events_path, from, Level::Info, 200);
    let mut s = format!("# Celador record: {} to {}\n\n", fmt_time(from), fmt_time(to));
    s.push_str(&format!("{} system samples, {} process samples.\n\n## System\n\n", sys.len(), procs.len()));
    s.push_str(&md_sys_table(&sys, 30));
    s.push_str("\n## Top processes\n\n");
    s.push_str(&md_top(&procs));
    s.push_str("\n## Open findings\n\n");
    s.push_str(&md_findings(open));
    s.push_str("\n## Events (info and above)\n\n");
    if ev.is_empty() {
        s.push_str("None.\n");
    }
    for e in ev {
        s.push_str(&format!("- {} {} {}: {}\n", fmt_hm(e.t_ms), e.level.name(), e.kind, e.msg));
    }
    s
}

/// Write postmortems/<date>.md covering the 15 minutes before `end_ms`.
pub fn write_postmortem(dir: &str, ring: &Ring, events_path: &str, open: &[&Finding], end_ms: u64, reason: &str, evidence: &[String]) -> std::io::Result<String> {
    let from = end_ms.saturating_sub(15 * 60_000);
    let sys = ring.read_sys(from, end_ms);
    let procs = ring.read_proc(from, end_ms);
    let ev = read_events(events_path, from, Level::Info, 500);
    let mut s = format!("# Postmortem: session ended {}\n\nClassification: {}.\n\n## Evidence used to classify the end\n\n", fmt_time(end_ms), reason);
    for e in evidence {
        s.push_str(&format!("- {e}\n"));
    }
    s.push('\n');
    s.push_str(&format!("Window: {} to {} ({} system samples, {} process samples).\n\n", fmt_time(from), fmt_time(end_ms), sys.len(), procs.len()));
    if let (Some(a), Some(b)) = (sys.first(), sys.last()) {
        let peak_load = sys.iter().map(|r| r.load[0]).filter(|x| !x.is_nan()).fold(0f32, f32::max);
        let peak_swap = sys.iter().filter_map(|r| crate::ring::known(r.swap_used_mb)).max();
        let crit = sys.iter().filter(|r| r.pressure == 4).count();
        let late = sys.iter().map(|r| r.late_ms).max().unwrap_or(0);
        s.push_str("## Summary\n\n");
        s.push_str(&format!("- Load went from {} to {}, peak {:.1}.\n", cell_f(a.load[0], 1), cell_f(b.load[0], 1), peak_load));
        s.push_str(&format!(
            "- Memory pressure critical in {crit} of {} samples. Swap used peak {}; swap went from {} to {}.\n",
            sys.len(),
            peak_swap.map(|v| format!("{v} MB")).unwrap_or_else(|| "unknown".into()),
            cell_mb(a.swap_used_mb),
            cell_mb(b.swap_used_mb)
        ));
        s.push_str(&format!("- Worst timer lateness {late} ms.\n"));
        let peak_new = sys.iter().filter_map(|r| r.new_per_s()).fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.max(x))));
        s.push_str(&format!("- New processes: peak {} a second.\n", peak_new.map(|x| format!("{x:.0}")).unwrap_or_else(|| "unknown".into())));
        let lpm_battery = sys.iter().filter(|r| r.power_source() == Some(2) && r.low_power() == Some(true)).count();
        s.push_str(&format!("- Power at the end: {}; on battery in Low Power Mode in {lpm_battery} of {} samples.\n", power_cell(b), sys.len()));
        let dbg = read_events(events_path, from, Level::Debug, 5000);
        let beat = dbg.iter().rev().find(|e| e.msg.starts_with("gateway heartbeat"));
        s.push_str(&format!("- Hermes gateway's last heartbeat seen: {}.\n", beat.map(|e| e.msg.trim_start_matches("gateway heartbeat ").to_string()).unwrap_or_else(|| "none in the window".into())));
        s.push_str(&format!("- Who held the pressured resource last: {}.\n\n", last_top(&ev, open).unwrap_or_else(|| "not recorded (no load, memory or swap warning, and no suspected hang)".into())));
    } else {
        s.push_str("No samples were recorded in this window.\n\n");
    }
    s.push_str("## Load, memory pressure and swap over time\n\n");
    s.push_str(&md_sys_table(&sys, 45));
    s.push_str("\n## Top processes\n\n");
    s.push_str(&md_top(&procs));
    s.push_str("\n## Findings open at the end\n\n");
    s.push_str(&md_findings(open));
    let pick = |k: &str| ev.iter().filter(|e| e.fp.starts_with(k) || e.kind == k).collect::<Vec<_>>();
    s.push_str("\n## Account switches\n\n");
    let sw: Vec<_> = ev.iter().filter(|e| e.msg.starts_with("Account on screen changed") || e.msg.starts_with("Repeated account switching")).collect();
    if sw.is_empty() {
        s.push_str("None.\n");
    }
    for e in sw {
        s.push_str(&format!("- {} {}\n", fmt_time(e.t_ms), e.msg));
    }
    s.push_str("\n## Power\n\n");
    let pw: Vec<_> = ev.iter().filter(|e| e.msg.starts_with("Power")).collect();
    if pw.is_empty() {
        s.push_str("No change in the window.\n");
    }
    for e in pw {
        s.push_str(&format!("- {} {}\n", fmt_time(e.t_ms), e.msg));
    }
    s.push_str("\n## Celador's own health\n\n");
    let h: Vec<_> = ev.iter().filter(|e| e.fp.starts_with("celador_health|")).collect();
    if h.is_empty() {
        s.push_str("No degradation recorded.\n");
    }
    for e in h {
        s.push_str(&format!("- {} {}\n", fmt_hm(e.t_ms), e.msg));
    }
    s.push_str("\n## Crash loops\n\n");
    let loops: Vec<_> = ev.iter().filter(|e| e.fp.starts_with("crash_loop|") || e.fp.starts_with("restart_loop|") || e.fp.starts_with("launchd_loop|")).collect();
    if loops.is_empty() {
        s.push_str("None.\n");
    }
    for e in loops {
        s.push_str(&format!("- {} {}\n", fmt_hm(e.t_ms), e.msg));
    }
    s.push_str("\n## Suspected and confirmed emergencies, force quits and suspends\n\n");
    let em = pick("emergency");
    if em.is_empty() {
        s.push_str("None.\n");
    }
    for e in em {
        s.push_str(&format!("- {} {}\n", fmt_hm(e.t_ms), e.msg));
    }
    s.push_str("\n## All events in the window\n\n");
    for e in &ev {
        s.push_str(&format!("- {} {} {}: {}\n", fmt_time(e.t_ms), e.level.name(), e.kind, e.msg));
    }
    std::fs::create_dir_all(dir)?;
    let path = format!("{dir}/{}.md", crate::util::fmt_file_stamp(end_ms));
    std::fs::write(&path, s)?;
    Ok(path)
}

/// Newest postmortem file, if any.
pub fn last_postmortem(dir: &str) -> Option<String> {
    let mut v = crate::util::glob_dir(dir, "*.md");
    v.sort();
    v.pop()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::{ProcEntry, ProcRec};

    #[test]
    fn top_aggregates() {
        let e = |pid, name: &str, cpu, mem| ProcEntry { pid, uid: 501, cpu_pct: cpu, threads: 1, mem_mb: mem, disk_kbps: 0, wakeups: 0, name: name.into() };
        let recs = vec![
            ProcRec { t_ms: 1, restricted: 0, procs: vec![e(1, "a", 100.0, 10), e(2, "b", 10.0, 900)] },
            ProcRec { t_ms: 2, restricted: 0, procs: vec![e(1, "a", 50.0, 20)] },
        ];
        let (cpu, mem) = top(&recs, 5);
        assert_eq!(cpu[0].name, "a");
        assert_eq!(cpu[0].avg_cpu, 75.0);
        assert_eq!(mem[0].name, "b");
    }

    #[test]
    fn the_series_sums_recorded_cpu_over_all_cores_and_keeps_unknown_as_null() {
        let e = |pid, cpu| ProcEntry { pid, uid: 501, cpu_pct: cpu, threads: 1, mem_mb: 1, disk_kbps: 0, wakeups: 0, name: "x".into() };
        let procs = vec![ProcRec { t_ms: 10, restricted: 0, procs: vec![e(1, 900.0), e(2, 180.0)] }];
        let sys = vec![SysRec { t_ms: 5, load: [3.0, 1.0, 1.0], ncpu: 18, mem_used_mb: 1000, mem_total_mb: 65536, swap_used_mb: crate::ring::UNKNOWN32, ..Default::default() }];
        let j = series_json(&sys, &procs, 120);
        assert_eq!(json::get_u64(&j, "ncpu"), Some(18));
        let cpu = json::get_arr(&j, "cpu").unwrap();
        assert_eq!(json::get_f64(&cpu[0], "pct"), Some(60.0));
        let s0 = &json::get_arr(&j, "sys").unwrap()[0];
        assert_eq!(json::get_u64(s0, "mem_total_mb"), Some(65536));
        assert_eq!(json::get(s0, "swap_used_mb"), Some(&J::Null));
        // No system record: the core count is unknown, so is the CPU share.
        let j = series_json(&[], &procs, 120);
        assert_eq!(json::get(&json::get_arr(&j, "cpu").unwrap()[0], "pct"), Some(&J::Null));
    }

    #[test]
    fn writes_a_postmortem_file() {
        let dir = std::env::temp_dir().join(format!("celador-pm-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut ring = Ring::open(&format!("{d}/ring.bin"), 100, 10).unwrap();
        for i in 0..20u64 {
            ring.push_sys(&SysRec { t_ms: 1_800_000_000_000 + i * 5000, load: [i as f32, 1.0, 1.0], pressure: 4, ..Default::default() });
        }
        let path = write_postmortem(&format!("{d}/postmortems"), &ring, &format!("{d}/events.log"), &[], 1_800_000_000_000 + 95_000, "test", &["evidence line".to_string()]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("Memory pressure critical in 20 of 20"));
        assert!(text.contains("peak 19.0"));
        assert_eq!(last_postmortem(&format!("{d}/postmortems")).unwrap(), path);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_postmortem_window_has_power_new_processes_the_gateway_heartbeat_and_account_switches() {
        use crate::events::EventLog;
        use crate::findings::{Event, Level};
        let dir = std::env::temp_dir().join(format!("celador-pm2-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let t0 = 1_800_000_000_000u64;
        let mut ring = Ring::open(&format!("{d}/ring.bin"), 100, 10).unwrap();
        for i in 0..20u64 {
            // On battery (2) in Low Power Mode (known + on); 600 new processes a second at the peak.
            let new_x10 = if i == 10 { 6000 } else { 900 };
            ring.push_sys(&SysRec { t_ms: t0 + i * 5000, load: [30.0, 26.0, 20.0], pressure: 1, power: 2 | 0b100 | 0b1000, new_x10, ..Default::default() });
        }
        let ev_path = format!("{d}/events.log");
        let mut log = EventLog::open(&ev_path, 1_000_000);
        log.append(&Event::new(t0 + 1_000, Level::Info, "info", "Power changed: battery, Low Power Mode on".into()));
        log.append(&Event::new(t0 + 20_000, Level::Debug, "debug", "gateway heartbeat (user 501): 2026-11-17 16:21:42".into()));
        for (k, (a, b)) in [("bob (502)", "alice (501)"), ("alice (501)", "bob (502)"), ("bob (502)", "alice (501)")].iter().enumerate() {
            log.append(&Event::new(t0 + 30_000 + k as u64 * 2_000, Level::Info, "info", format!("Account on screen changed: {a} → {b}")));
        }
        log.append(&Event::new(t0 + 34_001, Level::Info, "info", "Repeated account switching: 3 changes of the account on screen within 5 minutes".into()));
        drop(log);
        let path = write_postmortem(&format!("{d}/postmortems"), &ring, &ev_path, &[], t0 + 95_000, "test", &[]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("New processes: peak 600 a second"), "{text}");
        assert!(text.contains("on battery in Low Power Mode in 20 of 20 samples"), "{text}");
        assert!(text.contains("Hermes gateway's last heartbeat seen: (user 501): 2026-11-17 16:21:42"), "{text}");
        assert!(text.contains("Power changed: battery, Low Power Mode on"));
        assert!(text.matches("Account on screen changed").count() >= 3);
        assert!(text.contains("## Account switches") && text.contains("Repeated account switching: 3 changes"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_postmortem_says_who_held_the_pressured_resource() {
        use crate::events::EventLog;
        let dir = std::env::temp_dir().join(format!("celador-pm3-{}", std::process::id()));
        let d = dir.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let t0 = 1_800_000_000_000u64;
        let mut ring = Ring::open(&format!("{d}/ring.bin"), 100, 10).unwrap();
        for i in 0..20u64 {
            ring.push_sys(&SysRec { t_ms: t0 + i * 5000, load: [990.0, 800.0, 500.0], pressure: 2, ..Default::default() });
        }
        let f = Finding::from_json(&json::obj(vec![
            ("id", json::s("f430")),
            ("fingerprint", json::s("memory_pressure|memory|-|")),
            ("check", json::s("memory_pressure")),
            ("level", json::s("warning")),
            ("title", json::s("Memory pressure at warn for 5m; top: llama-server x2, colima, mago x5")),
            ("detail", json::s("Top memory: llama-server x2 (bob) 46.6 GB, colima (bob) 16.4 GB, mago x5 (bob) 17.0 GB")),
            ("seen_ms", json::u(t0 + 60_000)),
        ]))
        .unwrap();
        let ev_path = format!("{d}/events.log");
        // Only the finding: the summary names its top groups, and the
        // findings list repeats them under the finding.
        let path = write_postmortem(&format!("{d}/postmortems"), &ring, &ev_path, &[&f], t0 + 95_000, "test", &[]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("- Who held the pressured resource last: Top memory: llama-server x2 (bob) 46.6 GB, colima (bob) 16.4 GB, mago x5 (bob) 17.0 GB (at "), "{text}");
        assert!(text.contains(", memory_pressure).\n"), "{text}");
        assert!(text.contains("\n  - Top memory: llama-server x2"), "{text}");
        // A later possible hang event wins.
        let mut log = EventLog::open(&ev_path, 1_000_000);
        log.append(&Event::new(t0 + 80_000, Level::Warning, "emergency", "Possible hang: daemon starved. Top memory: llama-server x2 (bob) 47.0 GB".into()));
        drop(log);
        let path = write_postmortem(&format!("{d}/postmortems2"), &ring, &ev_path, &[&f], t0 + 95_000, "test", &[]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("- Who held the pressured resource last: Top memory: llama-server x2 (bob) 47.0 GB (at "), "{text}");
        let none = write_postmortem(&format!("{d}/postmortems3"), &ring, &format!("{d}/none.log"), &[], t0 + 95_000, "test", &[]).unwrap();
        assert!(std::fs::read_to_string(&none).unwrap().contains("Who held the pressured resource last: not recorded"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
