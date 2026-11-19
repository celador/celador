//! Rough timing of each sampling step (cargo run --release --example bench).
use celador_core::ffi::{launch, proc as kp, sys};
use std::time::Instant;

fn main() {
    let tb = sys::timebase();
    let mut k = kp::KinfoBuf::new();
    for round in 0..3 {
        let t = Instant::now();
        let n = k.refresh();
        let t_kinfo = t.elapsed();
        let pids: Vec<i32> = (0..n).map(|i| k.get(i).pid).collect();
        let t = Instant::now();
        let mut ok = 0;
        for &p in &pids {
            if kp::rusage(p, tb).is_some() {
                ok += 1;
            }
        }
        let t_rusage = t.elapsed();
        let t = Instant::now();
        for &p in &pids {
            let _ = kp::threads(p);
        }
        let t_threads = t.elapsed();
        let mut fdb = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 4096];
        let t = Instant::now();
        for &p in &pids {
            let _ = kp::fd_count(p, &mut fdb);
        }
        let t_fds = t.elapsed();
        let mut pb = [0u8; 4096];
        let t = Instant::now();
        for &p in &pids {
            let _ = kp::path(p, &mut pb);
        }
        let t_path = t.elapsed();
        let t = Instant::now();
        let j = launch::jobs();
        let t_jobs = t.elapsed();
        let t = Instant::now();
        for &p in &pids {
            let _ = kp::kinfo_of(p);
        }
        let t_kinfo_each = t.elapsed();
        println!(
            "round {round}: {n} procs ({ok} measurable) kinfo_all {:?} rusage {:?} threads {:?} fds {:?} path {:?} jobs({}) {:?} kinfo_each {:?}",
            t_kinfo, t_rusage, t_threads, t_fds, t_path, j.len(), t_jobs, t_kinfo_each
        );
    }
}
