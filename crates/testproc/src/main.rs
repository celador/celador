//! celador-testproc: a sacrificial process for Celador's live tests.
//! Copies of this binary are given names like `node` or `colima` so the
//! daemon classifies them; the harness registers their pids.
//!
//!   celador-testproc burn [secs]          one core at 100%
//!   celador-testproc grow <mb_per_s> [max_mb] [secs]   touch new memory steadily
//!   celador-testproc hold <mb> [secs]     hold memory, idle
//!   celador-testproc sleep [secs]         idle
//!   celador-testproc orphan <mode> [args] start <mode> in a child and exit (the child is re-parented to launchd)
//!   celador-testproc spawn <exe> <n> <args...>  start n children of <exe> with <args>, print their pids, wait
//!   celador-testproc exit <code>          exit with <code> (a crash-looping launchd job)

use std::time::{Duration, Instant};

fn arg(i: usize, d: u64) -> u64 {
    std::env::args().nth(i).and_then(|s| s.parse().ok()).unwrap_or(d)
}

fn touch(v: &mut Vec<u8>, mb: u64) {
    let start = v.len();
    v.resize(start + (mb as usize) * 1024 * 1024, 0);
    for i in (start..v.len()).step_by(4096) {
        v[i] = 1;
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "sleep".into());
    match mode.as_str() {
        "burn" => {
            let end = Instant::now() + Duration::from_secs(arg(2, 3600));
            let mut x: u64 = 1;
            while Instant::now() < end {
                for _ in 0..1_000_000 {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                }
                std::hint::black_box(x);
            }
        }
        "grow" => {
            let rate = arg(2, 50);
            let max = arg(3, 4096);
            let end = Instant::now() + Duration::from_secs(arg(4, 3600));
            let mut v: Vec<u8> = Vec::new();
            while Instant::now() < end {
                if (v.len() as u64) < max * 1024 * 1024 {
                    touch(&mut v, rate);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            std::hint::black_box(&v);
        }
        "hold" => {
            let mut v: Vec<u8> = Vec::new();
            touch(&mut v, arg(2, 100));
            std::thread::sleep(Duration::from_secs(arg(3, 3600)));
            std::hint::black_box(&v);
        }
        "spawn" => {
            let exe = std::env::args().nth(2).expect("exe");
            let n = arg(3, 1);
            let rest: Vec<String> = std::env::args().skip(4).collect();
            let mut kids = Vec::new();
            for _ in 0..n {
                let c = std::process::Command::new(&exe).args(&rest).stdout(std::process::Stdio::null()).spawn().expect("spawn");
                println!("{}", c.id());
                kids.push(c);
            }
            use std::io::Write;
            let _ = std::io::stdout().flush();
            for mut c in kids {
                let _ = c.wait();
            }
        }
        "exit" => std::process::exit(arg(2, 1) as i32),
        "orphan" => {
            let me = std::env::current_exe().unwrap();
            let rest: Vec<String> = std::env::args().skip(2).collect();
            // The child must not hold our stdout: the caller reads it to EOF.
            // Never waited for on purpose: this process exits at once and
            // leaves the child an orphan (that is the fixture).
            #[allow(clippy::zombie_processes)]
            let child = std::process::Command::new(me)
                .args(&rest)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn");
            println!("{}", child.id());
        }
        _ => std::thread::sleep(Duration::from_secs(arg(2, 3600))),
    }
}
