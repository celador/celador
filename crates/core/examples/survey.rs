//! Read-only survey of this Mac for building catalog.json: every running
//! program (path, user, signing) and every launchd job in the scanned
//! folders. `cargo run --release --example survey > survey.tsv`
use celador_core::ffi::{cs, proc as kp, sys};
use std::collections::BTreeMap;

fn main() {
    let mut k = kp::KinfoBuf::new();
    let n = k.refresh();
    let mut buf = [0u8; 4096];
    let mut by: BTreeMap<(String, u32), (u32, String)> = BTreeMap::new();
    let mut refused = 0;
    for i in 0..n {
        let ki = k.get(i);
        let path = kp::path(ki.pid, &mut buf).map(|s| s.to_string()).unwrap_or_else(|| format!("?{}", kp::comm_str(&ki.comm)));
        let s = cs::signing(ki.pid);
        if s.is_none() {
            refused += 1;
        }
        let sig = match s {
            Some(s) => format!("valid={} adhoc={} plat={} team={} ident={}", s.valid as u8, s.adhoc as u8, s.platform as u8, s.team, s.ident),
            None => "refused".into(),
        };
        let e = by.entry((path, ki.uid)).or_insert((0, sig));
        e.0 += 1;
    }
    for ((p, u), (c, s)) in &by {
        println!("P\t{c}\t{}\t{p}\t{s}", sys::user_name(*u).unwrap_or_else(|| u.to_string()));
    }
    let dirs = celador_core::launchd::job_dirs(&[], &[501, 502]);
    for it in celador_core::launchd::scan(&dirs) {
        let exists = it.program.starts_with('/') && std::path::Path::new(&it.program).exists();
        println!("L\t{}\t{}\t{}\t{}\texists={}", it.domain, it.label, it.plist, it.program, exists);
    }
    eprintln!("{n} processes, {} programs, csops refused {refused}", by.len());
}
