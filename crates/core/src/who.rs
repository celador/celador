//! Who holds the pressured resource: the top contributor groups (see
//! groups.rs), named in the load, memory pressure and swap growth findings,
//! the "Possible hang" text and the emergency events (SPEC "Contributor
//! groups"). Read-only: nothing here picks a group to act on.
//!
//! Memory: groups ranked by summed physical footprint plus recent growth,
//! shown by footprint. CPU: groups ranked by summed CPU over the last 60 s.
//! Groups with the same name and owner account are shown as one ("mago x5",
//! "llama-server x2"): to the owner they are the same program.

use crate::emergency::Resource;
use crate::findings::Observation;
use crate::groups::{owner_name, Group};
use crate::sample::Proc;
use crate::util::fmt_bytes;

/// How many groups a finding names.
pub const TOP: usize = 3;

/// Growth shown next to the size once it is at least this much.
const SHOW_GROWTH: u64 = 256 << 20;

/// The checks whose findings name the top groups, and the resource each
/// names them for.
pub const CHECKS: &[(&str, Resource)] = &[("memory_pressure", Resource::Memory), ("swap_growth", Resource::Memory), ("load", Resource::Cpu)];

/// One line of the "who": groups of one name and account, summed.
#[derive(Clone, Debug, PartialEq)]
pub struct Who {
    pub name: String,
    pub uid: u32,
    pub account: String,
    /// Processes of the group's own program (the "x5"); helpers don't count.
    pub n: usize,
    /// Groups merged into this line.
    pub groups: usize,
    pub mem: u64,
    pub growth: u64,
    pub cpu: f64,
    /// The first group's owner's program path (the menu bar app shows the
    /// app's icon when it is inside a bundle).
    pub path: String,
}

impl Who {
    fn rank(&self, r: Resource) -> f64 {
        match r {
            Resource::Memory => (self.mem + self.growth) as f64,
            Resource::Cpu => self.cpu,
        }
    }
    /// "mago x5"
    pub fn label(&self) -> String {
        if self.n > 1 {
            format!("{} x{}", self.name, self.n)
        } else {
            self.name.clone()
        }
    }
    /// "llama-server x2 (bob) 46.6 GB (+2.1 GB)" or "cargo (john) 850% CPU"
    pub fn text(&self, r: Resource) -> String {
        let size = match r {
            Resource::Memory if self.growth >= SHOW_GROWTH => format!("{} (+{} recently)", fmt_bytes(self.mem), fmt_bytes(self.growth)),
            Resource::Memory => fmt_bytes(self.mem),
            Resource::Cpu => format!("{:.0}% CPU", self.cpu),
        };
        format!("{} ({}) {size}", self.label(), self.account)
    }
}

/// The top `k` for `r`, largest first. `account` names a uid.
pub fn top(groups: &[Group], table: &[Proc], r: Resource, k: usize, account: &mut dyn FnMut(u32) -> String) -> Vec<Who> {
    let mut out: Vec<Who> = Vec::new();
    for g in groups {
        let uid = table[g.owner].uid;
        let n = g.members.iter().filter(|&&m| owner_name(&table[m]) == g.name).count().max(1);
        if let Some(w) = out.iter_mut().find(|w| w.name == g.name && w.uid == uid) {
            w.n += n;
            w.groups += 1;
            w.mem += g.mem;
            w.growth += g.growth;
            w.cpu += g.cpu;
        } else {
            out.push(Who { name: g.name.clone(), uid, account: String::new(), n, groups: 1, mem: g.mem, growth: g.growth, cpu: g.cpu, path: table[g.owner].path.to_string() });
        }
    }
    out.retain(|w| w.rank(r) > 0.0);
    out.sort_by(|a, b| b.rank(r).partial_cmp(&a.rank(r)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.name.cmp(&b.name)));
    out.truncate(k);
    for w in out.iter_mut() {
        w.account = account(w.uid);
    }
    out
}

/// One line as JSON, for the panel's share list (`top`'s `groups`).
pub fn to_json(w: &Who) -> crate::json::J {
    use crate::json;
    json::obj(vec![
        ("name", json::s(&w.name)),
        ("uid", json::u(w.uid as u64)),
        ("account", json::s(&w.account)),
        ("n", json::u(w.n as u64)),
        ("cpu", json::n((w.cpu * 10.0).round() / 10.0)),
        ("mem", json::u(w.mem)),
        ("path", json::s(&w.path)),
    ])
}

/// How many of a line's processes `top`'s groups list (the panel's confirm
/// menu shows at most 8 rows and "…and N more").
pub const PROCS: usize = 8;

/// The processes of `w`'s groups (same name and owner account, as `top`
/// merges them) that may be force quit: the groups' members outside the
/// never-kill and protect lists, further filtered by `may` (the daemon's
/// own force-quit rules). Largest first by `r`: (the first `k` table
/// indexes, how many in all).
pub fn procs(w: &Who, groups: &[Group], table: &[Proc], r: Resource, now_ms: u64, k: usize, may: &dyn Fn(&Proc) -> bool) -> (Vec<usize>, usize) {
    let mut out: Vec<usize> = groups.iter().filter(|g| g.name == w.name && table[g.owner].uid == w.uid).flat_map(|g| g.signal.iter().copied()).filter(|&i| may(&table[i])).collect();
    out.sort_unstable();
    out.dedup();
    let size = |i: usize| -> f64 {
        let p = &table[i];
        match r {
            Resource::Memory => p.footprint as f64,
            Resource::Cpu => p.cpu_60s(now_ms).unwrap_or(p.cpu_pct),
        }
    };
    out.sort_by(|&a, &b| size(b).partial_cmp(&size(a)).unwrap_or(std::cmp::Ordering::Equal).then(table[a].pid.cmp(&table[b].pid)));
    let n = out.len();
    out.truncate(k);
    (out, n)
}

/// One line as JSON with the processes the panel may force quit
/// (`procs`: pid, start_us, name, uid, cpu, mem; `procs_n`: how many in all).
pub fn to_json_with(w: &Who, procs: &[&Proc], procs_n: usize, now_ms: u64) -> crate::json::J {
    use crate::json;
    let mut j = to_json(w);
    let list = procs
        .iter()
        .map(|p| {
            let cpu = p.cpu_60s(now_ms).unwrap_or(p.cpu_pct);
            json::obj(vec![
                ("pid", json::i(p.pid as i64)),
                ("start_us", json::u(p.start_us)),
                ("name", json::s(crate::util::program_name(&p.name, &p.path))),
                ("uid", json::u(p.uid as u64)),
                ("cpu", if p.restricted { crate::json::J::Null } else { json::n((cpu * 10.0).round() / 10.0) }),
                ("mem", if p.restricted { crate::json::J::Null } else { json::u(p.footprint) }),
            ])
        })
        .collect();
    if let crate::json::J::Object(m) = &mut j {
        m.insert("procs".into(), json::arr(list));
        m.insert("procs_n".into(), json::u(procs_n as u64));
    }
    j
}

/// "Top memory: llama-server x2 (bob) 46.6 GB, colima (bob) 16.4 GB, mago x5 (bob) 17.0 GB"
pub fn detail(w: &[Who], r: Resource) -> String {
    if w.is_empty() {
        return String::new();
    }
    let what = match r {
        Resource::Memory => "memory",
        Resource::Cpu => "CPU",
    };
    format!("Top {what}: {}", w.iter().map(|x| x.text(r)).collect::<Vec<_>>().join(", "))
}

/// The title's short form: "top: llama-server x2, colima, mago x5". Names
/// only, so the title stays the same while the sizes move.
pub fn short(w: &[Who]) -> String {
    if w.is_empty() {
        return String::new();
    }
    format!("top: {}", w.iter().map(Who::label).collect::<Vec<_>>().join(", "))
}

/// The resource a check names its top groups for.
pub fn resource_of(check: &str) -> Option<Resource> {
    CHECKS.iter().find(|c| c.0 == check).map(|c| c.1)
}

/// Does any observation need the top groups (so the caller builds them only
/// then).
pub fn wanted(obs: &[Observation]) -> bool {
    obs.iter().any(|o| resource_of(o.check).is_some())
}

/// Name the top groups in each load, memory pressure and swap growth
/// observation: the short form at the end of the title, the full list as
/// its own " · " part of the detail (a line of its own in the menu).
pub fn annotate(obs: &mut [Observation], mem: &[Who], cpu: &[Who]) {
    for o in obs.iter_mut() {
        let Some(r) = resource_of(o.check) else { continue };
        let w = if r == Resource::Memory { mem } else { cpu };
        if w.is_empty() {
            continue;
        }
        o.title = format!("{}; {}", o.title, short(w));
        let d = detail(w, r);
        o.detail = if o.detail.is_empty() { d } else { format!("{} · {d}", o.detail) };
    }
}

/// The "Top memory: …" / "Top CPU: …" part of a detail or event text.
pub fn part_of(text: &str) -> Option<&str> {
    let i = text.find("Top memory: ").or_else(|| text.find("Top CPU: "))?;
    let rest = &text[i..];
    Some(rest.split(" · ").next().unwrap_or(rest).trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::emergency::KillPolicy;
    use crate::findings::Level;
    use std::collections::HashSet;
    use std::sync::Arc;

    const GB: u64 = 1 << 30;

    fn p(pid: i32, name: &str, path: &str, coal: Option<u64>, uid: u32, mem_gb: f64, cpu: f64) -> Proc {
        let mut x = Proc::fake(pid, name);
        x.path = Arc::from(path);
        x.coalition = coal;
        x.uid = uid;
        x.footprint = (mem_gb * GB as f64) as u64;
        x.cpu_pct = cpu;
        x
    }

    /// The 2026-11-20 near-hang, as groups: two llama-servers, the colima VM
    /// (its memory in Apple's Virtualization helper), five mago processes,
    /// and a busy but small cargo.
    fn table() -> Vec<Proc> {
        let mut t = vec![
            p(1200, "llama-server", "/opt/homebrew/bin/llama-server", Some(11), 502, 26.6, 40.0),
            p(1300, "llama-server", "/opt/homebrew/bin/llama-server", Some(12), 502, 20.0, 30.0),
            p(2115, "limactl", "/opt/homebrew/bin/limactl", Some(13), 502, 0.1, 5.0),
            p(
                2366,
                "com.apple.Virtualization.VirtualMachine",
                "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine",
                Some(13),
                502,
                16.3,
                120.0,
            ),
            p(4000, "cargo", "/Users/john/.cargo/bin/cargo", None, 501, 0.5, 900.0),
            p(4100, "rustc", "/Users/john/.rustup/toolchains/x/bin/rustc", None, 501, 1.0, 700.0),
        ];
        t[2].start_us -= 100; // limactl owns its coalition
        t[5].ppid = 4000;
        for k in 0..5 {
            t.push(p(5000 + k, "mago", "/Users/bob/.local/bin/mago", None, 502, 3.4, 20.0));
        }
        t.sort_by_key(|x| x.pid);
        t
    }

    fn names(uid: u32) -> String {
        match uid {
            501 => "john".into(),
            502 => "bob".into(),
            u => u.to_string(),
        }
    }

    fn who(r: Resource) -> Vec<Who> {
        let t = table();
        let pol = KillPolicy { self_pid: 9, protect: vec![], dev: false, registered: HashSet::new() };
        let g = crate::groups::build(&t, &Config::default(), &pol, 0);
        top(&g, &t, r, TOP, &mut names)
    }

    #[test]
    fn memory_pressure_names_the_top_3_groups_by_footprint_in_order() {
        let mem = who(Resource::Memory);
        let mut obs = vec![Observation::new("memory_pressure", "memory", Level::Warning, "Memory pressure at warn for 5m".into()).lasting(300)];
        annotate(&mut obs, &mem, &who(Resource::Cpu));
        let o = &obs[0];
        assert_eq!(o.title, "Memory pressure at warn for 5m; top: llama-server x2, mago x5, limactl", "{o:?}");
        assert_eq!(o.detail, "Top memory: llama-server x2 (bob) 46.6 GB, mago x5 (bob) 17.0 GB, limactl (bob) 16.4 GB");
        assert!(!o.detail.contains("cargo"), "the 4th group is not named");
        // The menu shows it as a line of its own; the postmortem finds it.
        assert_eq!(part_of(&format!("swap used 12 GB · {}", o.detail)), Some(o.detail.as_str()));
    }

    #[test]
    fn load_names_the_top_groups_by_cpu_and_swap_growth_by_memory() {
        let (mem, cpu) = (who(Resource::Memory), who(Resource::Cpu));
        let mut obs = vec![
            Observation::new("load", "load", Level::Warning, "Load 990 on 18 cores for 14m with memory pressure warn".into()).detail("1/5/15-minute load 990.0 / 800.0 / 500.0; warning above 72".into()),
            Observation::new("swap_growth", "swap", Level::Warning, "Swap grew 4.0 GB in 30m".into()).detail("swap used 9 GB".into()),
            Observation::new("disk", "disk", Level::Warning, "Free disk 8.0%".into()),
        ];
        annotate(&mut obs, &mem, &cpu);
        assert_eq!(obs[0].title, "Load 990 on 18 cores for 14m with memory pressure warn; top: cargo, limactl, mago x5");
        assert_eq!(
            obs[0].detail,
            "1/5/15-minute load 990.0 / 800.0 / 500.0; warning above 72 · Top CPU: cargo (john) 1600% CPU, limactl (bob) 125% CPU, mago x5 (bob) 100% CPU"
        );
        assert!(obs[1].detail.ends_with(" · Top memory: llama-server x2 (bob) 46.6 GB, mago x5 (bob) 17.0 GB, limactl (bob) 16.4 GB"), "{}", obs[1].detail);
        assert_eq!(obs[2].title, "Free disk 8.0%", "other checks are untouched");
        assert!(obs[2].detail.is_empty());
    }

    #[test]
    fn recent_growth_ranks_and_is_shown_and_nothing_measured_names_nobody() {
        let t = vec![p(10, "a", "/x/a", None, 501, 4.0, 0.0), p(20, "b", "/x/b", None, 501, 3.0, 0.0)];
        let pol = KillPolicy { self_pid: 9, protect: vec![], dev: false, registered: HashSet::new() };
        let mut g = crate::groups::build(&t, &Config::default(), &pol, 0);
        g.iter_mut().find(|x| x.name == "b").unwrap().growth = 2 * GB;
        let w = top(&g, &t, Resource::Memory, TOP, &mut names);
        assert_eq!(detail(&w, Resource::Memory), "Top memory: b (john) 3.0 GB (+2.0 GB recently), a (john) 4.0 GB");
        assert!(top(&g, &t, Resource::Cpu, TOP, &mut names).is_empty(), "no CPU measured: nobody is named");
        let mut obs = vec![Observation::new("load", "load", Level::Info, "Load 80 on 18 cores for 5m".into())];
        annotate(&mut obs, &w, &[]);
        assert_eq!(obs[0].title, "Load 80 on 18 cores for 5m");
    }

    #[test]
    fn a_line_lists_the_processes_celador_may_force_quit_biggest_first() {
        let t = table();
        let pol = KillPolicy { self_pid: 9, protect: vec![], dev: false, registered: HashSet::new() };
        let g = crate::groups::build(&t, &Config::default(), &pol, 0);
        let mem = top(&g, &t, Resource::Memory, TOP, &mut names);
        // llama-server x2: two groups merged into one line, both processes.
        let (idx, n) = procs(&mem[0], &g, &t, Resource::Memory, 0, PROCS, &|_| true);
        assert_eq!((idx.iter().map(|&i| t[i].pid).collect::<Vec<_>>(), n), (vec![1200, 1300], 2));
        // colima: limactl only; its VM's helper is under /System (never-kill).
        let colima = mem.iter().find(|w| w.name == "limactl").unwrap();
        let (idx, _) = procs(colima, &g, &t, Resource::Memory, 0, PROCS, &|_| true);
        assert_eq!(idx.iter().map(|&i| t[i].pid).collect::<Vec<_>>(), [2115]);
        // mago x5, capped: the first 2 of 5 (same size: by pid).
        let mago = mem.iter().find(|w| w.name == "mago").unwrap();
        let (idx, n) = procs(mago, &g, &t, Resource::Memory, 0, 2, &|_| true);
        assert_eq!((idx.iter().map(|&i| t[i].pid).collect::<Vec<_>>(), n), (vec![5000, 5001], 5));
        // The daemon's own rules filter further (dev mode: registered only).
        let (idx, n) = procs(&mem[0], &g, &t, Resource::Memory, 0, PROCS, &|p| p.pid == 1300);
        assert_eq!((idx.len(), n), (1, 1));
        // By CPU, the busiest first: cargo (900%) before its rustc (700%).
        let cpu = top(&g, &t, Resource::Cpu, TOP, &mut names);
        let (idx, _) = procs(&cpu[0], &g, &t, Resource::Cpu, 0, PROCS, &|_| true);
        assert_eq!(idx.iter().map(|&i| t[i].name.to_string()).collect::<Vec<_>>(), ["cargo", "rustc"]);
        let j = to_json_with(&cpu[0], &idx.iter().map(|&i| &t[i]).collect::<Vec<_>>(), 2, 0);
        let ps = crate::json::get_arr(&j, "procs").unwrap();
        assert_eq!(crate::json::get_i64(&ps[0], "pid"), Some(4000));
        assert_eq!(crate::json::get_u64(&ps[0], "start_us"), Some(t.iter().find(|x| x.pid == 4000).unwrap().start_us));
        assert_eq!(crate::json::get_u64(&j, "procs_n"), Some(2));
        assert_eq!(crate::json::get_str(&j, "name"), Some("cargo"), "the line's own fields stay");
    }
}
