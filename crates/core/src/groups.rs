//! Contributor groups for the emergency response: processes that belong
//! together, ranked and acted on as one.
//!
//! How a group is formed, in order of preference (SPEC "Contributor groups"):
//! 1. the resource coalition (proc_pidinfo PROC_PIDCOALITIONINFO). On this
//!    Mac it is readable for every process, any user, even unprivileged, and
//!    puts an app with its XPC helpers together: the colima VM's
//!    com.apple.Virtualization.VirtualMachine (under /System) shares limactl's
//!    coalition. A coalition whose owner is a terminal, a multiplexer, launchd
//!    itself or a never-kill system process is split by process tree instead
//!    (otherwise every shell job in Terminal would be one group).
//! 2. else the responsible process (responsibility_get_pid_responsible_for_pid)
//! 3. else the process tree under its topmost ancestor below launchd
//! 4. else (a lone orphan) the same program path and user.
//!
//! In dev mode only processes the test harness registered are grouped, by
//! process tree among themselves, else by path and user: their real coalition
//! is the harness's own (the Hermes worker), which must never be touched.
//!
//! A member on the never-kill list (or the protect list) counts toward its
//! group's size but is never signalled. A group with no member that may be
//! signalled is listed, never acted on.

use crate::classify;
use crate::config::Config;
use crate::emergency::KillPolicy;
use crate::sample::Proc;
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub key: String,
    /// "coalition", "responsible", "tree", "path" (how it was formed)
    pub how: &'static str,
    /// Index of the owner in the table.
    pub owner: usize,
    pub name: String,
    /// Every member (table indexes), owner included.
    pub members: Vec<usize>,
    /// Members that may be signalled (outside never-kill and protect).
    pub signal: Vec<usize>,
    /// Summed physical footprint, bytes.
    pub mem: u64,
    /// Summed CPU over the last 60 s, percent of one core.
    pub cpu: f64,
    /// Summed recent memory growth, bytes (from the leak history).
    pub growth: u64,
}

impl Group {
    pub fn actionable(&self) -> bool {
        !self.signal.is_empty()
    }
}

/// Names whose coalition is split by process tree: terminals, multiplexers,
/// remote shells, and launcher wrappers. On this Mac the Hermes gateway is
/// started by a launchd job running `osascript`, so its whole stack (the
/// gateway, every agent, their MCP servers and dev servers: ~60 processes)
/// shares the osascript coalition; split, the gateway's tree is one group.
pub const TERMINALS: &[&str] = &[
    "Terminal", "iTerm2", "iTerm", "ghostty", "Ghostty", "WezTerm", "wezterm-gui", "Alacritty", "alacritty", "kitty", "Warp", "stable",
    "Hyper", "tmux", "screen", "sshd", "sshd-session", "zellij", "Code Helper", "Electron", "osascript",
];

/// Wrappers between a terminal and a job: these never own a group.
pub const SHELLS: &[&str] = &["login", "zsh", "bash", "sh", "fish", "dash", "tcsh", "csh", "nu", "-zsh", "-bash", "tmux", "screen", "sudo"];

fn app_name(path: &str) -> Option<&str> {
    let i = path.find(".app/")?;
    let start = path[..i].rfind('/').map(|j| j + 1).unwrap_or(0);
    Some(&path[start..i])
}

/// Group name: the app the owner belongs to, else the owner's name (a
/// file named only by its version is named after its folder).
pub fn owner_name(p: &Proc) -> String {
    app_name(&p.path).map(String::from).unwrap_or_else(|| crate::util::program_name(&p.name, &p.path).to_string())
}

fn memory_growth(p: &Proc) -> u64 {
    let h = &p.st.leak;
    if h.n >= 2 {
        ((h.mem[h.n as usize - 1] as u64).saturating_sub(h.mem[0] as u64)) << 20
    } else {
        0
    }
}

fn may_signal(p: &Proc, cfg: &Config, policy: &KillPolicy) -> bool {
    !never_kill(p, cfg, policy) && policy.check(p).is_ok()
}

/// Never-kill (built-in folders and names, Celador, extra test paths) or
/// protected.
pub fn never_kill(p: &Proc, cfg: &Config, policy: &KillPolicy) -> bool {
    classify::never_kill_reason(p, policy.self_pid, &policy.protect).is_some() || cfg.never_kill_paths.iter().any(|x| !x.is_empty() && p.path.starts_with(x.as_str()))
}

/// Topmost ancestor of `i` that is still inside `inside` (and not a
/// shell/terminal wrapper when `skip_wrappers`), using the pid-sorted table.
fn tree_top(table: &[Proc], i: usize, inside: &dyn Fn(usize) -> bool, stop_at: &dyn Fn(usize) -> bool) -> usize {
    let mut cur = i;
    for _ in 0..64 {
        let pp = table[cur].ppid;
        if pp <= 1 {
            break;
        }
        let Ok(j) = table.binary_search_by_key(&pp, |q| q.pid) else { break };
        if !inside(j) || stop_at(j) {
            break;
        }
        cur = j;
    }
    cur
}

/// Build the groups. `table` must be sorted by pid.
pub fn build(table: &[Proc], cfg: &Config, policy: &KillPolicy, now_ms: u64) -> Vec<Group> {
    let n = table.len();
    let mut key_of: Vec<Option<(String, &'static str, usize)>> = vec![None; n];
    let skip = |p: &Proc| p.pid <= 1 || p.path.is_empty() && p.name.is_empty();

    if policy.dev {
        // Registered test processes only, grouped among themselves.
        let reg = |j: usize| policy.registered.contains(&(table[j].pid, table[j].start_us));
        for i in 0..n {
            if skip(&table[i]) || !reg(i) {
                continue;
            }
            let top = tree_top(table, i, &reg, &|_| false);
            let p = &table[top];
            key_of[i] = Some(if top != i || table.iter().enumerate().any(|(j, q)| j != i && reg(j) && q.ppid == table[i].pid) {
                (format!("tree:{}:{}", p.pid, p.start_us), "tree", top)
            } else {
                (format!("path:{}|{}", p.path, p.uid), "path", top)
            });
        }
    } else {
        // Coalition owners: earliest-started member whose parent is outside.
        let mut coal: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, p) in table.iter().enumerate() {
            if let (Some(c), false) = (p.coalition, skip(p)) {
                coal.entry(c).or_default().push(i);
            }
        }
        let mut coal_owner: HashMap<u64, usize> = HashMap::new();
        for (c, ms) in &coal {
            let roots = ms.iter().copied().filter(|&i| {
                let pp = table[i].ppid;
                !ms.iter().any(|&j| table[j].pid == pp)
            });
            if let Some(o) = roots.min_by_key(|&i| (table[i].start_us, table[i].pid)) {
                coal_owner.insert(*c, o);
            }
        }
        let is_wrapper = |j: usize| classify::name_in(&table[j].name, SHELLS);
        // Processes that others name as responsible own those groups.
        let responsible_for_others: std::collections::HashSet<i32> = table.iter().filter(|p| p.coalition.is_none()).filter_map(|p| p.responsible).collect();
        for i in 0..n {
            let p = &table[i];
            if skip(p) {
                continue;
            }
            if let Some(c) = p.coalition {
                let o = coal_owner[&c];
                let op = &table[o];
                let split = op.pid <= 1
                    || TERMINALS.iter().any(|t| *t == &*op.name || app_name(&op.path) == Some(t))
                    || (never_kill(op, cfg, policy) && classify::is_system_path(&op.path) && o != i && !coal[&c].iter().all(|&j| never_kill(&table[j], cfg, policy)));
                if !split {
                    key_of[i] = Some((format!("coalition:{c}"), "coalition", o));
                    continue;
                }
                // Split: the subtree under the terminal (skipping shells).
                let ms = &coal[&c];
                let inside = |j: usize| ms.contains(&j) && j != o;
                let top = tree_top(table, i, &inside, &|j| is_wrapper(j));
                if is_wrapper(top) && top == i {
                    continue; // a bare shell: not a contributor of its own
                }
                key_of[i] = Some((format!("tree:{}:{}", table[top].pid, table[top].start_us), "tree", top));
                continue;
            }
            if let Some(r) = p.responsible.or(if responsible_for_others.contains(&p.pid) { Some(p.pid) } else { None }) {
                if let Ok(j) = table.binary_search_by_key(&r, |q| q.pid) {
                    if table[j].pid > 1 {
                        key_of[i] = Some((format!("responsible:{}:{}", table[j].pid, table[j].start_us), "responsible", j));
                        continue;
                    }
                }
            }
            let top = tree_top(table, i, &|_| true, &|_| false);
            let has_kids = table.iter().any(|q| q.ppid == p.pid);
            key_of[i] = Some(if top != i || has_kids {
                (format!("tree:{}:{}", table[top].pid, table[top].start_us), "tree", top)
            } else {
                (format!("path:{}|{}", p.path, p.uid), "path", top)
            });
        }
    }

    let mut groups: Vec<Group> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    for i in 0..n {
        let Some((key, how, owner)) = key_of[i].clone() else { continue };
        let gi = *idx.entry(key.clone()).or_insert_with(|| {
            groups.push(Group {
                key: key.clone(),
                how,
                owner,
                name: owner_name(&table[owner]),
                members: vec![],
                signal: vec![],
                mem: 0,
                cpu: 0.0,
                growth: 0,
            });
            groups.len() - 1
        });
        let g = &mut groups[gi];
        let p = &table[i];
        g.members.push(i);
        if !p.restricted {
            g.mem += p.footprint;
            g.cpu += p.cpu_60s(now_ms).unwrap_or(p.cpu_pct);
            g.growth += memory_growth(p);
        }
        if may_signal(p, cfg, policy) {
            g.signal.push(i);
        }
    }
    // A protected or never-kill owner keeps its whole group untouched,
    // unless that group was split out of a terminal (owner = the job).
    for g in groups.iter_mut() {
        let o = &table[g.owner];
        if g.how == "coalition" && never_kill(o, cfg, policy) && !classify::is_system_path(&o.path) {
            g.signal.clear();
        }
        if policy.protect.iter().any(|x| x.as_str() == &*o.name || x.as_str() == &*o.path) {
            g.signal.clear();
        }
    }
    groups
}

/// Idle holders (SPEC "Info"): a group above the memory floor whose members
/// together used under `idle_holder_cpu_pct` of one core over at least
/// `idle_holder_s` (24 h). An info suggestion, never a warning, with Disable
/// startup item when its owner is a launchd job. A group with any member not
/// watched that long, or whose CPU is unknown (another user's process while
/// unprivileged), is skipped: unknown is not idle.
pub fn idle_holders(table: &[Proc], groups: &[Group], cfg: &Config, now_ms: u64, mem_total: u64, job_label: &dyn Fn(i32) -> Option<String>) -> Vec<crate::findings::Observation> {
    use crate::findings::{Level, Observation};
    let floor = crate::emergency::mem_floor(cfg, mem_total);
    // A catalog group (the iOS Simulator: its runtime's daemons, its apps,
    // CoreSimulator's services, in many coalitions) is judged as one.
    let mut merged: Vec<Group> = Vec::new();
    let mut by_name: HashMap<std::sync::Arc<str>, usize> = HashMap::new();
    for g in groups {
        let Some(name) = table[g.owner].st.group.clone() else { continue };
        let k = *by_name.entry(name.clone()).or_insert_with(|| {
            merged.push(Group { key: format!("catalog:{name}"), how: "catalog group", name: name.to_string(), members: vec![], signal: vec![], mem: 0, cpu: 0.0, growth: 0, ..g.clone() });
            merged.len() - 1
        });
        let m = &mut merged[k];
        m.members.extend_from_slice(&g.members);
        m.mem += g.mem;
    }
    let mut out = Vec::new();
    for g in groups.iter().filter(|g| table[g.owner].st.group.is_none()).chain(merged.iter()) {
        let catalog = g.how == "catalog group";
        if g.mem < floor {
            continue;
        }
        let mut cpu = 0.0;
        let mut since = 0u32;
        let mut known = true;
        for &m in &g.members {
            let p = &table[m];
            match (p.restricted, p.cpu_over(now_ms, cfg.idle_holder_s)) {
                (false, Some(c)) => {
                    cpu += c;
                    since = since.max(p.st.cpu_da.0);
                }
                _ => {
                    known = false;
                    break;
                }
            }
        }
        if !known || cpu >= cfg.idle_holder_cpu_pct {
            continue;
        }
        let o = &table[g.owner];
        let label = if catalog { None } else { job_label(o.pid) };
        let mut ob = Observation::new(
            "idle_holder",
            if catalog { &g.name } else { &o.name },
            Level::Info,
            format!("{} holds {} and has been idle since {}", g.name, crate::util::fmt_bytes(g.mem), crate::util::fmt_time(since as u64 * 1000)),
        )
        .detail(format!(
            "{} process(es), {:.2}% of one core on average · group by {}{}",
            g.members.len(),
            cpu,
            g.how,
            label.as_ref().map(|l| format!(" · launchd job {l}")).unwrap_or_default()
        ))
        .metric(g.mem as f64 / (1u64 << 20) as f64);
        ob.uid = o.uid;
        ob.pid = o.pid;
        ob.start_us = o.start_us;
        if let Some(l) = label {
            ob = ob.label(&l).action("disable");
        }
        out.push(ob);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use crate::findings::Level;
    use std::sync::Arc;

    const GB: u64 = 1 << 30;

    fn p(pid: i32, ppid: i32, name: &str, path: &str, coal: Option<u64>, mem_gb: f64) -> Proc {
        let mut x = Proc::fake(pid, name);
        x.ppid = ppid;
        x.path = Arc::from(path);
        x.coalition = coal;
        x.footprint = (mem_gb * GB as f64) as u64;
        x
    }

    fn policy() -> KillPolicy {
        KillPolicy { self_pid: 9, protect: vec![], dev: false, registered: HashSet::new() }
    }

    #[test]
    fn coalition_puts_the_vm_helper_with_its_owner() {
        let mut t = vec![
            p(998, 1, "colima", "/opt/homebrew/bin/colima", Some(1109), 0.05),
            p(2115, 1, "limactl", "/opt/homebrew/bin/limactl", Some(1109), 0.1),
            p(
                2366,
                1,
                "com.apple.Virtualization.VirtualMachine",
                "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine",
                Some(1109),
                1.6,
            ),
        ];
        t[0].start_us -= 100;
        let c = Config::default();
        let g = build(&t, &c, &policy(), 0);
        assert_eq!(g.len(), 1);
        let g = &g[0];
        assert_eq!(g.how, "coalition");
        assert_eq!(g.name, "colima");
        assert!(g.mem >= (1.7 * GB as f64) as u64, "the helper's memory counts toward its owner");
        let sig: Vec<i32> = g.signal.iter().map(|&i| t[i].pid).collect();
        assert_eq!(sig, vec![998, 2115], "the /System helper is never signalled");
    }

    #[test]
    fn terminal_coalition_is_split_per_job_and_shells_are_skipped() {
        let t = vec![
            p(500, 1, "Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", Some(5), 0.2),
            p(501, 500, "login", "/usr/bin/login", Some(5), 0.0),
            p(502, 501, "zsh", "/bin/zsh", Some(5), 0.0),
            p(503, 502, "xcodebuild", "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild", Some(5), 1.0),
            p(504, 503, "swift-frontend", "/Applications/Xcode.app/Contents/Developer/Toolchains/x/swift-frontend", Some(5), 1.5),
            p(505, 502, "node", "/opt/homebrew/bin/node", Some(5), 0.3),
        ];
        let g = build(&t, &Config::default(), &policy(), 0);
        let xb = g.iter().find(|x| x.members.iter().any(|&i| t[i].pid == 504)).unwrap();
        assert_eq!(xb.how, "tree");
        assert_eq!(t[xb.owner].pid, 503);
        assert_eq!(xb.members.len(), 2, "xcodebuild and its swift-frontend");
        assert!(g.iter().any(|x| t[x.owner].pid == 505));
        assert!(!g.iter().any(|x| x.members.iter().any(|&i| t[i].pid == 502)), "the shell owns nothing");
    }

    #[test]
    fn a_launcher_coalition_is_split_and_the_gateway_tree_is_one_group() {
        let t = vec![
            p(990, 1, "osascript", "/usr/bin/osascript", Some(9), 0.01),
            p(1033, 990, "python3", "/Users/alice/.hermes/tools/python/bin/python3", Some(9), 0.02),
            p(1947, 1033, "python3.14", "/Users/alice/.hermes/tools/python/bin/python3.14", Some(9), 0.6),
            p(2524, 1947, "node", "/Users/alice/.hermes/tools/node/bin/node", Some(9), 0.2),
            p(9592, 1, "celadord", "/Users/alice/code/celador/target/release/celadord", Some(9), 0.004),
        ];
        let g = build(&t, &Config::default(), &policy(), 0);
        let gw = g.iter().find(|x| x.members.iter().any(|&i| t[i].pid == 1947)).unwrap();
        assert_eq!((gw.how, t[gw.owner].pid), ("tree", 1033));
        assert_eq!(gw.members.len(), 3, "the gateway's tree, not the launcher's other children");
        assert!(!gw.members.iter().any(|&i| t[i].pid == 9592));
    }

    #[test]
    fn several_small_members_sum_and_a_group_is_formed_by_tree_without_coalitions() {
        let t: Vec<Proc> = std::iter::once(p(100, 1, "launchd_sim", "/Library/Developer/CoreSimulator/x/launchd_sim", None, 0.2))
            .chain((0..14).map(|k| p(101 + k, 100, &format!("sim{k}"), "/Library/Developer/CoreSimulator/x/app", None, 0.2)))
            .collect();
        let g = build(&t, &Config::default(), &policy(), 0);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].how, "tree");
        assert_eq!(g[0].members.len(), 15);
        assert!(g[0].mem > 2 * GB);
    }

    #[test]
    fn responsible_process_then_path_and_user() {
        let mut a = p(10, 1, "helper", "/opt/x/helper", None, 0.5);
        a.responsible = Some(20);
        let b = p(20, 1, "Owner", "/Applications/Owner.app/Contents/MacOS/Owner", None, 0.5);
        let c1 = p(30, 1, "node", "/opt/homebrew/bin/node", None, 0.5);
        let c2 = p(31, 1, "node", "/opt/homebrew/bin/node", None, 0.5);
        let t = vec![a, b, c1, c2];
        let g = build(&t, &Config::default(), &policy(), 0);
        let r = g.iter().find(|x| x.how == "responsible").unwrap();
        assert_eq!(r.name, "Owner");
        let n = g.iter().find(|x| x.how == "path").unwrap();
        assert_eq!(n.members.len(), 2, "two lone orphans of the same program and user");
    }

    #[test]
    fn dev_mode_groups_only_registered_processes() {
        let mut t = vec![
            p(40, 1, "harness", "/tmp/harness", Some(9), 0.1),
            p(41, 40, "owner", "/tmp/owner", Some(9), 0.5),
            p(42, 41, "kid", "/tmp/kid", Some(9), 0.5),
            p(43, 41, "helper", "/tmp/nk/helper", Some(9), 1.0),
        ];
        t.sort_by_key(|x| x.pid);
        let mut pol = policy();
        pol.dev = true;
        for x in &t[1..] {
            pol.registered.insert((x.pid, x.start_us));
        }
        let mut c = Config::default();
        c.never_kill_paths = vec!["/tmp/nk/".into()];
        let g = build(&t, &c, &pol, 0);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].name, "owner");
        assert_eq!(g[0].members.len(), 3, "not the unregistered harness");
        assert_eq!(g[0].signal.len(), 2, "the never-kill helper counts but isn't signalled");
        assert_eq!(g[0].mem, 2 * GB);
    }

    #[test]
    fn a_group_with_only_never_kill_members_is_not_actionable() {
        let t = vec![p(60, 1, "VirtualMachine", "/System/Library/x/VM", Some(3), 4.0)];
        let g = build(&t, &Config::default(), &policy(), 0);
        assert!(!g[0].actionable());
    }

    #[test]
    fn an_idle_group_above_the_floor_is_an_info_suggestion_never_a_warning() {
        let cfg = Config::default();
        let now = 1_800_000_000_000u64;
        let day_ago = (now / 1000) as u32 - 90_000;
        let mut mlx = p(500, 1, "python3.14", "/Users/alice/.local/bin/python3.14", None, 18.7);
        mlx.cpu_ns = 500_000_000_000;
        mlx.st.cpu_da = (day_ago, 0); // 500 s CPU in 25 h: 0.56% of one core
        let mut busy = p(600, 1, "node", "/opt/homebrew/bin/node", None, 3.0);
        busy.cpu_ns = 9_000_000_000_000;
        busy.st.cpu_da = (day_ago, 0);
        let mut young = p(700, 1, "java", "/usr/bin/java", None, 4.0);
        young.st.cpu_da = ((now / 1000) as u32 - 3600, 0);
        let mut t = vec![mlx, busy, young];
        t.sort_by_key(|x| x.pid);
        let g = build(&t, &cfg, &policy(), now);
        let o = idle_holders(&t, &g, &cfg, now, 64 * GB, &|pid| (pid == 500).then(|| "ai.elier.mlx".to_string()));
        assert_eq!(o.len(), 1, "{o:?}");
        assert_eq!(o[0].level, Level::Info);
        assert!(o[0].title.starts_with("python3.14 holds 18.7 GB and has been idle since"), "{}", o[0].title);
        assert_eq!(o[0].label, "ai.elier.mlx");
        assert!(o[0].actions.contains(&"disable"));
    }

    #[test]
    fn a_catalog_group_is_one_idle_holder_line() {
        let cfg = Config::default();
        let now = 1_800_000_000_000u64;
        let day_ago = (now / 1000) as u32 - 90_000;
        let sim: Arc<str> = Arc::from("iOS Simulator (Xcode)");
        // Three simulator processes in three coalitions, 1.5 GB each: one line.
        let mut t: Vec<Proc> = (0..3)
            .map(|k| {
                let mut x = p(800 + k, 1, &format!("sim{k}"), &format!("/Library/Developer/PrivateFrameworks/CoreSimulator.framework/x/sim{k}"), Some(80 + k as u64), 1.5);
                x.st.cpu_da = (day_ago, 0);
                x.st.group = Some(sim.clone());
                x
            })
            .collect();
        t.sort_by_key(|x| x.pid);
        let g = build(&t, &cfg, &policy(), now);
        assert_eq!(g.len(), 3);
        let o = idle_holders(&t, &g, &cfg, now, 64 * GB, &|_| Some("com.example".to_string()));
        assert_eq!(o.len(), 1, "{o:?}");
        assert!(o[0].title.starts_with("iOS Simulator (Xcode) holds 4.5 GB and has been idle since"), "{}", o[0].title);
        assert_eq!(o[0].program, "iOS Simulator (Xcode)");
        assert!(o[0].label.is_empty() && !o[0].actions.contains(&"disable"));
        // Under the floor together: nothing.
        for x in t.iter_mut() {
            x.footprint = 100 << 20;
        }
        let g = build(&t, &cfg, &policy(), now);
        assert!(idle_holders(&t, &g, &cfg, now, 64 * GB, &|_| None).is_empty());
    }
}
