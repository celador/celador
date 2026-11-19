//! What a process is: system, never-kill, dev tool, simulator, VM, known
//! service, and its emergency kill tier.

use crate::config::Config;
use crate::launchd::LaunchItem;
use crate::sample::Proc;
use std::collections::HashSet;

/// Folders whose programs are never force quit (spec: never-kill list).
pub const NEVER_KILL_PREFIXES: &[&str] = &["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"];
pub const NEVER_KILL_NAMES: &[&str] = &["kernel_task", "launchd", "WindowServer", "loginwindow"];

/// Apple's own folders, for "user-owned non-app process" checks.
pub const SYSTEM_PREFIXES: &[&str] = &[
    "/System/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/sbin/",
    "/usr/bin/",
    "/bin/",
    "/Library/Apple/",
    "/private/var/db/",
    "/System/Volumes/Preboot/",
];

pub fn is_system_path(path: &str) -> bool {
    SYSTEM_PREFIXES.iter().any(|p| path.starts_with(p)) || path.contains("/Cryptexes/")
}

/// Celador's own programs.
pub fn is_celador(p: &Proc, self_pid: i32) -> bool {
    p.pid == self_pid
        || matches!(&*p.name, "celadord" | "celador" | "celador-app")
        || p.path.contains("/Celador.app/")
}

/// Why `p` must never be force quit, or None if it may be.
pub fn never_kill_reason(p: &Proc, self_pid: i32, protect: &[String]) -> Option<&'static str> {
    if p.pid <= 1 {
        return Some("pid 0/1");
    }
    if NEVER_KILL_NAMES.contains(&&*p.name) {
        return Some("system process");
    }
    if NEVER_KILL_PREFIXES.iter().any(|x| p.path.starts_with(x)) {
        return Some("lives in a system folder");
    }
    if p.path.is_empty() {
        return Some("program path unknown");
    }
    if is_celador(p, self_pid) {
        return Some("Celador itself");
    }
    if protect.iter().any(|x| x.as_str() == &*p.name || x.as_str() == &*p.path) {
        return Some("on the protect list");
    }
    None
}

/// `name` is one of `list`, allowing version suffixes (python3.12).
pub fn name_in<S: AsRef<str>>(name: &str, list: &[S]) -> bool {
    list.iter().any(|t| {
        let t = t.as_ref();
        name == t
            || (name.len() > t.len()
                && name.starts_with(t)
                && name[t.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

pub fn is_simulator(p: &Proc, cfg: &Config) -> bool {
    name_in(&p.name, &cfg.simulator_names) || p.path.contains("/CoreSimulator/") || p.path.contains("/Simulator.app/")
}

pub fn is_vm(p: &Proc, cfg: &Config) -> bool {
    name_in(&p.name, &cfg.tier3_names) || p.path.contains("Virtualization.VirtualMachine")
}

pub fn is_dev_tool(p: &Proc, cfg: &Config) -> bool {
    name_in(&p.name, &cfg.dev_tools) || is_simulator(p, cfg)
}

/// A dev tool whose parent has quit (re-parented to launchd), that is not
/// itself a launchd service.
pub fn is_orphan_dev(p: &Proc, cfg: &Config, known: bool) -> bool {
    p.ppid == 1 && p.uid >= 500 && is_dev_tool(p, cfg) && !known
}

/// Hermes processes: the gateway, its agents and Kanban workers.
pub fn is_hermes(p: &Proc, args: &str) -> bool {
    // ~/.hermes/cache holds scratch files and test copies, not Hermes itself.
    let path_says = !p.path.contains("/.hermes/cache/") && (p.path.contains("/.hermes/") || p.path.contains("hermes"));
    path_says || args.contains("hermes")
}

/// Emergency kill tier 1-3, or None (tier 4 candidates: everything else).
pub fn kill_tier(p: &Proc, cfg: &Config, args: &str, known: bool) -> Option<u8> {
    if is_orphan_dev(p, cfg, known) || is_simulator(p, cfg) {
        return Some(1);
    }
    if is_vm(p, cfg) {
        return Some(3);
    }
    if name_in(&p.name, &cfg.tier2_names) || is_hermes(p, args) {
        return Some(2);
    }
    None
}

const INTERPRETERS: &[&str] = &["python", "python3", "Python", "node", "ruby", "perl", "sh", "bash", "zsh", "bun", "deno"];

/// What an interpreter runs, for titles: `python3.14` running
/// `/…/bin/mlx_lm.server` or `-m mlx_lm.server` gives `mlx_lm.server`.
/// `args` is the space-joined command line. None for inline code (`-c`,
/// `-e`), a bare interpreter, or a program that isn't an interpreter.
pub fn script_name(name: &str, args: &str) -> Option<String> {
    if !name_in(name, INTERPRETERS) {
        return None;
    }
    let mut it = args.split_whitespace().skip(1);
    while let Some(a) = it.next() {
        match a {
            "-m" => return it.next().map(|m| m.chars().take(48).collect()),
            "-c" | "-e" | "--eval" | "-p" | "--print" => return None,
            // Options that take a value (python, node).
            "-X" | "-W" | "-r" | "--require" | "--import" | "--loader" => {
                it.next();
            }
            _ if a.starts_with('-') => {}
            _ => {
                let b = crate::util::basename(a);
                return (!b.is_empty()).then(|| b.chars().take(48).collect());
            }
        }
    }
    None
}

/// Programs that launchd runs on purpose (from the launchd folders).
#[derive(Default)]
pub struct KnownServices {
    programs: HashSet<String>,
    scripts: Vec<String>,
}

impl KnownServices {
    pub fn from_items(items: &[LaunchItem]) -> KnownServices {
        let mut k = KnownServices::default();
        for it in items {
            if !it.program.is_empty() {
                k.programs.insert(it.program.clone());
            }
            for a in it.args.iter().skip(1) {
                if a.starts_with('/') && !k.scripts.contains(a) {
                    k.scripts.push(a.clone());
                }
            }
        }
        k
    }

    pub fn needs_args(p: &Proc) -> bool {
        name_in(&p.name, INTERPRETERS)
    }

    /// `args` only matters for interpreters (python running a service script).
    pub fn is_known(&self, p: &Proc, args: Option<&str>) -> bool {
        if self.programs.contains(&*p.path) {
            return true;
        }
        if let Some(a) = args {
            return self.scripts.iter().any(|s| a.contains(s.as_str()));
        }
        false
    }

    pub fn len(&self) -> usize {
        self.programs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn p(name: &str, path: &str) -> Proc {
        let mut x = Proc::fake(500, name);
        x.path = Arc::from(path);
        x
    }

    #[test]
    fn names_the_script_an_interpreter_runs() {
        let mlx = "/Users/alice/.local/share/uv/tools/mlx-lm/bin/python /Users/alice/.local/bin/mlx_lm.server --model example-model --port 8899";
        assert_eq!(script_name("python3.14", mlx).as_deref(), Some("mlx_lm.server"));
        assert_eq!(script_name("python3.14", "python3 -u -m mlx_lm.server --port 8899").as_deref(), Some("mlx_lm.server"));
        assert_eq!(script_name("Python", "/Library/Frameworks/Python.framework/Python -X dev /opt/x/local_voice.py").as_deref(), Some("local_voice.py"));
        assert_eq!(script_name("node", "node --require ts-node/register /srv/app/server.js").as_deref(), Some("server.js"));
        assert_eq!(script_name("bash", "/bin/bash /Users/alice/bin/backup.sh").as_deref(), Some("backup.sh"));
        assert_eq!(script_name("python3", "python3 -c print(1)"), None);
        assert_eq!(script_name("node", "node"), None);
        assert_eq!(script_name("Example", "/Applications/Example.app/Contents/MacOS/Example /tmp/x"), None);
    }

    #[test]
    fn never_kill_list() {
        let none: Vec<String> = vec![];
        assert!(never_kill_reason(&Proc { pid: 1, ..p("launchd", "/sbin/launchd") }, 9, &none).is_some());
        assert!(never_kill_reason(&p("WindowServer", "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer"), 9, &none).is_some());
        assert!(never_kill_reason(&p("loginwindow", "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"), 9, &none).is_some());
        assert!(never_kill_reason(&p("logd", "/usr/libexec/logd"), 9, &none).is_some());
        assert!(never_kill_reason(&p("cfprefsd", "/usr/sbin/cfprefsd"), 9, &none).is_some());
        assert!(never_kill_reason(&p("mount", "/sbin/mount"), 9, &none).is_some());
        assert!(never_kill_reason(&p("celadord", "/usr/local/libexec/celadord"), 9, &none).is_some());
        let mut me = p("whatever", "/tmp/x");
        me.pid = 9;
        assert!(never_kill_reason(&me, 9, &none).is_some(), "own pid");
        assert!(never_kill_reason(&p("node", "/opt/homebrew/bin/node"), 9, &none).is_none());
        let protect = vec!["/opt/homebrew/bin/node".to_string()];
        assert_eq!(never_kill_reason(&p("node", "/opt/homebrew/bin/node"), 9, &protect), Some("on the protect list"));
    }

    #[test]
    fn tiers() {
        let c = Config::default();
        let mut orphan_node = p("node", "/opt/homebrew/bin/node");
        orphan_node.ppid = 1;
        assert_eq!(kill_tier(&orphan_node, &c, "", false), Some(1));
        assert_eq!(kill_tier(&orphan_node, &c, "", true), Some(2), "a launchd service is not a leftover");
        let mut child_node = orphan_node.clone();
        child_node.ppid = 4242;
        assert_eq!(kill_tier(&child_node, &c, "", false), Some(2));
        let mut sim = p("launchd_sim", "/Library/Developer/CoreSimulator/Volumes/x/launchd_sim");
        sim.ppid = 777;
        assert_eq!(kill_tier(&sim, &c, "", false), Some(1));
        let mut xb = p("xcodebuild", "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild");
        assert_eq!(kill_tier(&xb, &c, "", false), Some(1), "orphaned build tool is a leftover");
        xb.ppid = 600;
        assert_eq!(kill_tier(&xb, &c, "", false), Some(2));
        let mut py = p("python3.12", "/opt/homebrew/bin/python3.12");
        py.ppid = 50;
        assert_eq!(kill_tier(&py, &c, "", false), Some(2));
        let mut gw = p("Python", "/Library/Frameworks/Python.framework/Python");
        gw.ppid = 50;
        assert_eq!(kill_tier(&gw, &c, "python -m hermes_cli.main gateway", false), Some(2));
        assert_eq!(kill_tier(&p("colima", "/opt/homebrew/bin/colima"), &c, "", false), Some(3));
        assert_eq!(kill_tier(&p("Slack", "/Applications/Slack.app/Contents/MacOS/Slack"), &c, "", false), None);
    }

    #[test]
    fn version_suffixed_names() {
        let l = vec!["python3".to_string()];
        assert!(name_in("python3", &l) && name_in("python3.12", &l));
        assert!(!name_in("python3-config", &l));
    }

    #[test]
    fn known_services_by_program_and_script() {
        let it = LaunchItem {
            label: "ai.hermes.gateway".into(),
            plist: "/x.plist".into(),
            program: "/usr/bin/python3".into(),
            args: vec!["/usr/bin/python3".into(), "/Users/alice/.hermes/gateway.py".into()],
            keepalive: true,
            run_at_load: true,
            stdout: String::new(),
            stderr: String::new(),
            domain: "gui/501".into(),
        };
        let k = KnownServices::from_items(&[it]);
        let mut a = p("python3.12", "/opt/homebrew/bin/python3.12");
        assert!(KnownServices::needs_args(&a));
        assert!(k.is_known(&a, Some("python3 /Users/alice/.hermes/gateway.py")));
        assert!(!k.is_known(&a, Some("python3 other.py")));
        a.path = Arc::from("/usr/bin/python3");
        assert!(k.is_known(&a, None));
    }
}
