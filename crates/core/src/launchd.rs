//! launchd job files: which jobs exist, what they run, where they log.
//! Used for the known-service list, launchd crash loops, log following and
//! disable / re-enable.

use crate::plist::{self, PV};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LaunchItem {
    pub label: String,
    pub plist: String,
    /// Program path (Program or ProgramArguments[0]).
    pub program: String,
    pub args: Vec<String>,
    /// launchd relaunches it after it exits (KeepAlive true or a dict).
    pub keepalive: bool,
    pub run_at_load: bool,
    pub stdout: String,
    pub stderr: String,
    /// "system" or "gui/<uid>"
    pub domain: String,
}

impl LaunchItem {
    pub fn from_plist(path: &str, pv: &PV, domain: &str) -> Option<LaunchItem> {
        let label = pv.get("Label")?.as_str()?.to_string();
        let args: Vec<String> = pv
            .get("ProgramArguments")
            .and_then(|a| a.as_arr())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let program = pv
            .get("Program")
            .and_then(|p| p.as_str())
            .map(String::from)
            .or_else(|| args.first().cloned())
            .unwrap_or_default();
        let keepalive = match pv.get("KeepAlive") {
            Some(PV::Bool(b)) => *b,
            Some(PV::Dict(d)) => !d.is_empty(),
            _ => false,
        };
        Some(LaunchItem {
            label,
            plist: path.to_string(),
            program,
            args,
            keepalive,
            run_at_load: pv.get("RunAtLoad").and_then(|x| x.as_bool()).unwrap_or(false),
            stdout: pv.get("StandardOutPath").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            stderr: pv.get("StandardErrorPath").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            domain: domain.to_string(),
        })
    }

    /// The program a process of this job would show, for matching against
    /// the process table: for interpreters, the script argument.
    pub fn matches_process(&self, path: &str, args: Option<&str>) -> bool {
        if !self.program.is_empty() && self.program == path {
            return true;
        }
        if let Some(a) = args {
            if self.args.len() >= 2 && self.args.iter().skip(1).any(|x| x.starts_with('/') && a.contains(x.as_str())) {
                return true;
            }
        }
        false
    }
}

/// (folder, domain) pairs to scan. `dirs` overrides the defaults.
pub fn job_dirs(dirs: &[String], uids: &[u32]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if !dirs.is_empty() {
        for d in dirs {
            let domain = if d.contains("LaunchDaemons") {
                "system".to_string()
            } else {
                match owner_uid(d) {
                    Some(0) | None => "gui/501".to_string(),
                    Some(u) => format!("gui/{u}"),
                }
            };
            out.push((d.clone(), domain));
        }
        return out;
    }
    out.push(("/Library/LaunchDaemons".into(), "system".into()));
    for &u in uids {
        out.push(("/Library/LaunchAgents".into(), format!("gui/{u}")));
        if let Some(h) = crate::ffi::sys::home_of(u) {
            out.push((format!("{h}/Library/LaunchAgents"), format!("gui/{u}")));
        }
    }
    out
}

fn owner_uid(path: &str) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.uid())
}

pub fn scan(dirs: &[(String, String)]) -> Vec<LaunchItem> {
    let mut out: Vec<LaunchItem> = Vec::new();
    for (dir, domain) in dirs {
        for path in crate::util::glob_dir(dir, "*.plist") {
            if let Some(pv) = plist::read(&path) {
                if let Some(item) = LaunchItem::from_plist(&path, &pv, domain) {
                    if !out.iter().any(|x| x.label == item.label && x.domain == item.domain) {
                        out.push(item);
                    }
                }
            }
        }
    }
    out
}

/// Decode a launchd wait status into "exit 1" / "signal 9".
pub fn describe_status(st: i64) -> String {
    let st = st as i32;
    if st & 0x7f == 0 {
        format!("exit {}", (st >> 8) & 0xff)
    } else {
        format!("signal {}", st & 0x7f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn item_from_plist() {
        let xml = r#"<plist><dict><key>Label</key><string>a.b</string>
          <key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>/opt/x/server.py</string></array>
          <key>KeepAlive</key><true/><key>StandardErrorPath</key><string>/tmp/a.err</string></dict></plist>"#;
        let pv = plist::parse(xml.as_bytes()).unwrap();
        let it = LaunchItem::from_plist("/p.plist", &pv, "gui/501").unwrap();
        assert_eq!(it.program, "/usr/bin/python3");
        assert!(it.keepalive);
        assert_eq!(it.stderr, "/tmp/a.err");
        assert!(it.matches_process("/usr/bin/python3", None));
        assert!(it.matches_process("/opt/homebrew/bin/python3.12", Some("python3 /opt/x/server.py --port 1")));
        assert!(!it.matches_process("/bin/zsh", Some("zsh")));
    }
    #[test]
    fn statuses() {
        assert_eq!(describe_status(256), "exit 1");
        assert_eq!(describe_status(9), "signal 9");
    }
    #[test]
    fn scans_real_user_agents_without_error() {
        let dirs = job_dirs(&[], &[crate::ffi::sys::geteuid()]);
        let items = scan(&dirs);
        // Every item has a label; nothing panicked on real files.
        assert!(items.iter().all(|i| !i.label.is_empty()));
    }
}
