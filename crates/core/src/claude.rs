//! Which `claude` an account uses for Ask, Fix and Review with Claude
//! (SPEC "Assessment"): the path set for that account in the config, else
//! the first of ~/.local/bin/claude, /opt/homebrew/bin/claude and
//! /usr/local/bin/claude that exists, is executable and is owned by that
//! account or root. It is usable only if `claude --version` answers within
//! 10 s. Never the other account's `claude`, and never a PATH lookup.

use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The candidates for an account, in order: the configured path only, when
/// there is one.
pub fn candidates(account: &str, home: &str, configured: &[String]) -> Vec<String> {
    if let Some(p) = configured.iter().filter_map(|c| c.split_once(':')).find(|(a, _)| *a == account).map(|(_, p)| p.to_string()) {
        return vec![p];
    }
    vec![format!("{home}/.local/bin/claude"), "/opt/homebrew/bin/claude".into(), "/usr/local/bin/claude".into()]
}

/// Exists, executable, owned by `uid` or root (the file itself and, for a
/// symlink, its target).
pub fn acceptable(path: &str, uid: u32) -> Result<(), String> {
    let lm = std::fs::symlink_metadata(path).map_err(|e| format!("{path}: {}", if e.kind() == std::io::ErrorKind::NotFound { "not found".to_string() } else { e.to_string() }))?;
    let m = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    for (what, md) in [("it", &lm), ("its target", &m)] {
        if md.uid() != uid && md.uid() != 0 {
            return Err(format!("{path}: {what} is owned by uid {}, not by this account or root", md.uid()));
        }
    }
    if !m.is_file() || m.mode() & 0o111 == 0 {
        return Err(format!("{path}: not an executable file"));
    }
    Ok(())
}

/// `claude --version` within the timeout.
pub fn version(path: &str, timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(path).arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("{path} --version: {e}"))?;
    let t0 = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let mut out = String::new();
                if let Some(mut o) = child.stdout.take() {
                    use std::io::Read;
                    let _ = o.read_to_string(&mut out);
                }
                return if st.success() { Ok(out.trim().to_string()) } else { Err(format!("{path} --version failed ({st})")) };
            }
            Ok(None) if t0.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{path} --version didn't answer within {} s", timeout.as_secs()));
            }
            Err(e) => return Err(format!("{path}: {e}")),
        }
    }
}

/// The account's usable `claude` and its version, or why there is none.
pub fn resolve(account: &str, uid: u32, home: &str, configured: &[String]) -> Result<(String, String), String> {
    let mut why = Vec::new();
    for c in candidates(account, home, configured) {
        match acceptable(&c, uid).and_then(|_| version(&c, VERSION_TIMEOUT)) {
            Ok(v) => return Ok((c, v)),
            Err(e) => why.push(e),
        }
    }
    Err(format!("no usable `claude` for {account}: {}", why.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn configured_path_only_and_reasons() {
        let c = candidates("alice", "/Users/alice", &["bob:/x/claude".into(), "alice:/opt/c/claude".into()]);
        assert_eq!(c, vec!["/opt/c/claude".to_string()]);
        let c = candidates("bob", "/Users/bob", &[]);
        assert_eq!(c[0], "/Users/bob/.local/bin/claude", "the account's own home, never the other's");
        let d = std::env::temp_dir().join(format!("celador-claude-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let fake = d.join("claude");
        std::fs::write(&fake, "#!/bin/sh\necho '9.9.9 (Claude Code)'\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = crate::ffi::sys::geteuid();
        let cfg = vec![format!("me:{}", fake.display())];
        let (p, v) = resolve("me", me, "/nonexistent", &cfg).unwrap();
        assert_eq!(p, fake.to_str().unwrap());
        assert!(v.contains("9.9.9"));
        // Not executable: unavailable, with the reason.
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = resolve("me", me, "/nonexistent", &cfg).unwrap_err();
        assert!(e.contains("not an executable"), "{e}");
        // A --version that fails.
        std::fs::write(&fake, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(resolve("me", me, "/nonexistent", &cfg).unwrap_err().contains("failed"));
        // Owned by another user: refused (root-owned /bin/sh is fine to stat).
        if me != 0 {
            assert!(acceptable("/bin/sh", me).is_ok(), "root-owned is acceptable");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
