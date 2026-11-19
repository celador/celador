//! The client side of a Tidy handoff (SPEC "Leftovers of removed apps"): the
//! owning account's Celador (its menu bar app, or its CLI when that account
//! approved) runs each approved call as itself and reports with
//! `handoff_done`. Shared by the CLI and Celador.app, so both refuse the same
//! things.

use crate::json::{self, J};
use std::time::Duration;

/// `tidy` for this account: on PATH, else /usr/local/bin/tidy, else
/// ~/.local/bin/tidy; a regular executable owned by this user or root.
pub fn find_tidy(uid: u32, home: Option<&str>, path_env: &str) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let mut cands: Vec<String> = path_env.split(':').filter(|d| d.starts_with('/')).map(|d| format!("{d}/tidy")).collect();
    cands.push("/usr/local/bin/tidy".into());
    if let Some(h) = home {
        cands.push(format!("{h}/.local/bin/tidy"));
    }
    for c in cands {
        if let Ok(m) = std::fs::metadata(&c) {
            if m.is_file() && m.mode() & 0o111 != 0 && (m.uid() == uid || m.uid() == 0) {
                return Ok(c);
            }
        }
    }
    Err("no `tidy` found (PATH, /usr/local/bin/tidy, ~/.local/bin/tidy)".into())
}

/// The calls of a handoff push or reply, as argument lists.
pub fn calls_of(h: &J) -> Vec<Vec<String>> {
    json::get_arr(h, "calls")
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|c| match c {
            J::Array(a) => Some(a.iter().filter_map(|x| json::as_str(x).map(String::from)).collect()),
            _ => None,
        })
        .collect()
}

/// Only `paths add <path> ...` is ever run; anything else is refused.
pub fn call_allowed(c: &[String]) -> bool {
    c.first().map(String::as_str) == Some("paths") && c.get(1).map(String::as_str) == Some("add") && c.get(2).is_some_and(|p| p.starts_with('/'))
}

/// Run every call with `tidy` (60 s each, output capped). Returns whether
/// all of them succeeded and the text for `handoff_done`.
pub fn run_calls(tidy: Result<String, String>, calls: &[Vec<String>]) -> (bool, String) {
    let mut ok = true;
    let mut lines = Vec::new();
    match tidy {
        Err(e) => {
            ok = false;
            lines.push(e);
        }
        Ok(tidy) => {
            if calls.is_empty() {
                ok = false;
                lines.push("the handoff has no calls".into());
            }
            for c in calls {
                if !call_allowed(c) {
                    ok = false;
                    lines.push(format!("refused a call that isn't `tidy paths add <path>`: {c:?}"));
                    continue;
                }
                let (r, _) = super::run_capped(&tidy, c, Duration::from_secs(60), 64 * 1024);
                match r {
                    Ok(o) => lines.push(format!("tidy {}: {}", c.get(2).map(String::as_str).unwrap_or(""), o.trim())),
                    Err(e) => {
                        ok = false;
                        lines.push(e);
                    }
                }
            }
        }
    }
    (ok, lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_add_runs() {
        assert!(call_allowed(&["paths".into(), "add".into(), "/Users/x/Library/Caches/a".into(), "--mode".into(), "once".into()]));
        assert!(!call_allowed(&["paths".into(), "remove".into(), "/x".into()]));
        assert!(!call_allowed(&["clean".into()]));
        assert!(!call_allowed(&["paths".into(), "add".into(), "relative".into()]));
        let h = json::parse(r#"{"finding":"f1","calls":[["paths","add","/a"],["rm","-rf","/"]]}"#).unwrap();
        let calls = calls_of(&h);
        assert_eq!(calls.len(), 2);
        // A fake tidy that echoes; the bad call is refused, never run.
        let d = std::env::temp_dir().join(format!("celador-tidy-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let t = d.join("tidy");
        std::fs::write(&t, "#!/bin/sh\necho \"added $3\"\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (ok, text) = run_calls(Ok(t.to_str().unwrap().into()), &calls);
        assert!(!ok);
        assert!(text.contains("added /a"), "{text}");
        assert!(text.contains("refused a call"), "{text}");
        let uid = crate::ffi::sys::geteuid();
        assert_eq!(find_tidy(uid, None, d.to_str().unwrap()).unwrap(), t.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}
