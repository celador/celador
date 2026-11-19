//! File signals for the tier engine, read on the I/O thread (every file
//! read lives there): does the program still exist, who owns it, can a
//! non-root user write to it or a folder on its path, and which app bundle
//! it belongs to (its Info.plist's bundle id and name). Cached per program
//! file by the daemon, so the per-sample cost doesn't go up.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileInfo {
    pub exists: bool,
    /// The path with symlinks resolved (a launchd job's program, matched
    /// against the process table).
    pub real: Option<String>,
    pub owner: u32,
    /// The file or a folder on its path that a non-root user owns, or that
    /// anyone may write: "(path) is owned by alice".
    pub user_writable: Option<String>,
    /// The outermost .app bundle it lives in.
    pub app: Option<String>,
    pub app_exists: bool,
    pub bundle_id: Option<String>,
    pub app_name: Option<String>,
}

/// launchd runs a bare program name from its default PATH.
const LAUNCHD_PATH: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

#[derive(Default)]
pub struct Cache {
    apps: HashMap<String, (i64, Option<String>, Option<String>)>,
    users: HashMap<u32, String>,
}

pub fn outer_app(path: &str) -> Option<String> {
    path.find(".app/").map(|i| path[..i + 4].to_string()).or_else(|| path.ends_with(".app").then(|| path.to_string()))
}

fn user_name(c: &mut Cache, uid: u32) -> String {
    c.users.entry(uid).or_insert_with(|| crate::ffi::sys::user_name(uid).unwrap_or_else(|| uid.to_string())).clone()
}

/// Read the signals of one program file. `path` may be a bare name (a
/// launchd ProgramArguments[0]), looked up in launchd's default PATH.
pub fn file_info(path: &str, c: &mut Cache) -> FileInfo {
    let resolved = if path.starts_with('/') {
        path.to_string()
    } else {
        match LAUNCHD_PATH.iter().map(|d| format!("{d}/{path}")).find(|p| std::path::Path::new(p).exists()) {
            Some(p) => p,
            None => return FileInfo::default(),
        }
    };
    let mut fi = FileInfo::default();
    if let Ok(m) = std::fs::metadata(&resolved) {
        fi.exists = true;
        fi.owner = m.uid();
        fi.real = std::fs::canonicalize(&resolved).ok().map(|p| p.to_string_lossy().into_owned()).filter(|r| *r != path);
    }
    // The file and every folder above it (that exists).
    let mut p = resolved.as_str();
    loop {
        if let Ok(m) = std::fs::metadata(p) {
            let world = m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0;
            if m.uid() != 0 {
                let u = user_name(c, m.uid());
                fi.user_writable = Some(format!("{p} is owned by {u}"));
                break;
            }
            if world {
                fi.user_writable = Some(format!("anyone may write {p}"));
                break;
            }
        }
        match p.rfind('/') {
            Some(0) | None => break,
            Some(i) => p = &p[..i],
        }
    }
    if let Some(app) = outer_app(&resolved) {
        let mtime = std::fs::metadata(format!("{app}/Contents/Info.plist")).map(|m| m.mtime()).unwrap_or(-1);
        fi.app_exists = std::path::Path::new(&app).is_dir();
        let e = c.apps.entry(app.clone()).or_insert((i64::MIN, None, None));
        if e.0 != mtime {
            let pv = crate::plist::read(&format!("{app}/Contents/Info.plist"));
            let get = |k: &str| pv.as_ref().and_then(|p| p.get(k)).and_then(|v| v.as_str()).map(String::from);
            *e = (mtime, get("CFBundleIdentifier"), get("CFBundleDisplayName").or_else(|| get("CFBundleName")));
        }
        fi.bundle_id = e.1.clone();
        fi.app_name = e.2.clone();
        fi.app = Some(app);
    }
    fi
}

/// Does each app path exist? (for catalog entries' `app`)
pub fn apps_exist(apps: &[String]) -> Vec<(String, bool)> {
    apps.iter().map(|a| (a.clone(), std::path::Path::new(a).is_dir())).collect()
}

/// Parse `mdls -raw -nullMarker (null) -name kMDItemLastUsedDate a b ...`
/// output (NUL-separated, one value per app) into unix ms; None = unknown.
pub fn parse_last_used(apps: &[String], out: &str) -> Vec<(String, Option<u64>)> {
    let vals: Vec<&str> = out.split('\0').collect();
    apps.iter().enumerate().map(|(i, a)| (a.clone(), vals.get(i).and_then(|v| parse_mdls_date(v.trim())))).collect()
}

/// "2026-11-17 14:36:54 +0000" → unix ms.
pub fn parse_mdls_date(s: &str) -> Option<u64> {
    if s.is_empty() || s == "(null)" {
        return None;
    }
    let mut it = s.split(' ');
    let d = it.next()?;
    let t = it.next()?;
    let off = it.next().unwrap_or("+0000");
    let dp: Vec<i64> = d.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let tp: Vec<i64> = t.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if dp.len() != 3 || tp.len() != 3 || off.len() != 5 {
        return None;
    }
    let (y, m, dd) = (dp[0], dp[1], dp[2]);
    if !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let sign = if off.starts_with('-') { -1 } else { 1 };
    let oh: i64 = off[1..3].parse().ok()?;
    let om: i64 = off[3..5].parse().ok()?;
    let secs = days * 86_400 + tp[0] * 3600 + tp[1] * 60 + tp[2] - sign * (oh * 3600 + om * 60);
    (secs >= 0).then_some(secs as u64 * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_mdls_date("1970-01-02 00:00:00 +0000"), Some(86_400_000));
        assert_eq!(parse_mdls_date("2026-11-17 14:36:54 +0000"), Some(1_794_926_214_000));
        assert_eq!(parse_mdls_date("2026-11-17 09:36:54 -0500"), Some(1_794_926_214_000));
        assert_eq!(parse_mdls_date("(null)"), None);
        assert_eq!(parse_mdls_date("soon"), None);
        let r = parse_last_used(&["/A.app".into(), "/B.app".into()], "2026-11-17 14:36:54 +0000\0(null)");
        assert_eq!(r[0].1, Some(1_794_926_214_000));
        assert_eq!(r[1].1, None, "no date is unknown, not never");
    }

    #[test]
    fn real_files() {
        let mut c = Cache::default();
        let f = file_info("/bin/ls", &mut c);
        assert!(f.exists && f.owner == 0 && f.user_writable.is_none() && f.app.is_none(), "{f:?}");
        let f = file_info("ls", &mut c);
        assert!(f.exists, "a bare name is looked up in launchd's PATH");
        let f = file_info("/nonexistent/celador/x", &mut c);
        assert!(!f.exists);
        let f = file_info("/System/Applications/Calculator.app/Contents/MacOS/Calculator", &mut c);
        assert_eq!(f.app.as_deref(), Some("/System/Applications/Calculator.app"));
        assert_eq!(f.bundle_id.as_deref(), Some("com.apple.calculator"));
        // A program in a folder owned by this (non-root) user.
        let d = std::env::temp_dir().join(format!("celador-fi-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("tool");
        std::fs::write(&p, b"x").unwrap();
        let f = file_info(p.to_str().unwrap(), &mut c);
        if crate::ffi::sys::geteuid() != 0 {
            assert!(f.user_writable.is_some(), "{f:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(outer_app("/Applications/A.app/Contents/Frameworks/B.app/Contents/MacOS/B").as_deref(), Some("/Applications/A.app"));
    }
}
