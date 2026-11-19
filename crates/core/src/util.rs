//! Time, duration and size formatting shared by the daemon and the CLI.

use crate::ffi::sys;

/// "2026-11-17 16:21:05" in local time.
pub fn fmt_time(ms: u64) -> String {
    let (y, mo, d, h, mi, s, _) = sys::local_time((ms / 1000) as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// "16:21" in local time.
pub fn fmt_hm(ms: u64) -> String {
    let (_, _, _, h, mi, _, _) = sys::local_time((ms / 1000) as i64);
    format!("{h:02}:{mi:02}")
}

/// "2026-11-17-1621" for file names.
pub fn fmt_file_stamp(ms: u64) -> String {
    let (y, mo, d, h, mi, _, _) = sys::local_time((ms / 1000) as i64);
    format!("{y:04}-{mo:02}-{d:02}-{h:02}{mi:02}")
}

/// Unix ms of the next local midnight after `ms`.
pub fn next_local_midnight(ms: u64) -> u64 {
    let (_, _, _, h, mi, s, _) = sys::local_time((ms / 1000) as i64);
    let secs_today = h as u64 * 3600 + mi as u64 * 60 + s as u64;
    let midnight_today = ms / 1000 - secs_today;
    // DST shifts are at most an hour; re-anchor once if we land at 23:00/01:00.
    let mut t = midnight_today + 86400;
    let (_, _, _, h2, _, _, _) = sys::local_time(t as i64);
    if h2 == 23 {
        t += 3600;
    } else if h2 == 1 {
        t -= 3600;
    }
    t * 1000
}

/// Parse "90s", "30m", "24h", "2d", or a bare number of seconds.
pub fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = match s.as_bytes()[s.len() - 1] {
        b's' => (&s[..s.len() - 1], 1),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        b'd' => (&s[..s.len() - 1], 86400),
        b'w' => (&s[..s.len() - 1], 7 * 86400),
        _ => (s, 1),
    };
    let v: f64 = num.trim().parse().ok()?;
    if v < 0.0 {
        return None;
    }
    Some((v * mult as f64) as u64)
}

/// "45s", "12m", "3h 5m", "2d 4h".
pub fn fmt_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{}h", secs / 3600)
        } else {
            format!("{}h {}m", secs / 3600, m)
        }
    } else {
        let h = (secs % 86400) / 3600;
        if h == 0 {
            format!("{}d", secs / 86400)
        } else {
            format!("{}d {}h", secs / 86400, h)
        }
    }
}

/// "512 KB", "1.4 GB".
pub fn fmt_bytes(b: u64) -> String {
    const K: f64 = 1024.0;
    let f = b as f64;
    if f < K * K {
        format!("{:.0} KB", f / K)
    } else if f < K * K * K {
        format!("{:.0} MB", f / K / K)
    } else {
        format!("{:.1} GB", f / K / K / K)
    }
}

pub fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// A version-like name: digits and dots only (`2.1.326`).
pub fn is_version(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit()) && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Folder names that say nothing about the program inside.
const GENERIC_DIRS: &[&str] = &["versions", "version", "current", "releases", "release", "bin", "sbin", "libexec", "lib", "build", "dist", "out", "MacOS", "Contents"];

/// A program's name for people: its file name, unless that is only a
/// version (Claude Code installs itself as `~/.local/share/claude/versions/
/// 2.1.326`): then the nearest folder above it that is neither a version
/// nor a generic folder (`claude`).
pub fn program_name<'a>(name: &'a str, path: &'a str) -> &'a str {
    if !is_version(name) {
        return name;
    }
    let mut it = path.rsplit('/');
    it.next();
    it.find(|d| !d.is_empty() && !d.starts_with('.') && !is_version(d) && !GENERIC_DIRS.contains(d)).unwrap_or(name)
}

/// Expand a leading "~/" against `home`.
pub fn expand_home(p: &str, home: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else {
        p.to_string()
    }
}

/// Simple glob: `*` matches any run of characters (no path semantics).
pub fn glob_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// List files in `dir` matching a `*` pattern on the file name.
pub fn glob_dir(dir: &str, pat: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if glob_match(pat, &name) {
                out.push(format!("{dir}/{name}"));
            }
        }
    }
    out.sort();
    out
}

/// Expand "dir/pattern" where only the last component may contain `*`.
pub fn glob_path(path: &str) -> Vec<String> {
    match path.rfind('/') {
        Some(i) if path[i + 1..].contains('*') => glob_dir(&path[..i], &path[i + 1..]),
        _ => {
            if std::path::Path::new(path).exists() {
                vec![path.to_string()]
            } else {
                vec![]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durations() {
        assert_eq!(parse_duration("24h"), Some(86400));
        assert_eq!(parse_duration("30m"), Some(1800));
        assert_eq!(parse_duration("90"), Some(90));
        assert_eq!(parse_duration("1.5h"), Some(5400));
        assert_eq!(parse_duration("x"), None);
        assert_eq!(fmt_duration(59), "59s");
        assert_eq!(fmt_duration(3700), "1h 1m");
        assert_eq!(fmt_duration(90000), "1d 1h");
    }
    #[test]
    fn globs() {
        assert!(glob_match("*.log", "gateway.log"));
        assert!(!glob_match("*.log", "gateway.log.1"));
        assert!(glob_match("mdworker*", "mdworker_shared"));
        assert!(glob_match("*", ""));
    }
    #[test]
    fn midnight_is_in_the_future_and_within_a_day() {
        let now = sys::now_ms();
        let m = next_local_midnight(now);
        assert!(m > now && m - now <= 25 * 3600 * 1000);
        let (_, _, _, h, mi, _, _) = sys::local_time((m / 1000) as i64);
        assert_eq!((h, mi), (0, 0));
    }
}
