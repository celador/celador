//! The root boundary for startup items: Celador only disables a launchd
//! plist it inventoried, in an allowed place, unchanged since, and only
//! re-enables a plist it disabled itself (SPEC "Rules for a root daemon").
//!
//! Disable moves the plist byte for byte into
//! `disabled/<domain>/<label>.plist` with a record of its original path,
//! owner, group, mode and hash. Re-enable puts back only that file, only if
//! its hash still matches, to its original path with its original owner,
//! group and mode, and never over something that now exists there.

use crate::json::{self, J};
use crate::sha256::sha256_hex;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

/// What Celador saw when it inventoried a plist.
#[derive(Clone, Debug, PartialEq)]
pub struct PlistId {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub hash: String,
}

/// A plist Celador disabled.
#[derive(Clone, Debug, PartialEq)]
pub struct Disabled {
    pub label: String,
    pub domain: String,
    pub original: PlistId,
    pub moved_to: String,
    pub t_ms: u64,
    pub by_uid: u32,
}

impl Disabled {
    pub fn to_json(&self) -> J {
        let o = &self.original;
        json::obj(vec![
            ("label", json::s(&self.label)),
            ("domain", json::s(&self.domain)),
            ("plist", json::s(&o.path)),
            ("uid", json::u(o.uid as u64)),
            ("gid", json::u(o.gid as u64)),
            ("mode", json::u(o.mode as u64)),
            ("hash", json::s(&o.hash)),
            ("size", json::u(o.size)),
            ("moved_to", json::s(&self.moved_to)),
            ("t_ms", json::u(self.t_ms)),
            ("by_uid", json::u(self.by_uid as u64)),
        ])
    }
    pub fn from_json(v: &J) -> Option<Disabled> {
        Some(Disabled {
            label: json::get_str(v, "label")?.into(),
            domain: json::get_str(v, "domain")?.into(),
            original: PlistId {
                path: json::get_str(v, "plist")?.into(),
                dev: 0,
                ino: 0,
                size: json::get_u64(v, "size").unwrap_or(0),
                mtime: 0,
                uid: json::get_u64(v, "uid")? as u32,
                gid: json::get_u64(v, "gid")? as u32,
                mode: json::get_u64(v, "mode")? as u32,
                hash: json::get_str(v, "hash")?.into(),
            },
            moved_to: json::get_str(v, "moved_to")?.into(),
            t_ms: json::get_u64(v, "t_ms").unwrap_or(0),
            by_uid: json::get_u64(v, "by_uid").unwrap_or(u32::MAX as u64) as u32,
        })
    }
}

/// Allowed places: /Library/LaunchAgents, /Library/LaunchDaemons, and each
/// configured account's ~/Library/LaunchAgents (`homes`). Never /System.
/// Returns the owning domain kind check: system jobs live in
/// /Library/LaunchDaemons; agents in a gui/<uid> domain.
pub fn allowed_place(path: &str, domain: &str, homes: &[(u32, String)], extra_dirs: &[String]) -> Result<(), String> {
    if path.starts_with("/System/") {
        return Err("never anything under /System".into());
    }
    if path.contains("/../") || path.contains("/./") {
        return Err("path is not canonical".into());
    }
    let dir = path.rsplit_once('/').map(|x| x.0).unwrap_or("");
    for d in extra_dirs {
        if dir == d.trim_end_matches('/') {
            return Ok(());
        }
    }
    if dir == "/Library/LaunchDaemons" {
        return if domain == "system" { Ok(()) } else { Err(format!("a daemon in /Library/LaunchDaemons belongs to the system domain, not {domain}")) };
    }
    if dir == "/Library/LaunchAgents" {
        return if domain.starts_with("gui/") { Ok(()) } else { Err(format!("an agent belongs to a gui/<uid> domain, not {domain}")) };
    }
    for (uid, h) in homes {
        if dir == format!("{h}/Library/LaunchAgents") {
            return if domain == format!("gui/{uid}") { Ok(()) } else { Err(format!("{path} belongs to gui/{uid}, not {domain}")) };
        }
    }
    Err(format!("{dir} is not a place Celador may change"))
}

/// Read and identify a plist without following symlinks. Refuses anything
/// that isn't a regular file, isn't owned by root or `owner_uid`, or sits
/// in a folder another user can write to.
pub fn identify(path: &str, owner_uid: Option<u32>) -> Result<(PlistId, Vec<u8>), String> {
    let lm = std::fs::symlink_metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if lm.file_type().is_symlink() {
        return Err(format!("{path} is a symlink"));
    }
    if !lm.file_type().is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| format!("{path}: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if m.dev() != lm.dev() || m.ino() != lm.ino() {
        return Err(format!("{path} changed while it was opened"));
    }
    if m.uid() != 0 && Some(m.uid()) != owner_uid {
        return Err(format!("{path} is owned by uid {}, not root or the account it belongs to", m.uid()));
    }
    // No folder on its path may be writable by another user.
    let mut dir = std::path::Path::new(path).parent();
    while let Some(d) = dir {
        if let Ok(dm) = std::fs::metadata(d) {
            let mode = dm.permissions().mode();
            let other_writable = mode & 0o002 != 0 && mode & 0o1000 == 0;
            let group_writable_foreign = mode & 0o020 != 0 && dm.gid() != 0 && dm.gid() != 80 && dm.gid() != 20;
            if other_writable || group_writable_foreign || (dm.uid() != 0 && Some(dm.uid()) != owner_uid) {
                return Err(format!("{} is writable by another user", d.display()));
            }
        }
        dir = d.parent();
    }
    let mut bytes = Vec::with_capacity(m.len() as usize);
    f.by_ref().take(1 << 20).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok((
        PlistId {
            path: path.into(),
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime: m.mtime(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.permissions().mode() & 0o7777,
            hash: sha256_hex(&bytes),
        },
        bytes,
    ))
}

/// Check that the plist is still what the inventory saw.
pub fn same(a: &PlistId, b: &PlistId) -> Result<(), String> {
    if (a.dev, a.ino) != (b.dev, b.ino) {
        return Err("it was replaced since Celador looked at it".into());
    }
    if a.size != b.size || a.mtime != b.mtime || a.hash != b.hash {
        return Err("its content changed since Celador looked at it".into());
    }
    Ok(())
}

fn label_ok(label: &str) -> bool {
    !label.is_empty() && label.len() < 200 && label.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
}

fn domain_dir(domain: &str) -> String {
    domain.replace('/', "-")
}

/// Move the inventoried plist into `disabled_dir`. The caller unloads the
/// job first (or after) in its own domain.
pub fn disable(seen: &PlistId, label: &str, domain: &str, owner_uid: Option<u32>, disabled_dir: &str, now_ms: u64, by_uid: u32) -> Result<Disabled, String> {
    if !label_ok(label) {
        return Err(format!("bad label `{label}`"));
    }
    let (cur, bytes) = identify(&seen.path, owner_uid)?;
    same(seen, &cur)?;
    let dir = format!("{disabled_dir}/{}", domain_dir(domain));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    let dst = format!("{dir}/{label}.plist");
    if std::fs::symlink_metadata(&dst).is_ok() {
        return Err(format!("{dst} already exists"));
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&dst).map_err(|e| format!("{dst}: {e}"))?;
    std::io::Write::write_all(&mut f, &bytes).map_err(|e| e.to_string())?;
    drop(f);
    std::fs::remove_file(&seen.path).map_err(|e| {
        let _ = std::fs::remove_file(&dst);
        format!("removing {}: {e}", seen.path)
    })?;
    Ok(Disabled { label: label.into(), domain: domain.into(), original: cur, moved_to: dst, t_ms: now_ms, by_uid })
}

/// Put a plist Celador disabled back where it was.
pub fn reenable(d: &Disabled) -> Result<(), String> {
    let o = &d.original;
    if let Ok(m) = std::fs::symlink_metadata(&o.path) {
        return Err(format!("something now exists at {} ({} bytes); not overwriting it", o.path, m.len()));
    }
    let lm = std::fs::symlink_metadata(&d.moved_to).map_err(|e| format!("{}: {e}", d.moved_to))?;
    if !lm.file_type().is_file() {
        return Err(format!("{} is not a regular file", d.moved_to));
    }
    let mut bytes = Vec::new();
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&d.moved_to)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if sha256_hex(&bytes) != o.hash {
        return Err("the disabled copy changed; not re-enabling it".into());
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(o.mode).custom_flags(libc::O_NOFOLLOW).open(&o.path).map_err(|e| format!("{}: {e}", o.path))?;
    std::io::Write::write_all(&mut f, &bytes).map_err(|e| e.to_string())?;
    drop(f);
    let _ = std::fs::set_permissions(&o.path, std::fs::Permissions::from_mode(o.mode));
    if crate::ffi::sys::geteuid() == 0 {
        crate::ffi::sock::set_mode_owner(&o.path, o.mode, Some(o.uid), Some(o.gid));
    }
    std::fs::remove_file(&d.moved_to).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> String {
        let d = std::env::temp_dir().join(format!("celador-guard-{}-{}", std::process::id(), rand_suffix()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d.to_string_lossy().into()
    }
    fn rand_suffix() -> u64 {
        crate::ffi::sys::uptime_ns()
    }
    fn me() -> Option<u32> {
        Some(crate::ffi::sys::geteuid())
    }

    #[test]
    fn places_and_domains() {
        let homes = vec![(501u32, "/Users/alice".to_string())];
        assert!(allowed_place("/Library/LaunchDaemons/x.plist", "system", &homes, &[]).is_ok());
        assert!(allowed_place("/Library/LaunchDaemons/x.plist", "gui/501", &homes, &[]).is_err(), "wrong domain");
        assert!(allowed_place("/Users/alice/Library/LaunchAgents/x.plist", "gui/501", &homes, &[]).is_ok());
        assert!(allowed_place("/Users/alice/Library/LaunchAgents/x.plist", "gui/502", &homes, &[]).is_err());
        assert!(allowed_place("/System/Library/LaunchDaemons/x.plist", "system", &homes, &[]).is_err());
        assert!(allowed_place("/tmp/x.plist", "system", &homes, &[]).is_err(), "outside the allowed places");
    }

    #[test]
    fn disable_and_reenable_keep_content_and_mode() {
        // macOS temp dirs live under /var/folders/..., whose parents are
        // root-owned; the test's own user owns the files.
        let d = tmp();
        let p = format!("{d}/t.plist");
        std::fs::write(&p, b"<plist>hello</plist>").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (seen, _) = identify(&p, me()).unwrap();
        let dis = disable(&seen, "ai.elier.celador.test.x", "gui/501", me(), &format!("{d}/disabled"), 5, 501).unwrap();
        assert!(!std::path::Path::new(&p).exists());
        assert!(dis.moved_to.ends_with("disabled/gui-501/ai.elier.celador.test.x.plist"));
        reenable(&dis).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"<plist>hello</plist>");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refusals() {
        let d = tmp();
        let p = format!("{d}/t.plist");
        std::fs::write(&p, b"one").unwrap();
        let l = format!("{d}/link.plist");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert!(identify(&l, me()).unwrap_err().contains("symlink"));
        let (seen, _) = identify(&p, me()).unwrap();
        // Changed content (and inode) since the inventory.
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"two!").unwrap();
        assert!(disable(&seen, "x.y", "gui/501", me(), &format!("{d}/disabled"), 0, 501).is_err());
        // Re-enable onto an occupied path is refused, and only a plist
        // Celador disabled (with a matching hash) goes back.
        let (seen2, _) = identify(&p, me()).unwrap();
        let dis = disable(&seen2, "x.y", "gui/501", me(), &format!("{d}/disabled"), 0, 501).unwrap();
        std::fs::write(&p, b"occupied").unwrap();
        assert!(reenable(&dis).unwrap_err().contains("not overwriting"));
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&dis.moved_to, b"tampered").unwrap();
        assert!(reenable(&dis).unwrap_err().contains("changed"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_others_can_write_is_refused() {
        let d = tmp();
        let sub = format!("{d}/open");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o777)).unwrap();
        let p = format!("{sub}/t.plist");
        std::fs::write(&p, b"x").unwrap();
        assert!(identify(&p, me()).unwrap_err().contains("writable by another user"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
