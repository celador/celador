//! The signing team of a program file, read from its Mach-O code signature
//! (the CodeDirectory's team identifier), without running `codesign`. Used
//! by housekeeping to tell which installed apps could own a team-prefixed
//! Group Container. Reads at most a few KB of the file: the load commands
//! and the code directory. Anything unexpected is None.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_MAGIC: u32 = 0xfeed_face;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}
fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn be64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8).map(|x| u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]))
}

fn read_at(f: &mut File, off: u64, len: usize) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut v = vec![0u8; len];
    let mut got = 0;
    while got < len {
        match f.read(&mut v[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => return None,
        }
    }
    v.truncate(got);
    Some(v)
}

/// (team id, signing identifier) of the program, or None (unsigned, ad-hoc
/// with no team, unreadable, not Mach-O).
pub fn signing_ids(path: &str) -> Option<(String, String)> {
    let mut f = File::open(path).ok()?;
    let head = read_at(&mut f, 0, 4096)?;
    let magic = be32(&head, 0)?;
    // A universal binary: prefer the arm64 slice, else the first.
    let slice_off: u64 = if magic == FAT_MAGIC || magic == FAT_MAGIC_64 {
        let n = be32(&head, 4)? as usize;
        let wide = magic == FAT_MAGIC_64;
        let step = if wide { 32 } else { 20 };
        let mut first = None;
        let mut arm = None;
        for i in 0..n.min(16) {
            let at = 8 + i * step;
            let cpu = be32(&head, at)?;
            let off = if wide { be64(&head, at + 8)? } else { be32(&head, at + 8)? as u64 };
            first.get_or_insert(off);
            if cpu == CPU_TYPE_ARM64 {
                arm = Some(off);
            }
        }
        arm.or(first)?
    } else {
        0
    };
    let hdr = if slice_off == 0 { head } else { read_at(&mut f, slice_off, 4096)? };
    let m = le32(&hdr, 0)?;
    let hsize = match m {
        MH_MAGIC_64 => 32,
        MH_MAGIC => 28,
        _ => return None,
    };
    let ncmds = le32(&hdr, 16)? as usize;
    let sizeofcmds = le32(&hdr, 20)? as usize;
    if sizeofcmds > 1 << 20 {
        return None;
    }
    let cmds = if hsize + sizeofcmds <= hdr.len() { hdr[hsize..hsize + sizeofcmds].to_vec() } else { read_at(&mut f, slice_off + hsize as u64, sizeofcmds)? };
    let mut at = 0usize;
    let mut sig = None;
    for _ in 0..ncmds.min(512) {
        let cmd = le32(&cmds, at)?;
        let size = le32(&cmds, at + 4)? as usize;
        if cmd == LC_CODE_SIGNATURE {
            sig = Some((le32(&cmds, at + 8)? as u64, le32(&cmds, at + 12)? as usize));
            break;
        }
        if size < 8 {
            return None;
        }
        at += size;
    }
    let (dataoff, datasize) = sig?;
    if datasize > 4 << 20 {
        return None;
    }
    let blob = read_at(&mut f, slice_off + dataoff, datasize.min(64 * 1024))?;
    if be32(&blob, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = be32(&blob, 8)? as usize;
    for i in 0..count.min(64) {
        let ty = be32(&blob, 12 + i * 8)?;
        let off = be32(&blob, 16 + i * 8)? as usize;
        if ty != 0 {
            continue;
        }
        let cd = blob.get(off..)?;
        if be32(cd, 0)? != CSMAGIC_CODEDIRECTORY {
            return None;
        }
        let version = be32(cd, 8)?;
        let ident = cstr(cd, be32(cd, 20)? as usize).unwrap_or_default();
        let team = if version >= 0x20200 { be32(cd, 48).and_then(|t| if t == 0 { None } else { cstr(cd, t as usize) }) } else { None };
        return team.map(|t| (t, ident));
    }
    None
}

fn cstr(b: &[u8], at: usize) -> Option<String> {
    let s = b.get(at..)?;
    let end = s.iter().position(|&c| c == 0)?;
    std::str::from_utf8(&s[..end]).ok().filter(|t| !t.is_empty() && t.len() < 256).map(String::from)
}

/// The team id only.
pub fn team_id(path: &str) -> Option<String> {
    signing_ids(path).map(|x| x.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_and_garbage_have_no_team() {
        assert_eq!(team_id("/bin/ls"), None, "Apple's platform binaries carry no team id");
        assert_eq!(team_id("/etc/hosts"), None);
        assert_eq!(team_id("/nonexistent/celador"), None);
    }

    #[test]
    fn matches_codesign_on_installed_apps() {
        // Compare with `codesign -dv` on up to 3 third-party apps that are
        // installed here; skipped where there are none.
        let mut checked = 0;
        for app in crate::util::glob_dir("/Applications", "*.app") {
            if checked >= 3 {
                break;
            }
            let Some(pv) = crate::plist::read(&format!("{app}/Contents/Info.plist")) else { continue };
            let Some(exe) = pv.get("CFBundleExecutable").and_then(|v| v.as_str()) else { continue };
            let bin = format!("{app}/Contents/MacOS/{exe}");
            let out = std::process::Command::new("/usr/bin/codesign").args(["-dv", &bin]).output();
            let Ok(out) = out else { continue };
            let text = String::from_utf8_lossy(&out.stderr).to_string();
            let Some(team) = text.lines().find_map(|l| l.strip_prefix("TeamIdentifier=")).map(|t| t.trim().to_string()) else { continue };
            if team == "not set" {
                continue;
            }
            assert_eq!(team_id(&bin).as_deref(), Some(team.as_str()), "{bin}");
            checked += 1;
        }
    }
}
