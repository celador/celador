//! Code-signing identity of a running process, read from the kernel with
//! `csops` (no helper process): team id, signing identifier, cdhash and
//! whether it is ad-hoc signed. Used for verdict subjects: a signed update
//! from the same team and identifier keeps a verdict, a changed code hash of
//! an unsigned or ad-hoc program invalidates it.

const CS_OPS_STATUS: u32 = 0;
const CS_OPS_CDHASH: u32 = 5;
const CS_OPS_IDENTITY: u32 = 11;
const CS_OPS_TEAMID: u32 = 14;
const CS_VALID: u32 = 0x1;
const CS_ADHOC: u32 = 0x2;
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
const CS_LINKER_SIGNED: u32 = 0x0002_0000;

extern "C" {
    fn csops(pid: libc::pid_t, ops: u32, useraddr: *mut libc::c_void, usersize: libc::size_t) -> libc::c_int;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Signing {
    pub valid: bool,
    pub adhoc: bool,
    /// A platform binary: part of macOS, signed by Apple (CS_PLATFORM_BINARY).
    pub platform: bool,
    pub team: String,
    pub ident: String,
    /// Hex of the 20-byte code directory hash.
    pub cdhash: String,
}

impl Signing {
    /// Signed by an identified developer (or Apple): has a team or is a
    /// platform binary with an identifier, and isn't ad-hoc.
    pub fn signed(&self) -> bool {
        self.valid && !self.adhoc && !self.ident.is_empty()
    }
}

fn blob_string(pid: i32, op: u32) -> Option<String> {
    let mut buf = [0u8; 1024];
    // SAFETY: buf is valid for writes of buf.len() bytes; csops writes at
    // most usersize bytes.
    let r = unsafe { csops(pid, op, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if r != 0 {
        return None;
    }
    // A blob: 4-byte magic, 4-byte big-endian length, then a C string.
    let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let end = len.min(buf.len());
    if end <= 8 {
        return None;
    }
    let s = &buf[8..end];
    let s = &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())];
    Some(String::from_utf8_lossy(s).into_owned())
}

/// The signing identity of `pid`, or None when the kernel refuses.
pub fn signing(pid: i32) -> Option<Signing> {
    if pid <= 0 {
        // csops(0, ...) answers for the calling process, not kernel_task.
        return None;
    }
    let mut status: u32 = 0;
    // SAFETY: status is a valid u32 for csops to write.
    let r = unsafe { csops(pid, CS_OPS_STATUS, &mut status as *mut u32 as *mut libc::c_void, 4) };
    if r != 0 {
        return None;
    }
    let mut hash = [0u8; 20];
    // SAFETY: hash is valid for 20 bytes of writes.
    let h = unsafe { csops(pid, CS_OPS_CDHASH, hash.as_mut_ptr() as *mut libc::c_void, hash.len()) };
    let cdhash = if h == 0 { hash.iter().map(|b| format!("{b:02x}")).collect() } else { String::new() };
    let team = blob_string(pid, CS_OPS_TEAMID).unwrap_or_default();
    let platform = status & CS_PLATFORM_BINARY != 0;
    // The kernel doesn't keep CS_ADHOC in a running process's status on
    // this OS (checked against `codesign -dv`: an ad-hoc, linker-signed
    // Homebrew binary shows only CS_LINKER_SIGNED). Every Developer ID or
    // App Store signature carries a team id, and Apple's own binaries are
    // platform binaries, so: no team and not a platform binary = ad-hoc.
    let adhoc = status & (CS_ADHOC | CS_LINKER_SIGNED) != 0 || (team.is_empty() && !platform);
    Some(Signing { valid: status & CS_VALID != 0, adhoc, platform, team, ident: blob_string(pid, CS_OPS_IDENTITY).unwrap_or_default(), cdhash })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn own_process_has_a_cdhash() {
        let s = signing(std::process::id() as i32).expect("csops on self");
        // Test binaries are ad-hoc signed by the linker on Apple silicon.
        assert_eq!(s.cdhash.len(), 40, "{s:?}");
    }
}
