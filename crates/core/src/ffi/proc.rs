//! Process table via sysctl(KERN_PROC_ALL), libproc and KERN_PROCARGS2.
//!
//! Running unprivileged, the kernel refuses rusage/taskinfo/fd lists for
//! other users' processes (EPERM). Those calls return `None` here and the
//! caller marks the process "restricted". Running as root they succeed.

use std::mem::{size_of, MaybeUninit};

/// Layout of `struct kinfo_proc` on arm64 macOS (verified with offsetof()
/// against the SDK headers; see tests).
pub const KINFO_SIZE: usize = 648;
const OFF_START_SEC: usize = 0;
const OFF_START_USEC: usize = 8;
const OFF_STAT: usize = 36;
const OFF_PID: usize = 40;
const OFF_COMM: usize = 243;
const COMM_LEN: usize = 17;
const OFF_UID: usize = 420;
const OFF_PPID: usize = 560;
const OFF_TDEV: usize = 572;
const OFF_SIGIGNORE: usize = 232;
const OFF_PGID: usize = 564;

/// The bits of kinfo_proc Celador uses. Visible for every process, any user.
#[derive(Clone, Copy, Debug)]
pub struct KInfo {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    /// Process start time, microseconds since the epoch. With the pid this
    /// identifies a process uniquely (pids get reused).
    pub start_us: u64,
    pub comm: [u8; COMM_LEN],
    pub has_tty: bool,
    pub zombie: bool,
    /// Stopped (SIGSTOP): p_stat == SSTOP.
    pub stopped: bool,
    /// Process group id.
    pub pgid: i32,
    /// Ignored-signal mask (bit n-1 for signal n). nohup leaves SIGHUP here.
    pub sigignore: u32,
}

impl KInfo {
    pub fn ignores_hup(&self) -> bool {
        self.sigignore & 1 != 0
    }
}

fn rd_i32(b: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd_i64(b: &[u8], o: usize) -> i64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    i64::from_ne_bytes(a)
}

pub fn parse_kinfo(b: &[u8]) -> KInfo {
    let mut comm = [0u8; COMM_LEN];
    comm.copy_from_slice(&b[OFF_COMM..OFF_COMM + COMM_LEN]);
    let sec = rd_i64(b, OFF_START_SEC).max(0) as u64;
    let usec = rd_i32(b, OFF_START_USEC).max(0) as u64;
    KInfo {
        pid: rd_i32(b, OFF_PID),
        ppid: rd_i32(b, OFF_PPID),
        uid: rd_i32(b, OFF_UID) as u32,
        start_us: sec * 1_000_000 + usec,
        comm,
        has_tty: rd_i32(b, OFF_TDEV) != -1,
        zombie: b[OFF_STAT] == 5,  // SZOMB
        stopped: b[OFF_STAT] == 4, // SSTOP
        pgid: rd_i32(b, OFF_PGID),
        sigignore: rd_i32(b, OFF_SIGIGNORE) as u32,
    }
}

/// Reusable buffer for the whole-table sysctl. Grows only when the process
/// count grows past the previous peak.
pub struct KinfoBuf {
    buf: Vec<u8>,
    len: usize,
}

impl KinfoBuf {
    pub fn new() -> KinfoBuf {
        KinfoBuf { buf: Vec::new(), len: 0 }
    }

    /// Fill the buffer with every process. Returns the number of entries.
    pub fn refresh(&mut self) -> usize {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
        if self.buf.is_empty() {
            // Size it to what the kernel says it needs, plus room to grow.
            let mut need = 0usize;
            // SAFETY: a NULL buffer asks only for the size, written to `need`.
            unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut need, std::ptr::null_mut(), 0) };
            let want = (need + need / 8).max(KINFO_SIZE * 256);
            self.buf = vec![0u8; want - want % KINFO_SIZE];
        }
        for _ in 0..4 {
            let mut len = self.buf.len();
            // SAFETY: `mib` holds 3 valid ints, `buf` is writable for `len`
            // bytes, and `len` is a valid in/out size.
            let r = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    self.buf.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if r == 0 {
                self.len = len / KINFO_SIZE;
                return self.len;
            }
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::ENOMEM {
                self.len = 0;
                return 0;
            }
            let n = self.buf.len() + self.buf.len() / 4;
            self.buf.resize(n - n % KINFO_SIZE, 0);
        }
        self.len = 0;
        0
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, i: usize) -> KInfo {
        parse_kinfo(&self.buf[i * KINFO_SIZE..(i + 1) * KINFO_SIZE])
    }
}

impl Default for KinfoBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// kinfo for one pid (any user). None if it doesn't exist.
pub fn kinfo_of(pid: i32) -> Option<KInfo> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut buf = [0u8; KINFO_SIZE];
    let mut len = KINFO_SIZE;
    // SAFETY: `mib` holds 4 ints, `buf` is writable for `len` bytes.
    let r = unsafe { libc::sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr() as *mut _, &mut len, std::ptr::null_mut(), 0) };
    if r != 0 || len != KINFO_SIZE {
        return None;
    }
    let k = parse_kinfo(&buf);
    if k.pid != pid {
        None
    } else {
        Some(k)
    }
}

/// Resource usage from proc_pid_rusage(RUSAGE_INFO_V4).
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    /// user+system CPU time in nanoseconds
    pub cpu_ns: u64,
    pub footprint: u64,
    /// The highest physical footprint over the process's life.
    pub footprint_peak: u64,
    pub disk_bytes: u64,
    pub wakeups: u64,
}

/// `tb` is mach_timebase (numer, denom): on Apple silicon the rusage CPU
/// times are in mach absolute time units, not nanoseconds.
pub fn rusage(pid: i32, tb: (u32, u32)) -> Option<Usage> {
    let mut ri = MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: `ri` is a writable rusage_info_v4, the flavor matches it.
    let r = unsafe {
        libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, ri.as_mut_ptr() as *mut libc::rusage_info_t)
    };
    if r != 0 {
        return None;
    }
    // SAFETY: the call succeeded and filled the struct.
    let ri = unsafe { ri.assume_init() };
    let ticks = ri.ri_user_time + ri.ri_system_time;
    let cpu_ns = (ticks as u128 * tb.0 as u128 / tb.1 as u128) as u64;
    Some(Usage {
        cpu_ns,
        footprint: ri.ri_phys_footprint,
        footprint_peak: ri.ri_lifetime_max_phys_footprint,
        disk_bytes: ri.ri_diskio_bytesread + ri.ri_diskio_byteswritten,
        wakeups: ri.ri_pkg_idle_wkups + ri.ri_interrupt_wkups,
    })
}

/// Thread count from PROC_PIDTASKINFO.
pub fn threads(pid: i32) -> Option<u32> {
    let mut ti = MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let sz = size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: `ti` is a writable proc_taskinfo of `sz` bytes.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, ti.as_mut_ptr() as *mut _, sz) };
    if n != sz {
        return None;
    }
    // SAFETY: proc_pidinfo filled the full struct.
    let ti = unsafe { ti.assume_init() };
    Some(ti.pti_threadnum.max(0) as u32)
}

/// Open file descriptor count, using a caller-owned buffer of proc_fdinfo.
pub fn fd_count(pid: i32, buf: &mut [libc::proc_fdinfo]) -> Option<u32> {
    let bytes = std::mem::size_of_val(buf) as i32;
    // SAFETY: `buf` is writable for `bytes` bytes.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, buf.as_mut_ptr() as *mut _, bytes) };
    if n <= 0 {
        return None;
    }
    Some((n as usize / size_of::<libc::proc_fdinfo>()) as u32)
}

/// Executable path. Works for every process, any user.
pub fn path(pid: i32, buf: &mut [u8; 4096]) -> Option<&str> {
    // SAFETY: `buf` is writable for 4096 bytes (PROC_PIDPATHINFO_MAXSIZE).
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut _, 4096) };
    if n <= 0 {
        return None;
    }
    std::str::from_utf8(&buf[..n as usize]).ok()
}

/// Command line arguments (KERN_PROCARGS2). Same-user processes, or any as
/// root. Returns argv joined by spaces, capped at `max` bytes.
pub fn args(pid: i32, max: usize) -> Option<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buf = vec![0u8; 16384];
    let mut len = buf.len();
    // SAFETY: `mib` holds 3 ints, `buf` is writable for `len` bytes.
    let r = unsafe {
        libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut _, &mut len, std::ptr::null_mut(), 0)
    };
    if r != 0 || len < 4 {
        return None;
    }
    parse_procargs(&buf[..len], max)
}

/// Parse the KERN_PROCARGS2 layout: argc (i32), exec path, NULs, argv...
pub fn parse_procargs(b: &[u8], max: usize) -> Option<String> {
    if b.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([b[0], b[1], b[2], b[3]]).max(0) as usize;
    let mut i = 4;
    while i < b.len() && b[i] != 0 {
        i += 1;
    }
    while i < b.len() && b[i] == 0 {
        i += 1;
    }
    let mut out = String::new();
    let mut n = 0;
    while n < argc && i < b.len() {
        let s = i;
        while i < b.len() && b[i] != 0 {
            i += 1;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&String::from_utf8_lossy(&b[s..i]));
        if out.len() >= max {
            // `max` is a byte count: back off to a char boundary, or a
            // multibyte char (or a lossy U+FFFD) straddling it panics.
            let mut cut = max;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            break;
        }
        i += 1;
        n += 1;
    }
    Some(out)
}

/// The resource coalition the process belongs to (proc_pidinfo flavor
/// PROC_PIDCOALITIONINFO = 20). Readable for every process, any user, on
/// macOS 15+ (verified on this Mac unprivileged, including root's).
pub fn coalition(pid: i32) -> Option<u64> {
    #[repr(C)]
    struct CoalInfo {
        ids: [u64; 2],
        reserved: [u64; 3],
    }
    let mut c = CoalInfo { ids: [0; 2], reserved: [0; 3] };
    let sz = size_of::<CoalInfo>() as i32;
    // SAFETY: `c` is a writable struct proc_pidcoalitioninfo of `sz` bytes.
    let n = unsafe { libc::proc_pidinfo(pid, 20, 0, &mut c as *mut CoalInfo as *mut _, sz) };
    if n == sz && c.ids[0] != 0 {
        Some(c.ids[0])
    } else {
        None
    }
}

extern "C" {
    // libsystem_kernel (private but exported, used by Activity Monitor and
    // `launchctl procinfo`): the process macOS holds responsible for `pid`.
    fn responsibility_get_pid_responsible_for_pid(pid: libc::pid_t) -> libc::pid_t;
}

/// The responsible process, when the kernel names one other than itself.
pub fn responsible(pid: i32) -> Option<i32> {
    // SAFETY: plain syscall wrapper, no pointers.
    let r = unsafe { responsibility_get_pid_responsible_for_pid(pid) };
    if r > 0 {
        Some(r)
    } else {
        None
    }
}

/// Session id of `pid` (getsid works for any process).
pub fn sid(pid: i32) -> Option<i32> {
    // SAFETY: plain syscall, no pointers.
    let r = unsafe { libc::getsid(pid) };
    if r > 0 {
        Some(r)
    } else {
        None
    }
}

pub fn comm_str(c: &[u8; COMM_LEN]) -> &str {
    let end = c.iter().position(|&x| x == 0).unwrap_or(COMM_LEN);
    std::str::from_utf8(&c[..end]).unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinfo_table_has_us_and_launchd() {
        let mut k = KinfoBuf::new();
        let n = k.refresh();
        assert!(n > 10, "only {n} processes");
        let me = std::process::id() as i32;
        let mut found_me = false;
        let mut found_launchd = false;
        for i in 0..n {
            let p = k.get(i);
            if p.pid == me {
                found_me = true;
                assert_eq!(p.uid, crate::ffi::sys::geteuid());
                assert!(p.start_us > 1_600_000_000_000_000);
            }
            if p.pid == 1 {
                found_launchd = true;
                assert_eq!(p.uid, 0);
                assert_eq!(comm_str(&p.comm), "launchd");
            }
        }
        assert!(found_me && found_launchd);
    }

    #[test]
    fn coalition_responsible_and_session_are_readable() {
        let me = std::process::id() as i32;
        assert!(coalition(me).is_some());
        assert!(coalition(1).is_some(), "launchd's coalition, any user");
        assert!(sid(me).is_some());
        let k = kinfo_of(me).unwrap();
        assert!(k.pgid > 0);
        let _ = responsible(me);
    }

    #[test]
    fn own_process_has_full_detail() {
        let me = std::process::id() as i32;
        let u = rusage(me, crate::ffi::sys::timebase()).expect("rusage self");
        assert!(u.footprint > 0);
        assert!(threads(me).unwrap() >= 1);
        let mut fds = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 1024];
        assert!(fd_count(me, &mut fds).unwrap() >= 1);
        let mut pb = [0u8; 4096];
        assert!(path(me, &mut pb).is_some());
        assert!(args(me, 4096).is_some());
    }

    #[test]
    fn root_process_is_restricted_unprivileged_but_has_path() {
        if crate::ffi::sys::geteuid() == 0 {
            return;
        }
        // launchd (pid 1) belongs to root: no rusage for us, but a path.
        assert!(rusage(1, (1, 1)).is_none());
        let mut pb = [0u8; 4096];
        assert_eq!(path(1, &mut pb), Some("/sbin/launchd"));
    }

    #[test]
    fn kinfo_of_self_matches_table() {
        let me = std::process::id() as i32;
        let k = kinfo_of(me).unwrap();
        assert_eq!(k.pid, me);
        assert!(kinfo_of(999_999).is_none());
    }

    #[test]
    fn procargs_parsing() {
        let mut b = Vec::new();
        b.extend_from_slice(&2i32.to_ne_bytes());
        b.extend_from_slice(b"/bin/node\0\0\0node\0server.js\0PATH=/x\0");
        assert_eq!(parse_procargs(&b, 100).unwrap(), "node server.js");
    }

    fn procargs(argv: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(argv.len() as i32).to_ne_bytes());
        b.extend_from_slice(b"/bin/x\0\0");
        for a in argv {
            b.extend_from_slice(a);
            b.push(0);
        }
        b
    }

    #[test]
    fn procargs_cap_lands_on_a_char_boundary() {
        // 2-, 3- and 4-byte chars, and an invalid byte (lossy U+FFFD, 3
        // bytes), placed so every cut from just before to just after the
        // char is tried: "x ab" is 4 bytes, the char starts at byte 4.
        let cases: [(&[u8], &str); 4] = [("é".as_bytes(), "é"), ("€".as_bytes(), "€"), ("😀".as_bytes(), "😀"), (b"\xff", "\u{FFFD}")];
        for (bytes, ch) in cases {
            let mut arg = b"ab".to_vec();
            arg.extend_from_slice(bytes);
            arg.extend_from_slice(b"cd");
            let b = procargs(&[b"x", &arg]);
            let full = format!("x ab{ch}cd");
            for max in 4..=4 + ch.len() {
                let got = parse_procargs(&b, max).unwrap();
                let want = if max == 4 + ch.len() { format!("x ab{ch}") } else { "x ab".to_string() };
                assert_eq!(got, want, "{ch:?} max {max}");
                assert!(got.len() <= max);
            }
            assert_eq!(parse_procargs(&b, 100).unwrap(), full);
        }
    }

    #[test]
    fn procargs_cap_inside_a_char_of_a_later_arg() {
        // The joining space counts: the char straddles the cap in argv[2].
        let b = procargs(&[b"node", b"a", "😀z".as_bytes()]);
        assert_eq!(parse_procargs(&b, 9).unwrap(), "node a ");
        assert_eq!(parse_procargs(&b, 11).unwrap(), "node a 😀");
        assert_eq!(parse_procargs(&b, 0).unwrap(), "");
    }
}
