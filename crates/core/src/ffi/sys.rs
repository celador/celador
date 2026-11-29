//! sysctl, host_statistics64, statfs, clocks, signals and local time.

use std::ffi::CString;
use std::mem::{size_of, MaybeUninit};

#[repr(C)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

// Declared here rather than taken from `libc`, which deprecates its mach
// bindings; these are stable libSystem symbols.
extern "C" {
    fn clock_gettime_nsec_np(clock: libc::clockid_t) -> u64;
    fn mach_host_self() -> libc::mach_port_t;
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

/// Nanoseconds on a clock that does NOT advance while the Mac sleeps
/// (CLOCK_UPTIME_RAW). Used for timer lateness and every timeout, so waking
/// the Mac never looks like a stall.
pub fn uptime_ns() -> u64 {
    // SAFETY: clock_gettime_nsec_np takes a clock id by value and returns a
    // u64; it has no pointer arguments.
    unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW) }
}

/// Wall clock, milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sysctl_raw(name: &str, out: *mut libc::c_void, len: &mut usize) -> bool {
    let Ok(c) = CString::new(name) else { return false };
    // SAFETY: `c` is a valid NUL-terminated string, `out` points to `*len`
    // writable bytes owned by the caller, and `len` is a valid usize.
    unsafe { libc::sysctlbyname(c.as_ptr(), out, len, std::ptr::null_mut(), 0) == 0 }
}

pub fn sysctl_i32(name: &str) -> Option<i32> {
    let mut v: i32 = 0;
    let mut len = size_of::<i32>();
    if sysctl_raw(name, &mut v as *mut i32 as *mut _, &mut len) && len == size_of::<i32>() {
        Some(v)
    } else {
        None
    }
}

pub fn sysctl_u64(name: &str) -> Option<u64> {
    let mut v: u64 = 0;
    let mut len = size_of::<u64>();
    if sysctl_raw(name, &mut v as *mut u64 as *mut _, &mut len) {
        if len == 8 {
            return Some(v);
        }
        if len == 4 {
            return Some(v & 0xffff_ffff);
        }
    }
    None
}

/// kern.memorystatus_vm_pressure_level: 1 normal, 2 warn, 4 critical.
pub fn memory_pressure_level() -> u8 {
    sysctl_i32("kern.memorystatus_vm_pressure_level").unwrap_or(1) as u8
}

pub fn memory_pressure_opt() -> Option<u8> {
    sysctl_i32("kern.memorystatus_vm_pressure_level").filter(|v| matches!(v, 1 | 2 | 4)).map(|v| v as u8)
}

/// A string sysctl (e.g. kern.bootsessionuuid).
pub fn sysctl_string(name: &str) -> Option<String> {
    let mut buf = [0u8; 256];
    let mut len = buf.len();
    if !sysctl_raw(name, buf.as_mut_ptr() as *mut _, &mut len) || len == 0 {
        return None;
    }
    let end = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
    std::str::from_utf8(&buf[..end]).ok().map(String::from)
}

/// Changes at every boot; identifies "this boot" across daemon restarts.
pub fn boot_session_uuid() -> Option<String> {
    sysctl_string("kern.bootsessionuuid")
}

/// The account on screen: owner of /dev/console (0 at the login window).
pub fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console").ok().map(|m| m.uid())
}

#[repr(C)]
struct Utmpx {
    ut_user: [libc::c_char; 256],
    ut_id: [libc::c_char; 4],
    ut_line: [libc::c_char; 32],
    ut_pid: libc::pid_t,
    ut_type: libc::c_short,
    ut_tv: libc::timeval,
    ut_host: [libc::c_char; 256],
    ut_pad: [u32; 16],
}

extern "C" {
    fn setutxent_wtmp(dir: libc::c_int);
    fn getutxent_wtmp() -> *mut Utmpx;
    fn endutxent_wtmp();
}

pub const UT_BOOT_TIME: i16 = 2;
pub const UT_SHUTDOWN_TIME: i16 = 11;

/// Boot and shutdown records from the system's wtmp history, newest
/// first, at most `max`: (type, unix ms). Same data as `last reboot`.
pub fn boot_shutdown_records(max: usize) -> Vec<(i16, u64)> {
    let mut out = Vec::new();
    // SAFETY: the wtmp iteration API: setutxent_wtmp(0) starts at the
    // newest record; getutxent_wtmp returns NULL at the end or a pointer to
    // a static record valid until the next call, which we copy from at once.
    unsafe {
        setutxent_wtmp(0);
        while out.len() < max {
            let p = getutxent_wtmp();
            if p.is_null() {
                break;
            }
            let t = (*p).ut_type;
            if t == UT_BOOT_TIME || t == UT_SHUTDOWN_TIME {
                let tv = (*p).ut_tv;
                out.push((t, tv.tv_sec.max(0) as u64 * 1000 + tv.tv_usec.max(0) as u64 / 1000));
            }
        }
        endutxent_wtmp();
    }
    out
}

pub struct Swap {
    pub total: u64,
    pub used: u64,
}

pub fn swap_usage_opt() -> Option<Swap> {
    let mut x = MaybeUninit::<libc::xsw_usage>::zeroed();
    let mut len = size_of::<libc::xsw_usage>();
    if sysctl_raw("vm.swapusage", x.as_mut_ptr() as *mut _, &mut len) {
        // SAFETY: sysctl succeeded and filled the (zeroed) struct.
        let x = unsafe { x.assume_init() };
        Some(Swap { total: x.xsu_total, used: x.xsu_used })
    } else {
        None
    }
}

pub fn swap_usage() -> Swap {
    let mut x = MaybeUninit::<libc::xsw_usage>::zeroed();
    let mut len = size_of::<libc::xsw_usage>();
    if sysctl_raw("vm.swapusage", x.as_mut_ptr() as *mut _, &mut len) {
        // SAFETY: sysctl succeeded and filled the struct (it was zeroed first,
        // so any field it did not write is still a valid zero).
        let x = unsafe { x.assume_init() };
        Swap { total: x.xsu_total, used: x.xsu_used }
    } else {
        Swap { total: 0, used: 0 }
    }
}

/// Boot time, ms since epoch.
pub fn boot_time_ms() -> u64 {
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut len = size_of::<libc::timeval>();
    if sysctl_raw("kern.boottime", &mut tv as *mut _ as *mut _, &mut len) {
        tv.tv_sec as u64 * 1000 + tv.tv_usec as u64 / 1000
    } else {
        0
    }
}

pub fn ncpu() -> u32 {
    sysctl_i32("hw.ncpu").unwrap_or(1).max(1) as u32
}

pub fn memsize() -> u64 {
    sysctl_u64("hw.memsize").unwrap_or(0)
}

pub fn loadavg() -> [f64; 3] {
    let mut l = [0f64; 3];
    // SAFETY: `l` has room for exactly the 3 doubles requested.
    let n = unsafe { libc::getloadavg(l.as_mut_ptr(), 3) };
    if n < 3 {
        [0.0; 3]
    } else {
        l
    }
}

/// Page counts from host_statistics64(HOST_VM_INFO64).
#[derive(Default, Clone, Copy, Debug)]
pub struct VmPages {
    /// False when host_statistics64 failed (all counts unknown).
    pub ok: bool,
    pub page_size: u64,
    pub swapins: u64,
    pub swapouts: u64,
    pub free: u64,
    pub active: u64,
    pub inactive: u64,
    pub wired: u64,
    pub compressed: u64,
    pub speculative: u64,
    pub purgeable: u64,
    pub external: u64,
}

pub fn vm_pages() -> VmPages {
    let mut stats = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = (size_of::<libc::vm_statistics64>() / size_of::<libc::integer_t>())
        as libc::mach_msg_type_number_t;
    // SAFETY: mach_host_self has no arguments. host_statistics64 writes at most
    // `count` integer_t words into `stats`, which is exactly that large.
    let kr = unsafe {
        libc::host_statistics64(
            mach_host_self(),
            libc::HOST_VM_INFO64,
            stats.as_mut_ptr() as *mut libc::integer_t,
            &mut count,
        )
    };
    if kr != 0 {
        return VmPages::default(); // ok = false: unknown
    }
    // SAFETY: the call succeeded; the struct was zero-initialised before.
    let s = unsafe { stats.assume_init() };
    let page_size = sysctl_i32("hw.pagesize").unwrap_or(16384) as u64;
    VmPages {
        ok: true,
        page_size,
        swapins: s.swapins,
        swapouts: s.swapouts,
        free: s.free_count as u64,
        active: s.active_count as u64,
        inactive: s.inactive_count as u64,
        wired: s.wire_count as u64,
        compressed: s.compressor_page_count as u64,
        speculative: s.speculative_count as u64,
        purgeable: s.purgeable_count as u64,
        external: s.external_page_count as u64,
    }
}

/// (free bytes available to users, total bytes) for the volume holding `path`.
pub fn disk_space(path: &str) -> Option<(u64, u64)> {
    let c = CString::new(path).ok()?;
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c` is NUL-terminated and `st` is a writable statfs.
    let r = unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) };
    if r != 0 {
        return None;
    }
    // SAFETY: statfs returned 0, so it filled the struct.
    let st = unsafe { st.assume_init() };
    let bs = st.f_bsize as u64;
    Some((st.f_bavail * bs, st.f_blocks * bs))
}

/// mach_absolute_time units -> ns ratio (numer, denom).
pub fn timebase() -> (u32, u32) {
    let mut tb = MachTimebase { numer: 0, denom: 0 };
    // SAFETY: `tb` is a valid writable mach_timebase_info.
    unsafe { mach_timebase_info(&mut tb) };
    if tb.denom == 0 {
        (1, 1)
    } else {
        (tb.numer, tb.denom)
    }
}

/// Send `sig` to `pid`. Returns Ok(()) or the errno.
pub fn kill(pid: i32, sig: i32) -> Result<(), i32> {
    // SAFETY: kill(2) takes plain integers.
    let r = unsafe { libc::kill(pid, sig) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

pub fn pid_alive(pid: i32) -> bool {
    matches!(kill(pid, 0), Ok(()) | Err(libc::EPERM))
}

pub fn getpid() -> i32 {
    std::process::id() as i32
}

pub fn geteuid() -> u32 {
    // SAFETY: no arguments.
    unsafe { libc::geteuid() }
}

/// Home directory of `uid`, from the user database.
pub fn home_of(uid: u32) -> Option<String> {
    pw_field(uid, true)
}

/// Short name of `uid`, from the user database.
pub fn user_name(uid: u32) -> Option<String> {
    pw_field(uid, false)
}

fn pw_field(uid: u32, home: bool) -> Option<String> {
    let mut pw = MaybeUninit::<libc::passwd>::zeroed();
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the sizes passed; on success `out`
    // points at `pw`, whose string fields point into `buf`.
    let r = unsafe { libc::getpwuid_r(uid, pw.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), &mut out) };
    if r != 0 || out.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r succeeded; pw_dir and pw_name are NUL-terminated
    // strings in buf.
    let f = unsafe { std::ffi::CStr::from_ptr(if home { (*out).pw_dir } else { (*out).pw_name }) };
    Some(f.to_string_lossy().into_owned())
}

/// Local time parts for a unix time in seconds:
/// (year, month 1-12, day, hour, minute, second, utc offset seconds).
pub fn local_time(secs: i64) -> (i32, u32, u32, u32, u32, u32, i64) {
    let t: libc::time_t = secs;
    let mut tm = MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid; localtime_r is thread-safe.
    let p = unsafe { libc::localtime_r(&t, tm.as_mut_ptr()) };
    if p.is_null() {
        return (1970, 1, 1, 0, 0, 0, 0);
    }
    // SAFETY: localtime_r succeeded.
    let tm = unsafe { tm.assume_init() };
    (
        tm.tm_year + 1900,
        (tm.tm_mon + 1) as u32,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
        tm.tm_sec as u32,
        tm.tm_gmtoff,
    )
}

/// Set O_NONBLOCK on a file descriptor.
pub fn set_nonblocking(fd: i32) -> bool {
    // SAFETY: fcntl on an fd the caller owns; F_GETFL/F_SETFL take ints.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        fl >= 0 && libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) == 0
    }
}

/// Flush a file all the way to the disk platter (survives power loss).
pub fn full_fsync(fd: i32) -> bool {
    // SAFETY: fcntl(F_FULLFSYNC) on an fd the caller owns.
    unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) == 0 || libc::fsync(fd) == 0 }
}

/// Open a file or directory for event notification only (O_EVTONLY), so the
/// watch never blocks a volume unmount.
pub fn open_evtonly(path: &str) -> Option<i32> {
    let c = CString::new(path).ok()?;
    // SAFETY: `c` is NUL-terminated.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

pub fn close(fd: i32) {
    // SAFETY: closing an fd the caller owns.
    unsafe { libc::close(fd) };
}

/// Set the process umask (the daemon creates its files 0640/0750).
pub fn set_umask(mask: u16) {
    // SAFETY: umask takes a plain integer.
    unsafe { libc::umask(mask as libc::mode_t) };
}

/// Raise the open-file soft limit (launchd daemons start at 256).
pub fn raise_nofile(want: u64) {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid rlimit pointers for getrlimit/setrlimit.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 && rl.rlim_cur < want {
            rl.rlim_cur = want.min(rl.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}

/// Ignore a signal so it can be read from kqueue with EVFILT_SIGNAL instead.
pub fn ignore_signal(sig: i32) {
    // SAFETY: setting a signal disposition to SIG_IGN is always valid.
    unsafe { libc::signal(sig, libc::SIG_IGN) };
}

/// CPU time used by the calling thread, ns (the housekeeping pass's own cost).
pub fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid timespec pointer; CLOCK_THREAD_CPUTIME_ID exists on macOS 10.12+.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Page faults of this process that needed I/O (`ru_majflt`): its own
/// pages read back in from disk or swap.
pub fn self_pageins() -> u64 {
    // SAFETY: zeroed rusage is a valid out-parameter for getrusage.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: a valid rusage pointer.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0;
    }
    ru.ru_majflt.max(0) as u64
}

/// CPU time (user + system) of every child this process has reaped, ns.
pub fn children_cpu_ns() -> u64 {
    // SAFETY: zeroed rusage is a valid out-parameter for getrusage.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: a valid rusage pointer.
    if unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut ru) } != 0 {
        return 0;
    }
    let tv = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1000;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

/// Run the calling thread at background QoS (low CPU priority, throttled
/// disk I/O) or back at the default. The housekeeping pass runs this way.
pub fn set_thread_background(on: bool) {
    let class = if on { libc::qos_class_t::QOS_CLASS_BACKGROUND } else { libc::qos_class_t::QOS_CLASS_DEFAULT };
    // SAFETY: changes only the calling thread's QoS class; always valid.
    unsafe { libc::pthread_set_qos_class_self_np(class, 0) };
}

/// Restore a signal's default action (the CLI: die quietly on a closed pipe).
pub fn default_signal(sig: i32) {
    // SAFETY: setting a signal disposition to SIG_DFL is always valid.
    unsafe { libc::signal(sig, libc::SIG_DFL) };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basic_sysctls_work() {
        assert!(ncpu() >= 1);
        assert!(memsize() > 0);
        assert!(boot_time_ms() > 0);
        let p = memory_pressure_level();
        assert!(p == 1 || p == 2 || p == 4);
        assert!(vm_pages().page_size > 0 && vm_pages().ok);
        assert!(boot_session_uuid().is_some_and(|u| u.len() >= 32));
        assert!(console_uid().is_some());
        let recs = boot_shutdown_records(20);
        assert!(recs.iter().any(|r| r.0 == UT_BOOT_TIME), "{recs:?}");
        assert!(disk_space("/").is_some());
        let a = uptime_ns();
        let b = uptime_ns();
        assert!(b >= a);
    }
}
