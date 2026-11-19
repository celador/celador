//! Unix socket peer credentials and socket file ownership.

use std::ffi::CString;
use std::mem::{size_of, MaybeUninit};

/// Effective uid of the process on the other end of a connected unix socket.
pub fn peer_uid(fd: i32) -> Option<u32> {
    let mut cred = MaybeUninit::<libc::xucred>::zeroed();
    let mut len = size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: `cred` is writable for `len` bytes; LOCAL_PEERCRED fills an xucred.
    let r = unsafe {
        libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERCRED, cred.as_mut_ptr() as *mut _, &mut len)
    };
    if r != 0 {
        return None;
    }
    // SAFETY: getsockopt succeeded.
    let cred = unsafe { cred.assume_init() };
    if cred.cr_version != libc::XUCRED_VERSION {
        return None;
    }
    Some(cred.cr_uid)
}

/// Pid of the peer process.
pub fn peer_pid(fd: i32) -> Option<i32> {
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` is writable for `len` bytes.
    let r = unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, &mut pid as *mut _ as *mut _, &mut len) };
    if r != 0 {
        None
    } else {
        Some(pid)
    }
}

/// chmod + chown a path (socket file, data dir). `gid` None keeps the group.
pub fn set_mode_owner(path: &str, mode: u32, uid: Option<u32>, gid: Option<u32>) -> bool {
    let Ok(c) = CString::new(path) else { return false };
    // SAFETY: `c` is NUL-terminated; chmod/chown take plain integers otherwise.
    unsafe {
        let mut ok = libc::chmod(c.as_ptr(), mode as libc::mode_t) == 0;
        if uid.is_some() || gid.is_some() {
            ok &= libc::chown(c.as_ptr(), uid.unwrap_or(u32::MAX), gid.unwrap_or(u32::MAX)) == 0;
        }
        ok
    }
}

/// Take ownership of a listening socket fd handed over by launchd.
pub fn listener_from_fd(fd: i32) -> std::os::unix::net::UnixListener {
    use std::os::unix::io::FromRawFd;
    // SAFETY: the fd came from launch_activate_socket, is a listening unix
    // socket, and nothing else in this process owns it; ownership moves
    // into the UnixListener exactly once.
    unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) }
}

#[cfg(test)]
mod tests {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    #[test]
    fn peer_uid_of_socketpair_is_us() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(super::peer_uid(a.as_raw_fd()), Some(crate::ffi::sys::geteuid()));
        assert_eq!(super::peer_pid(a.as_raw_fd()), Some(std::process::id() as i32));
    }
}
