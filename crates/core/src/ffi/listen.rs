//! TCP listening sockets of a process, read from the kernel with
//! `proc_pidinfo(PROC_PIDLISTFDS)` and `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`
//! (what `lsof` does), with no helper process. Same-user processes
//! unprivileged; every process as root. Used by the sysadmin judgement:
//! "does it listen on the network, and on which interfaces".
//!
//! `net.inet.tcp.pcblist_n` (one sysctl for the whole machine) was tried
//! first: on this OS it lists only the caller's own sockets when
//! unprivileged, so it can't be tested in dev mode.

/// One listening TCP socket.
#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    pub port: u16,
    /// Bound to every interface (0.0.0.0 or ::).
    pub all: bool,
    /// Bound to this Mac only (127.0.0.0/8 or ::1).
    pub loopback: bool,
    pub addr: String,
}

const PROX_FDTYPE_SOCKET: u32 = 2;
const PROC_PIDFDSOCKETINFO: i32 = 3;
/// sizeof(struct socket_fdinfo) on macOS (PROC_PIDFDSOCKETINFO_SIZE).
const SOCKET_FDINFO_SIZE: usize = 792;
// Offsets inside struct socket_fdinfo: proc_fileinfo (24 bytes), then
// socket_info: vinfo_stat (136), so, pcb, type, protocol, family at 160,
// options (short) at 164, ..., soi_kind at 232, soi_proto at 240 (an
// in_sockinfo: lport at 4, vflag at 24, laddr at 48).
const OFF_FAMILY: usize = 24 + 160;
const OFF_OPTIONS: usize = 24 + 164;
const OFF_KIND: usize = 24 + 232;
const OFF_PROTO: usize = 24 + 240;
const SOCKINFO_TCP: i32 = 2;
const SO_ACCEPTCONN: u16 = 0x0002;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 30;

fn i32_at(b: &[u8], o: usize) -> i32 {
    b.get(o..o + 4).map(|s| i32::from_ne_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}

/// Parse one socket_fdinfo: a listening TCP socket, or None.
pub fn parse_socket_fdinfo(b: &[u8]) -> Option<Listener> {
    if b.len() < OFF_PROTO + 64 || i32_at(b, OFF_KIND) != SOCKINFO_TCP {
        return None;
    }
    let opts = u16::from_ne_bytes([b[OFF_OPTIONS], b[OFF_OPTIONS + 1]]);
    if opts & SO_ACCEPTCONN == 0 {
        return None;
    }
    let port = u16::from_be(i32_at(b, OFF_PROTO + 4) as u16);
    let fam = i32_at(b, OFF_FAMILY);
    let la = &b[OFF_PROTO + 48..OFF_PROTO + 64];
    let (all, loopback, addr) = if fam == AF_INET6 {
        let zero = la.iter().all(|&x| x == 0);
        let lo = la[..15].iter().all(|&x| x == 0) && la[15] == 1;
        // A v4-mapped address is shown as v4.
        let mapped = la[..10].iter().all(|&x| x == 0) && la[10] == 0xff && la[11] == 0xff;
        if mapped {
            let a = &la[12..16];
            (a == [0, 0, 0, 0], a[0] == 127, format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]))
        } else {
            (zero, lo, if zero { "[::]".to_string() } else if lo { "[::1]".to_string() } else { "[v6]".to_string() })
        }
    } else if fam == AF_INET {
        let a = &la[12..16];
        (a == [0, 0, 0, 0], a[0] == 127, format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]))
    } else {
        return None;
    };
    (port != 0).then_some(Listener { port, all, loopback, addr })
}

/// Listening TCP sockets of `pid`; None when the kernel refuses (another
/// user's process, unprivileged). `fds` is a caller-owned scratch buffer.
pub fn listeners(pid: i32, fds: &mut [libc::proc_fdinfo]) -> Option<Vec<Listener>> {
    let n = crate::ffi::proc::fd_count(pid, fds)? as usize;
    let mut out = Vec::new();
    let mut buf = [0u8; SOCKET_FDINFO_SIZE];
    for f in fds.iter().take(n.min(fds.len())) {
        if f.proc_fdtype != PROX_FDTYPE_SOCKET {
            continue;
        }
        // SAFETY: buf is writable for SOCKET_FDINFO_SIZE bytes, the size
        // passed; the kernel writes at most that.
        let r = unsafe { libc::proc_pidfdinfo(pid, f.proc_fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr() as *mut libc::c_void, SOCKET_FDINFO_SIZE as i32) };
        if r as usize == SOCKET_FDINFO_SIZE {
            if let Some(l) = parse_socket_fdinfo(&buf) {
                if !out.contains(&l) {
                    out.push(l);
                }
            }
        }
    }
    Some(out)
}

/// A scratch buffer for `listeners`.
pub fn fd_buf() -> Vec<libc::proc_fdinfo> {
    vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 4096]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_our_own_listeners_with_the_right_interfaces() {
        let lo = TcpListener::bind("127.0.0.1:0").unwrap();
        let any = TcpListener::bind("0.0.0.0:0").unwrap();
        let any6 = TcpListener::bind("[::]:0").ok();
        let _conn = std::net::TcpStream::connect(lo.local_addr().unwrap()).unwrap();
        let mut fds = fd_buf();
        let ls = listeners(std::process::id() as i32, &mut fds).expect("own process");
        let find = |port: u16| ls.iter().find(|l| l.port == port).cloned();
        let a = find(lo.local_addr().unwrap().port()).expect("loopback listener");
        assert!(a.loopback && !a.all && a.addr == "127.0.0.1", "{a:?}");
        let b = find(any.local_addr().unwrap().port()).expect("any listener");
        assert!(b.all && !b.loopback, "{b:?}");
        if let Some(l6) = &any6 {
            let c = find(l6.local_addr().unwrap().port()).expect("v6 listener");
            assert!(c.all, "{c:?}");
        }
    }

    #[test]
    fn garbage_is_not_a_panic() {
        assert!(parse_socket_fdinfo(&[]).is_none());
        assert!(parse_socket_fdinfo(&[0u8; SOCKET_FDINFO_SIZE]).is_none());
    }
}
