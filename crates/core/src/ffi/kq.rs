//! kqueue: the daemon's single event loop (timers, file changes, sockets,
//! signals, child exit).

pub use libc::kevent as KEvent;

pub struct Kq {
    fd: i32,
}

pub const FILT_READ: i16 = libc::EVFILT_READ;
pub const FILT_WRITE: i16 = libc::EVFILT_WRITE;
pub const FILT_TIMER: i16 = libc::EVFILT_TIMER;
pub const FILT_VNODE: i16 = libc::EVFILT_VNODE;
pub const FILT_SIGNAL: i16 = libc::EVFILT_SIGNAL;
pub const FILT_PROC: i16 = libc::EVFILT_PROC;

pub fn empty_event() -> KEvent {
    KEvent { ident: 0, filter: 0, flags: 0, fflags: 0, data: 0, udata: std::ptr::null_mut() }
}

impl Kq {
    pub fn new() -> std::io::Result<Kq> {
        // SAFETY: kqueue() has no arguments.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: setting close-on-exec on the fd we just created.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        Ok(Kq { fd })
    }

    fn change(&self, ident: usize, filter: i16, flags: u16, fflags: u32, data: isize, udata: usize) -> bool {
        let ev = KEvent { ident, filter, flags, fflags, data, udata: udata as *mut libc::c_void };
        // SAFETY: one valid changelist entry, no eventlist.
        let r = unsafe { libc::kevent(self.fd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        r >= 0
    }

    pub fn add_read(&self, fd: i32, udata: usize) -> bool {
        self.change(fd as usize, FILT_READ, libc::EV_ADD | libc::EV_ENABLE, 0, 0, udata)
    }

    pub fn add_write_oneshot(&self, fd: i32, udata: usize) -> bool {
        self.change(fd as usize, FILT_WRITE, libc::EV_ADD | libc::EV_ONESHOT, 0, 0, udata)
    }

    pub fn del_read(&self, fd: i32) {
        self.change(fd as usize, FILT_READ, libc::EV_DELETE, 0, 0, 0);
    }

    pub fn del_write(&self, fd: i32) {
        self.change(fd as usize, FILT_WRITE, libc::EV_DELETE, 0, 0, 0);
    }

    /// Watch a file or directory opened with O_EVTONLY.
    pub fn add_vnode(&self, fd: i32, udata: usize) -> bool {
        let ff = libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;
        self.change(fd as usize, FILT_VNODE, libc::EV_ADD | libc::EV_CLEAR, ff, 0, udata)
    }

    pub fn del_vnode(&self, fd: i32) {
        self.change(fd as usize, FILT_VNODE, libc::EV_DELETE, 0, 0, 0);
    }

    /// One-shot timer, `ms` milliseconds from now. kqueue timers run on
    /// mach_absolute_time, which stops while the Mac sleeps.
    pub fn timer_oneshot(&self, ident: usize, ms: u64, udata: usize) -> bool {
        self.change(ident, FILT_TIMER, libc::EV_ADD | libc::EV_ONESHOT, 0, ms as isize, udata)
    }

    pub fn add_signal(&self, sig: i32, udata: usize) -> bool {
        self.change(sig as usize, FILT_SIGNAL, libc::EV_ADD, 0, 0, udata)
    }

    pub fn add_proc_exit(&self, pid: i32, udata: usize) -> bool {
        self.change(pid as usize, FILT_PROC, libc::EV_ADD | libc::EV_ONESHOT, libc::NOTE_EXIT, 0, udata)
    }

    /// Wait for events. `timeout_ms` None waits forever.
    pub fn wait(&self, out: &mut [KEvent], timeout_ms: Option<u64>) -> usize {
        let ts;
        let tsp = match timeout_ms {
            Some(ms) => {
                ts = libc::timespec { tv_sec: (ms / 1000) as libc::time_t, tv_nsec: ((ms % 1000) * 1_000_000) as libc::c_long };
                &ts as *const libc::timespec
            }
            None => std::ptr::null(),
        };
        // SAFETY: `out` is a writable array of `out.len()` kevents.
        let n = unsafe { libc::kevent(self.fd, std::ptr::null(), 0, out.as_mut_ptr(), out.len() as i32, tsp) };
        if n < 0 {
            0
        } else {
            n as usize
        }
    }
}

impl Drop for Kq {
    fn drop(&mut self) {
        // SAFETY: we own the kqueue fd.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timer_fires() {
        let k = Kq::new().unwrap();
        assert!(k.timer_oneshot(1, 20, 7));
        let mut evs = [empty_event(); 4];
        let n = k.wait(&mut evs, Some(2000));
        assert_eq!(n, 1);
        assert_eq!(evs[0].filter, FILT_TIMER);
        assert_eq!(evs[0].udata as usize, 7);
    }
}
