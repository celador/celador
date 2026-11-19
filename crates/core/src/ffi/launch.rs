//! liblaunch: the launchd job list (launch_msg GETJOBS) and launchd socket
//! activation (launch_activate_socket).
//!
//! launch_msg is deprecated but still answers GETJOBS on this OS (verified:
//! 566 jobs for a user, with Label, PID and LastExitStatus). As a user it
//! lists that user's domain; as root it lists the system domain.

use std::ffi::{c_void, CStr, CString};

type LaunchData = *mut c_void;

const LAUNCH_DATA_DICTIONARY: u32 = 1;
const LAUNCH_DATA_INTEGER: u32 = 4;

extern "C" {
    fn launch_data_new_string(s: *const libc::c_char) -> LaunchData;
    fn launch_msg(req: LaunchData) -> LaunchData;
    fn launch_data_get_type(d: LaunchData) -> u32;
    fn launch_data_free(d: LaunchData);
    fn launch_data_dict_lookup(d: LaunchData, key: *const libc::c_char) -> LaunchData;
    fn launch_data_get_integer(d: LaunchData) -> i64;
    fn launch_data_dict_iterate(
        d: LaunchData,
        f: extern "C" fn(LaunchData, *const libc::c_char, *mut c_void),
        ctx: *mut c_void,
    );
    fn launch_activate_socket(name: *const libc::c_char, fds: *mut *mut libc::c_int, cnt: *mut usize) -> libc::c_int;
}

#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    pub label: String,
    pub pid: Option<i32>,
    /// Raw wait status, as launchd reports it (exit code << 8, or a signal).
    pub last_exit: i64,
}

fn int_field(d: LaunchData, key: &CStr) -> Option<i64> {
    // SAFETY: `d` is a live dictionary owned by the response; `key` is
    // NUL-terminated. Lookup returns NULL or a borrowed child object.
    unsafe {
        let v = launch_data_dict_lookup(d, key.as_ptr());
        if v.is_null() || launch_data_get_type(v) != LAUNCH_DATA_INTEGER {
            None
        } else {
            Some(launch_data_get_integer(v))
        }
    }
}

extern "C" fn each_job(v: LaunchData, key: *const libc::c_char, ctx: *mut c_void) {
    // SAFETY: launchd calls us with a valid key string and value for the
    // duration of the call; `ctx` is the &mut Vec<Job> passed below.
    let jobs = unsafe { &mut *(ctx as *mut Vec<Job>) };
    let label = unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned();
    // SAFETY: `v` is valid for the duration of the callback.
    if unsafe { launch_data_get_type(v) } != LAUNCH_DATA_DICTIONARY {
        return;
    }
    let pid = int_field(v, c"PID").map(|p| p as i32);
    let last_exit = int_field(v, c"LastExitStatus").unwrap_or(0);
    jobs.push(Job { label, pid, last_exit });
}

/// All launchd jobs visible to this process's domain.
pub fn jobs() -> Vec<Job> {
    let mut out: Vec<Job> = Vec::new();
    let req_s = CString::new("GetJobs").unwrap();
    // SAFETY: standard launch_msg request/response cycle. The request and
    // response are freed exactly once; the callback only runs during
    // launch_data_dict_iterate, while `out` is alive.
    unsafe {
        let req = launch_data_new_string(req_s.as_ptr());
        if req.is_null() {
            return out;
        }
        let resp = launch_msg(req);
        launch_data_free(req);
        if resp.is_null() {
            return out;
        }
        if launch_data_get_type(resp) == LAUNCH_DATA_DICTIONARY {
            launch_data_dict_iterate(resp, each_job, &mut out as *mut Vec<Job> as *mut c_void);
        }
        launch_data_free(resp);
    }
    out
}

/// Listening sockets launchd created for us (plist `Sockets` key `name`).
/// Empty when not started by launchd socket activation.
pub fn activate_socket(name: &str) -> Vec<i32> {
    let Ok(c) = CString::new(name) else { return vec![] };
    let mut fds: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;
    // SAFETY: valid out pointers. On success launchd malloc()s `fds` with
    // `cnt` entries; we copy them out and free the array once.
    unsafe {
        let r = launch_activate_socket(c.as_ptr(), &mut fds, &mut cnt);
        if r != 0 || fds.is_null() {
            return vec![];
        }
        let v = std::slice::from_raw_parts(fds, cnt).to_vec();
        libc::free(fds as *mut c_void);
        v
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn job_list_is_readable() {
        let j = super::jobs();
        assert!(!j.is_empty(), "launch_msg GETJOBS returned nothing");
    }

    #[test]
    fn not_socket_activated_in_tests() {
        assert!(super::activate_socket("Listeners").is_empty());
    }
}
