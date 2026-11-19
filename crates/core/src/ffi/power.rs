//! Power source and Low Power Mode.
//!
//! - Power source: `IOPSGetProvidingPowerSourceType(NULL)` (IOKit), "AC Power",
//!   "Battery Power" or "UPS Power". The returned CFString follows the Get
//!   rule: not owned, not released.
//! - Low Power Mode: `[[NSProcessInfo processInfo] isLowPowerModeEnabled]`
//!   (Foundation, macOS 12+), called through the Objective-C runtime.
//!
//! Both are cheap IPC-free reads after the first call; the daemon polls them
//! every 30 s and records a change once, when it happens.

use std::ffi::{c_char, c_void};

type CFStringRef = *const c_void;
type Id = *mut c_void;
type Sel = *const c_void;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOPSGetProvidingPowerSourceType(snapshot: *const c_void) -> CFStringRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringGetCString(s: CFStringRef, buf: *mut c_char, len: isize, encoding: u32) -> u8;
}

#[link(name = "Foundation", kind = "framework")]
extern "C" {}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
}

const UTF8: u32 = 0x0800_0100;

/// 1 AC, 2 battery, 3 UPS; None when unknown.
pub fn source() -> Option<u8> {
    let mut buf = [0 as c_char; 64];
    // SAFETY: a NULL snapshot asks IOKit for the current state; the result
    // is a non-owned CFString or NULL. buf is valid for its length.
    let ok = unsafe {
        let s = IOPSGetProvidingPowerSourceType(std::ptr::null());
        !s.is_null() && CFStringGetCString(s, buf.as_mut_ptr(), buf.len() as isize, UTF8) != 0
    };
    if !ok {
        return None;
    }
    // SAFETY: CFStringGetCString wrote a NUL-terminated string into buf.
    let t = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
    match &*t {
        "AC Power" => Some(1),
        "Battery Power" => Some(2),
        "UPS Power" => Some(3),
        _ => None,
    }
}

pub fn source_name(s: Option<u8>) -> &'static str {
    match s {
        Some(1) => "AC power",
        Some(2) => "battery",
        Some(3) => "UPS",
        _ => "unknown",
    }
}

/// Low Power Mode on? None when the API isn't there.
pub fn low_power_mode() -> Option<bool> {
    // SAFETY: class and selector names are NUL-terminated literals.
    // objc_msgSend is cast to the exact signature of each message:
    // +[NSProcessInfo processInfo] returns an object (a shared singleton, not
    // owned), -[NSProcessInfo isLowPowerModeEnabled] returns a BOOL.
    // respondsToSelector: guards older systems.
    unsafe {
        let cls = objc_getClass(c"NSProcessInfo".as_ptr());
        if cls.is_null() {
            return None;
        }
        let send_id: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const ());
        let send_bool: extern "C" fn(Id, Sel) -> bool = std::mem::transmute(objc_msgSend as *const ());
        let send_responds: extern "C" fn(Id, Sel, Sel) -> bool = std::mem::transmute(objc_msgSend as *const ());
        let pi = send_id(cls, sel_registerName(c"processInfo".as_ptr()));
        if pi.is_null() {
            return None;
        }
        let sel = sel_registerName(c"isLowPowerModeEnabled".as_ptr());
        if !send_responds(pi, sel_registerName(c"respondsToSelector:".as_ptr()), sel) {
            return None;
        }
        Some(send_bool(pi, sel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn power_reads_work() {
        assert!(source().is_some(), "power source readable");
        assert!(low_power_mode().is_some(), "Low Power Mode readable");
        assert_eq!(source_name(Some(2)), "battery");
    }
}
