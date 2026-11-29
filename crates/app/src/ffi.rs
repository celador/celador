//! The app's only hand-written FFI (everything else is objc2). Each wrapper
//! is small and says why it is sound.

use std::ffi::c_void;

#[repr(C)]
struct DispatchQueue {
    _p: [u8; 0],
}

extern "C" {
    // libdispatch (libSystem). `dispatch_get_main_queue()` is a macro for
    // `&_dispatch_main_q`.
    static _dispatch_main_q: DispatchQueue;
    fn dispatch_async_f(queue: *const DispatchQueue, context: *mut c_void, work: extern "C" fn(*mut c_void));
    fn flock(fd: i32, op: i32) -> i32;
    fn getuid() -> u32;
    fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> *const c_void;
    static kCGWindowOwnerPID: *const c_void;
    static kCGWindowNumber: *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, idx: isize) -> *const c_void;
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value: *mut c_void) -> bool;
    fn CFRelease(cf: *const c_void);
}

type Job = Box<dyn FnOnce() + Send>;

extern "C" fn run_job(ctx: *mut c_void) {
    // SAFETY: ctx is the Box<Job> leaked by `on_main` below, run exactly once.
    let job: Box<Job> = unsafe { Box::from_raw(ctx as *mut Job) };
    job();
}

/// Run `f` on the main thread (the main dispatch queue, which the AppKit
/// run loop drains). Never blocks the caller.
pub fn on_main(f: impl FnOnce() + Send + 'static) {
    let job: Box<Job> = Box::new(Box::new(f));
    let ctx = Box::into_raw(job) as *mut c_void;
    // SAFETY: `_dispatch_main_q` is libdispatch's static main queue; the
    // context is a valid leaked Box that `run_job` takes back exactly once.
    unsafe { dispatch_async_f(&_dispatch_main_q, ctx, run_job) }
}

const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
const K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
/// This app's own window (its status item), found once; and how many
/// entries the last query returned (1 = WindowServer described it).
pub static OWN_WINDOW: AtomicU32 = AtomicU32::new(0);
pub static LAST_COUNT: AtomicI64 = AtomicI64::new(-1);
static QUERIES: AtomicU32 = AtomicU32::new(0);

fn number(dict: *const c_void, key: *const c_void) -> Option<i64> {
    let mut v: i64 = 0;
    // SAFETY: dict is a CFDictionary from a window list we hold; the value,
    // if any, is a CFNumber read into an i64 (kCFNumberSInt64Type).
    unsafe {
        let n = CFDictionaryGetValue(dict, key);
        if n.is_null() || !CFNumberGetValue(n, K_CF_NUMBER_SINT64_TYPE, &mut v as *mut i64 as *mut c_void) {
            return None;
        }
    }
    Some(v)
}

/// The on-screen windows this process owns (its status item's window), from
/// one window-list query. Done once; AppKit's windowNumber for a status
/// item isn't a CGWindowID on this macOS.
pub fn own_window_ids() -> Vec<u32> {
    let pid = std::process::id() as i64;
    let mut out = Vec::new();
    // SAFETY: a CFArray of CFDictionaries we own (Copy rule), released once;
    // the keys are CoreGraphics' constants.
    unsafe {
        let a = CGWindowListCopyWindowInfo(K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY, 0);
        if a.is_null() {
            return out;
        }
        for i in 0..CFArrayGetCount(a) {
            let d = CFArrayGetValueAtIndex(a, i);
            if number(d, kCGWindowOwnerPID) == Some(pid) {
                if let Some(n) = number(d, kCGWindowNumber).and_then(|n| u32::try_from(n).ok()) {
                    out.push(n);
                }
            }
        }
        CFRelease(a);
    }
    out
}

/// One small read-only WindowServer query: the window list entry for this
/// app's status-item window. Only WindowServer can answer it; the call waits
/// for its reply (SkyLight's window description request). True when it
/// answered. `window` is AppKit's number when it is a valid CGWindowID.
pub fn windowserver_query(window: i64) -> bool {
    // This runs on the query thread, which has no autorelease pool of its
    // own: anything CoreGraphics autoreleases is freed here, not leaked once
    // per ping (every 10 s, all day).
    objc2::rc::autoreleasepool(|_| windowserver_query_inner(window))
}

fn windowserver_query_inner(window: i64) -> bool {
    let mut id = u32::try_from(window).ok().filter(|&w| w > 0).unwrap_or_else(|| OWN_WINDOW.load(Ordering::Relaxed));
    // Look for the app's own window in the window list at the first query
    // and then every 60th (10 minutes): on macOS 26+ a status item's window
    // isn't in the app's window list (AppKit reports 0x100000000), and then
    // the query names no window (id 0). WindowServer answers it all the same:
    // one small read-only request (live test 15's sample).
    if id == 0 && QUERIES.fetch_add(1, Ordering::Relaxed).is_multiple_of(60) {
        id = own_window_ids().first().copied().unwrap_or(0);
        OWN_WINDOW.store(id, Ordering::Relaxed);
    }
    // SAFETY: plain C call with integer arguments; it returns a CFArray we
    // own (Copy rule) or NULL, released here exactly once.
    unsafe {
        let a = CGWindowListCopyWindowInfo(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, id);
        if a.is_null() {
            LAST_COUNT.store(-1, Ordering::Relaxed);
            return false;
        }
        LAST_COUNT.store(CFArrayGetCount(a) as i64, Ordering::Relaxed);
        CFRelease(a);
    }
    true
}

/// Hold an exclusive lock on `path` for the life of the process (one app
/// per account). False when another process holds it.
pub fn lock_file(path: &str) -> bool {
    use std::os::unix::io::IntoRawFd;
    let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path) else { return true };
    let fd = f.into_raw_fd(); // kept open (and locked) until exit
    // SAFETY: flock on a file descriptor we own; LOCK_EX | LOCK_NB.
    unsafe { flock(fd, 2 | 4) == 0 }
}

/// Ask malloc to give freed memory back to the system (after the panel or
/// the menu closed). Returns the bytes released; on macOS 27 this is 0 (its
/// allocator hands freed pages to the kernel to reclaim by itself), on older
/// systems it trims the freed pages from the footprint.
pub fn release_free_memory() -> usize {
    // SAFETY: a NULL zone means every zone; a goal of 0 releases all it can.
    unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) }
}

pub fn uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { getuid() }
}
