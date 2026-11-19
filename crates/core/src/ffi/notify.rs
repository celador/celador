//! Darwin notify(3): thermal pressure level.

use std::ffi::CString;

extern "C" {
    fn notify_register_check(name: *const libc::c_char, out_token: *mut libc::c_int) -> u32;
    fn notify_get_state(token: libc::c_int, state: *mut u64) -> u32;
}

/// Reads `com.apple.system.thermalpressurelevel`.
/// Values (OSThermalNotification.h): 0 nominal, 1 moderate, 2 heavy,
/// 3 trapping, 4 sleeping. Celador maps 2 to "serious" and 3+ to "critical".
pub struct Thermal {
    token: Option<i32>,
}

impl Thermal {
    pub fn new() -> Thermal {
        let name = CString::new("com.apple.system.thermalpressurelevel").unwrap();
        let mut tok: libc::c_int = 0;
        // SAFETY: `name` is NUL-terminated and `tok` is a valid out pointer.
        let r = unsafe { notify_register_check(name.as_ptr(), &mut tok) };
        Thermal { token: if r == 0 { Some(tok) } else { None } }
    }

    pub fn available(&self) -> bool {
        self.token.is_some()
    }

    pub fn level(&self) -> u8 {
        let Some(t) = self.token else { return 0 };
        let mut st: u64 = 0;
        // SAFETY: `t` is a token returned by notify_register_check and `st`
        // is a valid out pointer.
        let r = unsafe { notify_get_state(t, &mut st) };
        if r == 0 {
            st.min(255) as u8
        } else {
            0
        }
    }
}

impl Default for Thermal {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn thermal_key_is_readable() {
        let t = super::Thermal::new();
        assert!(t.available());
        assert!(t.level() <= 4);
    }
}
