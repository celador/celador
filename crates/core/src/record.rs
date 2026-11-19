//! What the record notes when it changes: the power source and Low Power
//! Mode, and the account on screen (SPEC "Logs and the record"). Each change
//! is recorded once, when it happens; repeated account switching (3 or more
//! within 5 minutes) is an info event and postmortem evidence, never a signal.

use crate::ffi::power::source_name;
use std::collections::VecDeque;

#[derive(Default, Debug)]
pub struct PowerWatch {
    last: Option<(Option<u8>, Option<bool>)>,
}

impl PowerWatch {
    /// A new reading; the text to record when it changed.
    pub fn update(&mut self, source: Option<u8>, lpm: Option<bool>) -> Option<String> {
        let now = (source, lpm);
        if self.last == Some(now) {
            return None;
        }
        let first = self.last.is_none();
        self.last = Some(now);
        let l = match lpm {
            Some(true) => "Low Power Mode on",
            Some(false) => "Low Power Mode off",
            None => "Low Power Mode unknown",
        };
        Some(format!("{}: {}, {l}", if first { "Power" } else { "Power changed" }, source_name(source)))
    }
    pub fn current(&self) -> (Option<u8>, Option<bool>) {
        self.last.unwrap_or((None, None))
    }
}

#[derive(Default, Debug)]
pub struct AccountWatch {
    /// Times of recent changes (ms).
    pub switches: VecDeque<u64>,
    burst_noted_ms: u64,
}

impl AccountWatch {
    /// The account on screen changed. Returns the event lines to record:
    /// always the change, plus "repeated account switching" once per burst.
    pub fn switched(&mut self, now: u64, from: &str, to: &str, count: u64, window_s: u64) -> Vec<String> {
        let mut out = vec![format!("Account on screen changed: {from} → {to}")];
        let win = window_s * 1000;
        self.switches.push_back(now);
        while self.switches.front().is_some_and(|&t| now.saturating_sub(t) > win) {
            self.switches.pop_front();
        }
        if self.switches.len() as u64 >= count && (self.burst_noted_ms == 0 || now.saturating_sub(self.burst_noted_ms) > win) {
            self.burst_noted_ms = now;
            out.push(format!("Repeated account switching: {} changes of the account on screen within {}", self.switches.len(), crate::util::fmt_duration(window_s)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_power_change_is_recorded_once_when_it_happens() {
        let mut w = PowerWatch::default();
        assert_eq!(w.update(Some(1), Some(false)).as_deref(), Some("Power: AC power, Low Power Mode off"));
        assert_eq!(w.update(Some(1), Some(false)), None);
        assert_eq!(w.update(Some(1), Some(false)), None);
        assert_eq!(w.update(Some(2), Some(false)).as_deref(), Some("Power changed: battery, Low Power Mode off"));
        assert_eq!(w.update(Some(2), Some(true)).as_deref(), Some("Power changed: battery, Low Power Mode on"));
        assert_eq!(w.update(Some(2), Some(true)), None);
    }

    #[test]
    fn every_account_switch_is_recorded_and_three_in_5_minutes_is_repeated_switching() {
        let mut a = AccountWatch::default();
        let t = 1_000_000;
        assert_eq!(a.switched(t, "alice", "bob", 3, 300).len(), 1);
        assert_eq!(a.switched(t + 2_000, "bob", "alice", 3, 300).len(), 1);
        let v = a.switched(t + 60_000, "alice", "bob", 3, 300);
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v[1].starts_with("Repeated account switching: 3 changes"));
        // Once per burst.
        assert_eq!(a.switched(t + 70_000, "bob", "alice", 3, 300).len(), 1);
        // Spread out: never repeated.
        let mut a = AccountWatch::default();
        for k in 0..5 {
            assert_eq!(a.switched(t + k * 400_000, "a", "b", 3, 300).len(), 1);
        }
    }
}
