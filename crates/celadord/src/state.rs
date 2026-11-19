//! Persisted daemon state (state.json): findings and user ignores, the
//! pause, startup items Celador disabled, and the last emergency. The
//! session record, the suspended list and the off flag have their own files.

use celador_core::findings::FindingStore;
use celador_core::guard::Disabled;
use celador_core::json::{self, J};

#[derive(Default)]
pub struct State {
    pub pause_until_ms: u64,
    pub disabled: Vec<Disabled>,
    pub last_emergency: Option<J>,
    pub had_state: bool,
    pub paused_at_ms: u64,
    /// The gate to `act`: when the daemon started in `observe`, and how many
    /// suspected or confirmed emergencies it recorded since.
    pub observe_since_ms: u64,
    pub observe_emergencies: u64,
    /// The `EMERGENCY_REV` the count in `observe` started under.
    pub emergency_rev: u64,
    /// Housekeeping: the last pass, its suggestions, approvals waiting for
    /// Tidy, dismissals and notes on findings (housekeeping.rs owns the shape).
    pub hk: Option<J>,
}

impl State {
    pub fn load(path: &str, store: &mut FindingStore) -> State {
        let mut st = State::default();
        let Ok(text) = std::fs::read_to_string(path) else { return st };
        let Ok(v) = json::parse(&text) else { return st };
        st.had_state = true;
        st.pause_until_ms = json::get_u64(&v, "pause_until_ms").unwrap_or(0);
        if json::get_bool(&v, "pause_forever").unwrap_or(false) {
            st.pause_until_ms = u64::MAX;
        }
        if let Some(a) = json::get_arr(&v, "disabled") {
            st.disabled = a.iter().filter_map(Disabled::from_json).collect();
        }
        st.paused_at_ms = json::get_u64(&v, "paused_at_ms").unwrap_or(0);
        st.observe_since_ms = json::get_u64(&v, "observe_since_ms").unwrap_or(0);
        st.observe_emergencies = json::get_u64(&v, "observe_emergencies").unwrap_or(0);
        // A state file from before the marker: card 1's emergency code (rev 1).
        st.emergency_rev = json::get_u64(&v, "emergency_rev").unwrap_or(1);
        st.hk = json::get(&v, "hk").filter(|x| !matches!(x, J::Null)).cloned();
        st.last_emergency = json::get(&v, "last_emergency").filter(|x| !matches!(x, J::Null)).cloned();
        if let Some(s) = json::get(&v, "findings") {
            store.load_json(s);
        }
        st
    }

    pub fn to_json(&self, store: &FindingStore) -> J {
        let forever = self.pause_until_ms == u64::MAX;
        json::obj(vec![
            ("version", json::u(2)),
            ("pause_until_ms", json::u(if forever { 0 } else { self.pause_until_ms })),
            ("pause_forever", json::b(forever)),
            ("disabled", json::arr(self.disabled.iter().map(|d| d.to_json()).collect())),
            ("last_emergency", self.last_emergency.clone().unwrap_or(J::Null)),
            ("paused_at_ms", json::u(self.paused_at_ms)),
            ("observe_since_ms", json::u(self.observe_since_ms)),
            ("observe_emergencies", json::u(self.observe_emergencies)),
            ("emergency_rev", json::u(self.emergency_rev)),
            ("hk", self.hk.clone().unwrap_or(J::Null)),
            ("findings", store.to_json()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::State;
    use celador_core::findings::FindingStore;

    #[test]
    fn a_state_from_before_the_marker_is_emergency_revision_1() {
        let d = std::env::temp_dir().join(format!("celador-state-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("state.json");
        let mut store = FindingStore::new(&[]);
        std::fs::write(&p, r#"{"version":2,"observe_since_ms":1794969296476,"observe_emergencies":0}"#).unwrap();
        let st = State::load(p.to_str().unwrap(), &mut store);
        assert_eq!((st.observe_since_ms, st.emergency_rev), (1794969296476, 1));
        let mut st2 = st;
        st2.emergency_rev = celador_core::emergency::EMERGENCY_REV;
        std::fs::write(&p, celador_core::json::to_string(&st2.to_json(&store))).unwrap();
        let st3 = State::load(p.to_str().unwrap(), &mut store);
        assert_eq!(st3.emergency_rev, celador_core::emergency::EMERGENCY_REV);
        let _ = std::fs::remove_dir_all(&d);
    }
}
