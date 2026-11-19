//! Processes Celador suspended in a CPU-only emergency (suspended.json).
//! Kept across daemon restarts; cleared on a new boot session.

use crate::json::{self, J};

#[derive(Clone, Debug, PartialEq)]
pub struct Suspended {
    pub pid: i32,
    pub start_us: u64,
    pub path: String,
    pub name: String,
    pub uid: u32,
    /// Group name and key.
    pub group: String,
    pub group_key: String,
    pub incident: u64,
    pub t_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SuspendedList {
    pub boot_session: String,
    pub items: Vec<Suspended>,
}

impl SuspendedList {
    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("boot_session", json::s(&self.boot_session)),
            (
                "items",
                json::arr(
                    self.items
                        .iter()
                        .map(|s| {
                            json::obj(vec![
                                ("pid", json::i(s.pid as i64)),
                                ("start_us", json::u(s.start_us)),
                                ("path", json::s(&s.path)),
                                ("name", json::s(&s.name)),
                                ("uid", json::u(s.uid as u64)),
                                ("group", json::s(&s.group)),
                                ("group_key", json::s(&s.group_key)),
                                ("incident", json::u(s.incident)),
                                ("t_ms", json::u(s.t_ms)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(v: &J) -> SuspendedList {
        let items = json::get_arr(v, "items")
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        Some(Suspended {
                            pid: json::get_i64(x, "pid")? as i32,
                            start_us: json::get_u64(x, "start_us")?,
                            path: json::get_str(x, "path").unwrap_or("").into(),
                            name: json::get_str(x, "name").unwrap_or("").into(),
                            uid: json::get_u64(x, "uid").unwrap_or(u32::MAX as u64) as u32,
                            group: json::get_str(x, "group").unwrap_or("").into(),
                            group_key: json::get_str(x, "group_key").unwrap_or("").into(),
                            incident: json::get_u64(x, "incident").unwrap_or(0),
                            t_ms: json::get_u64(x, "t_ms").unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        SuspendedList { boot_session: json::get_str(v, "boot_session").unwrap_or("").into(), items }
    }

    /// Load for this boot session. A list from another boot is cleared (its
    /// processes are gone) and the count returned.
    pub fn load(path: &str, boot_session: &str) -> (SuspendedList, usize) {
        let l = std::fs::read_to_string(path).ok().and_then(|t| json::parse(&t).ok()).map(|v| SuspendedList::from_json(&v)).unwrap_or_default();
        if !l.items.is_empty() && l.boot_session != boot_session {
            let n = l.items.len();
            return (SuspendedList { boot_session: boot_session.into(), items: vec![] }, n);
        }
        (SuspendedList { boot_session: boot_session.into(), items: l.items }, 0)
    }

    /// Group names with their members, in order of suspension.
    pub fn groups(&self) -> Vec<(String, String, Vec<&Suspended>)> {
        let mut out: Vec<(String, String, Vec<&Suspended>)> = Vec::new();
        for s in &self.items {
            match out.iter_mut().find(|g| g.1 == s.group_key) {
                Some(g) => g.2.push(s),
                None => out.push((s.group.clone(), s.group_key.clone(), vec![s])),
            }
        }
        out
    }

    /// Find a group by its name or key.
    pub fn find_group(&self, name: &str) -> Option<String> {
        self.items.iter().find(|s| s.group_key == name || s.group == name).map(|s| s.group_key.clone())
    }

    pub fn take_group(&mut self, key: &str) -> Vec<Suspended> {
        let (g, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.items).into_iter().partition(|s| s.group_key == key);
        self.items = rest;
        g
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(pid: i32, group: &str) -> Suspended {
        Suspended { pid, start_us: 7, path: "/x".into(), name: "x".into(), uid: 501, group: group.into(), group_key: format!("k:{group}"), incident: 1, t_ms: 5 }
    }

    #[test]
    fn saved_reloaded_and_cleared_on_a_new_boot() {
        let d = std::env::temp_dir().join(format!("celador-susp-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("suspended.json").to_string_lossy().to_string();
        let l = SuspendedList { boot_session: "B1".into(), items: vec![item(1, "a"), item(2, "a"), item(3, "b")] };
        std::fs::write(&p, json::to_string(&l.to_json())).unwrap();
        let (same, cleared) = SuspendedList::load(&p, "B1");
        assert_eq!((same.items.len(), cleared), (3, 0), "a daemon restart keeps them");
        assert_eq!(same.groups().len(), 2);
        let (fresh, cleared) = SuspendedList::load(&p, "B2");
        assert_eq!((fresh.items.len(), cleared), (0, 3), "a new boot session clears the list");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn take_a_group() {
        let mut l = SuspendedList { boot_session: "B".into(), items: vec![item(1, "a"), item(2, "b"), item(3, "a")] };
        let k = l.find_group("a").unwrap();
        assert_eq!(l.take_group(&k).len(), 2);
        assert_eq!(l.items.len(), 1);
    }
}
