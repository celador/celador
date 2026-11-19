//! Housekeeping inside the daemon (SPEC "Housekeeping suggestions" and
//! "First checkup"): when the pass runs (at start, on every checkup, and
//! once a day while the machine is quiet), turning its result into info
//! findings, Approve and Dismiss, the Tidy handoff to the owning account's
//! own Celador, and notes on findings (Claude's one-line assessment or a
//! Fix with Claude result).
//!
//! The pass itself runs on the helper thread at background QoS
//! (`celador_core::housekeeping::scan`); the event thread only builds its
//! input from what it already has (the process table, launchd items,
//! signatures, verdicts) and applies the result.

use crate::daemon::{up_ms, Daemon, Pending, PendingKind};
use crate::io::{HkOut, HkTask};
use celador_core::ffi::sys;
use celador_core::findings::{Finding, Level, Observation};
use celador_core::housekeeping::{self as hk, approvals::{Approval, Dismissal, State as AState}, scan::ScanInput, Kind, Suggestion};
use celador_core::json::{self, J};

/// A checkup waits this long for the pass, then answers with what it has.
pub const CHECKUP_WAIT_MS: u64 = 45_000;

#[derive(Clone, Debug)]
pub struct Note {
    pub fp: String,
    pub by: String,
    pub text: String,
    pub t_ms: u64,
}

pub struct HkState {
    pub last_ms: u64,
    pub next_up: u64,
    /// When the daily pass became due and is waiting for quiet (0: not).
    pub due_up: u64,
    /// The next pass doesn't wait for quiet (start, checkup).
    pub forced: bool,
    /// (token, started at uptime ms)
    pub running: Option<(u64, u64)>,
    pub suggestions: Vec<Suggestion>,
    pub last_use_unknown: Vec<String>,
    pub not_readable: Vec<String>,
    pub stats: Option<hk::scan::Stats>,
    /// The daemon's footprint before and after the last pass.
    pub mem: (u64, u64),
    pub waiters: Vec<(i32, J)>,
    pub waiter_deadline_up: u64,
    pub approvals: Vec<Approval>,
    pub dismissed: Vec<Dismissal>,
    pub notes: Vec<Note>,
    pub passes: u64,
}

impl HkState {
    pub fn load(v: Option<&J>, cfg: &celador_core::config::Config) -> HkState {
        let up = up_ms();
        let get = |k: &str| v.and_then(|x| json::get(x, k));
        let last_ms = v.and_then(|x| json::get_u64(x, "last_ms")).unwrap_or(0);
        let _ = cfg;
        HkState {
            last_ms,
            // At every start, soon (after the first tier pass), not waiting
            // for quiet: day 1 starts with a cleanup list.
            next_up: up + 30_000,
            due_up: 0,
            forced: true,
            running: None,
            suggestions: get("suggestions").and_then(|a| if let J::Array(a) = a { Some(a.iter().filter_map(Suggestion::from_json).collect()) } else { None }).unwrap_or_default(),
            last_use_unknown: Vec::new(),
            not_readable: Vec::new(),
            stats: None,
            mem: (0, 0),
            waiters: Vec::new(),
            waiter_deadline_up: 0,
            approvals: get("approvals").and_then(|a| if let J::Array(a) = a { Some(a.iter().filter_map(Approval::from_json).collect()) } else { None }).unwrap_or_default(),
            dismissed: get("dismissed").and_then(|a| if let J::Array(a) = a { Some(a.iter().filter_map(Dismissal::from_json).collect()) } else { None }).unwrap_or_default(),
            notes: get("notes")
                .and_then(|a| if let J::Array(a) = a { Some(a.iter().filter_map(|n| Some(Note { fp: json::get_str(n, "fingerprint")?.into(), by: json::get_str(n, "by").unwrap_or("").into(), text: json::get_str(n, "text").unwrap_or("").into(), t_ms: json::get_u64(n, "t_ms").unwrap_or(0) })).collect()) } else { None })
                .unwrap_or_default(),
            passes: 0,
        }
    }

    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("last_ms", json::u(self.last_ms)),
            ("suggestions", json::arr(self.suggestions.iter().map(|s| s.to_json()).collect())),
            ("approvals", json::arr(self.approvals.iter().map(|a| a.to_json()).collect())),
            ("dismissed", json::arr(self.dismissed.iter().map(|d| d.to_json()).collect())),
            ("notes", json::arr(self.notes.iter().map(|n| json::obj(vec![("fingerprint", json::s(&n.fp)), ("by", json::s(&n.by)), ("text", json::s(&n.text)), ("t_ms", json::u(n.t_ms))])).collect())),
        ])
    }

    pub fn by_fp(&self, fp: &str) -> Option<&Suggestion> {
        self.suggestions.iter().find(|s| s.fingerprint() == fp)
    }
}

fn account_name(uid: u32) -> String {
    if uid == u32::MAX {
        "-".into()
    } else {
        sys::user_name(uid).unwrap_or_else(|| uid.to_string())
    }
}

impl Daemon {
    pub fn hk_deadline(&self) -> u64 {
        let mut d = self.hk.next_up;
        if !self.hk.waiters.is_empty() {
            d = d.min(self.hk.waiter_deadline_up);
        }
        d
    }

    /// Daily pass (quiet first), the start and checkup passes, and the
    /// checkup's wait.
    pub fn hk_timers(&mut self, up: u64, now: u64) {
        if !self.hk.waiters.is_empty() && up >= self.hk.waiter_deadline_up {
            let ws = std::mem::take(&mut self.hk.waiters);
            let mut v = self.checkup_json();
            json::set(&mut v, "note", json::s("the housekeeping pass is still running; its suggestions are from the last pass"));
            for (fd, id) in ws {
                self.send(fd, &celador_core::protocol::ok(&id, v.clone()));
            }
        }
        if up < self.hk.next_up || self.hk.running.is_some() {
            return;
        }
        if self.paused(now) {
            self.hk.next_up = up + 60_000;
            return;
        }
        if !self.hk.forced {
            // Daily: wait for quiet, at most housekeeping_max_wait_s.
            if self.hk.due_up == 0 {
                self.hk.due_up = up;
            }
            let load = self.last_sys.load.map(|l| l[0]).unwrap_or(f64::MAX);
            let quiet = load < self.cfg.housekeeping_quiet_load * self.last_sys.ncpu.max(1) as f64 && !self.alert(now);
            if !quiet && up.saturating_sub(self.hk.due_up) < self.cfg.housekeeping_max_wait_s * 1000 {
                self.hk.next_up = up + 600_000;
                return;
            }
        }
        self.hk_start();
    }

    /// The app folders and ~/Library folders the pass looks at.
    pub fn hk_app_dirs(&self) -> Vec<String> {
        if !self.cfg.housekeeping_app_dirs.is_empty() {
            return self.cfg.housekeeping_app_dirs.clone();
        }
        let mut v = vec!["/Applications".to_string()];
        for &u in &self.cfg.watched_uids {
            if let Some(h) = sys::home_of(u) {
                v.push(format!("{h}/Applications"));
            }
        }
        v
    }

    pub fn hk_libraries(&self) -> Vec<(u32, String)> {
        if !self.cfg.housekeeping_libraries.is_empty() {
            return self
                .cfg
                .housekeeping_libraries
                .iter()
                .map(|l| {
                    let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(l).ok().unwrap_or_else(|| std::fs::metadata("/").unwrap()));
                    (owner, l.trim_end_matches('/').to_string())
                })
                .collect();
        }
        self.cfg.watched_uids.iter().filter_map(|&u| sys::home_of(u).map(|h| (u, format!("{h}/Library")))).collect()
    }

    fn hk_input(&self) -> ScanInput {
        let table = self.sampler.table();
        let mut running_paths: Vec<String> = table.iter().filter(|p| !p.path.is_empty()).map(|p| p.path.to_string()).collect();
        running_paths.sort();
        running_paths.dedup();
        let mut running_names: Vec<String> = table.iter().map(|p| p.name.to_string()).collect();
        running_names.sort();
        running_names.dedup();
        let mut running_teams: Vec<String> = self.tiers.sign.values().filter_map(|x| x.2.as_ref()).filter(|s| s.valid && !s.team.is_empty()).map(|s| s.team.clone()).collect();
        running_teams.sort();
        running_teams.dedup();
        let mut labels: Vec<String> = self.items.iter().map(|i| i.label.clone()).collect();
        labels.extend(self.job_labels.values().cloned());
        labels.sort();
        labels.dedup();
        let path_verdicts = self
            .prof
            .verdicts
            .verdicts
            .iter()
            .filter(|v| v.active())
            .filter_map(|v| match &v.subject {
                celador_core::verdict::Subject::Path { path } => Some((path.clone(), v.value, v.by.clone())),
                _ => None,
            })
            .collect();
        ScanInput {
            now_ms: sys::now_ms(),
            app_dirs: self.hk_app_dirs(),
            libraries: self.hk_libraries(),
            running_paths,
            running_names,
            running_teams,
            labels,
            brew_dirs: hk::scan::BREW_DIRS.iter().map(|s| s.to_string()).collect(),
            min_bytes: self.cfg.removed_app_min_mb << 20,
            unused_days: self.cfg.unused_app_days,
            // Dev: a fixture of last-opened dates when the test harness wrote one.
            dev_use: self.cfg.dev.then(|| format!("{}/dev-app-use.json", self.paths.dir)).filter(|p| std::path::Path::new(p).exists()),
            mdls: true,
            spotlight: self.cfg.housekeeping_spotlight,
            // Dev: Spotlight's answer from a fixture when the harness wrote one
            // ({"<bundle id>": "<app path>"}; an empty object: found nowhere).
            spot_fixture: if self.cfg.dev { spot_fixture(&format!("{}/dev-spotlight.json", self.paths.dir)) } else { None },
            deadline_s: self.cfg.housekeeping_timeout_s,
            path_verdicts,
            system_names: self.hk_system_names(),
        }
    }

    fn hk_system_names(&self) -> Vec<String> {
        // Reading them is disk I/O: the scan reads them itself (empty here).
        Vec::new()
    }

    pub fn hk_start(&mut self) {
        if self.hk.running.is_some() {
            return;
        }
        // launchd items fresh for the startup-item part (the I/O thread is
        // done with them long before the pass is).
        self.rescan();
        let inp = self.hk_input();
        let token = self.token();
        let me = celador_core::ffi::proc::rusage(self.self_pid, sys::timebase()).unwrap_or_default();
        self.hk.mem.0 = me.footprint;
        if self.w.helper_hk(token, HkTask::Scan(inp)) {
            self.hk.running = Some((token, up_ms()));
            self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::HkScan });
        } else {
            self.health.mark("helper queue full", sys::now_ms(), "the housekeeping pass was deferred".into());
            self.hk.next_up = up_ms() + 300_000;
        }
    }

    /// A checkup: a fresh tier pass and housekeeping pass; the reply waits
    /// for the pass (at most CHECKUP_WAIT_MS).
    pub fn hk_checkup(&mut self, fd: i32, id: &J) {
        self.hk.waiters.push((fd, id.clone()));
        self.hk.waiter_deadline_up = up_ms() + CHECKUP_WAIT_MS;
        self.hk.forced = true;
        self.hk.next_up = 0;
        if self.hk.running.is_none() {
            self.hk_start();
        }
    }

    pub fn hk_done(&mut self, p: Pending, out: HkOut, ms: u64) {
        let now = sys::now_ms();
        match (p.what, out) {
            (PendingKind::HkScan, HkOut::Scan(r)) => self.hk_on_scan(now, r, ms),
            (PendingKind::HkRecheck { fid, uid }, HkOut::Recheck(r)) => {
                let line = match r.and_then(|_| self.hk_record_approval(p.fd, uid, &fid)) {
                    Ok(v) => celador_core::protocol::ok(&p.id, v),
                    Err(e) => {
                        self.action_event(uid, format!("approve {fid} refused: {e}"));
                        self.hk_soon();
                        celador_core::protocol::err(&p.id, &format!("refused: {e} (looking again)"))
                    }
                };
                self.send(p.fd, &line);
            }
            (PendingKind::HkTrash { fid, uid }, HkOut::Trash(r)) => {
                let line = match r {
                    Ok(to) => {
                        let fp = self.store.get(&fid).map(|f| f.fp.clone()).unwrap_or_default();
                        let evs = self.store.close(&fid, now, &format!("moved to the Trash: {to}"));
                        self.emit(evs);
                        self.action_event(uid, format!("approved {fid}: moved the app to the Trash ({to})"));
                        self.hk.suggestions.retain(|s| s.fingerprint() != fp);
                        self.hk_dirty();
                        celador_core::protocol::ok(&p.id, json::obj(vec![("result", json::s(&format!("moved to the Trash: {to}")))]))
                    }
                    Err(e) => {
                        self.action_event(uid, format!("approve {fid} refused: {e}"));
                        self.hk_soon();
                        celador_core::protocol::err(&p.id, &format!("refused: {e} (looking again)"))
                    }
                };
                self.send(p.fd, &line);
            }
            _ => {}
        }
    }

    fn hk_soon(&mut self) {
        self.hk.forced = true;
        self.hk.next_up = self.hk.next_up.min(up_ms() + 2_000);
    }

    fn hk_dirty(&mut self) {
        self.state.hk = Some(self.hk.to_json());
        self.state_dirty = true;
    }

    fn hk_on_scan(&mut self, now: u64, r: hk::scan::ScanOut, ms: u64) {
        let up = up_ms();
        self.hk.running = None;
        self.hk.forced = false;
        self.hk.due_up = 0;
        self.hk.last_ms = now;
        self.hk.passes += 1;
        self.hk.next_up = up + self.cfg.housekeeping_interval_s * 1000;
        let me = celador_core::ffi::proc::rusage(self.self_pid, sys::timebase()).unwrap_or_default();
        self.hk.mem.1 = me.footprint;
        // Startup items come from the inventory (judged now, cached signals).
        let (items, _) = self.tier_pass(now);
        let mut all = hk::startup_items(&items, now, self.cfg.unused_days);
        all.extend(r.unused);
        all.extend(r.leftovers);
        self.hk.suggestions = all;
        self.hk.last_use_unknown = r.last_use_unknown;
        self.hk.not_readable = r.not_readable;
        let st = r.stats;
        let summary = format!(
            "Housekeeping pass: {} suggestions ({} startup items, {} unused apps, {} leftovers, {} of them uncertain) in {} ms; {} ms CPU, {} ms in helpers; {} apps, {} ~/Library entries looked at{}",
            self.hk.suggestions.len(),
            self.hk.suggestions.iter().filter(|s| s.kind == Kind::Startup).count(),
            self.hk.suggestions.iter().filter(|s| s.kind == Kind::Unused).count(),
            self.hk.suggestions.iter().filter(|s| s.kind == Kind::Leftover).count(),
            self.hk.suggestions.iter().filter(|s| s.sure == hk::Sure::Uncertain).count(),
            ms,
            st.cpu_ms,
            st.child_cpu_ms,
            st.apps,
            st.candidates,
            if st.capped { "; the walk hit its limit (sizes are lower bounds)" } else { "" }
        );
        self.hk.stats = Some(st);
        self.hk_reconcile(now);
        self.hk_dirty();
        self.info("info", summary);
        let ws = std::mem::take(&mut self.hk.waiters);
        if !ws.is_empty() {
            let v = self.checkup_json();
            for (fd, id) in ws {
                self.send(fd, &celador_core::protocol::ok(&id, v.clone()));
            }
        }
    }

    /// The suggestions as findings, minus what the owner dismissed and what is
    /// already with Tidy.
    pub fn hk_reconcile(&mut self, now: u64) {
        if self.paused(now) {
            return;
        }
        let mut obs: Vec<Observation> = Vec::new();
        for s in &self.hk.suggestions {
            let fp = s.fingerprint();
            let ident = hk::approvals::ident_of(s);
            if self.hk.dismissed.iter().any(|d| d.fp == fp && d.ident == ident) {
                continue;
            }
            if self.hk.approvals.iter().any(|a| a.fp == fp && a.state == AState::Done) {
                continue;
            }
            obs.push(s.observation(&account_name(s.uid)));
        }
        let ctx = crate::daemon::Ctx { uptime_s: now.saturating_sub(self.boot_ms) / 1000, table: self.sampler.table() };
        let evs = self.store.reconcile(now, obs, hk::CHECKS, &ctx);
        self.emit(evs);
        self.push_state();
    }

    // ---------------- approve and dismiss ----------------

    pub fn hk_approve(&mut self, fd: i32, uid: u32, id: &J, fid: &str) -> Result<Option<J>, String> {
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        if !hk::is_suggestion(&f.check) {
            return Err(format!("{fid} is not a suggestion (approve is for startup items, unused apps and leftovers)"));
        }
        if !f.is_open() {
            return Err(format!("{fid} is closed ({})", f.close_reason));
        }
        let s = self.hk.by_fp(&f.fp).cloned().ok_or_else(|| format!("{fid} is from an older pass; run `celador doctor` and approve the new one"))?;
        if !s.can_approve() {
            return Err(format!("{fid} is uncertain ({}): Ask Claude or Dismiss; nothing is approved on a match by name alone", s.why_sure));
        }
        match s.kind {
            Kind::Startup => {
                self.disable_item(fd, id, uid, &s.label)?;
                // Look again once the disable is done: it closes the finding.
                self.hk.forced = true;
                self.hk.next_up = self.hk.next_up.min(up_ms() + 5_000);
                Ok(None)
            }
            Kind::Unused => {
                let t = s.targets.first().ok_or("no app")?;
                let prefix = format!("{}/", t.path);
                if let Some(p) = self.sampler.table().iter().find(|p| p.path.starts_with(&prefix)) {
                    return Err(format!("{} is running ({} pid {}); quit it first", crate_name(&t.path), p.name, p.pid));
                }
                if self.cfg.dev && self.cfg.housekeeping_app_dirs.is_empty() {
                    return Err("dev mode: only apps in the configured test app folders may be moved".into());
                }
                let trash = self.hk_trash(uid)?;
                let token = self.token();
                let app_dirs = self.hk_app_dirs();
                if !self.w.helper_hk(token, HkTask::Trash { s, app_dirs, trash }) {
                    return Err("Celador is busy; try again".into());
                }
                self.pending.insert(token, Pending { fd, id: id.clone(), what: PendingKind::HkTrash { fid: fid.to_string(), uid } });
                Ok(None)
            }
            Kind::Leftover => {
                if s.uid == 0 || s.uid == u32::MAX {
                    return Err("a leftover owned by root is never handed to Tidy".into());
                }
                if self.cfg.dev && self.cfg.housekeeping_libraries.is_empty() {
                    return Err("dev mode: only leftovers in the configured test libraries may be approved".into());
                }
                let mut inp = self.hk_input();
                inp.mdls = false;
                inp.spotlight = false;
                let token = self.token();
                if !self.w.helper_hk(token, HkTask::RecheckLeftover { s, inp }) {
                    return Err("Celador is busy; try again".into());
                }
                self.pending.insert(token, Pending { fd, id: id.clone(), what: PendingKind::HkRecheck { fid: fid.to_string(), uid } });
                Ok(None)
            }
        }
    }

    /// The approving account's Trash (dev: a folder in the dev data dir).
    fn hk_trash(&self, uid: u32) -> Result<String, String> {
        if self.cfg.dev {
            let d = format!("{}/Trash-{uid}", self.paths.dir);
            std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
            return Ok(d);
        }
        let h = sys::home_of(uid).ok_or_else(|| format!("user {uid} has no home folder"))?;
        Ok(format!("{h}/.Trash"))
    }

    /// The re-check passed: record the approval and hand it to the owning
    /// account's own Celador (the approving client when it is that account,
    /// else that account's app), or leave it pending.
    fn hk_record_approval(&mut self, fd: i32, uid: u32, fid: &str) -> Result<J, String> {
        let now = sys::now_ms();
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        let s = self.hk.by_fp(&f.fp).cloned().ok_or("the suggestion is gone")?;
        let reason = format!("Celador: left over from {} (no longer installed); approved by {} on {}", s.app, account_name(uid), celador_core::util::fmt_time(now));
        let paths: Vec<String> = s.targets.iter().map(|t| t.path.clone()).collect();
        let mut a = Approval::new(&f.fp, fid, s.uid, &account_name(s.uid), uid, now, paths, reason)?;
        self.hk.approvals.retain(|x| x.fp != f.fp || x.state == AState::Done);
        let clients: Vec<(i32, u32, bool)> = self.clients.iter().map(|(fd, c)| (*fd, c.uid, c.app)).collect();
        let to = a.route(&clients, Some(fd));
        let mut data = vec![];
        let msg = match to {
            Some(t) if t == fd => {
                a.handed(fd, now);
                data.push(("handoff", a.handoff_json()));
                format!("approved; this Celador ({}) runs tidy now", account_name(s.uid))
            }
            Some(t) => {
                a.handed(t, now);
                let line = celador_core::protocol::push("handoff", a.handoff_json());
                self.send(t, &line);
                format!("approved; handed to {}'s Celador", account_name(s.uid))
            }
            None => a.why.clone(),
        };
        self.action_event(uid, format!("approved {fid} ({}): {msg}", s.title));
        self.hk.approvals.push(a);
        self.hk_dirty();
        self.push_state();
        data.insert(0, ("result", json::s(&msg)));
        Ok(json::obj(data))
    }

    /// A connected app of this account: hand it the approvals waiting for it.
    pub fn hk_on_app(&mut self, fd: i32, uid: u32) {
        let now = sys::now_ms();
        let mut lines = Vec::new();
        for a in self.hk.approvals.iter_mut().filter(|a| a.owner == uid && a.state == AState::Pending) {
            a.handed(fd, now);
            lines.push(celador_core::protocol::push("handoff", a.handoff_json()));
        }
        if !lines.is_empty() {
            for l in lines {
                self.send(fd, &l);
            }
            self.hk_dirty();
            self.push_state();
        }
    }

    pub fn hk_client_gone(&mut self, fd: i32) {
        let mut changed = false;
        for a in self.hk.approvals.iter_mut() {
            if a.state == AState::Handed && a.handed_fd == fd {
                a.client_gone(fd);
                changed = true;
            }
        }
        if changed {
            self.hk_dirty();
        }
    }

    /// The owning account's Celador reports what its `tidy` said.
    pub fn hk_handoff_done(&mut self, uid: u32, fid: &str, ok: bool, detail: &str) -> Result<J, String> {
        let now = sys::now_ms();
        let a = self.hk.approvals.iter_mut().find(|a| a.finding == fid && a.state != AState::Done).ok_or_else(|| format!("no approval of {fid} is waiting for Tidy"))?;
        a.report(uid, ok, detail)?;
        let why = a.why.clone();
        if ok {
            let evs = self.store.close(fid, now, "handed to Tidy");
            self.emit(evs);
        }
        self.action_event(uid, format!("{fid}: {why}"));
        self.hk_dirty();
        self.push_state();
        Ok(json::obj(vec![("result", json::s(&why))]))
    }

    pub fn hk_dismiss(&mut self, uid: u32, fid: &str) -> Result<J, String> {
        let now = sys::now_ms();
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        if !hk::is_suggestion(&f.check) {
            return Err(format!("{fid} is not a suggestion (use ignore or snooze)"));
        }
        let ident = self.hk.by_fp(&f.fp).map(hk::approvals::ident_of).unwrap_or_default();
        self.hk.dismissed.retain(|d| d.fp != f.fp);
        self.hk.dismissed.push(Dismissal { fp: f.fp.clone(), ident, by: uid, t_ms: now });
        if self.hk.dismissed.len() > 1000 {
            self.hk.dismissed.remove(0);
        }
        self.hk.approvals.retain(|a| a.fp != f.fp || a.state == AState::Done);
        if f.is_open() {
            let evs = self.store.close(fid, now, "dismissed");
            self.emit(evs);
        }
        self.action_event(uid, format!("dismissed {fid} ({})", f.title));
        self.hk_dirty();
        Ok(json::obj(vec![("result", json::s(&format!("dismissed; it stays away while it is the same {}", if f.check == hk::CHECK_STARTUP { "startup item" } else { "folder" })))]))
    }

    // ---------------- notes and the finding's extra fields ----------------

    /// A note on a finding: Claude's one-line assessment, or what Fix with
    /// Claude did. Celador's state only; it changes nothing else.
    pub fn note_cmd(&mut self, uid: u32, fid: &str, by: &str, text: &str) -> Result<J, String> {
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        if by != "claude" && by != "fix" {
            return Err("a note is by claude (an assessment) or fix (Fix with Claude)".into());
        }
        let t: String = text.trim().chars().take(500).collect();
        if t.is_empty() {
            return Err("an empty note".into());
        }
        self.hk.notes.retain(|n| !(n.fp == f.fp && n.by == by));
        self.hk.notes.push(Note { fp: f.fp.clone(), by: by.into(), text: t.clone(), t_ms: sys::now_ms() });
        if self.hk.notes.len() > 500 {
            self.hk.notes.remove(0);
        }
        self.action_event(uid, format!("{fid}: {} note: {t}", if by == "fix" { "Fix with Claude" } else { "Claude's" }));
        self.hk_dirty();
        self.push_state();
        Ok(json::obj(vec![("result", json::s("noted"))]))
    }

    /// Suggestion details, notes and the verdict line on a finding's JSON.
    pub fn decorate(&self, f: &Finding, j: &mut J) {
        if let Some(s) = self.hk.by_fp(&f.fp) {
            let mut v = s.to_json();
            json::set(&mut v, "account", json::s(&account_name(s.uid)));
            if let Some(a) = self.hk.approvals.iter().filter(|a| a.fp == f.fp).next_back() {
                json::set(&mut v, "approval", a.to_json());
                json::set(&mut v, "pending", json::s(&a.why));
            }
            json::set(j, "suggestion", v);
        }
        let notes: Vec<J> = self.hk.notes.iter().filter(|n| n.fp == f.fp).map(|n| json::obj(vec![("by", json::s(&n.by)), ("text", json::s(&n.text)), ("t_ms", json::u(n.t_ms))])).collect();
        if !notes.is_empty() {
            json::set(j, "notes", json::arr(notes));
        }
        // The verdict on it (Claude's or the owner's), newest first.
        if let Some(v) = self.prof.verdicts.verdicts.iter().filter(|v| !v.revoked && (v.finding == f.id || v.finding.starts_with(&format!("{} ", f.id)))).max_by_key(|v| v.at_ms) {
            let who = if celador_core::verdict::is_owner(&v.by) { "You" } else { "Claude" };
            let line = format!("{who}: {}{}", v.value.name(), if v.reasoning.is_empty() { String::new() } else { format!(" — {}", v.reasoning.chars().take(200).collect::<String>()) });
            json::set(j, "verdict", json::obj(vec![("id", json::s(&v.id)), ("by", json::s(&v.by)), ("value", json::s(v.value.name())), ("holds", json::b(v.active())), ("line", json::s(&line))]));
        }
    }

    // ---------------- the first checkup's lists ----------------

    /// The checkup's housekeeping part.
    pub fn hk_checkup_json(&mut self) -> J {
        let now = sys::now_ms();
        let open: Vec<&Finding> = self.store.open.iter().filter(|f| hk::is_suggestion(&f.check)).collect();
        let sugg: Vec<J> = open
            .iter()
            .map(|f| {
                let mut j = f.to_json();
                self.decorate(f, &mut j);
                j
            })
            .collect();
        let (items, judged) = self.tier_pass(now);
        let mut at_login: Vec<(u64, J)> = Vec::new();
        for (it, j) in items.iter().zip(&judged) {
            if it.label.is_empty() || !it.at_load || !it.running || it.apple() || celador_core::tier::place_of(&it.path, &[]) == celador_core::tier::Place::System {
                continue;
            }
            at_login.push((it.mem, json::obj(vec![("label", json::s(&it.label)), ("what", json::s(&j.what)), ("user", json::s(&it.user)), ("mem", json::u(it.mem)), ("tier", json::s(j.tier.key())), ("plist", json::s(&it.plist))])));
        }
        at_login.sort_by(|a, b| b.0.cmp(&a.0));
        let st = self.hk.stats.clone().unwrap_or_default();
        json::obj(vec![
            ("suggestions", json::arr(sugg)),
            ("at_login", json::arr(at_login.into_iter().map(|x| x.1).collect())),
            ("last_use_unknown", json::strs(&self.hk.last_use_unknown)),
            ("not_readable", json::strs(&self.hk.not_readable)),
            (
                "pass",
                json::obj(vec![
                    ("last_ms", json::u(self.hk.last_ms)),
                    ("running", json::b(self.hk.running.is_some())),
                    ("wall_ms", json::u(st.wall_ms)),
                    ("cpu_ms", json::u(st.cpu_ms)),
                    ("helper_cpu_ms", json::u(st.child_cpu_ms)),
                    ("footprint_before", json::u(self.hk.mem.0)),
                    ("footprint_after", json::u(self.hk.mem.1)),
                    ("apps", json::u(st.apps as u64)),
                    ("candidates", json::u(st.candidates as u64)),
                    ("entries_walked", json::u(st.entries)),
                    ("capped", json::b(st.capped)),
                    ("spotlight", json::s(&st.spotlight)),
                ]),
            ),
            ("approvals", json::arr(self.hk.approvals.iter().filter(|a| a.state != AState::Done).map(|a| a.to_json()).collect())),
        ])
    }

    /// Info findings from the inventory: services listening on every
    /// network interface, and more than one copy of the same server.
    pub fn first_checkup_observations(&self, items: &[celador_core::tier::Item], judged: &[celador_core::tier::Judgement]) -> Vec<Observation> {
        let mut obs = Vec::new();
        for (it, j) in items.iter().zip(judged) {
            if !it.running || it.apple() || celador_core::tier::place_of(&it.path, &[]) == celador_core::tier::Place::System {
                continue;
            }
            let Some(ls) = it.listens.as_ref() else { continue };
            let all: Vec<String> = ls.iter().filter(|l| l.all).map(|l| format!("*:{}", l.port)).collect();
            let covered = j.tier >= celador_core::tier::Tier::Iffy && j.reason.contains("every network interface");
            if !all.is_empty() && !covered {
                let mut o = Observation::new(CHECK_LISTENS_ALL, &it.name, Level::Info, format!("{} listens on every network interface ({})", j.what, all.join(", ")))
                    .detail(format!("{} · {} · other machines on the network can reach it; most services only need this Mac (127.0.0.1) · inventory {}", it.path, it.starts_text(), it.id()))
                    .label(&it.label);
                o.uid = it.uid.unwrap_or(u32::MAX);
                o.path = it.path.clone();
                if let Some(&(pid, start)) = it.pids.first() {
                    o = o.with_proc(pid, start, it.uid.unwrap_or(u32::MAX));
                }
                obs.push(o.verdict_actions());
            }
            let ports: std::collections::BTreeSet<u16> = ls.iter().map(|l| l.port).collect();
            if it.count >= 2 && ports.len() >= 2 {
                let mut o = Observation::new(CHECK_DUP_SERVER, &it.name, Level::Info, format!("{} copies of {} are running, listening on {} ports", it.count, j.what, ports.len()))
                    .detail(format!("{} · user {} · ports {} · {} · inventory {}", it.path, it.user, ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "), celador_core::util::fmt_bytes(it.mem), it.id()))
                    .label(&it.label);
                o.uid = it.uid.unwrap_or(u32::MAX);
                o.path = it.path.clone();
                o.metric = it.count as f64;
                obs.push(o.verdict_actions());
            }
        }
        obs
    }
}

pub const CHECK_LISTENS_ALL: &str = "listens_all";
pub const CHECK_DUP_SERVER: &str = "duplicate_server";

fn spot_fixture(path: &str) -> Option<std::collections::HashMap<String, String>> {
    let t = std::fs::read_to_string(path).ok()?;
    match json::parse(&t).ok()? {
        J::Object(m) => Some(m.into_iter().filter_map(|(k, v)| json::as_str(&v).map(|p| (k.to_ascii_lowercase(), p.to_string()))).collect()),
        _ => None,
    }
}

fn crate_name(p: &str) -> String {
    celador_core::util::basename(p).trim_end_matches(".app").to_string()
}
