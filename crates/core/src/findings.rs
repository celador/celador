//! Findings: open, update, level changes, close, dedup by fingerprint,
//! ignores and snoozes. Pure logic, no I/O, so every rule is unit-tested.

use crate::json::{self, J};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Error => "error",
        }
    }
    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "debug" => Some(Level::Debug),
            "info" => Some(Level::Info),
            "warning" | "warn" => Some(Level::Warning),
            "error" => Some(Level::Error),
            _ => None,
        }
    }
}

/// What a check reports on one evaluation.
#[derive(Clone, Debug)]
pub struct Observation {
    pub check: &'static str,
    /// Program name (basename) or a fixed subject like "memory".
    pub program: String,
    /// launchd label, when there is one.
    pub label: String,
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub pid: i32,
    pub start_us: u64,
    pub uid: u32,
    /// "How much": % CPU, MB, count...
    pub metric: f64,
    /// How long the condition has lasted, seconds.
    pub duration_s: u64,
    pub actions: Vec<&'static str>,
    /// 0: open while the condition holds. >0: an event; stays open this
    /// long after it was last seen.
    pub ttl_s: u64,
    /// The program's path, when known (verdict subjects, Claude's bundle).
    pub path: String,
    /// Usual here but unhealthy (the profile's Chronic list): the level it
    /// would have had; the finding itself is shown at info.
    pub chronic: Option<Level>,
}

impl Observation {
    pub fn new(check: &'static str, program: &str, level: Level, title: String) -> Observation {
        Observation {
            check,
            program: program.to_string(),
            label: String::new(),
            level,
            title,
            detail: String::new(),
            pid: 0,
            start_us: 0,
            uid: u32::MAX,
            metric: 0.0,
            duration_s: 0,
            actions: vec!["ignore", "snooze"],
            ttl_s: 0,
            path: String::new(),
            chronic: None,
        }
    }
    /// check|program|user|label: the same program in the two accounts
    /// gives two findings. Machine-level subjects have user "-".
    pub fn fingerprint(&self) -> String {
        format!("{}|{}|{}|{}", self.check, self.program, user_key(self.uid), self.label)
    }
    pub fn with_proc(mut self, pid: i32, start_us: u64, uid: u32) -> Self {
        self.pid = pid;
        self.start_us = start_us;
        self.uid = uid;
        if !self.actions.contains(&"force-quit") {
            self.actions.insert(0, "force-quit");
        }
        self
    }
    pub fn detail(mut self, d: String) -> Self {
        self.detail = d;
        self
    }
    pub fn metric(mut self, m: f64) -> Self {
        self.metric = m;
        self
    }
    pub fn lasting(mut self, s: u64) -> Self {
        self.duration_s = s;
        self
    }
    pub fn ttl(mut self, s: u64) -> Self {
        self.ttl_s = s;
        self
    }
    pub fn label(mut self, l: &str) -> Self {
        self.label = l.to_string();
        self
    }
    /// This is normal / Not normal (SPEC "Verdicts"), after the fix actions
    /// and before ignore and snooze.
    pub fn verdict_actions(mut self) -> Self {
        for a in ["not-normal", "normal"] {
            if !self.actions.contains(&a) {
                let at = self.actions.iter().position(|x| *x == "ignore").unwrap_or(self.actions.len());
                self.actions.insert(at, a);
            }
        }
        self
    }
    pub fn action(mut self, a: &'static str) -> Self {
        if !self.actions.contains(&a) {
            self.actions.insert(0, a);
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub id: String,
    pub fp: String,
    pub check: String,
    pub program: String,
    pub label: String,
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub pid: i32,
    pub start_us: u64,
    pub uid: u32,
    pub metric: f64,
    pub duration_s: u64,
    pub actions: Vec<String>,
    pub opened_ms: u64,
    pub seen_ms: u64,
    pub closed_ms: u64,
    pub close_reason: String,
    pub ttl_s: u64,
    pub snoozed_until_ms: u64,
    /// How many processes/reports matched in the last evaluation.
    pub count: u32,
    pub path: String,
    /// Chronic (usual here but unhealthy): the level it would have had.
    pub chronic: Option<Level>,
    /// How many times it was seen again within the quiet period after it
    /// closed, and continued (same id, first seen kept). 0: never.
    pub again: u32,
}

impl Finding {
    pub fn is_open(&self) -> bool {
        self.closed_ms == 0
    }
    pub fn snoozed(&self, now: u64) -> bool {
        self.snoozed_until_ms > now
    }
    /// The level before a chronic condition lowered it.
    pub fn original_level(&self) -> Level {
        self.chronic.unwrap_or(self.level).max(self.level)
    }
    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("id", json::s(&self.id)),
            ("fingerprint", json::s(&self.fp)),
            ("check", json::s(&self.check)),
            ("program", json::s(&self.program)),
            ("label", json::s(&self.label)),
            ("level", json::s(self.level.name())),
            ("title", json::s(&self.title)),
            ("detail", json::s(&self.detail)),
            ("pid", json::i(self.pid as i64)),
            ("start_us", json::u(self.start_us)),
            ("uid", json::i(if self.uid == u32::MAX { -1 } else { self.uid as i64 })),
            ("metric", json::n(self.metric)),
            ("duration_s", json::u(self.duration_s)),
            ("actions", json::strs(&self.actions)),
            ("opened_ms", json::u(self.opened_ms)),
            ("seen_ms", json::u(self.seen_ms)),
            ("closed_ms", json::u(self.closed_ms)),
            ("close_reason", json::s(&self.close_reason)),
            ("ttl_s", json::u(self.ttl_s)),
            ("snoozed_until_ms", json::u(self.snoozed_until_ms)),
            ("count", json::u(self.count as u64)),
            ("path", json::s(&self.path)),
            ("chronic", self.chronic.map(|l| json::s(l.name())).unwrap_or(J::Null)),
            ("again", json::u(self.again as u64)),
        ])
    }
    pub fn from_json(v: &J) -> Option<Finding> {
        let uid = json::get_i64(v, "uid").unwrap_or(-1);
        Some(Finding {
            id: json::get_str(v, "id")?.to_string(),
            fp: json::get_str(v, "fingerprint")?.to_string(),
            check: json::get_str(v, "check").unwrap_or("").to_string(),
            program: json::get_str(v, "program").unwrap_or("").to_string(),
            label: json::get_str(v, "label").unwrap_or("").to_string(),
            level: Level::parse(json::get_str(v, "level").unwrap_or("info")).unwrap_or(Level::Info),
            title: json::get_str(v, "title").unwrap_or("").to_string(),
            detail: json::get_str(v, "detail").unwrap_or("").to_string(),
            pid: json::get_i64(v, "pid").unwrap_or(0) as i32,
            start_us: json::get_u64(v, "start_us").unwrap_or(0),
            uid: if uid < 0 { u32::MAX } else { uid as u32 },
            metric: json::get_f64(v, "metric").unwrap_or(0.0),
            duration_s: json::get_u64(v, "duration_s").unwrap_or(0),
            actions: json::str_list(v, "actions").unwrap_or_default(),
            opened_ms: json::get_u64(v, "opened_ms").unwrap_or(0),
            seen_ms: json::get_u64(v, "seen_ms").unwrap_or(0),
            closed_ms: json::get_u64(v, "closed_ms").unwrap_or(0),
            close_reason: json::get_str(v, "close_reason").unwrap_or("").to_string(),
            ttl_s: json::get_u64(v, "ttl_s").unwrap_or(0),
            snoozed_until_ms: json::get_u64(v, "snoozed_until_ms").unwrap_or(0),
            count: json::get_u64(v, "count").unwrap_or(1) as u32,
            path: json::get_str(v, "path").unwrap_or("").to_string(),
            chronic: json::get_str(v, "chronic").and_then(Level::parse),
            again: json::get_u64(v, "again").unwrap_or(0) as u32,
        })
    }
}

/// An entry for events.log.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub t_ms: u64,
    pub level: Level,
    /// open, level, close, action, emergency, info, debug
    pub kind: &'static str,
    pub id: String,
    pub fp: String,
    pub msg: String,
}

impl Event {
    pub fn new(t_ms: u64, level: Level, kind: &'static str, msg: String) -> Event {
        Event { t_ms, level, kind, id: String::new(), fp: String::new(), msg }
    }
    pub fn for_finding(t_ms: u64, level: Level, kind: &'static str, f: &Finding, msg: String) -> Event {
        Event { t_ms, level, kind, id: f.id.clone(), fp: f.fp.clone(), msg }
    }
}

/// An open finding takes the observation's evidence.
fn refresh(f: &mut Finding, o: Observation, count: u32, now: u64) {
    f.title = o.title;
    f.detail = o.detail;
    f.pid = o.pid;
    f.start_us = o.start_us;
    f.uid = o.uid;
    f.metric = o.metric;
    f.duration_s = o.duration_s;
    f.actions = o.actions.iter().map(|s| s.to_string()).collect();
    f.seen_ms = now;
    f.count = count;
    f.path = o.path;
    f.chronic = o.chronic;
    if o.ttl_s > 0 {
        f.ttl_s = o.ttl_s;
    }
}

/// The user part of a fingerprint: the uid, or "-" for machine subjects.
pub fn user_key(uid: u32) -> String {
    if uid == u32::MAX {
        "-".into()
    } else {
        uid.to_string()
    }
}

/// "check|program|user|label[|condition]" with `*` globs.
#[derive(Clone, Debug, PartialEq)]
pub struct IgnoreRule {
    pub check: String,
    pub program: String,
    pub user: String,
    pub label: String,
    pub cond: String,
}

impl IgnoreRule {
    pub fn parse(s: &str) -> Option<IgnoreRule> {
        let mut it = s.splitn(5, '|');
        let check = it.next()?.trim().to_string();
        let program = it.next().unwrap_or("*").trim().to_string();
        let user = it.next().unwrap_or("*").trim().to_string();
        let label = it.next().unwrap_or("").trim().to_string();
        let cond = it.next().unwrap_or("").trim().to_string();
        if check.is_empty() {
            return None;
        }
        // An empty label in a fingerprint means "no label": match exactly that.
        Some(IgnoreRule { check, program, user: if user.is_empty() { "*".into() } else { user }, label, cond })
    }
    pub fn text(&self) -> String {
        if self.cond.is_empty() {
            format!("{}|{}|{}|{}", self.check, self.program, self.user, self.label)
        } else {
            format!("{}|{}|{}|{}|{}", self.check, self.program, self.user, self.label, self.cond)
        }
    }
    pub fn matches(&self, o: &Observation, ctx: &dyn IgnoreCtx) -> bool {
        use crate::util::glob_match as g;
        if !(g(&self.check, o.check) && g(&self.program, &o.program) && g(&self.user, &user_key(o.uid)) && g(&self.label, &o.label)) {
            return false;
        }
        let c = self.cond.as_str();
        if c.is_empty() {
            return true;
        }
        if let Some(n) = c.strip_prefix("uptime_lt_min:") {
            return n.parse::<u64>().map(|m| ctx.uptime_s() < m * 60).unwrap_or(false);
        }
        if let Some(name) = c.strip_prefix("while_running:") {
            return ctx.is_running(name);
        }
        if let Some(n) = c.strip_prefix("duration_lt_min:") {
            return n.parse::<u64>().map(|m| o.duration_s < m * 60).unwrap_or(false);
        }
        false
    }
    /// Does this rule cover a bare fingerprint ("check|program|user|label"),
    /// with no observation behind it: a Chronic entry. A rule with a
    /// condition describes a moment (uptime, a running program, a duration),
    /// which a condition that spans days doesn't have, so only unconditional
    /// rules apply.
    pub fn matches_fingerprint(&self, fp: &str) -> bool {
        use crate::util::glob_match as g;
        if !self.cond.is_empty() {
            return false;
        }
        let mut it = fp.splitn(4, '|');
        let (check, program, user, label) = (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
        g(&self.check, check) && g(&self.program, program) && g(&self.user, user) && g(&self.label, label)
    }
}

pub trait IgnoreCtx {
    fn uptime_s(&self) -> u64;
    fn is_running(&self, name: &str) -> bool;
}

pub struct NoCtx;
impl IgnoreCtx for NoCtx {
    fn uptime_s(&self) -> u64 {
        u64::MAX
    }
    fn is_running(&self, _: &str) -> bool {
        false
    }
}

pub struct FindingStore {
    pub open: Vec<Finding>,
    pub closed: VecDeque<Finding>,
    pub seq: u64,
    /// Rules from the config (defaults) — not editable at runtime.
    pub base_ignores: Vec<IgnoreRule>,
    /// Rules the owner added (`celador ignore`, the menu). Saved in state.json.
    pub user_ignores: Vec<IgnoreRule>,
    /// A condition finding closes once unobserved for this long.
    pub close_grace_ms: u64,
    /// Quiet period: a finding of `quiet_checks` that closed by itself
    /// (cleared or expired) less than this long ago continues when it is
    /// observed again. 0: off.
    pub quiet_ms: u64,
    pub quiet_checks: Vec<String>,
    pub dirty: bool,
}

const KEEP_CLOSED: usize = 300;

impl FindingStore {
    pub fn new(base_ignores: &[String]) -> FindingStore {
        FindingStore {
            open: Vec::new(),
            closed: VecDeque::new(),
            seq: 0,
            base_ignores: base_ignores.iter().filter_map(|s| IgnoreRule::parse(s)).collect(),
            user_ignores: Vec::new(),
            close_grace_ms: 20_000,
            quiet_ms: 0,
            quiet_checks: Vec::new(),
            dirty: false,
        }
    }

    /// The quiet period from the config (`quiet_period_s`, `quiet_checks`).
    pub fn set_quiet(&mut self, period_s: u64, checks: &[String]) {
        self.quiet_ms = period_s * 1000;
        self.quiet_checks = checks.to_vec();
    }

    /// The closed finding an observation of `fp` continues, if any: the
    /// most recent closed finding with that fingerprint, when it closed by
    /// itself within the quiet period. One closed by the owner or an action
    /// (force quit, ignore, this is normal, stale) never continues.
    fn quiet_match(&self, now: u64, check: &str, fp: &str) -> Option<usize> {
        if self.quiet_ms == 0 || !self.quiet_checks.iter().any(|c| c == check) {
            return None;
        }
        let i = self.closed.iter().position(|f| f.fp == fp)?;
        let f = &self.closed[i];
        (matches!(f.close_reason.as_str(), "cleared" | "expired") && now.saturating_sub(f.closed_ms) < self.quiet_ms).then_some(i)
    }

    pub fn ignored(&self, o: &Observation, ctx: &dyn IgnoreCtx) -> bool {
        self.base_ignores.iter().chain(self.user_ignores.iter()).any(|r| r.matches(o, ctx))
    }

    /// Every ignore rule, the config's and the owner's (for the Chronic list,
    /// which has fingerprints but no observations).
    pub fn all_ignores(&self) -> Vec<IgnoreRule> {
        self.base_ignores.iter().chain(self.user_ignores.iter()).cloned().collect()
    }

    fn next_id(&mut self) -> String {
        self.seq += 1;
        format!("f{}", self.seq)
    }

    pub fn get(&self, id: &str) -> Option<&Finding> {
        self.open.iter().find(|f| f.id == id).or_else(|| self.closed.iter().find(|f| f.id == id))
    }

    pub fn get_open_mut(&mut self, id: &str) -> Option<&mut Finding> {
        self.open.iter_mut().find(|f| f.id == id)
    }

    /// Merge observations sharing a fingerprint: highest level, then highest
    /// metric, wins; the count says how many there were.
    fn merge(obs: Vec<Observation>) -> Vec<(Observation, u32)> {
        let mut out: Vec<(Observation, u32)> = Vec::with_capacity(obs.len());
        for o in obs {
            let fp = o.fingerprint();
            if let Some(e) = out.iter_mut().find(|(x, _)| x.fingerprint() == fp) {
                e.1 += 1;
                if (o.level, o.metric) > (e.0.level, e.0.metric) {
                    e.0 = o;
                }
            } else {
                out.push((o, 1));
            }
        }
        out
    }

    fn apply(&mut self, now: u64, o: Observation, count: u32, ev: &mut Vec<Event>) {
        let fp = o.fingerprint();
        if let Some(f) = self.open.iter_mut().find(|f| f.fp == fp) {
            if f.level != o.level {
                let up = o.level > f.level;
                let msg = format!("{} {} → {}: {}", if up { "raised" } else { "lowered" }, f.level.name(), o.level.name(), o.title);
                f.level = o.level;
                ev.push(Event::for_finding(now, o.level, "level", f, msg));
                f.title = o.title.clone();
            }
            refresh(f, o, count, now);
            self.dirty = true;
            return;
        }
        if let Some(i) = self.quiet_match(now, o.check, &fp) {
            let mut f = self.closed.remove(i).expect("quiet_match index");
            let gap_s = now.saturating_sub(f.closed_ms) / 1000;
            f.closed_ms = 0;
            f.close_reason.clear();
            f.again += 1;
            f.level = o.level;
            refresh(&mut f, o, count, now);
            let lvl = if f.chronic.is_some() { Level::Debug } else { f.level };
            let msg = format!(
                "again, {} times in {} (closed {} ago): {}",
                f.again + 1,
                crate::util::fmt_duration(now.saturating_sub(f.opened_ms) / 1000),
                crate::util::fmt_duration(gap_s),
                f.title
            );
            ev.push(Event::for_finding(now, lvl, "open", &f, msg));
            self.open.push(f);
            self.dirty = true;
            return;
        }
        let id = self.next_id();
        let f = Finding {
            id,
            fp,
            check: o.check.to_string(),
            program: o.program,
            label: o.label,
            level: o.level,
            title: o.title,
            detail: o.detail,
            pid: o.pid,
            start_us: o.start_us,
            uid: o.uid,
            metric: o.metric,
            duration_s: o.duration_s,
            actions: o.actions.iter().map(|s| s.to_string()).collect(),
            opened_ms: now,
            seen_ms: now,
            closed_ms: 0,
            close_reason: String::new(),
            ttl_s: o.ttl_s,
            snoozed_until_ms: 0,
            count,
            path: o.path,
            chronic: o.chronic,
            again: 0,
        };
        // A chronic condition is shown once, under Chronic: its opening is
        // recorded at debug, so it doesn't re-alert each day.
        let lvl = if f.chronic.is_some() { Level::Debug } else { f.level };
        ev.push(Event::for_finding(now, lvl, "open", &f, f.title.clone()));
        self.open.push(f);
        self.dirty = true;
    }

    /// Feed one evaluation of the checks named in `ran`. Condition findings
    /// of those checks that were not observed close after the grace period.
    pub fn reconcile(&mut self, now: u64, obs: Vec<Observation>, ran: &[&str], ctx: &dyn IgnoreCtx) -> Vec<Event> {
        let mut ev = Vec::new();
        let mut seen_fps: Vec<String> = Vec::new();
        for (o, count) in Self::merge(obs) {
            if self.ignored(&o, ctx) {
                continue;
            }
            seen_fps.push(o.fingerprint());
            self.apply(now, o, count, &mut ev);
        }
        let grace = self.close_grace_ms;
        let mut i = 0;
        while i < self.open.len() {
            let f = &self.open[i];
            let close = if f.ttl_s > 0 {
                now >= f.seen_ms + f.ttl_s * 1000
            } else {
                ran.contains(&f.check.as_str()) && !seen_fps.contains(&f.fp) && now >= f.seen_ms + grace
            };
            if close {
                let reason = if f.ttl_s > 0 { "expired" } else { "cleared" };
                self.close_at(i, now, reason, &mut ev);
            } else {
                i += 1;
            }
        }
        ev
    }

    /// Open or refresh event-type findings (reports, emergencies, postmortems).
    pub fn add_events(&mut self, now: u64, obs: Vec<Observation>, ctx: &dyn IgnoreCtx) -> Vec<Event> {
        self.reconcile(now, obs, &[], ctx)
    }

    fn close_at(&mut self, i: usize, now: u64, reason: &str, ev: &mut Vec<Event>) {
        let mut f = self.open.remove(i);
        f.closed_ms = now;
        f.close_reason = reason.to_string();
        let msg = format!("closed ({reason}) after {}: {}", crate::util::fmt_duration((now - f.opened_ms) / 1000), f.title);
        let lvl = if f.chronic.is_some() { Level::Debug } else { Level::Info };
        ev.push(Event::for_finding(now, lvl, "close", &f, msg));
        self.closed.push_front(f);
        while self.closed.len() > KEEP_CLOSED {
            self.closed.pop_back();
        }
        self.dirty = true;
    }

    pub fn close(&mut self, id: &str, now: u64, reason: &str) -> Vec<Event> {
        let mut ev = Vec::new();
        if let Some(i) = self.open.iter().position(|f| f.id == id) {
            self.close_at(i, now, reason, &mut ev);
        }
        ev
    }

    pub fn snooze(&mut self, id: &str, until_ms: u64) -> bool {
        match self.open.iter_mut().find(|f| f.id == id) {
            Some(f) => {
                f.snoozed_until_ms = until_ms;
                self.dirty = true;
                true
            }
            None => false,
        }
    }

    /// Add a user ignore rule and close every open finding it matches.
    pub fn add_ignore(&mut self, rule: IgnoreRule, now: u64) -> Vec<Event> {
        let mut ev = Vec::new();
        if !self.user_ignores.contains(&rule) {
            self.user_ignores.push(rule.clone());
        }
        let mut i = 0;
        while i < self.open.len() {
            let f = &self.open[i];
            let o = Observation {
                check: "",
                program: f.program.clone(),
                label: f.label.clone(),
                level: f.level,
                title: String::new(),
                detail: String::new(),
                pid: 0,
                start_us: 0,
                uid: f.uid,
                metric: 0.0,
                duration_s: f.duration_s,
                actions: vec![],
                ttl_s: 0,
                path: String::new(),
                chronic: None,
            };
            // `check` is &'static in Observation; compare it separately.
            let check_ok = crate::util::glob_match(&rule.check, &f.check);
            let mut r2 = rule.clone();
            r2.check = "*".into();
            if check_ok && r2.matches(&o, &NoCtx) {
                self.close_at(i, now, "ignored", &mut ev);
            } else {
                i += 1;
            }
        }
        self.dirty = true;
        ev
    }

    /// Highest level among open, unsnoozed findings (None when healthy).
    pub fn worst(&self, now: u64) -> Option<Level> {
        self.open.iter().filter(|f| !f.snoozed(now)).map(|f| f.level).max()
    }

    /// Open findings, most severe first, newest first within a level.
    pub fn sorted_open(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.open.iter().collect();
        v.sort_by(|a, b| b.level.cmp(&a.level).then(b.opened_ms.cmp(&a.opened_ms)));
        v
    }

    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("seq", json::u(self.seq)),
            ("open", json::arr(self.open.iter().map(|f| f.to_json()).collect())),
            ("closed", json::arr(self.closed.iter().take(100).map(|f| f.to_json()).collect())),
            ("ignores", json::arr(self.user_ignores.iter().map(|r| json::s(&r.text())).collect())),
        ])
    }

    pub fn load_json(&mut self, v: &J) {
        self.seq = json::get_u64(v, "seq").unwrap_or(0);
        self.open = json::get_arr(v, "open").map(|a| a.iter().filter_map(Finding::from_json).collect()).unwrap_or_default();
        self.closed = json::get_arr(v, "closed").map(|a| a.iter().filter_map(Finding::from_json).collect()).unwrap_or_default();
        self.user_ignores = json::str_list(v, "ignores").unwrap_or_default().iter().filter_map(|s| IgnoreRule::parse(s)).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Ctx {
        up: u64,
        running: Vec<&'static str>,
    }
    impl IgnoreCtx for Ctx {
        fn uptime_s(&self) -> u64 {
            self.up
        }
        fn is_running(&self, n: &str) -> bool {
            self.running.contains(&n)
        }
    }
    fn ctx() -> Ctx {
        Ctx { up: 100_000, running: vec![] }
    }
    fn obs(check: &'static str, prog: &str, level: Level) -> Observation {
        Observation::new(check, prog, level, format!("{check} {prog}"))
    }

    #[test]
    fn dedup_by_fingerprint() {
        let mut s = FindingStore::new(&[]);
        let e1 = s.reconcile(1000, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].kind, "open");
        let e2 = s.reconcile(2000, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        assert!(e2.is_empty(), "same fingerprint must not reopen: {e2:?}");
        assert_eq!(s.open.len(), 1);
        // Two processes with the same fingerprint in one round: one finding.
        let mut a = obs("runaway_cpu", "burn", Level::Warning).metric(90.0);
        a.pid = 1;
        let mut b = obs("runaway_cpu", "burn", Level::Warning).metric(99.0);
        b.pid = 2;
        s.reconcile(3000, vec![a, b], &["runaway_cpu"], &ctx());
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].pid, 2);
        assert_eq!(s.open[0].count, 2);
    }

    #[test]
    fn same_program_in_two_accounts_gives_two_findings() {
        let mut s = FindingStore::new(&[]);
        let mut a = obs("runaway_cpu", "node", Level::Warning);
        a.uid = 501;
        let mut b = obs("runaway_cpu", "node", Level::Warning);
        b.uid = 502;
        assert_eq!(a.fingerprint(), "runaway_cpu|node|501|");
        s.reconcile(0, vec![a.clone(), b], &["runaway_cpu"], &ctx());
        assert_eq!(s.open.len(), 2);
        // An ignore covers exactly its fingerprint: the other account's stays.
        s.add_ignore(IgnoreRule::parse(&a.fingerprint()).unwrap(), 1);
        assert_eq!(s.open.len(), 1);
        assert_eq!(s.open[0].uid, 502);
    }

    #[test]
    fn level_changes_are_events_on_the_same_finding() {
        let mut s = FindingStore::new(&[]);
        s.reconcile(0, vec![obs("long_running", "x", Level::Info)], &["long_running"], &ctx());
        let id = s.open[0].id.clone();
        let e = s.reconcile(10, vec![obs("long_running", "x", Level::Warning)], &["long_running"], &ctx());
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "level");
        assert_eq!(e[0].level, Level::Warning);
        assert_eq!(s.open[0].id, id);
        assert_eq!(s.open[0].level, Level::Warning);
        let e = s.reconcile(20, vec![obs("long_running", "x", Level::Info)], &["long_running"], &ctx());
        assert_eq!(e[0].kind, "level");
        assert!(e[0].msg.starts_with("lowered"));
    }

    #[test]
    fn closes_after_grace_only_when_its_check_ran() {
        let mut s = FindingStore::new(&[]);
        s.close_grace_ms = 20_000;
        s.reconcile(0, vec![obs("hog", "big", Level::Warning)], &["hog"], &ctx());
        // A different check ran: no close.
        assert!(s.reconcile(60_000, vec![], &["load"], &ctx()).is_empty());
        // Its check ran but within grace: no close.
        assert!(s.reconcile(10_000, vec![], &["hog"], &ctx()).is_empty());
        let e = s.reconcile(30_000, vec![], &["hog"], &ctx());
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].kind, "close");
        assert_eq!(e[0].level, Level::Info);
        assert!(s.open.is_empty());
        assert_eq!(s.closed.len(), 1);
        // Reopening gets a new id.
        s.reconcile(40_000, vec![obs("hog", "big", Level::Warning)], &["hog"], &ctx());
        assert_ne!(s.open[0].id, s.closed[0].id);
    }

    fn quiet_store() -> FindingStore {
        let cfg = crate::config::Config::default();
        let mut s = FindingStore::new(&cfg.ignores);
        s.set_quiet(cfg.quiet_period_s, &cfg.quiet_checks);
        s
    }

    #[test]
    fn a_runaway_closing_and_reopening_within_30_minutes_keeps_one_id() {
        // spotlightknowledged on 2026-11-20: f357-f360, one every 10-20 minutes.
        let mut s = quiet_store();
        let burn = |pct: f64| obs("runaway_cpu", "spotlightknowledged", Level::Warning).metric(pct);
        let min = 60_000;
        let mut ev = s.reconcile(0, vec![burn(97.0)], &["runaway_cpu"], &ctx());
        let id = s.open[0].id.clone();
        ev.extend(s.reconcile(7 * min, vec![], &["runaway_cpu"], &ctx()));
        assert!(s.open.is_empty());
        ev.extend(s.reconcile(17 * min, vec![burn(97.0)], &["runaway_cpu"], &ctx()));
        ev.extend(s.reconcile(18 * min, vec![], &["runaway_cpu"], &ctx()));
        ev.extend(s.reconcile(45 * min, vec![burn(93.0)], &["runaway_cpu"], &ctx()));
        assert_eq!(s.open.len(), 1);
        let f = &s.open[0];
        assert_eq!(f.id, id, "one finding");
        assert_eq!(f.again, 2);
        assert_eq!(f.opened_ms, 0, "first seen kept");
        assert_eq!(f.metric, 93.0);
        assert!(s.closed.iter().all(|c| c.id != id), "not also in the closed list");
        let opens: Vec<&Event> = ev.iter().filter(|e| e.kind == "open").collect();
        assert_eq!(opens.len(), 3);
        assert!(opens.iter().all(|e| e.id == id && e.level == Level::Warning));
        assert_eq!(opens[2].msg, "again, 3 times in 45m (closed 27m ago): runaway_cpu spotlightknowledged");
        // It survives a restart (state.json).
        let mut t = quiet_store();
        t.load_json(&json::parse(&json::to_string(&s.to_json())).unwrap());
        assert_eq!(t.open[0].again, 2);
        // 30 minutes after it closed, it's a new finding.
        s.reconcile(46 * min, vec![], &["runaway_cpu"], &ctx());
        s.reconcile(76 * min + 1, vec![burn(97.0)], &["runaway_cpu"], &ctx());
        assert_ne!(s.open[0].id, id);
        assert_eq!(s.open[0].again, 0);
    }

    #[test]
    fn only_quiet_checks_closed_by_themselves_continue() {
        let mut s = quiet_store();
        // A check outside quiet_checks gets a new id.
        s.reconcile(0, vec![obs("hog", "big", Level::Warning)], &["hog"], &ctx());
        let hog = s.open[0].id.clone();
        s.reconcile(30_000, vec![], &["hog"], &ctx());
        s.reconcile(60_000, vec![obs("hog", "big", Level::Warning)], &["hog"], &ctx());
        assert_ne!(s.open[0].id, hog);
        // A finding the owner or an action closed doesn't continue.
        for reason in ["force quit", "this is normal (v1)", "stale"] {
            let mut s = quiet_store();
            s.reconcile(0, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
            let id = s.open[0].id.clone();
            s.close(&id, 1000, reason);
            s.reconcile(60_000, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
            assert_ne!(s.open[0].id, id, "{reason}");
        }
        // The most recent closed one decides: cleared, then force quit, then seen.
        let mut s = quiet_store();
        s.reconcile(0, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        s.reconcile(30_000, vec![], &["runaway_cpu"], &ctx());
        s.reconcile(40_000, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        let id = s.open[0].id.clone();
        s.close(&id, 50_000, "force quit");
        s.reconcile(60_000, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        assert_ne!(s.open[0].id, id);
        assert_eq!(s.open[0].again, 0);
        // Off (no quiet period): a new id, as before.
        let mut s = FindingStore::new(&[]);
        s.reconcile(0, vec![obs("thermal", "thermal", Level::Warning)], &["thermal"], &ctx());
        s.reconcile(30_000, vec![], &["thermal"], &ctx());
        s.reconcile(40_000, vec![obs("thermal", "thermal", Level::Warning)], &["thermal"], &ctx());
        assert_eq!(s.open[0].id, "f2");
    }

    #[test]
    fn event_findings_expire_by_ttl() {
        let mut s = FindingStore::new(&[]);
        s.add_events(0, vec![obs("crash", "app", Level::Info).ttl(60)], &ctx());
        assert!(s.reconcile(59_000, vec![], &["crash"], &ctx()).is_empty());
        let e = s.reconcile(60_000, vec![], &[], &ctx());
        assert_eq!(e[0].kind, "close");
    }

    #[test]
    fn default_and_conditional_ignores() {
        let cfg = crate::config::Config::default();
        let s = FindingStore::new(&cfg.ignores);
        let mut c = ctx();
        assert!(s.ignored(&obs("hog", "kernel_task", Level::Error), &c));
        let ws = obs("runaway_cpu", "WindowServer", Level::Warning).lasting(15 * 60);
        assert!(s.ignored(&ws, &c), "short WindowServer burst is ignored");
        let ws_long = obs("runaway_cpu", "WindowServer", Level::Warning).lasting(45 * 60);
        assert!(!s.ignored(&ws_long, &c));
        c.up = 10 * 60;
        assert!(s.ignored(&obs("runaway_cpu", "mds_stores", Level::Warning), &c));
        assert!(s.ignored(&obs("runaway_cpu", "mdworker_shared", Level::Warning), &c));
        c.up = 50 * 60;
        assert!(!s.ignored(&obs("runaway_cpu", "mds_stores", Level::Warning), &c));
        assert!(!s.ignored(&obs("io", "backupd", Level::Warning), &c));
        c.running = vec!["backupd"];
        assert!(s.ignored(&obs("io", "backupd", Level::Warning), &c));
    }

    #[test]
    fn user_ignore_closes_and_suppresses() {
        let mut s = FindingStore::new(&[]);
        s.reconcile(0, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        let e = s.add_ignore(IgnoreRule::parse("runaway_cpu|burn|-|").unwrap(), 5);
        assert_eq!(e.len(), 1);
        assert!(s.open.is_empty());
        assert_eq!(s.closed[0].close_reason, "ignored");
        s.reconcile(10, vec![obs("runaway_cpu", "burn", Level::Warning)], &["runaway_cpu"], &ctx());
        assert!(s.open.is_empty());
    }

    #[test]
    fn ignore_rules_match_bare_fingerprints_unless_conditional() {
        let r = |s: &str| IgnoreRule::parse(s).unwrap();
        // A Chronic entry's fingerprint: an account's crash loop, no label.
        let fp = "crash_loop|tccd|501|";
        assert!(r("crash_loop|tccd|*|*").matches_fingerprint(fp));
        assert!(r("crash_loop|tccd|501|").matches_fingerprint(fp));
        assert!(r("*|tccd|*|*").matches_fingerprint(fp));
        assert!(!r("crash_loop|tccd|502|*").matches_fingerprint(fp));
        assert!(!r("crash_loop|routined|*|*").matches_fingerprint(fp));
        assert!(!r("crash|tccd|*|*").matches_fingerprint(fp));
        // A rule for a moment never hides a condition that spans days.
        assert!(!r("crash_loop|tccd|*|*|uptime_lt_min:45").matches_fingerprint(fp));
        // Machine-level fingerprints carry `-` as the user.
        assert!(r("crash_loop|kernel|*|*").matches_fingerprint("crash_loop|kernel|-|"));
        let mut s = FindingStore::new(&["*|kernel_task|*|*".to_string()]);
        s.add_ignore(r("crash_loop|tccd|*|*"), 0);
        let all = s.all_ignores();
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|x| x.matches_fingerprint(fp)));
    }

    #[test]
    fn snooze_hides_from_worst() {
        let mut s = FindingStore::new(&[]);
        s.reconcile(0, vec![obs("hog", "a", Level::Error), obs("hog", "b", Level::Warning)], &["hog"], &ctx());
        assert_eq!(s.worst(0), Some(Level::Error));
        let id = s.open.iter().find(|f| f.program == "a").unwrap().id.clone();
        assert!(s.snooze(&id, 3_600_000));
        assert_eq!(s.worst(1000), Some(Level::Warning));
        assert_eq!(s.worst(3_600_001), Some(Level::Error));
    }

    #[test]
    fn persists_and_reloads_without_duplicates() {
        let mut s = FindingStore::new(&[]);
        s.reconcile(0, vec![obs("hog", "a", Level::Warning)], &["hog"], &ctx());
        s.add_ignore(IgnoreRule::parse("x|y|*|z").unwrap(), 1);
        let j = s.to_json();
        let mut t = FindingStore::new(&[]);
        t.load_json(&json::parse(&json::to_string(&j)).unwrap());
        assert_eq!(t.open, s.open);
        assert_eq!(t.user_ignores.len(), 1);
        let e = t.reconcile(5, vec![obs("hog", "a", Level::Warning)], &["hog"], &ctx());
        assert!(e.is_empty());
        t.reconcile(6, vec![obs("hog", "c", Level::Warning)], &["hog"], &ctx());
        assert_eq!(t.open.last().unwrap().id, "f2", "ids continue after reload");
    }
}
