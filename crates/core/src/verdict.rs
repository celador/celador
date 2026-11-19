//! Verdicts: the owner's or Claude's saved judgement about one thing in one
//! context, kept in catalog.local.json in the data folder. The daemon is the
//! only writer; clients hand verdicts over the socket and the daemon checks
//! their shape first. (SPEC "Verdicts".)
//!
//! A verdict applies only while its context holds; when it doesn't, the
//! item is judged by the weaker rules and the verdict stays valid. It goes
//! stale (kept, no longer applied) when what it was about materially
//! changes: another signing team or identifier, a changed code hash of an
//! unsigned or ad-hoc program, another path or user, a changed launchd
//! plist, or the program going past the verdict's bounds by the factor.
//! The owner's verdicts beat Claude's. No verdict covers a machine-level check.

use crate::json::{self, J};

pub const FILE_VERSION: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Normal,
    Chronic,
    NotNormal,
    SafeToRemove,
    /// Only the owner can decide. Saved as "needs-owner"; older files
    /// said "needs-john", still read as this.
    NeedsOwner,
}

/// Who a verdict is by: the machine's owner (their own clicks in the menu
/// or `celador act`) or Claude.
pub const OWNER: &str = "owner";
pub const CLAUDE: &str = "claude";

/// The canonical `by` for what a file or client says. Older versions
/// saved the owner's verdicts as "john"; that is read as the owner.
pub fn normalize_by(s: &str) -> Option<&'static str> {
    match s {
        "owner" | "john" => Some(OWNER),
        "claude" => Some(CLAUDE),
        _ => None,
    }
}

/// Is this `by` the owner's (either spelling)?
pub fn is_owner(by: &str) -> bool {
    normalize_by(by) == Some(OWNER)
}

impl Value {
    pub fn parse(s: &str) -> Option<Value> {
        Some(match s {
            "normal" => Value::Normal,
            "chronic" | "normal but unhealthy" => Value::Chronic,
            "not-normal" | "not normal" => Value::NotNormal,
            "safe-to-remove" | "safe to remove" => Value::SafeToRemove,
            "needs-owner" | "needs owner" | "needs-john" | "needs John" => Value::NeedsOwner,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Value::Normal => "normal",
            Value::Chronic => "chronic",
            Value::NotNormal => "not-normal",
            Value::SafeToRemove => "safe-to-remove",
            Value::NeedsOwner => "needs-owner",
        }
    }
}

/// A program named by path, plus team and identifier when signed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgRef {
    pub path: String,
    pub team: String,
    pub ident: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Pred {
    Alongside(ProgRef),
    Ancestor(ProgRef),
    Launchd(String),
    Account(String),
}

/// The closed list of context predicates.
pub const PREDICATES: &[&str] = &["alongside", "ancestor", "launchd", "account"];

#[derive(Clone, Debug, PartialEq)]
pub enum Subject {
    /// A program: path, user, and its signing identity (team + identifier
    /// when signed, the code hash when unsigned or ad-hoc).
    Program { path: String, uid: u32, team: String, ident: String, cdhash: String },
    /// A launchd job: label, plist path and hash, and its program.
    Launchd { label: String, plist: String, plist_hash: String, program: String },
    /// A path (a housekeeping suggestion).
    Path { path: String },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub id: String,
    /// "owner" or "claude".
    pub by: String,
    pub at_ms: u64,
    pub value: Value,
    pub subject: Subject,
    /// Checks it covers (empty: every program-level check).
    pub checks: Vec<String>,
    pub context: Vec<Pred>,
    /// The level it was judged at, in the unit of the covered checks'
    /// metric (for example MB for memory); None: no bound.
    pub bound: Option<f64>,
    pub bound_text: String,
    /// The profile metric a "Not normal" on a profile entry is about
    /// ("CPU", "memory", ...); empty otherwise.
    pub metric: String,
    pub finding: String,
    pub observed: f64,
    pub reasoning: String,
    pub model: String,
    /// Kept but no longer applied, with why and when.
    pub stale: Option<(String, u64)>,
    pub revoked: bool,
    pub version: String,
}

/// What the daemon can tell about a process, to evaluate a verdict.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identity {
    pub path: String,
    pub uid: u32,
    /// Signing, when read (None: unknown).
    pub signing: Option<crate::ffi::cs::Signing>,
    pub label: String,
    pub plist: String,
    pub plist_hash: String,
    pub pid: i32,
}

/// The process table and inventory, as the context predicates see them.
pub trait Context {
    /// Is a program with this path (and team/identifier, when given) running?
    fn running(&self, p: &ProgRef) -> bool;
    /// Does process `pid` have this program among its ancestors?
    fn ancestor(&self, pid: i32, p: &ProgRef) -> bool;
    /// Was process `pid` started by this launchd job (it or an ancestor)?
    fn launchd(&self, pid: i32, label: &str) -> bool;
    fn account(&self, uid: u32) -> Option<String>;
}

fn prog_ref(v: &J, what: &str) -> Result<ProgRef, String> {
    let r = match v {
        J::String(s) => ProgRef { path: s.clone(), ..Default::default() },
        J::Object(_) => ProgRef {
            path: json::get_str(v, "path").ok_or(format!("{what}: missing `path`"))?.to_string(),
            team: json::get_str(v, "team").unwrap_or("").to_string(),
            ident: json::get_str(v, "ident").or_else(|| json::get_str(v, "identifier")).unwrap_or("").to_string(),
        },
        _ => return Err(format!("{what}: a program is a path or {{path, team, ident}}")),
    };
    if !r.path.starts_with('/') {
        return Err(format!("{what}: a program is named by its absolute path, not `{}`", r.path));
    }
    Ok(r)
}

/// Parse one context predicate: "alongside /path", "account alice", or
/// {"pred": "alongside", "program": {...}}. Anything outside the closed
/// list is refused.
pub fn parse_pred(v: &J) -> Result<Pred, String> {
    let (name, arg): (String, J) = match v {
        J::String(s) => {
            let (n, a) = s.trim().split_once(' ').ok_or(format!("context `{s}`: a predicate and its argument"))?;
            (n.to_string(), J::String(a.trim().to_string()))
        }
        J::Object(_) => {
            let n = json::get_str(v, "pred").ok_or("context: missing `pred`")?.to_string();
            let a = json::get(v, "program").or_else(|| json::get(v, "arg")).or_else(|| json::get(v, "label")).or_else(|| json::get(v, "name")).cloned().ok_or(format!("context `{n}`: missing its argument"))?;
            (n, a)
        }
        _ => return Err("context: each predicate is a string or an object".into()),
    };
    Ok(match name.as_str() {
        "alongside" => Pred::Alongside(prog_ref(&arg, "alongside")?),
        "ancestor" => Pred::Ancestor(prog_ref(&arg, "ancestor")?),
        "launchd" => {
            let l = json::as_str(&arg).ok_or("launchd: a label")?.to_string();
            if l.is_empty() || l.contains(char::is_whitespace) {
                return Err(format!("launchd: `{l}` is not a label"));
            }
            Pred::Launchd(l)
        }
        "account" => Pred::Account(json::as_str(&arg).ok_or("account: an account name")?.to_string()),
        other => return Err(format!("context predicate `{other}` is not one of {}", PREDICATES.join(", "))),
    })
}

fn pred_json(p: &Pred) -> J {
    let pr = |r: &ProgRef| json::obj(vec![("path", json::s(&r.path)), ("team", json::s(&r.team)), ("ident", json::s(&r.ident))]);
    match p {
        Pred::Alongside(r) => json::obj(vec![("pred", json::s("alongside")), ("program", pr(r))]),
        Pred::Ancestor(r) => json::obj(vec![("pred", json::s("ancestor")), ("program", pr(r))]),
        Pred::Launchd(l) => json::obj(vec![("pred", json::s("launchd")), ("label", json::s(l))]),
        Pred::Account(a) => json::obj(vec![("pred", json::s("account")), ("name", json::s(a))]),
    }
}

/// A subject as JSON, the shape `save_verdict` takes.
pub fn subject_json(s: &Subject) -> J {
    match s {
        Subject::Program { path, uid, team, ident, cdhash } => json::obj(vec![
            ("kind", json::s("program")),
            ("path", json::s(path)),
            ("uid", json::u(*uid as u64)),
            ("team", json::s(team)),
            ("ident", json::s(ident)),
            ("cdhash", json::s(cdhash)),
        ]),
        Subject::Launchd { label, plist, plist_hash, program } => json::obj(vec![
            ("kind", json::s("launchd")),
            ("label", json::s(label)),
            ("plist", json::s(plist)),
            ("plist_hash", json::s(plist_hash)),
            ("program", json::s(program)),
        ]),
        Subject::Path { path } => json::obj(vec![("kind", json::s("path")), ("path", json::s(path))]),
    }
}

pub fn pred_text(p: &Pred) -> String {
    match p {
        Pred::Alongside(r) => format!("alongside {}", r.path),
        Pred::Ancestor(r) => format!("ancestor {}", r.path),
        Pred::Launchd(l) => format!("launchd {l}"),
        Pred::Account(a) => format!("account {a}"),
    }
}

impl Verdict {
    /// The daemon's shape check: everything a client hands over is checked
    /// before it is saved.
    pub fn from_json(v: &J) -> Result<Verdict, String> {
        let by_s = json::get_str(v, "by").unwrap_or(CLAUDE);
        let by = normalize_by(by_s).ok_or(format!("`by` is owner or claude, not `{by_s}`"))?;
        let vs = json::get_str(v, "value").ok_or("missing `value`")?;
        let value = Value::parse(vs).ok_or(format!("value `{vs}`: normal, chronic, not-normal, safe-to-remove or needs-owner"))?;
        let sj = json::get(v, "subject").ok_or("missing `subject`")?;
        let kind = json::get_str(sj, "kind").unwrap_or("program");
        let subject = match kind {
            "program" => {
                let path = json::get_str(sj, "path").ok_or("subject: missing `path`")?.to_string();
                if !path.starts_with('/') {
                    return Err(format!("subject: a program is named by its absolute path, not `{path}`"));
                }
                let uid = json::get_i64(sj, "uid").ok_or("subject: missing `uid` (the user)")?;
                if !(0..=u32::MAX as i64 - 1).contains(&uid) {
                    return Err("subject: `uid` is not a user id".into());
                }
                Subject::Program {
                    path,
                    uid: uid as u32,
                    team: json::get_str(sj, "team").unwrap_or("").to_string(),
                    ident: json::get_str(sj, "ident").unwrap_or("").to_string(),
                    cdhash: json::get_str(sj, "cdhash").unwrap_or("").to_string(),
                }
            }
            "launchd" => Subject::Launchd {
                label: json::get_str(sj, "label").filter(|l| !l.is_empty()).ok_or("subject: missing `label`")?.to_string(),
                plist: json::get_str(sj, "plist").unwrap_or("").to_string(),
                plist_hash: json::get_str(sj, "plist_hash").unwrap_or("").to_string(),
                program: json::get_str(sj, "program").unwrap_or("").to_string(),
            },
            "path" => Subject::Path { path: json::get_str(sj, "path").filter(|p| p.starts_with('/')).ok_or("subject: an absolute `path`")?.to_string() },
            k => return Err(format!("subject kind `{k}`: program, launchd or path")),
        };
        let scope = json::get(v, "scope");
        let checks = scope.and_then(|s| json::str_list(s, "checks")).unwrap_or_default();
        for c in &checks {
            if crate::profile::model::is_machine_check(c) {
                return Err(format!("a verdict can't cover the machine-level check `{c}`"));
            }
        }
        let mut context = Vec::new();
        if let Some(J::Array(a)) = scope.and_then(|s| json::get(s, "context")) {
            for p in a {
                context.push(parse_pred(p)?);
            }
        } else if scope.and_then(|s| json::get(s, "context")).is_some_and(|c| !matches!(c, J::Null)) {
            return Err("scope.context is a list of predicates".into());
        }
        let bound = scope.and_then(|s| json::get_f64(s, "bound"));
        if bound.is_some_and(|b| !b.is_finite() || b < 0.0) {
            return Err("scope.bound must be a number 0 or above".into());
        }
        let ev = json::get(v, "evidence");
        let gs = |k: &str| ev.and_then(|e| json::get_str(e, k)).unwrap_or("").to_string();
        let stale = json::get(v, "stale").filter(|x| !matches!(x, J::Null)).map(|s| (json::get_str(s, "why").unwrap_or("").to_string(), json::get_u64(s, "at_ms").unwrap_or(0)));
        Ok(Verdict {
            id: json::get_str(v, "id").unwrap_or("").to_string(),
            by: by.to_string(),
            at_ms: json::get_u64(v, "at_ms").unwrap_or(0),
            value,
            subject,
            checks,
            context,
            bound,
            bound_text: scope.and_then(|s| json::get_str(s, "bound_text")).unwrap_or("").to_string(),
            metric: scope.and_then(|s| json::get_str(s, "metric")).unwrap_or("").to_string(),
            finding: gs("finding"),
            observed: ev.and_then(|e| json::get_f64(e, "observed")).unwrap_or(0.0),
            reasoning: gs("reasoning"),
            model: gs("model"),
            stale,
            revoked: json::get_bool(v, "revoked").unwrap_or(false),
            version: json::get_str(v, "version").unwrap_or("").to_string(),
        })
    }

    pub fn to_json(&self) -> J {
        let subject = subject_json(&self.subject);
        json::obj(vec![
            ("id", json::s(&self.id)),
            ("by", json::s(&self.by)),
            ("at_ms", json::u(self.at_ms)),
            ("value", json::s(self.value.name())),
            ("subject", subject),
            (
                "scope",
                json::obj(vec![
                    ("checks", json::strs(&self.checks)),
                    ("context", json::arr(self.context.iter().map(pred_json).collect())),
                    ("bound", self.bound.map(json::n).unwrap_or(J::Null)),
                    ("bound_text", json::s(&self.bound_text)),
                    ("metric", json::s(&self.metric)),
                ]),
            ),
            (
                "evidence",
                json::obj(vec![("finding", json::s(&self.finding)), ("observed", json::n(self.observed)), ("reasoning", json::s(&self.reasoning)), ("model", json::s(&self.model))]),
            ),
            ("stale", self.stale.as_ref().map(|(w, t)| json::obj(vec![("why", json::s(w)), ("at_ms", json::u(*t))])).unwrap_or(J::Null)),
            ("revoked", json::b(self.revoked)),
            ("version", json::s(&self.version)),
        ])
    }

    pub fn active(&self) -> bool {
        self.stale.is_none() && !self.revoked
    }

    pub fn covers(&self, check: &str) -> bool {
        !crate::profile::model::is_machine_check(check) && (self.checks.is_empty() || self.checks.iter().any(|c| c == check))
    }

    /// Is this verdict about this thing (path and user, or label)?
    pub fn about(&self, id: &Identity) -> bool {
        match &self.subject {
            Subject::Program { path, uid, .. } => *path == id.path && *uid == id.uid,
            Subject::Launchd { label, .. } => !id.label.is_empty() && *label == id.label,
            Subject::Path { path } => *path == id.path,
        }
    }

    /// Does the context hold for process `pid` now?
    pub fn context_holds(&self, id: &Identity, ctx: &dyn Context) -> bool {
        self.context.iter().all(|p| match p {
            Pred::Alongside(r) => ctx.running(r),
            Pred::Ancestor(r) => id.pid > 0 && ctx.ancestor(id.pid, r),
            Pred::Launchd(l) => id.pid > 0 && ctx.launchd(id.pid, l),
            Pred::Account(a) => ctx.account(id.uid).as_deref() == Some(a.as_str()),
        })
    }

    /// Why this verdict no longer fits the thing it was about (it goes
    /// stale), or None. `metric` is the observation's value in the bound's
    /// unit; `factor` the configured factor (2x).
    pub fn invalid_for(&self, id: &Identity, metric: Option<f64>, factor: f64) -> Option<String> {
        match &self.subject {
            Subject::Program { team, ident, cdhash, .. } => {
                if let Some(s) = &id.signing {
                    if !team.is_empty() || !ident.is_empty() {
                        if s.team != *team || s.ident != *ident {
                            return Some(format!("signed by another team or identifier now ({} {}, was {} {})", s.team, s.ident, team, ident));
                        }
                    } else if !cdhash.is_empty() && !s.cdhash.is_empty() && s.cdhash != *cdhash {
                        return Some("the program's code changed (new code hash)".into());
                    }
                }
            }
            Subject::Launchd { plist, plist_hash, .. } => {
                if !plist_hash.is_empty() && !id.plist_hash.is_empty() && (id.plist_hash != *plist_hash || (!plist.is_empty() && id.plist != *plist)) {
                    return Some("its launchd plist changed".into());
                }
            }
            Subject::Path { .. } => {}
        }
        if let (Some(b), Some(m)) = (self.bound, metric) {
            if b > 0.0 && m > b * factor {
                return Some(format!("went past {factor}x the level it was judged at ({} > {factor} x {})", trim(m), trim(b)));
            }
        }
        None
    }

    pub fn summary(&self) -> String {
        let what = match &self.subject {
            Subject::Program { path, uid, .. } => format!("{} (user {uid})", crate::util::basename(path)),
            Subject::Launchd { label, .. } => label.clone(),
            Subject::Path { path } => path.clone(),
        };
        let scope = if self.checks.is_empty() { String::new() } else { format!(" for {}", self.checks.join(", ")) };
        let ctx = if self.context.is_empty() { String::new() } else { format!(" while {}", self.context.iter().map(pred_text).collect::<Vec<_>>().join(" and ")) };
        let bound = if self.bound_text.is_empty() { String::new() } else { format!(" up to {}", self.bound_text) };
        format!("{}: {what} is {}{scope}{bound}{ctx} ({}, {})", self.id, self.value.name(), self.by, crate::util::fmt_time(self.at_ms))
    }
}

fn trim(x: f64) -> String {
    if x >= 100.0 {
        format!("{x:.0}")
    } else {
        format!("{x:.1}")
    }
}

/// catalog.local.json: this machine's own verdicts.
#[derive(Clone, Debug, Default)]
pub struct Store {
    pub verdicts: Vec<Verdict>,
    /// The owner's "Not normal" on a chronic entry: these finding fingerprints
    /// are never quieted as chronic. (fingerprint, when)
    pub not_chronic: Vec<(String, u64)>,
    pub seq: u64,
    pub dirty: bool,
    pub load_error: Option<String>,
}

pub const MAX_VERDICTS: usize = 2000;

impl Store {
    pub fn load_text(text: &str) -> Store {
        let mut s = Store::default();
        if text.trim().is_empty() {
            return s;
        }
        let v = match json::parse(text) {
            Ok(v) => v,
            Err(e) => {
                s.load_error = Some(format!("catalog.local.json is not valid JSON ({e}); keeping it, saving nothing over it"));
                return s;
            }
        };
        s.seq = json::get_u64(&v, "seq").unwrap_or(0);
        for x in json::get_arr(&v, "not_chronic").cloned().unwrap_or_default() {
            if let Some(fp) = json::get_str(&x, "fingerprint") {
                s.not_chronic.push((fp.to_string(), json::get_u64(&x, "at_ms").unwrap_or(0)));
            }
        }
        for x in json::get_arr(&v, "verdicts").cloned().unwrap_or_default() {
            if let Ok(vd) = Verdict::from_json(&x) {
                s.verdicts.push(vd);
            }
        }
        s
    }

    pub fn to_json(&self, now: u64) -> J {
        json::obj(vec![
            ("version", json::u(FILE_VERSION)),
            ("saved_ms", json::u(now)),
            ("seq", json::u(self.seq)),
            ("not_chronic", json::arr(self.not_chronic.iter().map(|(f, t)| json::obj(vec![("fingerprint", json::s(f)), ("at_ms", json::u(*t))])).collect())),
            ("verdicts", json::arr(self.verdicts.iter().map(|v| v.to_json()).collect())),
        ])
    }

    /// Save a checked verdict; returns its id. A newer verdict by the same
    /// author on the same subject and checks replaces (revokes) the older one.
    pub fn save(&mut self, mut v: Verdict, now: u64) -> Result<String, String> {
        if self.load_error.is_some() {
            return Err(self.load_error.clone().unwrap_or_default());
        }
        if self.verdicts.iter().filter(|x| !x.revoked).count() >= MAX_VERDICTS {
            return Err(format!("{MAX_VERDICTS} verdicts saved already; revoke some first"));
        }
        self.seq += 1;
        v.id = format!("v{}", self.seq);
        v.at_ms = if v.at_ms == 0 { now } else { v.at_ms };
        v.stale = None;
        v.revoked = false;
        for old in self.verdicts.iter_mut().filter(|o| o.active() && o.by == v.by && o.subject == v.subject && o.checks == v.checks && o.context == v.context) {
            old.revoked = true;
        }
        let id = v.id.clone();
        self.verdicts.push(v);
        self.dirty = true;
        Ok(id)
    }

    pub fn revoke(&mut self, id: &str) -> Result<(), String> {
        let v = self.verdicts.iter_mut().find(|v| v.id == id).ok_or(format!("no verdict {id}"))?;
        v.revoked = true;
        self.dirty = true;
        Ok(())
    }

    pub fn mark_stale(&mut self, id: &str, why: &str, now: u64) {
        if let Some(v) = self.verdicts.iter_mut().find(|v| v.id == id && v.stale.is_none()) {
            v.stale = Some((why.to_string(), now));
            self.dirty = true;
        }
    }

    /// The verdict that decides how `check` on this thing is judged now:
    /// the active verdicts about it that cover the check and whose context
    /// holds; the owner's beat Claude's, newer beats older. Returns the verdict
    /// and, when it no longer fits, why it went stale (the caller marks it
    /// and judges by the weaker rules).
    pub fn decide(&self, check: &str, id: &Identity, metric: Option<f64>, factor: f64, ctx: &dyn Context) -> Option<(&Verdict, Option<String>)> {
        let mut best: Option<&Verdict> = None;
        for v in self.verdicts.iter().filter(|v| v.active() && v.covers(check) && v.about(id)) {
            if !v.context_holds(id, ctx) {
                continue; // doesn't apply here; stays valid
            }
            let rank = |x: &Verdict| (x.by == OWNER, x.at_ms, x.id.trim_start_matches('v').parse::<u64>().unwrap_or(0));
            if best.is_none_or(|b| rank(v) > rank(b)) {
                best = Some(v);
            }
        }
        best.map(|v| (v, v.invalid_for(id, metric, factor)))
    }

    /// Any active verdict about this program (it is never dropped at the
    /// profile's cap).
    pub fn has_program(&self, path: &str, uid: u32) -> bool {
        self.verdicts.iter().any(|v| !v.revoked && matches!(&v.subject, Subject::Program { path: p, uid: u, .. } if p == path && *u == uid))
    }

    pub fn not_chronic(&self, fp: &str) -> bool {
        self.not_chronic.iter().any(|(f, _)| f == fp)
    }

    pub fn get(&self, id: &str) -> Option<&Verdict> {
        self.verdicts.iter().find(|v| v.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::cs::Signing;

    struct Ctx {
        running: Vec<&'static str>,
        ancestors: Vec<(i32, &'static str)>,
        jobs: Vec<(i32, &'static str)>,
    }
    impl Context for Ctx {
        fn running(&self, p: &ProgRef) -> bool {
            self.running.contains(&p.path.as_str())
        }
        fn ancestor(&self, pid: i32, p: &ProgRef) -> bool {
            self.ancestors.iter().any(|(x, a)| *x == pid && *a == p.path)
        }
        fn launchd(&self, pid: i32, label: &str) -> bool {
            self.jobs.iter().any(|(x, l)| *x == pid && *l == label)
        }
        fn account(&self, uid: u32) -> Option<String> {
            Some(if uid == 501 { "alice" } else { "bob" }.into())
        }
    }
    fn ctx() -> Ctx {
        Ctx { running: vec![], ancestors: vec![], jobs: vec![] }
    }

    fn vj(by: &str, ctx: &str, bound: f64) -> J {
        json::parse(&format!(
            r#"{{"by":"{by}","value":"normal","subject":{{"kind":"program","path":"/opt/mlx/python3","uid":501,"team":"TEAM1","ident":"org.python"}},
               "scope":{{"checks":["hog","unusual_memory"],"context":[{ctx}],"bound":{bound}}},"evidence":{{"finding":"f1","observed":{bound},"reasoning":"model server"}}}}"#
        ))
        .unwrap()
    }
    fn idt(path: &str, team: &str, ident: &str, cd: &str) -> Identity {
        Identity { path: path.into(), uid: 501, pid: 77, signing: Some(Signing { valid: true, adhoc: team.is_empty(), platform: false, team: team.into(), ident: ident.into(), cdhash: cd.into() }), ..Default::default() }
    }

    #[test]
    fn shape_check_refuses_unknown_or_malformed_predicates() {
        assert!(Verdict::from_json(&vj("claude", r#""alongside /opt/homebrew/bin/limactl""#, 1.0)).is_ok());
        for bad in [r#""while colima runs""#, r#""uptime 5""#, r#"{"pred":"near","program":"/x"}"#, r#""alongside limactl""#, r#""launchd ""#, r#"3"#] {
            let e = Verdict::from_json(&vj("claude", bad, 1.0)).unwrap_err();
            assert!(!e.is_empty(), "{bad}");
        }
        let mut v = vj("claude", "", 1.0);
        json::set(&mut v, "value", json::s("fine-ish"));
        assert!(Verdict::from_json(&v).is_err());
        let mut v = vj("mallory", "", 1.0);
        json::set(&mut v, "by", json::s("mallory"));
        assert!(Verdict::from_json(&v).is_err());
        let v = json::parse(r#"{"value":"normal","subject":{"kind":"program","path":"/x","uid":501},"scope":{"checks":["memory_pressure"]}}"#).unwrap();
        assert!(Verdict::from_json(&v).unwrap_err().contains("machine-level"));
    }

    #[test]
    fn each_predicate_is_evaluated_and_a_verdict_whose_context_fails_stays_valid() {
        let mut s = Store::default();
        let v = Verdict::from_json(&vj("claude", r#""alongside /opt/homebrew/bin/limactl", "ancestor /Applications/Xcode.app/Contents/MacOS/Xcode", "launchd ai.elier.mlx", "account alice""#, 18_000.0)).unwrap();
        s.save(v, 1).unwrap();
        let id = idt("/opt/mlx/python3", "TEAM1", "org.python", "aa");
        let mut c = ctx();
        assert!(s.decide("hog", &id, Some(18_000.0), 2.0, &c).is_none(), "limactl isn't running: doesn't apply");
        c.running = vec!["/opt/homebrew/bin/limactl"];
        assert!(s.decide("hog", &id, Some(18_000.0), 2.0, &c).is_none(), "no Xcode ancestor");
        c.ancestors = vec![(77, "/Applications/Xcode.app/Contents/MacOS/Xcode")];
        assert!(s.decide("hog", &id, Some(18_000.0), 2.0, &c).is_none(), "not started by the job");
        c.jobs = vec![(77, "ai.elier.mlx")];
        let (v, stale) = s.decide("hog", &id, Some(18_000.0), 2.0, &c).unwrap();
        assert!(stale.is_none() && v.value == Value::Normal);
        let mut other = id.clone();
        other.uid = 502;
        assert!(s.decide("hog", &other, Some(1.0), 2.0, &c).is_none(), "another account: another subject");
        assert!(s.verdicts[0].active(), "never went stale while its context didn't hold");
        assert!(s.decide("runaway_cpu", &id, Some(1.0), 2.0, &c).is_none(), "only the checks in scope");
        assert!(s.decide("memory_pressure", &id, Some(1.0), 2.0, &c).is_none(), "never a machine-level check");
    }

    #[test]
    fn owner_beats_claude_and_identity_changes_invalidate() {
        let mut s = Store::default();
        s.save(Verdict::from_json(&vj("claude", "", 8_000.0)).unwrap(), 1).unwrap();
        let mut j = Verdict::from_json(&vj("owner", "", 8_000.0)).unwrap();
        j.value = Value::NotNormal;
        s.save(j, 2).unwrap();
        let c = ctx();
        let id = idt("/opt/mlx/python3", "TEAM1", "org.python", "aa");
        assert_eq!(s.decide("hog", &id, Some(8_000.0), 2.0, &c).unwrap().0.value, Value::NotNormal, "the owner overrides Claude");
        // A same-team signed update (new cdhash) keeps it; another team doesn't.
        let upd = idt("/opt/mlx/python3", "TEAM1", "org.python", "bb");
        assert!(s.decide("hog", &upd, Some(8_000.0), 2.0, &c).unwrap().1.is_none());
        let other = idt("/opt/mlx/python3", "EVIL", "org.python", "bb");
        assert!(s.decide("hog", &other, Some(8_000.0), 2.0, &c).unwrap().1.unwrap().contains("another team"));
        // 2x past the bounds.
        assert!(s.decide("hog", &id, Some(16_000.0), 2.0, &c).unwrap().1.is_none());
        assert!(s.decide("hog", &id, Some(16_001.0), 2.0, &c).unwrap().1.unwrap().contains("2x"));
        // An unsigned program rebuilt: new code hash.
        let mut u = Store::default();
        let mut v = Verdict::from_json(&vj("owner", "", 1.0)).unwrap();
        v.subject = Subject::Program { path: "/tmp/tool".into(), uid: 501, team: String::new(), ident: String::new(), cdhash: "c1".into() };
        u.save(v, 1).unwrap();
        assert!(u.decide("hog", &idt("/tmp/tool", "", "", "c1"), Some(1.0), 2.0, &c).unwrap().1.is_none());
        assert!(u.decide("hog", &idt("/tmp/tool", "", "", "c2"), Some(1.0), 2.0, &c).unwrap().1.unwrap().contains("code changed"));
        // A changed plist.
        let mut l = Store::default();
        let v = Verdict::from_json(&json::parse(r#"{"by":"owner","value":"normal","subject":{"kind":"launchd","label":"com.x","plist":"/L/com.x.plist","plist_hash":"h1"}}"#).unwrap()).unwrap();
        l.save(v, 1).unwrap();
        let mut li = Identity { label: "com.x".into(), plist: "/L/com.x.plist".into(), plist_hash: "h1".into(), ..Default::default() };
        assert!(l.decide("launchd_loop", &li, None, 2.0, &c).unwrap().1.is_none());
        li.plist_hash = "h2".into();
        assert!(l.decide("launchd_loop", &li, None, 2.0, &c).unwrap().1.unwrap().contains("plist changed"));
    }

    #[test]
    fn store_roundtrip_and_replace() {
        let mut s = Store::default();
        let a = s.save(Verdict::from_json(&vj("owner", r#""account alice""#, 5.0)).unwrap(), 10).unwrap();
        let b = s.save(Verdict::from_json(&vj("owner", r#""account alice""#, 6.0)).unwrap(), 11).unwrap();
        assert_ne!(a, b);
        assert!(s.get(&a).unwrap().revoked, "the owner's newer verdict on the same thing replaces the older one");
        s.mark_stale(&b, "went past 2x", 12);
        let t = Store::load_text(&json::to_string(&s.to_json(13)));
        assert_eq!(t.verdicts, s.verdicts);
        assert_eq!(t.seq, 2);
        let bad = Store::load_text("{oops");
        assert!(bad.load_error.is_some());
        let mut bad = bad;
        assert!(bad.save(Verdict::from_json(&vj("owner", "", 1.0)).unwrap(), 1).is_err(), "never overwrite a file it couldn't read");
    }

    #[test]
    fn old_john_spellings_read_as_the_owner() {
        // State saved by older versions: by "john", value "needs-john".
        let old = json::parse(r#"{"by":"john","value":"needs-john","subject":{"kind":"path","path":"/x"}}"#).unwrap();
        let v = Verdict::from_json(&old).unwrap();
        assert_eq!(v.by, OWNER);
        assert_eq!(v.value, Value::NeedsOwner);
        assert_eq!(Value::parse("needs John"), Some(Value::NeedsOwner));
        assert_eq!(Value::NeedsOwner.name(), "needs-owner");
        assert!(is_owner("john") && is_owner("owner") && !is_owner("claude"));
        // Written back in the new spelling.
        let out = json::to_string(&v.to_json());
        assert!(out.contains(r#""by":"owner""#) && out.contains(r#""value":"needs-owner""#), "{out}");
        // A whole old file loads, and the old owner verdict still beats Claude's.
        let file = r#"{"version":1,"seq":2,"verdicts":[
            {"id":"v1","by":"claude","at_ms":5,"value":"normal","subject":{"kind":"program","path":"/opt/mlx/python3","uid":501,"team":"TEAM1","ident":"org.python"},"scope":{"checks":["hog"]}},
            {"id":"v2","by":"john","at_ms":1,"value":"not-normal","subject":{"kind":"program","path":"/opt/mlx/python3","uid":501,"team":"TEAM1","ident":"org.python"},"scope":{"checks":["hog"]}}]}"#;
        let s = Store::load_text(file);
        assert_eq!(s.verdicts.len(), 2);
        let id = idt("/opt/mlx/python3", "TEAM1", "org.python", "aa");
        assert_eq!(s.decide("hog", &id, None, 2.0, &ctx()).unwrap().0.id, "v2");
    }
}
