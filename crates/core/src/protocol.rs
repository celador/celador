//! The socket protocol: one JSON object per line, both ways. See
//! docs/protocol.md. The command list is fixed; the daemon never runs a
//! command string it was handed.

use crate::config::Config;
use crate::json::{self, J};

/// Every command the daemon accepts, in any mode.
pub const COMMANDS: &[&str] = &[
    "hello",
    "subscribe",
    "pong",
    "status",
    "findings",
    "events",
    "top",
    "record",
    "postmortem",
    "checkup",
    "act",
    "force_quit",
    "disable_item",
    "enable_item",
    "resume_group",
    "force_quit_group",
    "ignore",
    "ignores",
    "snooze",
    "approve",
    "dismiss",
    "handoff_done",
    "note",
    "ask_bundle",
    "save_verdict",
    "revoke_verdict",
    "verdicts",
    "profile",
    "chronic",
    "inventory",
    "recheck",
    "pause",
    "resume",
    "quit",
    "start",
];

/// Commands that read or change nothing but are allowed while Celador is off
/// (the daemon answers them and exits again).
pub const WHILE_OFF: &[&str] = &["start"];

/// Accepted only by `celadord run --dev` (the live-test harness).
pub const DEV_COMMANDS: &[&str] = &["dev_register", "dev_inject"];

/// Actions `act` understands. `resume <group>` and `force-quit <group>` act
/// on a group Celador suspended. normal/not-normal are the owner's verdicts (on
/// a finding, or "not-normal" on a profile entry p… or chronic entry c…);
/// approve/dismiss are suggestions (card 2).
pub const ACTIONS: &[&str] = &["force-quit", "resume", "disable", "re-enable", "ignore", "snooze", "recheck", "normal", "not-normal", "approve", "dismiss"];

#[derive(Clone, Debug, PartialEq)]
pub enum PauseUntil {
    Secs(u64),
    Tomorrow,
    UntilResumed,
}

impl PauseUntil {
    pub fn parse(s: &str) -> Option<PauseUntil> {
        match s {
            "tomorrow" => Some(PauseUntil::Tomorrow),
            "until-resumed" | "resume" | "forever" | "" => Some(PauseUntil::UntilResumed),
            _ => crate::util::parse_duration(s).filter(|&x| x > 0).map(PauseUntil::Secs),
        }
    }
    /// Unix ms when the pause ends; u64::MAX for "until resumed".
    pub fn until_ms(&self, now: u64) -> u64 {
        match self {
            PauseUntil::Secs(s) => now + s * 1000,
            PauseUntil::Tomorrow => crate::util::next_local_midnight(now),
            PauseUntil::UntilResumed => u64::MAX,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cmd {
    Hello { role: String },
    Subscribe,
    /// The app answers a ping after its WindowServer round trip; it also
    /// says how late its main thread was.
    Pong { seq: u64, main_late_ms: u64 },
    Status,
    Findings { min: String, closed: bool },
    Events { since_s: u64, min: String, limit: usize },
    Top { since_s: u64 },
    Record { since_s: u64, md: bool },
    Postmortem { last: bool },
    Checkup,
    Act { id: String, action: String, arg: String },
    ForceQuit { pid: i32, start_us: u64 },
    DisableItem { label: String },
    EnableItem { label: String },
    ResumeGroup { group: String },
    ForceQuitGroup { group: String },
    Ignore { fingerprint: String },
    Ignores,
    Snooze { id: String, secs: u64 },
    Approve { id: String },
    Dismiss { id: String },
    /// The owning account's Celador reports what its `tidy paths add` said
    /// for an approved leftover handed to it.
    HandoffDone { id: String, ok: bool, output: String },
    /// A note on a finding: Claude's one-line assessment (`by: claude`) or
    /// what Fix with Claude did (`by: fix`). Celador's own state only.
    Note { id: String, by: String, text: String },
    /// Everything Celador knows about one finding, for Claude's bundle
    /// (read only).
    AskBundle { id: String },
    SaveVerdict { verdict: J },
    RevokeVerdict { id: String },
    Verdicts { stale: bool },
    /// The machine profile report (md or json), optionally for one program.
    Profile { md: bool, program: Option<String> },
    /// The Chronic list.
    Chronic,
    /// Everything running and set to start, by tier (optionally one tier).
    /// `per_tier`: at most this many rows per tier (the menu shows 25).
    Inventory { tier: Option<String>, per_tier: Option<u64> },
    Recheck { id: String },
    Pause { until: PauseUntil },
    Resume,
    Quit,
    Start,
    DevRegister { pids: Vec<i32> },
    /// Dev: turn an injected emergency signal on or off (memory, cpu,
    /// screen, starved, reports).
    DevInject { signal: String, on: bool },
}

impl Cmd {
    pub fn name(&self) -> &'static str {
        match self {
            Cmd::Hello { .. } => "hello",
            Cmd::Subscribe => "subscribe",
            Cmd::Pong { .. } => "pong",
            Cmd::Status => "status",
            Cmd::Findings { .. } => "findings",
            Cmd::Events { .. } => "events",
            Cmd::Top { .. } => "top",
            Cmd::Record { .. } => "record",
            Cmd::Postmortem { .. } => "postmortem",
            Cmd::Checkup => "checkup",
            Cmd::Act { .. } => "act",
            Cmd::ForceQuit { .. } => "force_quit",
            Cmd::DisableItem { .. } => "disable_item",
            Cmd::EnableItem { .. } => "enable_item",
            Cmd::ResumeGroup { .. } => "resume_group",
            Cmd::ForceQuitGroup { .. } => "force_quit_group",
            Cmd::Ignore { .. } => "ignore",
            Cmd::Ignores => "ignores",
            Cmd::Snooze { .. } => "snooze",
            Cmd::Approve { .. } => "approve",
            Cmd::Dismiss { .. } => "dismiss",
            Cmd::HandoffDone { .. } => "handoff_done",
            Cmd::Note { .. } => "note",
            Cmd::AskBundle { .. } => "ask_bundle",
            Cmd::SaveVerdict { .. } => "save_verdict",
            Cmd::RevokeVerdict { .. } => "revoke_verdict",
            Cmd::Verdicts { .. } => "verdicts",
            Cmd::Profile { .. } => "profile",
            Cmd::Chronic => "chronic",
            Cmd::Inventory { .. } => "inventory",
            Cmd::Recheck { .. } => "recheck",
            Cmd::Pause { .. } => "pause",
            Cmd::Resume => "resume",
            Cmd::Quit => "quit",
            Cmd::Start => "start",
            Cmd::DevRegister { .. } => "dev_register",
            Cmd::DevInject { .. } => "dev_inject",
        }
    }
}

pub struct Request {
    pub id: J,
    pub cmd: Cmd,
}

fn req_str(v: &J, k: &str) -> Result<String, String> {
    json::get_str(v, k).map(String::from).ok_or_else(|| format!("missing string field `{k}`"))
}

/// Parse one request line. Unknown commands, dev commands outside dev mode
/// and malformed fields are errors (the request id is still returned, so
/// the reply can carry it).
pub fn parse_request(line: &str, dev: bool) -> (J, Result<Cmd, String>) {
    let v = match json::parse(line) {
        Ok(v @ J::Object(_)) => v,
        Ok(_) => return (J::Null, Err("request must be a JSON object".into())),
        Err(e) => return (J::Null, Err(format!("invalid JSON: {e}"))),
    };
    let id = json::get(&v, "id").cloned().unwrap_or(J::Null);
    let Some(name) = json::get_str(&v, "cmd") else { return (id, Err("missing `cmd`".into())) };
    if DEV_COMMANDS.contains(&name) && !dev {
        return (id, Err(format!("`{name}` is only accepted in dev mode")));
    }
    if !COMMANDS.contains(&name) && !DEV_COMMANDS.contains(&name) {
        return (id, Err(format!("unknown command `{name}`")));
    }
    let r = (|| -> Result<Cmd, String> {
        Ok(match name {
            "hello" => Cmd::Hello { role: json::get_str(&v, "role").unwrap_or("cli").to_string() },
            "subscribe" => Cmd::Subscribe,
            "pong" => Cmd::Pong { seq: json::get_u64(&v, "seq").ok_or("missing `seq`")?, main_late_ms: json::get_u64(&v, "main_late_ms").unwrap_or(0) },
            "status" => Cmd::Status,
            "findings" => Cmd::Findings {
                min: json::get_str(&v, "level").unwrap_or("info").to_string(),
                closed: json::get_bool(&v, "closed").unwrap_or(false),
            },
            "events" => Cmd::Events {
                since_s: json::get_u64(&v, "since_s").unwrap_or(86400),
                min: json::get_str(&v, "level").unwrap_or("info").to_string(),
                limit: json::get_u64(&v, "limit").unwrap_or(500) as usize,
            },
            "top" => Cmd::Top { since_s: json::get_u64(&v, "since_s").unwrap_or(1800) },
            "record" => Cmd::Record {
                since_s: json::get_u64(&v, "since_s").unwrap_or(1800),
                md: json::get_str(&v, "format") == Some("md"),
            },
            "postmortem" => Cmd::Postmortem { last: json::get_bool(&v, "last").unwrap_or(true) },
            "checkup" => Cmd::Checkup,
            "act" => {
                let action = req_str(&v, "action")?;
                if !ACTIONS.contains(&action.as_str()) {
                    return Err(format!("unknown action `{action}`; one of {}", ACTIONS.join(", ")));
                }
                Cmd::Act { id: req_str(&v, "finding")?, action, arg: json::get_str(&v, "arg").unwrap_or("").to_string() }
            }
            "force_quit" => Cmd::ForceQuit {
                pid: json::get_i64(&v, "pid").ok_or("missing `pid`")? as i32,
                start_us: json::get_u64(&v, "start_us").ok_or("missing `start_us` (the process start time guards against pid reuse)")?,
            },
            "disable_item" => Cmd::DisableItem { label: req_str(&v, "label")? },
            "enable_item" => Cmd::EnableItem { label: req_str(&v, "label")? },
            "resume_group" => Cmd::ResumeGroup { group: req_str(&v, "group")? },
            "force_quit_group" => Cmd::ForceQuitGroup { group: req_str(&v, "group")? },
            "ignore" => Cmd::Ignore { fingerprint: req_str(&v, "fingerprint")? },
            "ignores" => Cmd::Ignores,
            "snooze" => Cmd::Snooze { id: req_str(&v, "finding")?, secs: json::get_u64(&v, "secs").unwrap_or(3600).max(1) },
            "approve" => Cmd::Approve { id: req_str(&v, "finding")? },
            "dismiss" => Cmd::Dismiss { id: req_str(&v, "finding")? },
            "handoff_done" => Cmd::HandoffDone { id: req_str(&v, "finding")?, ok: json::get_bool(&v, "ok").ok_or("missing `ok`")?, output: json::get_str(&v, "output").unwrap_or("").to_string() },
            "note" => Cmd::Note { id: req_str(&v, "finding")?, by: req_str(&v, "by")?, text: req_str(&v, "text")? },
            "ask_bundle" => Cmd::AskBundle { id: req_str(&v, "finding")? },
            "save_verdict" => Cmd::SaveVerdict { verdict: json::get(&v, "verdict").filter(|x| matches!(x, J::Object(_))).cloned().ok_or("missing object `verdict`")? },
            "revoke_verdict" => Cmd::RevokeVerdict { id: req_str(&v, "verdict")? },
            "verdicts" => Cmd::Verdicts { stale: json::get_bool(&v, "stale").unwrap_or(false) },
            "profile" => Cmd::Profile { md: json::get_str(&v, "format") == Some("md"), program: json::get_str(&v, "program").filter(|p| !p.is_empty()).map(String::from) },
            "chronic" => Cmd::Chronic,
            "inventory" => {
                let t = json::get_str(&v, "tier").filter(|t| !t.is_empty()).map(String::from);
                if let Some(x) = &t {
                    if crate::tier::Tier::parse(x).is_none() {
                        return Err(format!("tier `{x}`: typical, probably_okay, iffy or wtf"));
                    }
                }
                Cmd::Inventory { tier: t, per_tier: json::get_u64(&v, "per_tier").filter(|n| *n > 0) }
            }
            "recheck" => Cmd::Recheck { id: req_str(&v, "finding")? },
            "pause" => {
                let u = json::get_str(&v, "until").unwrap_or("until-resumed");
                Cmd::Pause { until: PauseUntil::parse(u).ok_or_else(|| format!("bad pause `{u}`: 1h, tomorrow, until-resumed or a duration"))? }
            }
            "resume" => Cmd::Resume,
            "quit" => Cmd::Quit,
            "start" => Cmd::Start,
            "dev_register" => Cmd::DevRegister {
                pids: json::get_arr(&v, "pids").ok_or("missing `pids`")?.iter().filter_map(|x| json::as_f64(x).map(|n| n as i32)).collect(),
            },
            "dev_inject" => {
                let signal = req_str(&v, "signal")?;
                if !["memory", "cpu", "screen", "starved", "reports", "pressure", "record", "all"].contains(&signal.as_str()) {
                    return Err(format!("unknown signal `{signal}`: memory, cpu, screen, starved, reports, pressure (memory pressure reads critical), record (the record can't be written) or all"));
                }
                Cmd::DevInject { signal, on: json::get_bool(&v, "on").unwrap_or(true) }
            }
            _ => unreachable!(),
        })
    })();
    (id, r)
}

/// Only listed users (`allowed_uids`) may talk to the daemon.
pub fn caller_allowed(uid: u32, cfg: &Config) -> bool {
    cfg.allowed_uids.contains(&uid)
}

pub fn ok(id: &J, data: J) -> String {
    json::to_string(&json::obj(vec![("id", id.clone()), ("ok", json::b(true)), ("data", data)]))
}

pub fn err(id: &J, msg: &str) -> String {
    json::to_string(&json::obj(vec![("id", id.clone()), ("ok", json::b(false)), ("error", json::s(msg))]))
}

/// Push messages (no id): ping, state, event, quit.
pub fn push(kind: &str, data: J) -> String {
    let mut o = json::obj(vec![("type", json::s(kind))]);
    if let J::Object(m) = data {
        if let J::Object(dst) = &mut o {
            for (k, v) in m {
                dst.insert(k, v);
            }
        }
    }
    json::to_string(&o)
}

/// Build a request line (used by the CLI and tests).
pub fn request(id: u64, cmd: &str, fields: Vec<(&str, J)>) -> String {
    let mut f = vec![("id", json::u(id)), ("cmd", json::s(cmd))];
    f.extend(fields);
    json::to_string(&json::obj(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_command_parses() {
        let samples: Vec<String> = vec![
            request(1, "hello", vec![("role", json::s("app"))]),
            request(1, "subscribe", vec![]),
            request(1, "pong", vec![("seq", json::u(3))]),
            request(1, "status", vec![]),
            request(1, "findings", vec![("level", json::s("warning"))]),
            request(1, "events", vec![("since_s", json::u(60))]),
            request(1, "top", vec![]),
            request(1, "record", vec![("format", json::s("md"))]),
            request(1, "postmortem", vec![]),
            request(1, "checkup", vec![]),
            request(1, "act", vec![("finding", json::s("f1")), ("action", json::s("force-quit"))]),
            request(1, "force_quit", vec![("pid", json::u(5)), ("start_us", json::u(7))]),
            request(1, "disable_item", vec![("label", json::s("a.b"))]),
            request(1, "enable_item", vec![("label", json::s("a.b"))]),
            request(1, "resume_group", vec![("group", json::s("g"))]),
            request(1, "force_quit_group", vec![("group", json::s("g"))]),
            request(1, "ignore", vec![("fingerprint", json::s("hog|x|501|"))]),
            request(1, "ignores", vec![]),
            request(1, "snooze", vec![("finding", json::s("f1")), ("secs", json::u(3600))]),
            request(1, "approve", vec![("finding", json::s("s1"))]),
            request(1, "dismiss", vec![("finding", json::s("s1"))]),
            request(1, "handoff_done", vec![("finding", json::s("s1")), ("ok", json::b(true))]),
            request(1, "note", vec![("finding", json::s("f1")), ("by", json::s("claude")), ("text", json::s("x"))]),
            request(1, "ask_bundle", vec![("finding", json::s("f1"))]),
            request(1, "save_verdict", vec![("verdict", json::obj(vec![("value", json::s("normal"))]))]),
            request(1, "revoke_verdict", vec![("verdict", json::s("v1"))]),
            request(1, "verdicts", vec![("stale", json::b(true))]),
            request(1, "profile", vec![("format", json::s("md")), ("program", json::s("node"))]),
            request(1, "chronic", vec![]),
            request(1, "inventory", vec![("tier", json::s("iffy"))]),
            request(1, "recheck", vec![("finding", json::s("f1"))]),
            request(1, "pause", vec![("until", json::s("1h"))]),
            request(1, "resume", vec![]),
            request(1, "quit", vec![]),
            request(1, "start", vec![]),
        ];
        assert_eq!(samples.len(), COMMANDS.len());
        assert!(parse_request(&request(1, "inventory", vec![("tier", json::s("bad"))]), false).1.is_err());
        for (line, name) in samples.iter().zip(COMMANDS) {
            let (id, c) = parse_request(line, false);
            let c = c.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(c.name(), *name);
            assert_eq!(id, json::u(1));
        }
    }

    #[test]
    fn anything_else_is_refused() {
        for line in [
            r#"{"id":1,"cmd":"exec","command":"rm -rf /"}"#,
            r#"{"id":1,"cmd":"shell"}"#,
            r#"{"id":1}"#,
            r#"[1,2]"#,
            "not json",
            r#"{"id":1,"cmd":"act","finding":"f1","action":"run","arg":"ls"}"#,
            r#"{"id":1,"cmd":"force_quit","pid":5}"#,
            r#"{"id":1,"cmd":"pause","until":"banana"}"#,
            r#"{"id":1,"cmd":"set_config","key":"emergency_mode","value":"act"}"#,
            r#"{"id":1,"cmd":"config","emergency_mode":"act"}"#,
            r#"{"id":1,"cmd":"load_job","plist":"/tmp/x.plist"}"#,
        ] {
            assert!(parse_request(line, false).1.is_err(), "{line}");
        }
    }

    #[test]
    fn dev_commands_only_in_dev_mode() {
        let l = request(2, "dev_register", vec![("pids", json::arr(vec![json::u(5)]))]);
        assert!(parse_request(&l, false).1.is_err());
        assert_eq!(parse_request(&l, true).1.unwrap(), Cmd::DevRegister { pids: vec![5] });
        let l = request(2, "dev_inject", vec![("signal", json::s("memory"))]);
        assert!(parse_request(&l, false).1.is_err());
        assert!(parse_request(&l, true).1.is_ok());
    }

    #[test]
    fn no_command_changes_the_config() {
        for c in COMMANDS.iter().chain(DEV_COMMANDS) {
            assert!(!c.contains("config"), "{c}");
        }
    }

    #[test]
    fn caller_check() {
        let c = Config::default();
        assert!(caller_allowed(501, &c));
        assert!(caller_allowed(502, &c));
        assert!(!caller_allowed(0, &c), "root is not on the list");
        assert!(!caller_allowed(503, &c));
        assert!(!caller_allowed(-2i32 as u32, &c));
    }

    #[test]
    fn pause_durations() {
        assert_eq!(PauseUntil::parse("1h"), Some(PauseUntil::Secs(3600)));
        assert_eq!(PauseUntil::parse("60s"), Some(PauseUntil::Secs(60)));
        assert_eq!(PauseUntil::parse("tomorrow"), Some(PauseUntil::Tomorrow));
        assert_eq!(PauseUntil::parse("until-resumed"), Some(PauseUntil::UntilResumed));
        assert_eq!(PauseUntil::UntilResumed.until_ms(5), u64::MAX);
        assert_eq!(PauseUntil::Secs(60).until_ms(1000), 61_000);
    }

    #[test]
    fn push_messages_have_a_type() {
        let p = push("ping", json::obj(vec![("seq", json::u(4))]));
        let v = json::parse(&p).unwrap();
        assert_eq!(json::get_str(&v, "type"), Some("ping"));
        assert_eq!(json::get_u64(&v, "seq"), Some(4));
    }
}
