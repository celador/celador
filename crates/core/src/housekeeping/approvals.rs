//! Approved leftovers go to Tidy (SPEC "Housekeeping suggestions", item 3).
//! The daemon never runs `tidy` and never as root: it records the approval
//! and hands it to the owning account's own Celador (its menu bar app, or
//! its `celador` CLI when that account approves from the CLI), which runs
//! `tidy paths add <path> --mode once --reason <text> --source celador` as
//! itself and reports back. Approving another account's leftover leaves it
//! pending, saying which account it waits for, until that account's app
//! connects. It is never handed to a client of another account.

use crate::json::{self, J};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Waiting for the owning account's Celador.
    Pending,
    /// Handed to a client of the owning account; waiting for its report.
    Handed,
    /// Tidy took it (`tidy paths add` succeeded for every path).
    Done,
    /// The owning account's `tidy` refused or failed; stays approved.
    Failed,
}

impl State {
    pub fn key(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Handed => "handed",
            State::Done => "done",
            State::Failed => "failed",
        }
    }
    pub fn parse(s: &str) -> Option<State> {
        Some(match s {
            "pending" => State::Pending,
            "handed" => State::Handed,
            "done" => State::Done,
            "failed" => State::Failed,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Approval {
    /// The suggestion's fingerprint and finding id.
    pub fp: String,
    pub finding: String,
    /// The account whose ~/Library holds the paths; only its Celador runs Tidy.
    pub owner: u32,
    pub owner_name: String,
    /// Who approved (uid).
    pub by: u32,
    pub t_ms: u64,
    pub paths: Vec<String>,
    pub reason: String,
    pub state: State,
    /// Why it is still pending or failed, in plain words.
    pub why: String,
    pub handed_ms: u64,
    pub handed_fd: i32,
}

/// Is this handoff for the account `uid`? Decided by the owner's uid; the
/// account name is only a fallback for a handoff that carries no uid.
/// (Daemons before 2026-11-19 sent only `owner`, and the app checked only
/// `account`, so every handoff was refused.)
pub fn handoff_is_for(h: &J, uid: u32, account: &str) -> bool {
    if json::get_str(h, "finding").unwrap_or("").is_empty() {
        return false;
    }
    match json::get_u64(h, "owner") {
        Some(o) => o == uid as u64,
        None => !account.is_empty() && json::get_str(h, "account") == Some(account),
    }
}

/// The exact arguments the owning account's Celador passes to `tidy`.
pub fn tidy_args(path: &str, reason: &str) -> Vec<String> {
    ["paths", "add", path, "--mode", "once", "--reason", reason, "--source", "celador"].iter().map(|s| s.to_string()).collect()
}

impl Approval {
    pub fn new(fp: &str, finding: &str, owner: u32, owner_name: &str, by: u32, t_ms: u64, paths: Vec<String>, reason: String) -> Result<Approval, String> {
        if owner == 0 || owner == u32::MAX {
            return Err("a leftover owned by root (or by no account) is never handed to Tidy".into());
        }
        if paths.is_empty() {
            return Err("nothing to hand to Tidy".into());
        }
        Ok(Approval { fp: fp.into(), finding: finding.into(), owner, owner_name: owner_name.into(), by, t_ms, paths, reason, state: State::Pending, why: format!("approved, waiting for {owner_name}"), handed_ms: 0, handed_fd: -1 })
    }

    /// The client this approval may be handed to: a connected client of
    /// the owning account (an app, or the CLI that just approved as that
    /// account). Never a client of another account; there is no fallback.
    pub fn route(&self, clients: &[(i32, u32, bool)], approving_fd: Option<i32>) -> Option<i32> {
        if !matches!(self.state, State::Pending | State::Failed) {
            return None;
        }
        if let Some(fd) = approving_fd {
            if clients.iter().any(|(f, u, _)| *f == fd && *u == self.owner) {
                return Some(fd);
            }
        }
        clients.iter().find(|(_, u, app)| *u == self.owner && *app).map(|(f, _, _)| *f)
    }

    pub fn handoff_json(&self) -> J {
        json::obj(vec![
            ("finding", json::s(&self.finding)),
            ("fingerprint", json::s(&self.fp)),
            ("owner", json::u(self.owner as u64)),
            ("account", json::s(&self.owner_name)),
            ("program", json::s("tidy")),
            ("calls", json::arr(self.paths.iter().map(|p| json::strs(&tidy_args(p, &self.reason))).collect())),
            ("paths", json::strs(&self.paths)),
            ("reason", json::s(&self.reason)),
        ])
    }

    pub fn handed(&mut self, fd: i32, now: u64) {
        self.state = State::Handed;
        self.handed_fd = fd;
        self.handed_ms = now;
        self.why = format!("handed to {}'s Celador, waiting for Tidy", self.owner_name);
    }

    /// The owning account's report. Refused from any other account, and
    /// for an approval that wasn't handed out.
    pub fn report(&mut self, from_uid: u32, ok: bool, detail: &str) -> Result<(), String> {
        if from_uid != self.owner {
            return Err(format!("only {}'s Celador reports on this approval (asked by user {from_uid})", self.owner_name));
        }
        // Handed, or handed and its client's connection closed before the
        // report came on a new one (the CLI runs tidy, then reports).
        if self.state == State::Done {
            return Err("this approval is already done".into());
        }
        if ok {
            self.state = State::Done;
            self.why = "handed to Tidy, which deletes it on its next pass".into();
        } else {
            self.state = State::Failed;
            let d: String = detail.trim().chars().take(300).collect();
            self.why = format!("approved, but {}'s tidy refused it: {d}", self.owner_name);
        }
        Ok(())
    }

    /// A handed approval whose client went away goes back to pending.
    pub fn client_gone(&mut self, fd: i32) {
        if self.state == State::Handed && self.handed_fd == fd {
            self.state = State::Pending;
            self.handed_fd = -1;
            self.why = format!("approved, waiting for {} (its Celador disconnected before Tidy answered)", self.owner_name);
        }
    }

    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("fingerprint", json::s(&self.fp)),
            ("finding", json::s(&self.finding)),
            ("owner", json::u(self.owner as u64)),
            ("owner_name", json::s(&self.owner_name)),
            ("by", json::u(self.by as u64)),
            ("t_ms", json::u(self.t_ms)),
            ("paths", json::strs(&self.paths)),
            ("reason", json::s(&self.reason)),
            ("state", json::s(self.state.key())),
            ("why", json::s(&self.why)),
            ("handed_ms", json::u(self.handed_ms)),
        ])
    }

    pub fn from_json(v: &J) -> Option<Approval> {
        let mut a = Approval {
            fp: json::get_str(v, "fingerprint")?.into(),
            finding: json::get_str(v, "finding").unwrap_or("").into(),
            owner: json::get_u64(v, "owner")? as u32,
            owner_name: json::get_str(v, "owner_name").unwrap_or("").into(),
            by: json::get_u64(v, "by").unwrap_or(u32::MAX as u64) as u32,
            t_ms: json::get_u64(v, "t_ms").unwrap_or(0),
            paths: json::str_list(v, "paths").unwrap_or_default(),
            reason: json::get_str(v, "reason").unwrap_or("").into(),
            state: State::parse(json::get_str(v, "state").unwrap_or("pending"))?,
            why: json::get_str(v, "why").unwrap_or("").into(),
            handed_ms: json::get_u64(v, "handed_ms").unwrap_or(0),
            handed_fd: -1,
        };
        // A client that had it before a restart is gone.
        if a.state == State::Handed {
            a.state = State::Pending;
            a.why = format!("approved, waiting for {}", a.owner_name);
        }
        Some(a)
    }
}

/// A suggestion the owner dismissed: it stays away while it is the same thing.
#[derive(Clone, Debug, PartialEq)]
pub struct Dismissal {
    pub fp: String,
    /// What it was about (paths with device/inode, or a plist hash).
    pub ident: String,
    pub by: u32,
    pub t_ms: u64,
}

impl Dismissal {
    pub fn to_json(&self) -> J {
        json::obj(vec![("fingerprint", json::s(&self.fp)), ("ident", json::s(&self.ident)), ("by", json::u(self.by as u64)), ("t_ms", json::u(self.t_ms))])
    }
    pub fn from_json(v: &J) -> Option<Dismissal> {
        Some(Dismissal { fp: json::get_str(v, "fingerprint")?.into(), ident: json::get_str(v, "ident").unwrap_or("").into(), by: json::get_u64(v, "by").unwrap_or(0) as u32, t_ms: json::get_u64(v, "t_ms").unwrap_or(0) })
    }
}

/// The identity a dismissal remembers: each target's path, device and
/// inode (a startup item: its label and plist).
pub fn ident_of(s: &super::Suggestion) -> String {
    let mut v: Vec<String> = s.targets.iter().map(|t| format!("{}#{}:{}", t.path, t.dev, t.ino)).collect();
    v.sort();
    if s.kind == super::Kind::Startup {
        format!("{}|{}", s.label, s.plist)
    } else {
        v.join(";")
    }
}
