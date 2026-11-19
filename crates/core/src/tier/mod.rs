//! Sysadmin judgement (SPEC "Sysadmin judgement: typical, probably okay,
//! iffy, WTF"): everything running and everything set to start gets one of
//! four tiers, with a plain sentence saying what it is and why it got its
//! tier.
//!
//! The order: the catalog (catalog.json) says what a thing is and its
//! default tier; the signals a sysadmin reads (signer, place, how it starts,
//! its app, network listeners, a missing program, root from a user-writable
//! place) refine it; the local verdicts (catalog.local.json: the owner's, then
//! Claude's) sit on top. When the signals disagree, the milder tier wins and
//! the reason says so: a wrong WTF on something the owner relies on costs trust.
//!
//! The tier is not the level of a finding: WTF opens a warning, iffy an info
//! finding, typical and probably okay are inventory only. Nothing here can
//! turn the icon red (SPEC: only the machine's own state does).

pub mod catalog;
pub mod files;
pub mod report;

use crate::ffi::cs::Signing;
use crate::ffi::listen::Listener;
use crate::findings::Level;
use crate::json::{self, J};
use crate::verdict::{Context, Identity, Store, Subject, Value};
pub use catalog::{Catalog, Cond, Entry};
pub use files::FileInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Typical = 0,
    ProbablyOkay = 1,
    Iffy = 2,
    Wtf = 3,
}

pub const TIERS: [Tier; 4] = [Tier::Wtf, Tier::Iffy, Tier::ProbablyOkay, Tier::Typical];

impl Tier {
    /// The key used in JSON, the CLI and catalog.json.
    pub fn key(self) -> &'static str {
        match self {
            Tier::Typical => "typical",
            Tier::ProbablyOkay => "probably_okay",
            Tier::Iffy => "iffy",
            Tier::Wtf => "wtf",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Tier::Typical => "Typical",
            Tier::ProbablyOkay => "Probably okay",
            Tier::Iffy => "Iffy",
            Tier::Wtf => "WTF",
        }
    }
    pub fn parse(s: &str) -> Option<Tier> {
        Some(match s.to_ascii_lowercase().replace([' ', '-'], "_").as_str() {
            "typical" => Tier::Typical,
            "probably_okay" | "probably_ok" | "okay" | "ok" => Tier::ProbablyOkay,
            "iffy" => Tier::Iffy,
            "wtf" => Tier::Wtf,
            _ => return None,
        })
    }
    /// The level of the finding a tier opens (SPEC: tier is not severity).
    pub fn level(self) -> Option<Level> {
        match self {
            Tier::Typical | Tier::ProbablyOkay => None,
            Tier::Iffy => Some(Level::Info),
            Tier::Wtf => Some(Level::Warning),
        }
    }
}

/// Where a program lives, as a sysadmin reads a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// /System, /usr (not /usr/local), /bin, /sbin, /Library/Apple, cryptexes:
    /// sealed or SIP-protected, Apple's.
    System,
    Applications,
    /// /Library/PrivilegedHelperTools: root helpers installed by apps.
    PrivilegedHelper,
    /// Elsewhere under /Library (Application Support, SystemExtensions,
    /// Printers, Developer, Frameworks ...).
    Library,
    Homebrew,
    UsrLocal,
    /// A home folder (outside its Trash and Downloads).
    Home,
    Temp,
    Trash,
    Downloads,
    /// A mounted disk image or another volume.
    Volume,
    Other,
}

impl Place {
    pub fn text(self) -> &'static str {
        match self {
            Place::System => "a system folder",
            Place::Applications => "Applications",
            Place::PrivilegedHelper => "/Library/PrivilegedHelperTools",
            Place::Library => "/Library",
            Place::Homebrew => "Homebrew",
            Place::UsrLocal => "/usr/local",
            Place::Home => "a home folder",
            Place::Temp => "a temporary folder",
            Place::Trash => "the Trash",
            Place::Downloads => "Downloads",
            Place::Volume => "another volume",
            Place::Other => "an unusual place",
        }
    }
}

pub fn place_of(path: &str, homes: &[String]) -> Place {
    let p = path.strip_prefix("/private").filter(|r| r.starts_with("/var/") || r.starts_with("/tmp/") || r.starts_with("/etc/")).unwrap_or(path);
    if crate::classify::is_system_path(p) || (p.starts_with("/usr/") && !p.starts_with("/usr/local/")) || p.starts_with("/System/") {
        return Place::System;
    }
    if p.starts_with("/opt/homebrew/") || p.starts_with("/usr/local/Cellar/") || p.starts_with("/usr/local/opt/") || p.starts_with("/usr/local/Homebrew/") || p.starts_with("/usr/local/Caskroom/") {
        return Place::Homebrew;
    }
    if p.starts_with("/tmp/") || p.starts_with("/var/tmp/") || (p.starts_with("/var/folders/") && (p.contains("/T/") || p.contains("/C/") || p.contains("/X/"))) {
        return Place::Temp;
    }
    if p.starts_with("/.Trashes/") || p.contains("/.Trash/") || p.contains("/.Trashes/") {
        return Place::Trash;
    }
    if p.starts_with("/Applications/") {
        return Place::Applications;
    }
    if p.starts_with("/Library/PrivilegedHelperTools/") {
        return Place::PrivilegedHelper;
    }
    if p.starts_with("/Library/") {
        return Place::Library;
    }
    if p.starts_with("/usr/local/") {
        return Place::UsrLocal;
    }
    if p.starts_with("/Volumes/") {
        return Place::Volume;
    }
    for h in homes {
        if let Some(rest) = p.strip_prefix(h.as_str()).and_then(|r| r.strip_prefix('/')) {
            if rest.starts_with("Downloads/") {
                return Place::Downloads;
            }
            if rest.starts_with(".Trash/") {
                return Place::Trash;
            }
            if rest.starts_with("Applications/") {
                return Place::Applications;
            }
            return Place::Home;
        }
    }
    if p.starts_with("/Users/") {
        return Place::Home;
    }
    Place::Other
}

/// How it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Starts {
    /// A launchd job in one of the scanned folders (label, at load/kept alive).
    Launchd,
    /// Started by an app (its nearest ancestor that is an app bundle).
    App(String),
    /// From a terminal session.
    Terminal,
    /// A child of a launchd job's process (the job's label).
    UnderJob(String),
    /// By launchd on demand (an XPC service, an app opened from the Dock)
    /// or by another program.
    Other,
}

/// What the app it belongs to says about use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppUse {
    /// Spotlight's last-used date (unix ms).
    Last(u64),
    /// macOS has no date: unknown, never "never" (SPEC).
    Unknown,
    /// It doesn't belong to an app Celador looked up.
    NoApp,
}

/// One inventory item: a running program (path + user + launchd label), or
/// a launchd job set to start that isn't running.
#[derive(Clone, Debug, Default)]
pub struct Item {
    /// "p|<path>|<uid>|<label>" or "l|<domain>|<label>".
    pub key: String,
    pub path: String,
    /// Process name or program basename.
    pub name: String,
    /// The user it runs as (None: a launchd job whose user isn't known).
    pub uid: Option<u32>,
    pub user: String,
    pub running: bool,
    /// Up to 8 (pid, start time µs) of the running copies.
    pub pids: Vec<(i32, u64)>,
    pub count: u32,
    /// Summed physical footprint, bytes (0: unknown or not running).
    pub mem: u64,
    pub label: String,
    pub plist: String,
    pub plist_hash: String,
    pub domain: String,
    /// The launchd job starts it at load or keeps it alive.
    pub at_load: bool,
    pub starts: Option<Starts>,
    pub signing: Option<Signing>,
    /// None: not readable (another user's process, unprivileged).
    pub listens: Option<Vec<Listener>>,
    /// A launchd job's last exit (a wait status), when it has one.
    pub last_exit: Option<i64>,
    /// None: not read yet.
    pub file: Option<FileInfo>,
    /// The app whose use counts for it (catalog `app`, else the app bundle
    /// it lives in) and what Spotlight says.
    pub app: String,
    pub app_use: Option<AppUse>,
    /// Whether `app` exists (None: no app, or not checked yet).
    pub app_exists: Option<bool>,
}

impl Item {
    pub fn id(&self) -> String {
        let h = crate::sha256::sha256_hex(self.key.as_bytes());
        format!("i{}", &h[..8])
    }
    pub fn apple(&self) -> bool {
        self.signing.as_ref().is_some_and(|s| s.valid && (s.platform || s.team == APPLE_TEAM))
    }
    pub fn identified(&self) -> bool {
        self.signing.as_ref().is_some_and(|s| s.valid && !s.team.is_empty())
    }
    pub fn adhoc(&self) -> bool {
        self.signing.as_ref().is_some_and(|s| !s.valid || s.adhoc)
    }
    pub fn starts_text(&self) -> String {
        if !self.label.is_empty() {
            let folder = self.plist.rsplit_once('/').map(|x| x.0).unwrap_or("");
            let how = if self.at_load { ", starts at load" } else { "" };
            let run = if self.running { "" } else { "; no running process matched" };
            return format!("launchd job {} ({folder}{how}){run}", self.label);
        }
        match &self.starts {
            Some(Starts::App(a)) => format!("started by {}", crate::util::basename(a)),
            Some(Starts::Terminal) => "started from a terminal".into(),
            Some(Starts::UnderJob(l)) => format!("started under launchd job {l}"),
            Some(Starts::Launchd) => "launchd".into(),
            Some(Starts::Other) | None => {
                if self.running {
                    "started on demand (launchd or another program)".into()
                } else {
                    String::new()
                }
            }
        }
    }
    pub fn identity(&self) -> Identity {
        Identity {
            path: self.path.clone(),
            uid: self.uid.unwrap_or(u32::MAX),
            signing: self.signing.clone(),
            label: self.label.clone(),
            plist: self.plist.clone(),
            plist_hash: self.plist_hash.clone(),
            pid: self.pids.first().map(|p| p.0).unwrap_or(0),
        }
    }
    /// The verdict subject for this item: the program when it runs, the
    /// launchd job when it only exists as a job.
    pub fn subject(&self) -> Subject {
        if self.running && self.path.starts_with('/') {
            let s = self.signing.clone().unwrap_or_default();
            let signed = s.valid && !s.adhoc && !s.ident.is_empty();
            Subject::Program {
                path: self.path.clone(),
                uid: self.uid.unwrap_or(u32::MAX),
                team: if signed { s.team.clone() } else { String::new() },
                ident: if signed { s.ident.clone() } else { String::new() },
                cdhash: if signed { String::new() } else { s.cdhash },
            }
        } else {
            Subject::Launchd { label: self.label.clone(), plist: self.plist.clone(), plist_hash: self.plist_hash.clone(), program: self.path.clone() }
        }
    }
}

/// Apple's own developer team (Xcode, Apple apps outside the system).
pub const APPLE_TEAM: &str = "59GAB85EFG";

/// What the engine needs besides the item.
pub struct Env<'a> {
    pub now_ms: u64,
    pub homes: &'a [String],
    pub unused_days: u64,
    pub verdict_factor: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerdictNote {
    pub id: String,
    pub by: String,
    pub value: String,
    /// Why it no longer holds (kept, not applied).
    pub stale: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Judgement {
    pub tier: Tier,
    /// What it is, in plain words.
    pub what: String,
    /// Why this tier, in plain words.
    pub why: String,
    /// The one reason that decided the tier (for a finding's title).
    pub reason: String,
    /// The catalog doesn't know it: tiered from the signals alone.
    pub unknown: bool,
    pub entry: String,
    pub verdict: Option<VerdictNote>,
    /// The tier before verdicts (what the catalog and signals say).
    pub base: Tier,
    /// Fix actions that apply.
    pub actions: Vec<&'static str>,
}

/// The check name of tier findings and of verdicts about tiers.
pub const CHECK: &str = "tier";

fn days(ms: u64) -> u64 {
    ms / 86_400_000
}

fn short_listen(ls: &[Listener]) -> String {
    let mut v: Vec<String> = ls.iter().take(4).map(|l| if l.all { format!("*:{}", l.port) } else { format!("{}:{}", l.addr, l.port) }).collect();
    if ls.len() > 4 {
        v.push(format!("+{}", ls.len() - 4));
    }
    v.join(", ")
}

/// Judge one item.
pub fn judge(it: &Item, cat: &Catalog, store: &Store, ctx: &dyn Context, env: &Env) -> Judgement {
    let place = place_of(&it.path, env.homes);
    let entry = cat.find(it, env.homes);
    let mut why: Vec<String> = Vec::new();
    let mut reason: String;
    let unknown = entry.is_none();
    let file = it.file.clone().unwrap_or_default();
    let what;
    let mut tier;

    // 1. The catalog's knowledge, or the signals alone.
    if let Some(e) = entry {
        what = e.what.clone();
        tier = e.tier;
        why.push(if e.why.is_empty() { format!("Known to Celador ({}).", e.id) } else { format!("{} ({})", e.why, e.id) });
        reason = e.why.split(". ").next().unwrap_or("").trim_end_matches('.').to_string();
    } else {
        let (t, w, r) = from_signals(it, place, &file);
        tier = t;
        what = w;
        reason = r.trim_end_matches('.').to_string();
        why.push(r);
    }

    // 2. Signals that change the tier, catalog or not. Each says why.
    let mut raised: Vec<(Tier, String)> = Vec::new();
    let mut raise = |to: Tier, r: String, tier: &mut Tier, why: &mut Vec<String>| {
        if to > *tier {
            why.push(format!("{} → {}.", r, to.name().to_lowercase()));
            *tier = to;
            raised.push((to, r));
        } else {
            why.push(format!("{r}."));
        }
    };
    let missing = it.file.as_ref().is_some_and(|f| !f.exists);
    if !it.running && !it.label.is_empty() {
        if it.path.is_empty() {
            raise(Tier::Iffy, "Its launchd job names no program".into(), &mut tier, &mut why);
        } else if missing && it.path.starts_with('/') {
            let gone = file.app.as_deref().filter(|_| !file.app_exists).map(|a| format!(" ({} is no longer installed)", crate::util::basename(a))).unwrap_or_default();
            raise(Tier::Wtf, format!("Its launchd job points at {}, which isn't there{gone}", it.path), &mut tier, &mut why);
        } else if missing {
            raise(Tier::Iffy, format!("Its launchd job runs `{}`, which Celador can't find in launchd's default PATH", it.path), &mut tier, &mut why);
        }
    }
    if it.running && missing && it.path.starts_with('/') {
        raise(Tier::Iffy, "Its program file was deleted or replaced after it started (usually an update; restarting it runs the new version)".into(), &mut tier, &mut why);
    }
    if place == Place::Trash {
        raise(Tier::Wtf, "It runs from the Trash".into(), &mut tier, &mut why);
    }
    if matches!(place, Place::Temp | Place::Downloads) {
        if it.adhoc() || it.signing.is_none() {
            let persisted = !it.label.is_empty() || it.uid == Some(0);
            if persisted && unknown {
                raise(Tier::Wtf, format!("An unsigned program in {} that {}", place.text(), if it.uid == Some(0) { "runs as root" } else { "starts by itself" }), &mut tier, &mut why);
            } else {
                raise(Tier::Iffy, format!("Not signed by an identified developer, running from {} (fine if you just built or ran it)", place.text()), &mut tier, &mut why);
            }
        } else if unknown {
            why.push(format!("Signed, running from {} (a translocated or freshly downloaded app).", place.text()));
        }
    }
    if it.uid == Some(0) {
        if let Some(w) = &file.user_writable {
            // Homebrew's builds are ad-hoc by design: a root Homebrew
            // service is a known setup, so the milder tier.
            if unknown && it.adhoc() && place != Place::Homebrew {
                raise(Tier::Wtf, format!("Runs as root from a place a non-root user can write to ({w}), unsigned and unknown"), &mut tier, &mut why);
            } else {
                raise(Tier::Iffy, format!("Runs as root from a place a non-root user can write to ({w}): anything running as that user could replace it and get root"), &mut tier, &mut why);
            }
        }
    }
    if unknown && place != Place::System && !it.apple() && cat.system_name(&it.name) {
        raise(Tier::Wtf, format!("It is named like the macOS service `{}` but lives outside the system folders and isn't signed by Apple", it.name), &mut tier, &mut why);
    }
    if let Some(st) = it.last_exit.filter(|&s| s != 0 && s & 0x7f == 0) {
        raise(Tier::Iffy, format!("Its launchd job's last run ended with {}", crate::launchd::describe_status(st)), &mut tier, &mut why);
    }
    // Listening on every interface: for unknown items, and for catalog
    // entries that say so; otherwise just noted.
    let listen_all: Vec<Listener> = it.listens.iter().flatten().filter(|l| l.all).cloned().collect();
    if !listen_all.is_empty() {
        let txt = format!("Listens on every network interface ({}), so other machines on the network can reach it", short_listen(&listen_all));
        if entry.is_some_and(|e| e.iffy_when.contains(&Cond::ListensAll)) || (unknown && place != Place::System && !it.apple()) {
            raise(Tier::Iffy, txt, &mut tier, &mut why);
        } else if entry.is_some_and(|e| e.wtf_when.contains(&Cond::ListensAll)) {
            raise(Tier::Wtf, txt, &mut tier, &mut why);
        } else {
            why.push(format!("{txt} (expected for it)."));
        }
    }
    if entry.is_some_and(|e| e.iffy_when.contains(&Cond::AtLogin)) && (it.at_load || it.running) && !it.label.is_empty() {
        raise(Tier::Iffy, "Starts at every login and stays running".into(), &mut tier, &mut why);
    }
    // A helper or updater of an app nobody has opened in months.
    let always_used = entry.is_some_and(|e| e.always_used);
    if let Some(AppUse::Last(t)) = it.app_use {
        let age = days(env.now_ms.saturating_sub(t));
        let main = is_main_executable(&it.path, &it.app);
        if age > env.unused_days && !main && !always_used && place != Place::System {
            raise(Tier::Iffy, format!("It belongs to {}, last opened {age} days ago", crate::util::basename(&it.app)), &mut tier, &mut why);
        }
    } else if it.app_use == Some(AppUse::Unknown) && !it.app.is_empty() && unknown {
        why.push(format!("{}'s last-opened date is unknown (Spotlight has none).", crate::util::basename(&it.app)));
    }
    if let Some(e) = entry {
        if (e.wtf_when.contains(&Cond::AppMissing) || e.iffy_when.contains(&Cond::AppMissing)) && e.app.is_some() && it.app_exists == Some(false) && !(missing && !it.running) {
            let to = if e.wtf_when.contains(&Cond::AppMissing) { Tier::Wtf } else { Tier::Iffy };
            raise(to, format!("It belongs to {}, which is no longer installed", crate::util::basename(&it.app)), &mut tier, &mut why);
        }
    }
    let base = tier;
    if let Some((_, r)) = raised.iter().rev().find(|(t, _)| *t == tier) {
        reason = r.clone();
    }

    // 3. Verdicts on top (the owner's beat Claude's), within their scope.
    let mut note = None;
    let id = it.identity();
    if let Some((v, stale)) = store.decide(CHECK, &id, None, env.verdict_factor, ctx) {
        match stale {
            Some(w) => {
                why.push(format!("Verdict {} ({}) no longer holds: {w}; judged by the catalog and signals.", v.id, v.by));
                note = Some(VerdictNote { id: v.id.clone(), by: v.by.clone(), value: v.value.name().into(), stale: Some(w) });
            }
            None => {
                let (who, whose) = if crate::verdict::is_owner(&v.by) { ("You", "Your") } else { ("Claude", "Claude's") };
                let (t, txt) = match v.value {
                    Value::Normal => (tier.min(Tier::ProbablyOkay), "normal here"),
                    Value::Chronic => (Tier::Iffy, "usual here but unhealthy"),
                    Value::NotNormal => (Tier::Wtf, "not normal here"),
                    Value::SafeToRemove => (Tier::Iffy, "safe to remove"),
                    Value::NeedsOwner => (Tier::Iffy, "needs your decision"),
                };
                let r = if v.reasoning.is_empty() { String::new() } else { format!(": {}", v.reasoning) };
                why.push(format!("{whose} verdict {}: {txt}{r} → {}.", v.id, t.name().to_lowercase()));
                if t != tier {
                    reason = format!("{who}: {txt}");
                }
                tier = t;
                note = Some(VerdictNote { id: v.id.clone(), by: v.by.clone(), value: v.value.name().into(), stale: None });
            }
        }
    }
    if unknown && note.is_none() {
        why.push("Unknown to Celador: tiered from the signals alone.".into());
    }
    let mut actions = Vec::new();
    if tier >= Tier::Iffy {
        if it.running {
            actions.push("force-quit");
        }
        if !it.label.is_empty() && !it.plist.starts_with("/System/") {
            actions.push("disable");
        }
        if tier == Tier::Iffy {
            actions.push("not-normal");
        }
        actions.push("normal");
    } else {
        actions.push("not-normal");
    }
    Judgement { tier, what, why: why.join(" "), reason, unknown, entry: entry.map(|e| e.id.clone()).unwrap_or_default(), verdict: note, base, actions }
}

/// The app's own executable (Contents/MacOS/<x> directly inside it).
fn is_main_executable(path: &str, app: &str) -> bool {
    !app.is_empty() && path.strip_prefix(app).is_some_and(|r| r.starts_with("/Contents/MacOS/") && !r["/Contents/MacOS/".len()..].contains('/'))
}

fn team_text(s: &Signing) -> String {
    if s.ident.is_empty() || s.ident == s.team {
        format!("team {}", s.team)
    } else {
        format!("team {}, {}", s.team, s.ident)
    }
}

/// Tier from the signals alone (unknown to the catalog).
fn from_signals(it: &Item, place: Place, file: &FileInfo) -> (Tier, String, String) {
    let app = file.app_name.clone().or_else(|| file.app.as_deref().map(|a| crate::util::basename(a).trim_end_matches(".app").to_string()));
    let sign = it.signing.as_ref();
    if place == Place::System && !it.label.is_empty() {
        // A third-party launchd job that runs a macOS program (a script
        // under /bin/sh, an osascript launcher): judge the job, not the tool.
        let folder = it.plist.rsplit_once('/').map(|x| x.0).unwrap_or("");
        return (Tier::ProbablyOkay, format!("{} (a launchd job running {})", it.label, it.name), format!("A launchd job in {folder} that runs {}, a macOS program.", it.path));
    }
    if place == Place::System {
        let w = if it.apple() || sign.is_none() { "part of macOS" } else { "in a system folder" };
        return (Tier::Typical, format!("{} ({})", it.name, w), format!("In {}, which only macOS can write to.", place.text()));
    }
    if it.apple() {
        let w = app.map(|a| format!("{a} (Apple)")).unwrap_or_else(|| format!("{} (Apple)", it.name));
        return (Tier::Typical, w, "Signed by Apple.".into());
    }
    if place == Place::Homebrew {
        let formula = homebrew_formula(&it.path).unwrap_or_else(|| it.name.clone());
        return (Tier::ProbablyOkay, format!("{} (Homebrew: {formula})", it.name), "Installed with Homebrew (Homebrew's own builds are ad-hoc signed).".into());
    }
    if let Some(s) = sign.filter(|_| it.identified()) {
        let w = match &app {
            Some(a) if !it.path.ends_with(&format!("/MacOS/{a}")) => format!("{} (part of {a})", it.name),
            Some(a) => a.clone(),
            None => it.name.clone(),
        };
        let inst = if file.app.is_some() && file.app_exists { ", part of an installed app" } else { "" };
        return (Tier::ProbablyOkay, w, format!("Signed by an identified developer ({}){inst}.", team_text(s)));
    }
    // Ad-hoc, unsigned, or signing not readable.
    let signed_txt = if sign.is_none() { "Its signature couldn't be read" } else { "Not signed by an identified developer (ad-hoc)" };
    let w = match &app {
        Some(a) => format!("{} (part of {a})", it.name),
        None => it.name.clone(),
    };
    match place {
        Place::Home | Place::UsrLocal | Place::Applications | Place::Library | Place::PrivilegedHelper | Place::Volume => {
            if !it.label.is_empty() && it.running == false && sign.is_none() {
                // A launchd job not running: no signature to read.
                return (Tier::ProbablyOkay, w, format!("A launchd job in {}; its program isn't running, so its signature isn't read.", it.plist.rsplit_once('/').map(|x| x.0).unwrap_or("")));
            }
            if !it.label.is_empty() || it.at_load {
                (Tier::Iffy, w, format!("{signed_txt}, in {}, and it starts by itself.", place.text()))
            } else {
                (Tier::ProbablyOkay, w, format!("{signed_txt}, in {}: likely something installed or built on this Mac.", place.text()))
            }
        }
        _ => (Tier::ProbablyOkay, w, format!("{signed_txt}, in {}.", place.text())),
    }
}

/// "/opt/homebrew/Cellar/<formula>/<version>/..." → formula.
pub fn homebrew_formula(path: &str) -> Option<String> {
    let rest = path.split("/Cellar/").nth(1).or_else(|| path.split("/opt/homebrew/opt/").nth(1)).or_else(|| path.split("/usr/local/opt/").nth(1))?;
    rest.split('/').next().filter(|s| !s.is_empty()).map(String::from)
}

impl Judgement {
    pub fn to_json(&self, it: &Item, finding: Option<&str>) -> J {
        let verdict = match &self.verdict {
            Some(v) => json::obj(vec![
                ("id", json::s(&v.id)),
                ("by", json::s(&v.by)),
                ("value", json::s(&v.value)),
                ("holds", json::b(v.stale.is_none())),
                ("stale", v.stale.as_deref().map(json::s).unwrap_or(J::Null)),
            ]),
            None => J::Null,
        };
        json::obj(vec![
            ("id", json::s(&it.id())),
            ("key", json::s(&it.key)),
            ("tier", json::s(self.tier.key())),
            ("base_tier", json::s(self.base.key())),
            ("what", json::s(&self.what)),
            ("why", json::s(&self.why)),
            ("unknown", json::b(self.unknown)),
            ("catalog", json::s(&self.entry)),
            ("name", json::s(&it.name)),
            ("path", json::s(&it.path)),
            ("user", json::s(&it.user)),
            ("uid", it.uid.map(|u| json::u(u as u64)).unwrap_or(J::Null)),
            ("running", json::b(it.running)),
            ("count", json::u(it.count as u64)),
            ("mem", json::u(it.mem)),
            ("starts", json::s(&it.starts_text())),
            ("label", json::s(&it.label)),
            ("plist", json::s(&it.plist)),
            ("signer", json::s(&signer_text(it))),
            ("listens", json::s(&it.listens.as_deref().map(short_listen).unwrap_or_else(|| "not readable".into()))),
            ("verdict", verdict),
            ("actions", json::arr(self.actions.iter().map(|a| json::s(a)).collect())),
            ("finding", finding.map(json::s).unwrap_or(J::Null)),
            ("subject", crate::verdict::subject_json(&it.subject())),
        ])
    }
}

pub fn signer_text(it: &Item) -> String {
    match &it.signing {
        None if it.running => "not readable".into(),
        None => "not running".into(),
        Some(s) if !s.valid => "invalid signature".into(),
        Some(s) if s.platform => "Apple (macOS)".into(),
        Some(s) if s.team == APPLE_TEAM => "Apple".into(),
        Some(s) if !s.team.is_empty() => format!("team {}", s.team),
        Some(_) => "ad-hoc / unsigned".into(),
    }
}

#[cfg(test)]
mod tests;
