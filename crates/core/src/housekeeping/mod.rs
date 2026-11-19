//! Housekeeping suggestions (SPEC "Housekeeping suggestions" and "First
//! checkup"): startup items to remove, apps nobody has opened in months,
//! and leftovers of removed apps. Pure rules here; the filesystem scan is
//! `scan.rs` (run on the daemon's helper thread at background QoS), the
//! approval routing `approvals.rs`.
//!
//! Evidence rules:
//! - A missing last-opened date is unknown, never "unused".
//! - Confirmed vs uncertain: a leftover is confirmed only when its bundle id
//!   (from the folder name or the container's metadata) matches no
//!   installed app (in the app folders, nested helpers and extensions
//!   included), no Homebrew package, no launchd job, no running program,
//!   and Spotlight finds no app with that id anywhere else. A match by name
//!   alone is uncertain: Ask Claude and Dismiss, never Approve.
//! - Shared things (a Group Container, a team-prefixed helper container)
//!   are leftovers only when every app that could own them is gone: no
//!   installed app signed by that team, no installed app of that vendor.
//! - Apple's own folders are never suggested.

pub mod approvals;
pub mod scan;
pub mod tidy;
#[cfg(test)]
mod tests;

use crate::findings::{Level, Observation};
use crate::json::{self, J};
use std::collections::{HashMap, HashSet};

pub use scan::run_capped;

pub const CHECK_STARTUP: &str = "startup_item";
pub const CHECK_UNUSED: &str = "unused_app";
pub const CHECK_LEFTOVER: &str = "app_leftover";
pub const CHECKS: &[&str] = &[CHECK_STARTUP, CHECK_UNUSED, CHECK_LEFTOVER];

/// The ~/Library folders leftovers are looked for in.
pub const LIB_FOLDERS: &[&str] = &["Application Support", "Caches", "Containers", "Group Containers", "Preferences", "Saved Application State", "Logs", "HTTPStorages", "WebKit"];

/// Apple's developer team (also Group Container prefixes).
pub const APPLE_TEAM: &str = "59GAB85EFG";

pub fn is_suggestion(check: &str) -> bool {
    CHECKS.contains(&check)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Startup,
    Unused,
    Leftover,
}

impl Kind {
    pub fn check(self) -> &'static str {
        match self {
            Kind::Startup => CHECK_STARTUP,
            Kind::Unused => CHECK_UNUSED,
            Kind::Leftover => CHECK_LEFTOVER,
        }
    }
    pub fn of_check(c: &str) -> Option<Kind> {
        match c {
            CHECK_STARTUP => Some(Kind::Startup),
            CHECK_UNUSED => Some(Kind::Unused),
            CHECK_LEFTOVER => Some(Kind::Leftover),
            _ => None,
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Kind::Startup => "startup_item",
            Kind::Unused => "unused_app",
            Kind::Leftover => "app_leftover",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sure {
    Confirmed,
    Uncertain,
}

impl Sure {
    pub fn key(self) -> &'static str {
        match self {
            Sure::Confirmed => "confirmed",
            Sure::Uncertain => "uncertain",
        }
    }
}

/// A file or folder a suggestion is about, as Celador saw it.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Target {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub dir: bool,
    /// Bytes on disk; None: not readable.
    pub size: Option<u64>,
    /// The folder it must stay inside (its ~/Library/<folder>, or the app
    /// folder it was found in).
    pub root: String,
}

impl Target {
    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("path", json::s(&self.path)),
            ("dev", json::u(self.dev)),
            ("ino", json::u(self.ino)),
            ("dir", json::b(self.dir)),
            ("size", self.size.map(json::u).unwrap_or(J::Null)),
            ("root", json::s(&self.root)),
        ])
    }
    pub fn from_json(v: &J) -> Option<Target> {
        Some(Target {
            path: json::get_str(v, "path")?.to_string(),
            dev: json::get_u64(v, "dev").unwrap_or(0),
            ino: json::get_u64(v, "ino").unwrap_or(0),
            dir: json::get_bool(v, "dir").unwrap_or(false),
            size: json::get_u64(v, "size"),
            root: json::get_str(v, "root").unwrap_or("").to_string(),
        })
    }
}

/// One suggestion: an info-level finding with its size, reason, owning
/// account and how sure Celador is.
#[derive(Clone, Debug, PartialEq)]
pub struct Suggestion {
    pub kind: Kind,
    /// The fingerprint's program part (a launchd label's program, an app's
    /// name, a leftover's bundle id or name).
    pub key: String,
    pub label: String,
    /// The account that owns it (u32::MAX: an app in /Applications, shared).
    pub uid: u32,
    pub title: String,
    pub reason: String,
    pub sure: Sure,
    pub why_sure: String,
    pub size: Option<u64>,
    /// Some sizes couldn't be read (the size is a lower bound).
    pub size_partial: bool,
    pub targets: Vec<Target>,
    pub app_id: String,
    /// The app (unused apps), or the removed app's name or id (leftovers).
    pub app: String,
    pub plist: String,
    pub domain: String,
    /// Memory a running startup item holds.
    pub mem: Option<u64>,
}

pub fn size_text(size: Option<u64>, partial: bool) -> String {
    match size {
        Some(b) if partial => format!("at least {}", crate::util::fmt_bytes(b)),
        Some(b) => crate::util::fmt_bytes(b),
        None => "size not readable".into(),
    }
}

impl Suggestion {
    pub fn can_approve(&self) -> bool {
        self.sure == Sure::Confirmed
    }

    pub fn observation(&self, account: &str) -> Observation {
        let mut o = Observation::new(self.kind.check(), &self.key, Level::Info, self.title.clone());
        o.label = self.label.clone();
        o.uid = self.uid;
        o.path = self.targets.first().map(|t| t.path.clone()).unwrap_or_else(|| self.plist.clone());
        o.metric = self.size.map(|b| (b as f64 / 1048576.0 * 10.0).round() / 10.0).unwrap_or(0.0);
        o.actions = if self.can_approve() { vec!["approve", "dismiss"] } else { vec!["dismiss"] };
        let owner = if self.uid == u32::MAX { "shared (in /Applications)".to_string() } else { format!("{account}'s") };
        let what = match self.kind {
            Kind::Startup => format!("{} · {}", self.plist, self.reason),
            Kind::Unused => format!("{} · {} · {}", self.targets.first().map(|t| t.path.as_str()).unwrap_or(""), self.reason, size_text(self.size, self.size_partial)),
            Kind::Leftover => {
                let parts: Vec<String> = self.targets.iter().map(|t| format!("{} ({})", t.path, size_text(t.size, false))).collect();
                format!("{} · {}", parts.join(", "), self.reason)
            }
        };
        let how = match self.kind {
            Kind::Startup => "Approve unloads it and moves its plist to Celador's disabled/ folder; Re-enable puts it back.".to_string(),
            Kind::Unused => "Approve moves it to your Trash, after checking it again and that it isn't running.".to_string(),
            Kind::Leftover if self.can_approve() => format!("Approve hands {} to Tidy (`tidy paths add … --mode once`), run by {}'s own Celador, never as root; Tidy deletes it on its next pass.", if self.targets.len() == 1 { "it" } else { "them" }, account),
            Kind::Leftover => "Uncertain: Ask Claude or Dismiss; nothing is approved on a match by name alone.".to_string(),
        };
        o.detail = format!("{what} · owner: {owner} · {}: {} · {how}", self.sure.key(), self.why_sure);
        o
    }

    pub fn to_json(&self) -> J {
        json::obj(vec![
            ("kind", json::s(self.kind.key())),
            ("key", json::s(&self.key)),
            ("label", json::s(&self.label)),
            ("uid", if self.uid == u32::MAX { json::i(-1) } else { json::u(self.uid as u64) }),
            ("title", json::s(&self.title)),
            ("reason", json::s(&self.reason)),
            ("sure", json::s(self.sure.key())),
            ("why_sure", json::s(&self.why_sure)),
            ("size", self.size.map(json::u).unwrap_or(J::Null)),
            ("size_partial", json::b(self.size_partial)),
            ("targets", json::arr(self.targets.iter().map(|t| t.to_json()).collect())),
            ("app_id", json::s(&self.app_id)),
            ("app", json::s(&self.app)),
            ("plist", json::s(&self.plist)),
            ("domain", json::s(&self.domain)),
            ("mem", self.mem.map(json::u).unwrap_or(J::Null)),
        ])
    }

    pub fn from_json(v: &J) -> Option<Suggestion> {
        let uid = json::get_i64(v, "uid").unwrap_or(-1);
        Some(Suggestion {
            kind: Kind::of_check(json::get_str(v, "kind")?)?,
            key: json::get_str(v, "key")?.to_string(),
            label: json::get_str(v, "label").unwrap_or("").to_string(),
            uid: if uid < 0 { u32::MAX } else { uid as u32 },
            title: json::get_str(v, "title").unwrap_or("").to_string(),
            reason: json::get_str(v, "reason").unwrap_or("").to_string(),
            sure: if json::get_str(v, "sure") == Some("confirmed") { Sure::Confirmed } else { Sure::Uncertain },
            why_sure: json::get_str(v, "why_sure").unwrap_or("").to_string(),
            size: json::get_u64(v, "size"),
            size_partial: json::get_bool(v, "size_partial").unwrap_or(false),
            targets: json::get_arr(v, "targets").map(|a| a.iter().filter_map(Target::from_json).collect()).unwrap_or_default(),
            app_id: json::get_str(v, "app_id").unwrap_or("").to_string(),
            app: json::get_str(v, "app").unwrap_or("").to_string(),
            plist: json::get_str(v, "plist").unwrap_or("").to_string(),
            domain: json::get_str(v, "domain").unwrap_or("").to_string(),
            mem: json::get_u64(v, "mem"),
        })
    }

    pub fn fingerprint(&self) -> String {
        self.observation("").fingerprint()
    }
}

// ---------------------------------------------------------------- names

/// Lowercase letters and digits only: "Visual Studio Code" → "visualstudiocode".
pub fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// Does this look like a bundle id (reverse DNS: `com.vendor.app`)?
pub fn looks_like_id(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 || s.len() > 200 {
        return false;
    }
    if !labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return false;
    }
    let first = labels[0];
    let last = labels[labels.len() - 1];
    first.chars().all(|c| c.is_ascii_lowercase()) && last.chars().any(|c| c.is_ascii_alphabetic() || c.is_ascii_digit()) && !(labels.len() == 2 && FILE_EXTS.contains(&last.to_ascii_lowercase().as_str()))
}

/// Endings that make a dotted name a file name, not a bundle id.
const FILE_EXTS: &[&str] = &["log", "txt", "json", "plist", "db", "sqlite", "lock", "pid", "tmp", "cache", "bak", "old", "js", "py", "sh", "conf", "cfg", "ini", "xml", "yaml", "yml", "toml"];

/// A team-id prefix: ten upper-case letters and digits ("UBF8T346G9.Office").
pub fn team_prefix(s: &str) -> Option<(&str, &str)> {
    let (t, rest) = s.split_once('.')?;
    (t.len() == 10 && t.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) && t.chars().any(|c| c.is_ascii_digit()) && !rest.is_empty()).then_some((t, rest))
}

/// What a ~/Library entry says about its owner.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Cand {
    /// The name with the folder's own suffix (.plist, .savedState, …) taken off.
    pub stem: String,
    /// The bundle id, when the name is one (team/group prefix taken off).
    pub id: Option<String>,
    pub team: Option<String>,
    /// A Group Container (shared by an app group).
    pub group: bool,
    /// A name-only folder laid out like an app's data (Chromium/Electron
    /// storage, a URL cache): what ties a name to an app at all.
    pub app_data: bool,
}

/// Entries that mark a folder as an app's own data: Chromium/Electron
/// storage, and NSURLCache's files.
pub const APP_DATA_MARKERS: &[&str] = &["Local Storage", "IndexedDB", "GPUCache", "Code Cache", "Session Storage", "blob_storage", "Service Worker", "Cache.db", "fsCachedData"];

/// Bundle-id prefixes of developer toolchains: their caches belong to
/// command-line tools, not to an app, and are never app leftovers.
pub const TOOL_PREFIXES: &[&str] = &["org.swift.", "org.llvm.", "org.python.", "org.rust-lang.", "org.golang.", "org.nodejs.", "com.github.copilot", "org.gradle.", "org.cocoapods.", "sh.brew.", "org.homebrew."];

/// Parse one entry of ~/Library/<folder>. None: not something an app leaves
/// (hidden files, files where only folders count, …).
pub fn candidate(folder: &str, name: &str, dir: bool) -> Option<Cand> {
    if name.starts_with('.') || name.is_empty() {
        return None;
    }
    let stem = match folder {
        "Preferences" => {
            if dir {
                return None;
            }
            name.strip_suffix(".plist")?
        }
        "Saved Application State" => name.strip_suffix(".savedState")?,
        "HTTPStorages" => {
            if dir {
                name
            } else {
                name.strip_suffix(".binarycookies")?
            }
        }
        _ => {
            if !dir {
                return None;
            }
            name
        }
    };
    let mut c = Cand { stem: stem.to_string(), group: folder == "Group Containers", ..Default::default() };
    let mut rest = stem;
    if let Some(r) = rest.strip_prefix("group.") {
        c.group = true;
        rest = r;
    }
    if let Some((t, r)) = team_prefix(rest) {
        c.team = Some(t.to_string());
        rest = r;
        if let Some(r2) = rest.strip_prefix("group.") {
            c.group = true;
            rest = r2;
        }
    }
    if looks_like_id(rest) {
        c.id = Some(rest.to_string());
    }
    Some(c)
}

/// Apple's own: com.apple.* in any form, Apple's team, and the macOS folders
/// whose names aren't bundle ids.
pub fn is_apple(c: &Cand) -> bool {
    let l = c.stem.to_ascii_lowercase();
    if l.starts_with("com.apple") || l.contains(".com.apple") || l.starts_with("apple") || c.team.as_deref() == Some(APPLE_TEAM) {
        return true;
    }
    if c.id.is_none() && APPLE_NAMES.iter().any(|n| n.eq_ignore_ascii_case(&c.stem)) {
        return true;
    }
    false
}

/// macOS folders in ~/Library whose names aren't bundle ids (seen on this
/// Mac and on stock macOS). Names that match a program in the system
/// folders are also left out at scan time (`scan::system_name`).
pub const APPLE_NAMES: &[&str] = &[
    "AddressBook", "Animoji", "App Store", "AskPermission", "CallHistoryDB", "CallHistoryTransactions", "CloudDocs", "ControlCenter", "CoreParsec", "CrashReporter",
    "DifferentialPrivacy", "DiskImages", "Dock", "FaceTime", "FamilySettings", "FileProvider", "Instruments", "IntelligenceFlow", "Knowledge", "MobileSync", "Music",
    "Quick Look", "SecureStore", "Spotlight", "SyncServices", "TrustedPeersHelper", "Xcode", "accountsd", "appplaceholdersyncd", "iCloud", "icdd", "Mail", "Messages",
    "Safari", "Photos", "Preview", "Reminders", "Calendars", "Notes", "Stocks", "News", "Podcasts", "Books", "TV", "Maps", "Siri", "Assistant", "Assistants", "CoreSimulator",
    "DiagnosticReports", "DiagnosticReportsForNewHardware", "Baseband", "ContentDelivery", "AppAnalytics", "DiscRecording", "Caches", "CloudKit", "GameKit", "GeoServices",
    "PassKit", "FamilyCircle", "Databases", "WebPush", "Containers", "Group Containers", "ByHost", "Logs", "Preferences", "Application Support", "Developer", "Keychains",
    "Metadata", "Mobile Documents", "Shortcuts", "Weather", "Contacts", "Calendar", "Home", "Accounts", "Biome", "DuetExpertCenter", "Trial", "Suggestions", "PersonalizationPortrait",
    "Sharing", "StatusKit", "UnifiedAssetFramework", "homeenergyd", "HomeKit", "IdentityServices", "Passes", "PrivateCloudCompute", "ResponseKit", "Sounds", "Spelling",
    "Translation", "Daemon Containers", "LanguageModeling", "com.apple.TCC", "FrontBoard", "Autosave Information", "Cookies", "Fonts", "Input Methods", "Keyboard Layouts",
    "Screen Savers", "Services", "Widgets", "Favorites", "Printers", "PreferencePanes", "Internet Plug-Ins", "Audio", "ColorSync", "Compositions", "Filters", "Frameworks",
    "Mail Downloads", "Workflows", "Saved Searches", "Staging", "Wallpaper", "SoftwareUpdate", "MediaAnalysis", "ManagedItems", "networkserviceproxy", "rapportd", "sharingd",
    "videosubscriptionsd", "Ubiquity", "SystemMigration", "Coordinates", "FileProviderUI", "HTTPStorages", "WebKit", "Saved Application State",
];

// ---------------------------------------------------------------- what is still here

/// Everything that counts as "still installed or in use".
#[derive(Clone, Debug, Default)]
pub struct Known {
    /// Bundle ids, lowercase, of installed apps and their helpers and
    /// extensions, and of running programs' apps.
    pub ids: HashMap<String, String>,
    /// Every dot-prefix of those ids (≥ 2 labels), lowercase.
    pub id_prefixes: HashMap<String, String>,
    /// Vendors: the first two labels of every id ("com.google").
    pub vendors: HashMap<String, String>,
    /// Normalized names: app names, executables, bundle names, id labels,
    /// running programs' names, Homebrew packages.
    pub names: HashMap<String, String>,
    /// Signing teams of installed apps and running programs.
    pub teams: HashMap<String, String>,
    /// launchd labels, lowercase.
    pub labels: Vec<String>,
    /// Homebrew formulae and casks, normalized.
    pub brew: HashSet<String>,
}

/// Labels too generic to tie a folder to a program by name.
const GENERIC: &[&str] = &["app", "apps", "desktop", "helper", "helpers", "agent", "client", "mac", "macos", "osx", "service", "services", "plugin", "extension", "launcher", "daemon", "updater", "update", "beta", "dev", "debug", "release", "test", "tests", "shared", "group", "data", "cache", "caches", "main", "core", "base", "default", "user", "local", "com", "org", "net", "io", "ai", "co", "www"];

impl Known {
    pub fn add_id(&mut self, id: &str, what: &str) {
        let l = id.to_ascii_lowercase();
        if l.is_empty() {
            return;
        }
        let labels: Vec<&str> = l.split('.').collect();
        for n in 2..=labels.len() {
            self.id_prefixes.entry(labels[..n].join(".")).or_insert_with(|| what.to_string());
        }
        if labels.len() >= 2 {
            self.vendors.entry(labels[..2].join(".")).or_insert_with(|| what.to_string());
        }
        for lb in labels.iter().skip(1) {
            let n = norm(lb);
            if n.len() >= 3 && !GENERIC.contains(&n.as_str()) {
                self.names.entry(n).or_insert_with(|| what.to_string());
            }
        }
        self.ids.entry(l).or_insert_with(|| what.to_string());
    }
    pub fn add_name(&mut self, name: &str, what: &str) {
        let n = norm(name);
        if n.len() >= 3 && !GENERIC.contains(&n.as_str()) {
            self.names.entry(n).or_insert_with(|| what.to_string());
        }
    }
    pub fn add_team(&mut self, team: &str, what: &str) {
        if !team.is_empty() {
            self.teams.entry(team.to_string()).or_insert_with(|| what.to_string());
        }
    }
}

/// What Spotlight said about the candidate ids.
#[derive(Clone, Debug)]
pub enum Spot {
    /// Ids found in an app bundle somewhere (id → path).
    Found(HashMap<String, String>),
    /// Not asked, failed or timed out (why).
    Unavailable(String),
}

/// Who owns a ~/Library entry, as far as Celador can tell.
#[derive(Clone, Debug, PartialEq)]
pub enum Own {
    /// macOS's own: never suggested.
    Apple,
    /// Something installed or running owns it (why).
    InUse(String),
    /// Tied to a removed app (confirmed; why).
    Removed(String),
    /// Possibly left over (why it isn't confirmed).
    Unsure(String),
    /// Only a name, and nothing ties it to any app (a command-line tool's
    /// cache, a build folder): left out unless another entry ties it.
    Untied(String),
}

fn why(w: &str) -> String {
    if w.is_empty() {
        String::new()
    } else {
        format!(" ({w})")
    }
}

/// Judge one candidate against what is still here.
pub fn classify(c: &Cand, k: &Known, spot: &Spot) -> Own {
    if is_apple(c) {
        return Own::Apple;
    }
    if let Some(t) = &c.team {
        if let Some(w) = k.teams.get(t) {
            return Own::InUse(format!("an installed or running app is signed by team {t}{}", why(w)));
        }
    }
    let Some(id) = &c.id else {
        let n = norm(&c.stem);
        if n.len() < 3 {
            return Own::InUse("its name is too short to tie to anything".into());
        }
        if let Some(w) = k.names.get(&n) {
            return Own::InUse(format!("a program called {} is installed or running{}", c.stem, why(w)));
        }
        if k.brew.contains(&n) {
            return Own::InUse(format!("Homebrew package {}", c.stem));
        }
        if k.labels.iter().any(|l| l.split('.').any(|p| norm(p) == n)) {
            return Own::InUse(format!("a launchd job's label names {}", c.stem));
        }
        let team = c.team.as_deref().map(|t| format!("no installed app is signed by its team {t}, but ")).unwrap_or_default();
        if !c.app_data && c.team.is_none() {
            return Own::Untied("only a name, and nothing in it looks like an app's data".into());
        }
        return Own::Unsure(format!("{team}only its name ties it to an app (no bundle id to check)"));
    };
    let l = id.to_ascii_lowercase();
    if let Some(p) = TOOL_PREFIXES.iter().find(|p| l.starts_with(&p.to_ascii_lowercase())) {
        return Own::InUse(format!("a developer tool's ({}) own folder", p.trim_end_matches('.')));
    }
    // The id, or an id it belongs under (com.x.app.helper under com.x.app).
    let labels: Vec<&str> = l.split('.').collect();
    for n in (2..=labels.len()).rev() {
        let p = labels[..n].join(".");
        if let Some(w) = k.ids.get(&p) {
            return Own::InUse(format!("belongs to {p}{}", why(w)));
        }
    }
    // An installed id under it (a vendor-wide folder: com.adobe for com.adobe.Reader).
    if let Some(w) = k.id_prefixes.get(&l) {
        return Own::InUse(format!("an installed app's id starts with {id}{}", why(w)));
    }
    if let Some(lb) = k.labels.iter().find(|lb| **lb == l || lb.starts_with(&format!("{l}.")) || l.starts_with(&format!("{lb}."))) {
        return Own::InUse(format!("launchd job {lb}"));
    }
    let last = labels.last().copied().unwrap_or("");
    let nl = norm(last);
    if nl.len() >= 3 && k.brew.contains(&nl) {
        return Own::InUse(format!("Homebrew package {last}"));
    }
    // An installed app of the same vendor may use it (com.docker.install
    // with Docker.app installed): never confirmed.
    if labels.len() >= 2 {
        let vendor = labels[..2].join(".");
        if let Some(w) = k.vendors.get(&vendor) {
            let what = if c.group || c.team.is_some() { "shared: apps" } else { "an app" };
            return Own::Unsure(format!("{what} of the same vendor ({vendor}) {} still installed{}, and could use it", if what == "an app" { "is" } else { "are" }, why(w)));
        }
    }
    if nl.len() >= 4 && !GENERIC.contains(&nl.as_str()) {
        if let Some(w) = k.names.get(&nl) {
            return Own::Unsure(format!("no app with bundle id {id} is installed, but a program called {last} is{}", why(w)));
        }
    }
    match spot {
        Spot::Found(m) => match m.get(&l) {
            Some(p) => Own::InUse(format!("Spotlight finds an app with bundle id {id} at {p}")),
            None => Own::Removed(format!("no installed app, Homebrew package, launchd job or running program has bundle id {id}, and Spotlight finds none elsewhere")),
        },
        Spot::Unavailable(w) => Own::Unsure(format!("no installed app has bundle id {id}, but Spotlight couldn't check the rest of the disk ({w})")),
    }
}

/// Name-only entries nothing tied to an app become possible leftovers when
/// another entry ties the name: an app-data folder of the same name in the
/// same account (Logs/Reflect with Application Support/Reflect), or a
/// removed app's vendor (Adobe with com.adobe.* leftovers). The rest is
/// left out.
pub fn tie_names(found: &mut Vec<Found>) {
    let mut tied: HashMap<(u32, String), String> = HashMap::new();
    for f in found.iter() {
        match (&f.own, &f.cand.id) {
            (Own::Unsure(_), None) if f.cand.app_data => {
                tied.entry((f.uid, norm(&f.cand.stem))).or_insert_with(|| format!("its name matches {}/{}, which holds an app's data", f.folder, f.cand.stem));
            }
            (Own::Removed(_) | Own::Unsure(_), Some(id)) => {
                if let Some(v) = id.split('.').nth(1) {
                    let n = norm(v);
                    if n.len() >= 4 && !GENERIC.contains(&n.as_str()) {
                        tied.entry((f.uid, n)).or_insert_with(|| format!("named like the vendor of {id}, which is no longer installed"));
                    }
                }
            }
            _ => {}
        }
    }
    for f in found.iter_mut() {
        if let Own::Untied(_) = f.own {
            if let Some(w) = tied.get(&(f.uid, norm(&f.cand.stem))) {
                f.own = Own::Unsure(format!("only its name ties it to an app: {w}"));
            }
        }
    }
    found.retain(|f| !matches!(f.own, Own::Untied(_)));
}

/// The key leftovers of one app are grouped under: the bundle id (team and
/// group prefixes off), else the normalized name.
pub fn group_key(c: &Cand) -> String {
    match &c.id {
        Some(id) => id.to_ascii_lowercase(),
        None => norm(&c.stem),
    }
}

/// One ~/Library entry that may be left over.
#[derive(Clone, Debug)]
pub struct Found {
    pub uid: u32,
    pub folder: String,
    pub cand: Cand,
    pub target: Target,
    pub own: Own,
}

/// Group the candidates by account and app, drop what is in use or Apple's,
/// and keep groups of at least `min_bytes`. A group is confirmed only when
/// every folder in it is.
pub fn group_leftovers(found: Vec<Found>, min_bytes: u64, account: &dyn Fn(u32) -> String) -> Vec<Suggestion> {
    let mut groups: Vec<(u32, String, Vec<Found>)> = Vec::new();
    let mut keep: Vec<Found> = found.into_iter().filter(|f| matches!(f.own, Own::Removed(_) | Own::Unsure(_))).collect();
    // Shorter keys first, so com.x.app collects com.x.app.helper.
    keep.sort_by(|a, b| group_key(&a.cand).len().cmp(&group_key(&b.cand).len()).then(a.target.path.cmp(&b.target.path)));
    for f in keep {
        let k = group_key(&f.cand);
        let at = groups.iter().position(|(u, gk, _)| *u == f.uid && (*gk == k || (f.cand.id.is_some() && k.starts_with(&format!("{gk}.")))));
        match at {
            Some(i) => groups[i].2.push(f),
            None => groups.push((f.uid, k, vec![f])),
        }
    }
    let mut out = Vec::new();
    for (uid, _key, fs) in groups {
        let total: u64 = fs.iter().filter_map(|f| f.target.size).sum();
        let partial = fs.iter().any(|f| f.target.size.is_none());
        if total < min_bytes {
            continue;
        }
        let confirmed = fs.iter().all(|f| matches!(f.own, Own::Removed(_)));
        let first = &fs[0];
        let display = first.cand.id.clone().unwrap_or_else(|| first.cand.stem.clone());
        let why_sure = fs
            .iter()
            .find_map(|f| match &f.own {
                Own::Unsure(w) if !confirmed => Some(w.clone()),
                Own::Removed(w) if confirmed => Some(w.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let folders: Vec<String> = fs.iter().map(|f| f.folder.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let n = fs.len();
        let where_ = if n == 1 { format!("{}/{}", first.folder, crate::util::basename(&first.target.path)) } else { format!("{n} items in {}", folders.join(", ")) };
        let size = size_text(Some(total), partial);
        let title = if confirmed { format!("Left over from a removed app: {display} — {where_}, {size}") } else { format!("Possibly left over: {display} — {where_}, {size}") };
        let mut targets: Vec<Target> = fs.iter().map(|f| f.target.clone()).collect();
        targets.sort_by(|a, b| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)));
        out.push(Suggestion {
            kind: Kind::Leftover,
            key: display.clone(),
            label: String::new(),
            uid,
            title,
            reason: format!("{} in {}'s ~/Library whose app is no longer installed", if n == 1 { "a folder" } else { "folders" }, account(uid)),
            sure: if confirmed { Sure::Confirmed } else { Sure::Uncertain },
            why_sure,
            size: Some(total),
            size_partial: partial,
            targets,
            app_id: first.cand.id.clone().unwrap_or_default(),
            app: display,
            plist: String::new(),
            domain: String::new(),
            mem: None,
        });
    }
    out.sort_by(|a, b| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)));
    out
}

// ---------------------------------------------------------------- startup items and unused apps

/// Startup items to remove, from the inventory (launchd jobs in the scanned
/// folders): the program it points to is gone, it isn't running and its
/// last run ended with an error, or it belongs to an app last opened more
/// than `unused_days` ago (a known date only).
pub fn startup_items(items: &[crate::tier::Item], now_ms: u64, unused_days: u64) -> Vec<Suggestion> {
    let mut out: Vec<Suggestion> = Vec::new();
    for it in items {
        if it.label.is_empty() || it.plist.is_empty() || it.plist.starts_with("/System/") || it.label.starts_with("com.apple.") {
            continue;
        }
        if out.iter().any(|s| s.label == it.label && s.domain == it.domain) {
            continue;
        }
        let missing = it.file.as_ref().is_some_and(|f| !f.exists) && !it.path.is_empty();
        let mut reason = None;
        if missing && !it.running {
            let gone = it.file.as_ref().and_then(|f| f.app.as_deref().filter(|_| !f.app_exists)).map(|a| format!(" ({} is no longer installed)", crate::util::basename(a))).unwrap_or_default();
            reason = Some(format!("the program it starts, {}, no longer exists{gone}", it.path));
        } else if let Some(app) = it.file.as_ref().and_then(|f| f.app.clone().filter(|_| !f.app_exists)).or_else(|| (!it.app.is_empty() && it.app_exists == Some(false)).then(|| it.app.clone())) {
            // Its program is still there, but the app it belongs to is gone
            // (an uninstaller or updater an app left behind).
            reason = Some(format!("it belongs to {}, which is no longer installed", crate::util::basename(&app)));
        } else if let Some(st) = it.last_exit.filter(|&s| s != 0 && s & 0x7f == 0 && !it.running) {
            reason = Some(format!("it isn't running and its last run ended with {}", crate::launchd::describe_status(st)));
        } else if let Some(crate::tier::AppUse::Last(t)) = it.app_use {
            let days = now_ms.saturating_sub(t) / 86_400_000;
            let main = it.path.strip_prefix(it.app.as_str()).is_some_and(|r| r.starts_with("/Contents/MacOS/") && !r["/Contents/MacOS/".len()..].contains('/'));
            if days > unused_days && !it.app.is_empty() && !main && crate::tier::place_of(&it.path, &[]) != crate::tier::Place::System {
                reason = Some(format!("it belongs to {}, last opened {days} days ago", crate::util::basename(&it.app)));
            }
        }
        let Some(reason) = reason else { continue };
        let uid = it.domain.strip_prefix("gui/").and_then(|u| u.parse().ok()).unwrap_or(if it.domain == "system" { 0 } else { u32::MAX });
        let mem = (it.running && it.mem > 0).then_some(it.mem);
        out.push(Suggestion {
            kind: Kind::Startup,
            key: if it.path.is_empty() { it.label.clone() } else { crate::util::basename(&it.path).to_string() },
            label: it.label.clone(),
            uid,
            title: format!("Startup item {}: {reason}", it.label),
            reason,
            sure: Sure::Confirmed,
            why_sure: "read from its launchd plist and the file system".into(),
            size: mem,
            size_partial: false,
            targets: vec![Target { path: it.plist.clone(), root: it.plist.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default(), ..Default::default() }],
            app_id: it.file.as_ref().and_then(|f| f.bundle_id.clone()).unwrap_or_default(),
            app: it.app.clone(),
            plist: it.plist.clone(),
            domain: it.domain.clone(),
            mem,
        });
    }
    out
}

/// An installed app, as the scan saw it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppRec {
    pub path: String,
    pub id: String,
    pub name: String,
    pub team: String,
    /// Bundle ids of its helpers, login items, extensions and XPC services.
    pub nested: Vec<String>,
    /// The folder's owner.
    pub owner: u32,
    pub dev: u64,
    pub ino: u64,
    /// The app folder it was found in.
    pub root: String,
    /// None: not looked up; Some(None): macOS has no date (unknown).
    pub last_used: Option<Option<u64>>,
    pub size: Option<u64>,
    pub size_partial: bool,
}

impl AppRec {
    pub fn apple(&self) -> bool {
        self.id.to_ascii_lowercase().starts_with("com.apple.") || self.team == APPLE_TEAM
    }
}

/// Apps whose last-opened date is known and more than `days` ago, not
/// running and not Apple's. A missing date is unknown (listed apart),
/// never unused. `home_uid`: the account whose ~/Applications an app is in.
pub fn unused_apps(apps: &[AppRec], now_ms: u64, days: u64, running: &[String], home_uid: &dyn Fn(&str) -> Option<u32>) -> (Vec<Suggestion>, Vec<String>) {
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for a in apps {
        if a.apple() {
            continue;
        }
        let t = match a.last_used {
            Some(Some(t)) => t,
            Some(None) => {
                unknown.push(a.path.clone());
                continue;
            }
            None => continue,
        };
        let d = now_ms.saturating_sub(t) / 86_400_000;
        if d <= days {
            continue;
        }
        let prefix = format!("{}/", a.path);
        if running.iter().any(|p| p.starts_with(&prefix)) {
            continue;
        }
        let name = crate::util::basename(&a.path).trim_end_matches(".app").to_string();
        let size = size_text(a.size, a.size_partial);
        out.push(Suggestion {
            kind: Kind::Unused,
            key: crate::util::basename(&a.path).to_string(),
            label: String::new(),
            uid: home_uid(&a.path).unwrap_or(u32::MAX),
            title: format!("{name} not opened in {d} days ({size})"),
            reason: format!("Spotlight's last-opened date is {} ({d} days ago)", crate::util::fmt_time(t)),
            sure: Sure::Confirmed,
            why_sure: "the last-opened date is known".into(),
            size: a.size,
            size_partial: a.size_partial,
            targets: vec![Target { path: a.path.clone(), dev: a.dev, ino: a.ino, dir: true, size: a.size, root: a.root.clone() }],
            app_id: a.id.clone(),
            app: a.path.clone(),
            plist: String::new(),
            domain: String::new(),
            mem: None,
        });
    }
    out.sort_by(|a, b| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)));
    (out, unknown)
}
