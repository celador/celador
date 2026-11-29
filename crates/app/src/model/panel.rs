//! The panel (SPEC "Menu bar app"), as plain data: what the status item's
//! panel shows, built from the daemon's state, the `top` reply (the last
//! hour from the record and the live share groups) and a few things the app
//! knows itself. No AppKit here, so which finding is the hero, its buttons,
//! the graphs' points and labels, the share list and the tiles are unit
//! tested. `panel_ui.rs` builds the views; `render.rs` draws them to a PNG.
//!
//! Layout, top to bottom: a header (a badge and a headline that names the
//! cause, "All readings" and the settings button), small lines (the last
//! action's result, a degraded Celador, a possible hang), the hero card (the
//! worst open finding's resource with the last hour, or the finding itself
//! when it is about no resource), its buttons, the other open findings, each
//! group's share of the resource, and a row of tiles. Everything else the
//! menu has is behind "All readings" and the settings button.

use super::*;

/// A resource the panel can show as the hero, and as a tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Metric {
    Cpu,
    Memory,
    Swap,
    Disk,
    Power,
}

impl Metric {
    pub const ALL: [Metric; 5] = [Metric::Cpu, Metric::Memory, Metric::Swap, Metric::Disk, Metric::Power];
    /// The tile's short label.
    pub fn short(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU",
            m => m.label(),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "Processor",
            Metric::Memory => "Memory",
            Metric::Swap => "Swap",
            Metric::Disk => "Disk",
            Metric::Power => "Power",
        }
    }
}

/// The resource a finding is about, or None (a crash, a stuck gateway, a
/// startup item, a log spike: the hero then shows the finding itself).
pub fn metric_of(check: &str) -> Option<Metric> {
    match check {
        "load" | "runaway_cpu" | "unusual_cpu" | "low_power_load" | "thermal" | "wakeups" => Some(Metric::Cpu),
        "memory_pressure" | "hog" | "leak" | "unusual_memory" | "idle_holder" => Some(Metric::Memory),
        "swap_growth" => Some(Metric::Swap),
        "disk" => Some(Metric::Disk),
        _ => None,
    }
}

/// Machine-level findings: their sentence names the top group.
fn machine_level(check: &str) -> bool {
    matches!(check, "load" | "memory_pressure" | "swap_growth" | "disk" | "thermal" | "low_power_load")
}

/// How serious: the badge, the hero's tint, a row's dot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Calm,
    Warning,
    Error,
    Paused,
    Off,
}

fn tone_of_level(l: Level) -> Tone {
    match l {
        Level::Error => Tone::Error,
        Level::Warning => Tone::Warning,
        _ => Tone::Calm,
    }
}

/// What a click does.
#[derive(Clone, Debug, PartialEq)]
pub enum Press {
    Do(Action),
    /// A small menu (a confirmation, a finding's details and actions).
    Menu(Vec<Node>),
    /// Make this metric the hero.
    Select(Metric),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Button {
    pub title: String,
    /// None: shown, not clickable.
    pub press: Option<Press>,
    pub primary: bool,
    pub tip: Option<String>,
}

fn button(title: &str, press: Press) -> Button {
    Button { title: title.into(), press: Some(press), primary: false, tip: None }
}

/// The last hour of the hero's resource.
#[derive(Clone, Debug, PartialEq)]
pub struct Graph {
    /// (x in 0..=1 from an hour ago to now, value in the graph's unit)
    pub points: Vec<(f64, f64)>,
    /// The top of the y axis.
    pub top: f64,
    /// A guide line (100%), and its label.
    pub guide: Option<(f64, String)>,
    pub left: String,
    pub middle: String,
    pub right: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hero {
    /// None: a finding about no resource.
    pub metric: Option<Metric>,
    pub tone: Tone,
    pub label: String,
    /// One plain sentence (and, for a finding, how long it has been open).
    pub sentence: Vec<String>,
    /// The big number ("78%", "41.2 GB", "not readable"), or empty.
    pub big: String,
    pub graph: Option<Graph>,
    /// Shown in place of the graph: why there is none, or the finding's
    /// detail, verdict and notes (a finding about no resource).
    pub body: Vec<String>,
    /// The finding this hero is, if any.
    pub finding: Option<String>,
}

/// Another open finding: one compact row, with its fix, expandable.
#[derive(Clone, Debug, PartialEq)]
pub struct Other {
    pub id: String,
    pub title: String,
    pub tone: Tone,
    pub fix: Option<Button>,
    /// The finding's submenu as in the menu: what, how long, how much, then
    /// every action.
    pub details: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ShareRow {
    pub name: String,
    /// The account, when it isn't this app's ("root", "bob").
    pub account: Option<String>,
    /// The app bundle, for its icon.
    pub app: Option<String>,
    pub letter: String,
    /// Palette index for the letter tile and the bar.
    pub color: usize,
    /// Share of the resource, percent (None: not readable).
    pub pct: Option<f64>,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Share {
    pub title: String,
    pub rows: Vec<ShareRow>,
    /// "Under 1% each", names only.
    pub small: Vec<ShareRow>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Tile {
    pub metric: Metric,
    pub label: String,
    pub value: String,
    pub sub: Option<String>,
    pub selected: bool,
    pub tone: Tone,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Panel {
    /// The badge: the status icon's colour (red, yellow, none; paused; off).
    pub tone: Tone,
    pub headline: String,
    /// The whole headline when it was clipped.
    pub headline_tip: Option<String>,
    pub lines: Vec<String>,
    pub hero: Hero,
    pub buttons: Vec<Button>,
    /// "Ask Claude unavailable: …"
    pub claude_note: Option<String>,
    pub others: Vec<Other>,
    /// "2 more open, 3 suggestions: All readings"
    pub others_note: Option<String>,
    pub share: Share,
    pub tiles: Vec<Tile>,
}

pub struct PanelIn<'a> {
    pub view: &'a View<'a>,
    /// The daemon's `top` reply (since_s 3600), fetched while the panel is open.
    pub top: Option<&'a J>,
    /// A tile the owner clicked.
    pub selected: Option<Metric>,
    pub uid: u32,
    pub now_ms: u64,
    /// The last hero force quit: (the finding it was offered on, the result
    /// line, or "Force quitting …" while it runs). Shown in the hero while
    /// that finding is the hero, else as a small line.
    pub hero_note: Option<(&'a str, &'a str)>,
}

pub const HEADLINE_MAX: usize = 80;
pub const OTHER_ROWS: usize = 4;
pub const SHARE_ROWS: usize = 6;
pub const SMALL_ROWS: usize = 8;
pub const HOUR_MS: u64 = 3_600_000;

fn sys_of(st: Option<&J>) -> Option<&J> {
    st.and_then(|s| json::get(s, "system"))
}

/// "41.2 GB", "820 MB"; whole gigabytes from 100 GB up ("212 GB"), so a
/// tile's value fits.
pub fn size(b: u64) -> String {
    let gb = b as f64 / (1u64 << 30) as f64;
    if gb >= 99.95 {
        format!("{gb:.0} GB")
    } else {
        fmt_bytes(b)
    }
}

fn pct_text(p: f64) -> String {
    if p < 1.0 {
        "under 1%".into()
    } else {
        format!("{p:.0}%")
    }
}

/// The findings the panel can make the hero: open errors and warnings
/// (and lower, by the level filter, never below warning), not snoozed, not
/// a suggestion or an iffy item, not Celador's own health; most severe and
/// newest first. A group Celador suspended is one of them.
pub fn attention<'a>(v: &View<'a>) -> Vec<&'a J> {
    let Some(st) = v.state.filter(|_| v.connected) else { return vec![] };
    let min = if v.level > Level::Warning { v.level } else { Level::Warning };
    let mut a: Vec<&J> = arr(st, "open")
        .into_iter()
        .filter(|f| !snoozed(f) && !is_suggestion(f) && !is_worth_a_look(f) && s(f, "check") != "celador_health")
        .filter(|f| level_of(f) >= min)
        .collect();
    a.sort_by(|x, y| level_of(y).cmp(&level_of(x)).then(json::get_u64(y, "opened_ms").unwrap_or(0).cmp(&json::get_u64(x, "opened_ms").unwrap_or(0))));
    a
}

/// The current value of a metric, for the big number and the tiles:
/// (value, sub line). "not readable" when the daemon couldn't read it.
pub fn reading(m: Metric, st: Option<&J>) -> (String, Option<String>) {
    const NR: &str = "not readable";
    let sys = sys_of(st);
    let get = |k: &str| sys.and_then(|x| json::get(x, k)).filter(|x| !matches!(x, J::Null));
    match m {
        Metric::Cpu => {
            let v = get("cpu_pct").and_then(json::as_f64).map(|c| format!("{c:.0}%")).unwrap_or_else(|| NR.into());
            let load = get("load").and_then(|l| match l {
                J::Array(a) => a.first().and_then(json::as_f64),
                _ => None,
            });
            let ncpu = get("ncpu").and_then(json::as_f64).filter(|n| *n > 0.0);
            let sub = match (load, ncpu) {
                (Some(l), Some(n)) => Some(format!("load {l:.1} on {n:.0} cores")),
                (Some(l), None) => Some(format!("load {l:.1}")),
                _ => None,
            };
            (v, sub)
        }
        Metric::Memory => {
            let used = get("mem_used").and_then(json::as_f64).filter(|u| *u > 0.0);
            let total = get("mem_total").and_then(json::as_f64).filter(|t| *t > 0.0);
            let pressure = get("pressure").and_then(json::as_str).filter(|p| *p != "unknown");
            let v = used.map(|u| size(u as u64)).unwrap_or_else(|| NR.into());
            let mut sub = Vec::new();
            if let Some(t) = total {
                sub.push(format!("of {}", size(t as u64)));
            }
            sub.push(format!("pressure {}", pressure.unwrap_or("not readable")));
            (v, Some(sub.join(", ")))
        }
        Metric::Swap => {
            let used = get("swap_used").and_then(json::as_f64);
            let trend = get("swap_trend").and_then(json::as_str).filter(|t| !t.is_empty() && *t != "unknown");
            (used.map(|u| size(u as u64)).unwrap_or_else(|| NR.into()), trend.map(String::from))
        }
        Metric::Disk => {
            let free = get("disk_free").and_then(json::as_f64);
            let pct = get("disk_free_pct").and_then(json::as_f64);
            match (free, pct) {
                (Some(b), Some(p)) => (size(b as u64), Some(format!("{p:.0}% free"))),
                (Some(b), None) => (size(b as u64), None),
                (None, Some(p)) => (format!("{p:.0}%"), Some("free".into())),
                (None, None) => (NR.into(), None),
            }
        }
        Metric::Power => {
            let src = get("power").and_then(json::as_str).filter(|p| *p != "unknown");
            let low = get("low_power").and_then(|x| if let J::Boolean(b) = x { Some(*b) } else { None });
            let v = match src {
                Some("AC power") => "AC".to_string(),
                Some("battery") => "Battery".to_string(),
                Some(o) => capitalize(o),
                None => NR.into(),
            };
            let sub = match low {
                Some(true) => Some("Low Power Mode".to_string()),
                Some(false) => None,
                None => Some("Low Power Mode not readable".to_string()),
            };
            (v, sub)
        }
    }
}

/// The last hour of a metric from the `top` reply's series, as graph points.
pub fn graph_of(m: Metric, top: Option<&J>, now_ms: u64) -> Result<Graph, String> {
    let Some(top) = top else { return Err("Reading the last hour from the record…".into()) };
    let Some(series) = json::get(top, "series").filter(|x| !matches!(x, J::Null)) else {
        return Err("This daemon doesn't send the last hour; update Celador".into());
    };
    let from = now_ms.saturating_sub(HOUR_MS);
    let x = |t: u64| (t.saturating_sub(from) as f64 / HOUR_MS as f64).clamp(0.0, 1.0);
    let sys = arr(series, "sys");
    let mut pts: Vec<(f64, f64)> = Vec::new();
    let (unit_pct, guide): (bool, Option<f64>) = match m {
        Metric::Cpu => {
            for p in arr(series, "cpu") {
                if let (Some(t), Some(v)) = (json::get_u64(p, "t"), json::get_f64(p, "pct")) {
                    pts.push((x(t), v));
                }
            }
            (true, Some(100.0))
        }
        Metric::Memory => {
            for p in &sys {
                if let (Some(t), Some(u), Some(tot)) = (json::get_u64(p, "t"), json::get_f64(p, "mem_used_mb"), json::get_f64(p, "mem_total_mb").filter(|t| *t > 0.0)) {
                    pts.push((x(t), u / tot * 100.0));
                }
            }
            (true, Some(100.0))
        }
        Metric::Swap => {
            for p in &sys {
                if let (Some(t), Some(u)) = (json::get_u64(p, "t"), json::get_f64(p, "swap_used_mb")) {
                    pts.push((x(t), u / 1024.0));
                }
            }
            (false, None)
        }
        Metric::Disk => {
            for p in &sys {
                if let (Some(t), Some(v)) = (json::get_u64(p, "t"), json::get_f64(p, "disk_free_pct")) {
                    pts.push((x(t), v));
                }
            }
            (true, Some(100.0))
        }
        Metric::Power => return Err("Celador records the power source, not its last hour as a number".into()),
    };
    if pts.len() < 2 {
        return Err("No record of the last hour yet".into());
    }
    let hi = pts.iter().map(|p| p.1).fold(f64::MIN, f64::max);
    let lo = pts.iter().map(|p| p.1).fold(f64::MAX, f64::min);
    let fmt = |v: f64| if unit_pct { format!("{v:.0}%") } else { format!("{v:.1} GB") };
    let middle = if m == Metric::Disk { format!("Lowest {} free", fmt(lo)) } else { format!("Highest {}", fmt(hi)) };
    let top_v = match guide {
        Some(g) => g.max(hi),
        None => (hi * 1.15).max(0.1),
    };
    Ok(Graph {
        points: pts,
        top: top_v,
        guide: guide.map(|g| (g, fmt(g))),
        left: "1 hour ago".into(),
        middle,
        right: "Now".into(),
    })
}

/// The share groups for a metric from the `top` reply: (groups, whole).
fn share_list(m: Metric) -> &'static str {
    match m {
        Metric::Memory | Metric::Swap => "memory",
        _ => "cpu",
    }
}

/// The outermost app bundle in a path ("/Applications/Xcode.app").
pub fn bundle_of(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let i = path.find(".app/").or_else(|| path.ends_with(".app").then(|| path.len() - 4))?;
    Some(path[..i + 4].to_string())
}

fn color_of(name: &str) -> usize {
    name.bytes().fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32)) as usize % 8
}

pub fn share(m: Metric, st: Option<&J>, top: Option<&J>, uid: u32) -> Share {
    let resource = share_list(m);
    let title = if resource == "memory" { "Share of memory" } else { "Share of the processor" }.to_string();
    let mut sh = Share { title, rows: vec![], small: vec![], notes: vec![] };
    let Some(top) = top else {
        sh.notes.push("Reading who uses it…".into());
        return sh;
    };
    let Some(groups) = json::get(top, "groups").filter(|x| !matches!(x, J::Null)) else {
        sh.notes.push("This daemon doesn't send its groups; update Celador".into());
        return sh;
    };
    let sys = sys_of(st);
    let ncpu = sys.and_then(|x| json::get_f64(x, "ncpu")).or_else(|| json::get(top, "series").and_then(|x| json::get_f64(x, "ncpu"))).filter(|n| *n > 0.0);
    let total = sys.and_then(|x| json::get_f64(x, "mem_total")).filter(|t| *t > 0.0);
    for g in arr(groups, resource) {
        let name = s(g, "name").to_string();
        let n = json::get_u64(g, "n").unwrap_or(1);
        let label = if n > 1 { format!("{name} x{n}") } else { name.clone() };
        let guid = json::get_u64(g, "uid").map(|u| u as u32);
        let account = match (guid, s(g, "account")) {
            (Some(u), _) if u == uid => None,
            (Some(0), _) => Some("root".to_string()),
            // macOS's own role accounts (_windowserver, _coreaudiod): "system",
            // which fits beside the name where "_windowserver" was clipped.
            (Some(u), _) if u < 500 => Some("system".to_string()),
            (_, "") => guid.map(|u| format!("user {u}")),
            (_, a) => Some(a.to_string()),
        };
        let pct = if resource == "memory" {
            match (json::get_f64(g, "mem"), total) {
                (Some(b), Some(t)) => Some(b / t * 100.0),
                _ => None,
            }
        } else {
            match (json::get_f64(g, "cpu"), ncpu) {
                (Some(c), Some(n)) => Some(c / n),
                _ => None,
            }
        };
        let text = match (resource, pct) {
            // Memory: the size (the bar shows the share).
            ("memory", Some(_)) => size(json::get_u64(g, "mem").unwrap_or(0)),
            (_, Some(p)) => pct_text(p),
            ("memory", None) => json::get_u64(g, "mem").map(size).unwrap_or_else(|| "not readable".into()),
            _ => json::get_f64(g, "cpu").map(|c| format!("{c:.0}% of one core")).unwrap_or_else(|| "not readable".into()),
        };
        let letter = name.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().collect::<String>()).unwrap_or_else(|| "?".into());
        let row = ShareRow { color: color_of(&name), name: label, account, app: bundle_of(s(g, "path")), letter, pct, text };
        if pct.is_none_or(|p| p >= 1.0) {
            if sh.rows.len() < SHARE_ROWS {
                sh.rows.push(row);
            }
        } else if sh.small.len() < SMALL_ROWS {
            sh.small.push(row);
        }
    }
    if sh.rows.is_empty() && sh.small.is_empty() {
        let paused = st.and_then(|x| json::get_bool(x, "paused")) == Some(true);
        sh.notes.push(if paused { "Celador is paused: it takes no samples".into() } else { "No group uses it right now".into() });
    }
    if let Some(n) = json::get_u64(groups, "not_readable").filter(|n| *n > 0) {
        sh.notes.push(format!("{n} processes of other users not readable (Celador isn't running as root)"));
    }
    sh
}

/// The sentence for the hero: who uses the resource, in plain words.
fn share_sentence(m: Metric, sh: &Share) -> Option<String> {
    let r = sh.rows.first().or(sh.small.first())?;
    let who = match &r.account {
        Some(a) => format!("{} ({a})", r.name),
        None => r.name.clone(),
    };
    Some(match (m, r.pct) {
        (Metric::Memory | Metric::Swap, Some(p)) => format!("{who} holds {}, {} of memory.", r.text, pct_text(p)),
        (Metric::Memory | Metric::Swap, None) => format!("{who} holds the most memory: {}.", r.text),
        (_, Some(p)) if p >= 1.0 => format!("{who} uses {p:.0}% of the processor."),
        (_, Some(_)) => format!("The busiest is {who}, under 1% of the processor."),
        (_, None) => format!("The busiest is {who}: {}.", r.text),
    })
}

/// The parts of a finding's detail worth a sentence (no bare pid or user).
fn detail_parts(f: &J) -> Vec<String> {
    s(f, "detail")
        .split(" · ")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter(|p| !(p.starts_with("pid ") || p.starts_with("user ") || p.starts_with("uid ") || p.starts_with('/')))
        .map(String::from)
        .collect()
}

fn opened_line(f: &J) -> String {
    let opened = json::get_u64(f, "opened_ms").unwrap_or(0);
    let count = json::get_u64(f, "count").unwrap_or(1);
    format!(
        "Open since {} ({}){}.",
        if opened > 0 { fmt_hm(opened) } else { "unknown".into() },
        age(json::get_u64(f, "age_s").unwrap_or(0)),
        if count > 1 { format!(", seen {count} times") } else { String::new() }
    )
}

/// The label of a finding about no resource.
fn finding_label(f: &J) -> String {
    let l = match s(f, "check") {
        "crash" | "crash_loop" | "jetsam" | "jetsam_info" | "hang" | "panic" => "Crash and hang reports",
        "gateway" | "workers_lost" => "Agent gateway",
        "launchd_loop" => "Startup item",
        "tier" | "new_item" => "Startup item",
        "log_spike" => "Logs",
        "suspended" => "Suspended by Celador",
        "unclean_end" | "shutdown_stall" => "Last shutdown",
        "emergency" | "possible_hang" | "screen_hang" => "Possible hang",
        "io" | "unusual_io" => "Disk activity",
        _ => "",
    };
    if !l.is_empty() {
        return l.into();
    }
    match s(f, "area") {
        "" => "Finding".into(),
        a => capitalize(a),
    }
}

/// The finding's fix: its first repair action (force quit asks to confirm,
/// as in the menu), else None.
fn fix_button(f: &J, short: bool) -> Option<Button> {
    let id = s(f, "id").to_string();
    let a = |action: &str, arg: &str| Action::Act { finding: id.clone(), action: action.into(), arg: arg.into() };
    let acts: Vec<&str> = arr(f, "actions").into_iter().filter_map(json::as_str).collect();
    let has = |x: &str| acts.contains(&x);
    let prog = if s(f, "program").is_empty() { "it".to_string() } else { s(f, "program").to_string() };
    if has("force-quit") {
        let pid = json::get_i64(f, "pid").map(|p| format!(" (pid {p})")).unwrap_or_default();
        let confirm = act(&format!("Force quit {prog}{pid} now"), a("force-quit", ""));
        let title = if short { "Force quit…".to_string() } else { format!("Force quit {prog}…") };
        return Some(Button { title, press: Some(Press::Menu(vec![confirm])), primary: true, tip: Some("Asks to confirm".into()) });
    }
    for (x, t) in [("resume", "Resume"), ("disable", "Disable startup item"), ("re-enable", "Re-enable")] {
        if has(x) {
            let t = if short && x == "disable" { "Disable" } else { t };
            return Some(Button { title: t.into(), press: Some(Press::Do(a(x, ""))), primary: true, tip: None });
        }
    }
    None
}

/// Groups the hero never offers to force quit, whatever an older daemon
/// sends: the system's own (SPEC "What it never force quits or suspends").
const NEVER_OFFER: &[&str] = &["WindowServer", "kernel_task", "launchd", "loginwindow", "Celador", "celadord"];

/// Confirm rows a hero force quit lists before "…and N more".
pub const QUIT_ROWS: usize = 8;

/// The resource a machine-level finding names its top contributor groups
/// for (memory pressure and swap growth: memory; load: the processor), or
/// None when it names none.
fn names_top_groups(f: &J) -> Option<&'static str> {
    match celador_core::who::resource_of(s(f, "check")) {
        Some(celador_core::emergency::Resource::Memory) => return Some("memory"),
        Some(celador_core::emergency::Resource::Cpu) => return Some("cpu"),
        None => {}
    }
    let d = s(f, "detail");
    if d.contains("Top memory: ") {
        Some("memory")
    } else if d.contains("Top CPU: ") {
        Some("cpu")
    } else {
        None
    }
}

/// The hero's "Force quit <top group>…" (SPEC "Menu bar app"): for a
/// machine-level finding with no fix of its own that names its top
/// contributor groups, the first group in the live `top` list for its
/// resource that has processes Celador may force quit (the daemon lists
/// them: outside the never-kill and protect lists, of root or a watched
/// account; in dev mode only registered test processes). A confirm menu
/// lists them biggest first, one `force_quit {pid, start_us}` each.
fn hero_quit_button(f: &J, top: Option<&J>, uid: u32) -> Option<Button> {
    let resource = names_top_groups(f)?;
    let groups = json::get(top?, "groups")?;
    let id = s(f, "id").to_string();
    let g = arr(groups, resource).into_iter().find(|g| !NEVER_OFFER.contains(&s(g, "name")) && !arr(g, "procs").is_empty())?;
    let name = s(g, "name");
    let gacct = s(g, "account");
    let mut rows = Vec::new();
    // Biggest first by the hero's resource (the daemon sends them so; an
    // older or newer one may not).
    let key = if resource == "memory" { "mem" } else { "cpu" };
    let mut procs = arr(g, "procs");
    procs.sort_by(|a, b| json::get_f64(b, key).unwrap_or(-1.0).partial_cmp(&json::get_f64(a, key).unwrap_or(-1.0)).unwrap_or(std::cmp::Ordering::Equal));
    for p in procs.iter().take(QUIT_ROWS) {
        let (Some(pid), Some(start_us)) = (json::get_i64(p, "pid"), json::get_u64(p, "start_us")) else { continue };
        let prog = if s(p, "name").is_empty() { name } else { s(p, "name") };
        let amount = if resource == "memory" {
            json::get_u64(p, "mem").map(size).unwrap_or_else(|| "memory not readable".into())
        } else {
            json::get_f64(p, "cpu").map(|c| format!("{c:.0}% CPU")).unwrap_or_else(|| "CPU not readable".into())
        };
        let puid = json::get_u64(p, "uid").map(|u| u as u32);
        let who = match puid {
            Some(u) if u == uid => String::new(),
            Some(0) => ", root".into(),
            Some(u) if json::get_u64(g, "uid") == Some(u as u64) && !gacct.is_empty() => format!(", account {gacct}"),
            Some(u) => format!(", account {u}"),
            None => String::new(),
        };
        rows.push(act(&format!("Force quit {prog} (pid {pid}, {amount}{who})"), Action::ForceQuit { pid, start_us, finding: id.clone(), what: format!("{prog} (pid {pid})") }));
    }
    if rows.is_empty() {
        return None;
    }
    let total = json::get_u64(g, "procs_n").unwrap_or(procs.len() as u64) as usize;
    if total > rows.len() {
        rows.push(line(&format!("…and {} more", total - rows.len())));
    }
    let n = json::get_u64(g, "n").unwrap_or(1);
    let whose = match json::get_u64(g, "uid").map(|u| u as u32) {
        Some(u) if u == uid => String::new(),
        Some(0) => " (root)".into(),
        Some(u) => format!(" (account {})", if gacct.is_empty() { u.to_string() } else { gacct.to_string() }),
        None => String::new(),
    };
    let label = if n > 1 { format!("{name} x{n}") } else { name.to_string() };
    Some(Button {
        title: format!("Force quit {}…", clip(name, 24)),
        press: Some(Press::Menu(rows)),
        primary: true,
        tip: Some(format!("The top contributor, {label}{whose}: asks to confirm, one process at a time")),
    })
}

fn ask_button(f: &J, v: &View) -> (Button, Option<String>) {
    let id = s(f, "id").to_string();
    if let Some(r) = v.runs.get(&id).filter(|r| r.done.is_none()) {
        let t = if r.fix { "Fixing with Claude…" } else { "Asking Claude…" };
        return (Button { title: t.into(), press: None, primary: false, tip: Some(format!("since {}", fmt_hm(r.started_ms))) }, None);
    }
    match v.claude {
        Claude::Available => (button("Ask Claude", Press::Do(Action::AskClaude(id))), None),
        Claude::Checking => (Button { title: "Ask Claude".into(), press: None, primary: false, tip: Some("checking for claude…".into()) }, None),
        Claude::Unavailable(why) => (Button { title: "Ask Claude".into(), press: None, primary: false, tip: Some(format!("unavailable: {why}")) }, Some(format!("Ask Claude unavailable: {why}"))),
    }
}

/// The finding's submenu in the menu (details, then every action).
fn details_of(f: &J, v: &View) -> Vec<Node> {
    match finding_node(f, v) {
        Node::Item(i) => i.children,
        _ => vec![],
    }
}

fn lines(v: &View) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(n) = v.notice {
        out.push(n.to_string());
    }
    let Some(st) = v.state.filter(|_| v.connected) else {
        out.push(format!("{} It reconnects by itself when the daemon is back.", v.conn_error.map(|e| format!("{}.", capitalize(e))).unwrap_or_else(|| "Connecting.".into())));
        return out;
    };
    if let Some(c) = json::get(st, "celador").filter(|c| s(c, "state") == "degraded") {
        let why = json::str_list(c, "why").unwrap_or_default();
        out.push(format!("Celador degraded: {}", why.first().map(String::as_str).unwrap_or("see celador status")));
    }
    let em = json::get(st, "emergency").cloned().unwrap_or(J::Null);
    let signals = json::str_list(&em, "signals").unwrap_or_default();
    match s(&em, "state") {
        "suspected" => out.push(format!("Possible hang: {}. Nothing is stopped while it is only suspected.", if signals.is_empty() { "one signal".to_string() } else { signals.join("; ") })),
        "confirmed" => out.push(format!("Emergency: {}", json::get_str(&em, "summary").map(String::from).unwrap_or_else(|| signals.join("; ")))),
        _ => {}
    }
    if json::get_bool(st, "paused") == Some(true) {
        let until = match json::get(st, "paused_until_ms") {
            Some(J::Number(n)) => format!("until {}", celador_core::util::fmt_time(*n as u64)),
            _ => "until you resume".into(),
        };
        out.push(format!("Paused {until}: no samples, no checks. Resume in the settings menu."));
    }
    out
}

/// The whole panel.
pub fn build_panel(p: &PanelIn) -> Panel {
    let v = p.view;
    let st = v.state.filter(|_| v.connected);
    let icon = icon_of(v.state, v.connected);
    let badge = match icon {
        "red" => Tone::Error,
        "yellow" => Tone::Warning,
        "paused" => Tone::Paused,
        "off" => Tone::Off,
        _ => Tone::Calm,
    };
    let att = attention(v);
    let worst = att.first().copied();
    // The headline names the cause: the worst finding's title (which names
    // the top groups for load, memory pressure and swap growth).
    let full = match (st, worst) {
        (None, _) => "Celador can't reach its daemon".to_string(),
        (Some(st), _) if json::get_bool(st, "paused") == Some(true) && worst.is_none() => "Celador is paused".into(),
        // Verbatim: titles start with a program's own name ("node using…").
        (Some(_), Some(f)) => s(f, "title").to_string(),
        (Some(st), None) => match json::get(st, "emergency").map(|e| s(e, "state")) {
            Some("suspected") => "This Mac may be hanging".into(),
            Some("confirmed") => "This Mac is hanging".into(),
            _ => "Nothing needs attention".into(),
        },
    };
    let headline = clip(&full, HEADLINE_MAX);
    let headline_tip = (headline != full).then_some(full);
    // The hero: the tile the owner picked, else the worst finding's
    // resource (or the finding itself), else the processor.
    let finding_metric = worst.and_then(|f| metric_of(s(f, "check")));
    let hero_metric = match (p.selected, worst) {
        (Some(m), _) => Some(m),
        (None, Some(_)) => finding_metric,
        (None, None) => Some(Metric::Cpu),
    };
    // The hero is the finding when it shows the finding's resource, or the
    // finding is about no resource and no tile was picked.
    let hero_finding = worst.filter(|_| p.selected.is_none() || p.selected == finding_metric);
    let share_metric = hero_metric.unwrap_or(Metric::Cpu);
    let sh = share(share_metric, st, p.top, p.uid);
    let tone = hero_finding.map(|f| tone_of_level(level_of(f))).unwrap_or(Tone::Calm);
    let mut hero = Hero { metric: hero_metric, tone, label: String::new(), sentence: vec![], big: String::new(), graph: None, body: vec![], finding: hero_finding.map(|f| s(f, "id").to_string()) };
    match hero_metric {
        Some(m) => {
            hero.label = m.label().to_string();
            hero.big = if st.is_some() { reading(m, st).0 } else { "not readable".into() };
            match hero_finding {
                Some(f) if machine_level(s(f, "check")) => {
                    // "Xcode uses 51% of the processor." from the live groups,
                    // else the finding's own "Top CPU: …" line.
                    let parts = detail_parts(f);
                    let s1 = share_sentence(m, &sh).or_else(|| parts.iter().find(|x| x.starts_with("Top ")).map(|x| format!("{x}.")));
                    hero.sentence.extend(s1);
                    hero.sentence.push(opened_line(f));
                }
                Some(f) => {
                    // A process: "node uses 10% of the processor (182% of one core)."
                    let ncpu = st.and_then(|x| sys_of(Some(x))).and_then(|x| json::get_f64(x, "ncpu")).filter(|n| *n > 0.0);
                    let cpu = matches!(s(f, "check"), "runaway_cpu" | "unusual_cpu").then(|| json::get_f64(f, "metric")).flatten();
                    let first = match (cpu, ncpu) {
                        (Some(c), Some(n)) => format!("{} uses {:.0}% of the processor ({c:.0}% of one core).", s(f, "program"), c / n),
                        _ => {
                            let parts = detail_parts(f);
                            let t = parts.first().cloned().unwrap_or_else(|| s(f, "title").to_string());
                            format!("{}.", t.trim_end_matches('.'))
                        }
                    };
                    hero.sentence.push(first);
                    hero.sentence.push(opened_line(f));
                }
                None => {
                    hero.sentence.extend(share_sentence(m, &sh));
                    if let (Some(sub), true) = (reading(m, st).1, st.is_some()) {
                        hero.sentence.push(format!("{}.", capitalize(&sub)));
                    }
                }
            }
            match graph_of(m, p.top, p.now_ms) {
                Ok(g) => hero.graph = Some(g),
                Err(why) => hero.body.push(why),
            }
        }
        None => {
            let f = hero_finding.expect("a hero with no metric is a finding");
            hero.label = finding_label(f);
            let parts = detail_parts(f);
            hero.sentence.push(opened_line(f));
            hero.body.extend(parts.into_iter().take(4));
            if let Some(vd) = json::get(f, "verdict").filter(|x| !matches!(x, J::Null)) {
                let by = if celador_core::verdict::is_owner(s(vd, "by")) { "You" } else { "Claude" };
                hero.body.push(format!("Verdict ({by}): {}", if s(vd, "line").is_empty() { s(vd, "value") } else { s(vd, "line") }));
            }
            for n in arr(f, "notes") {
                hero.body.push(format!("{}: {}", if s(n, "by") == "fix" { "Fix with Claude" } else { "Claude" }, s(n, "text")));
            }
            let count = json::get_u64(f, "count").unwrap_or(1);
            if count > 1 {
                hero.big = format!("{count}×");
            }
        }
    }
    // Buttons under the hero: its fix, Show, Ask Claude, More.
    let mut buttons = Vec::new();
    let mut claude_note = None;
    let mut note_shown = false;
    if let Some(f) = hero_finding {
        // Its own fix, else (a machine-level finding) its top contributor.
        match fix_button(f, false) {
            Some(b) => buttons.push(b),
            None => buttons.extend(hero_quit_button(f, p.top, p.uid)),
        }
        buttons.push(Button { title: "Show".into(), press: Some(Press::Do(Action::OpenRecord)), primary: false, tip: Some("Open the record of the last 30 minutes, with this finding and its evidence".into()) });
        let (b, note) = ask_button(f, v);
        buttons.push(b);
        claude_note = note;
        buttons.push(Button { title: "More".into(), press: Some(Press::Menu(details_of(f, v))), primary: false, tip: Some("Details, This is normal, Ignore, Snooze, Copy details".into()) });
        if let Some(r) = run_result(v.runs.get(s(f, "id"))) {
            hero.body.push(r.title().to_string());
        }
        if let Some((_, note)) = p.hero_note.filter(|(fid, _)| *fid == s(f, "id")) {
            hero.body.push(note.to_string());
            note_shown = true;
        }
    }
    // The other open findings, one row each.
    let rest: Vec<&J> = att.iter().copied().filter(|f| Some(s(f, "id")) != hero_finding.map(|h| s(h, "id"))).collect();
    let others: Vec<Other> = rest
        .iter()
        .take(OTHER_ROWS)
        .map(|f| Other { id: s(f, "id").into(), title: clip(s(f, "title"), MAX_TITLE), tone: tone_of_level(level_of(f)), fix: fix_button(f, true), details: details_of(f, v) })
        .collect();
    let mut more = Vec::new();
    if rest.len() > OTHER_ROWS {
        more.push(format!("{} more open", rest.len() - OTHER_ROWS));
    }
    if let Some(st) = st {
        let sugg = arr(st, "open").into_iter().filter(|f| is_suggestion(f) && !snoozed(f)).count();
        if sugg > 0 {
            more.push(format!("{sugg} suggestion{}", if sugg == 1 { "" } else { "s" }));
        }
        let worth = arr(st, "open").into_iter().filter(|f| is_worth_a_look(f) && !snoozed(f)).count();
        if worth > 0 {
            more.push(format!("{worth} worth a look"));
        }
    }
    let others_note = (!more.is_empty()).then(|| format!("{}: All readings", capitalize(&more.join(", "))));
    // Tiles: only what the daemon reads; "not readable" otherwise.
    let tiles = Metric::ALL
        .iter()
        .map(|&m| {
            let (value, sub) = if st.is_some() { reading(m, st) } else { ("not readable".into(), None) };
            let t = att.iter().filter(|f| metric_of(s(f, "check")) == Some(m)).map(|f| tone_of_level(level_of(f))).next().unwrap_or(Tone::Calm);
            Tile { metric: m, label: m.short().into(), value, sub, selected: hero_metric == Some(m), tone: t }
        })
        .collect();
    let mut lines = lines(v);
    if let Some((_, note)) = p.hero_note.filter(|_| !note_shown) {
        // The finding is no longer the hero (it closed): a small line.
        lines.insert(usize::from(v.notice.is_some()), note.to_string());
    }
    Panel { tone: badge, headline, headline_tip, lines, hero, buttons, claude_note, others, others_note, share: sh, tiles }
}

/// The menus behind the header: "All readings" (everything the menu shows
/// up to the inventory) and the settings button (the emergency response
/// mode, the level filter, pause or resume, quit). Together they are the
/// whole menu, which right-clicking the status item still opens.
pub fn header_menus(v: &View) -> (Vec<Node>, Vec<Node>) {
    let all = build(v);
    let cut = all.iter().position(|n| n.title().starts_with("Level filter") || n.title() == "Quit Celador").unwrap_or(all.len());
    let mut readings: Vec<Node> = all[..cut].to_vec();
    while readings.last() == Some(&Node::Sep) {
        readings.pop();
    }
    let mut settings = Vec::new();
    if let Some(m) = readings.iter().find(|n| n.title().starts_with("Emergency response:")) {
        settings.push(m.clone());
        settings.push(Node::Sep);
    }
    settings.extend(all[cut..].iter().cloned());
    (readings, settings)
}

#[cfg(test)]
mod tests;
