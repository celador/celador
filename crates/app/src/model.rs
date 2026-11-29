//! The menu, as plain data (SPEC "Menu bar app"): built from the daemon's
//! state object and a few things the app knows itself, in the spec's order.
//! No AppKit here, so the order, the actions offered for each finding and
//! suggestion, and the lines for unknown or unavailable things are unit
//! tested. `ui.rs` turns the nodes into an NSMenu; `render.rs` draws that
//! NSMenu to a PNG.

use celador_core::findings::Level;
use celador_core::json::{self, J};
use celador_core::util::{fmt_bytes, fmt_hm};
use std::collections::HashMap;

/// What a menu item does when clicked. Everything that changes Celador goes
/// to the daemon over the socket; Ask/Fix/Review with Claude, Copy and the
/// reports run in the app as the logged-in user.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// `act {finding, action, arg}` (force-quit, disable, re-enable, normal,
    /// not-normal, ignore, snooze, approve, dismiss, resume).
    Act { finding: String, action: String, arg: String },
    ResumeGroup(String),
    ForceQuitGroup(String),
    /// `force_quit {pid, start_us}`: one process of the hero's top
    /// contributor group (the panel's "Force quit <group>…"). `finding` is
    /// the hero finding (its result shows in the hero), `what` names the
    /// process ("llama-server (pid 1200)").
    ForceQuit { pid: i64, start_us: u64, finding: String, what: String },
    AskClaude(String),
    FixClaude(String),
    ReviewClaude,
    Copy(String),
    Checkup,
    OpenRecord,
    OpenPostmortem,
    OpenProfile,
    SetLevel(Level),
    Pause(String),
    Resume,
    Quit,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub title: String,
    pub enabled: bool,
    pub action: Option<Action>,
    pub children: Vec<Node>,
    pub checked: bool,
    pub tip: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Item(Item),
    Header(String),
    Sep,
}

#[cfg_attr(not(test), allow(dead_code))]
impl Node {
    pub fn title(&self) -> &str {
        match self {
            Node::Item(i) => &i.title,
            Node::Header(h) => h,
            Node::Sep => "-",
        }
    }
    pub fn item(&self) -> Option<&Item> {
        match self {
            Node::Item(i) => Some(i),
            _ => None,
        }
    }
}

/// Whether this account has a usable `claude` (`celador ask --available`).
#[derive(Clone, Debug, PartialEq)]
pub enum Claude {
    Checking,
    Available,
    Unavailable(String),
}

/// An Ask, Fix or Review with Claude this app started.
#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    pub fix: bool,
    pub started_ms: u64,
    /// None while it runs; Ok(summary) or Err(reason) when done.
    pub done: Option<Result<String, String>>,
}

pub struct View<'a> {
    pub state: Option<&'a J>,
    pub connected: bool,
    pub conn_error: Option<&'a str>,
    pub inventory: Option<&'a J>,
    pub chronic: Option<&'a J>,
    pub claude: &'a Claude,
    pub level: Level,
    pub runs: &'a HashMap<String, Run>,
    /// The result of the last action, shown under the status line.
    pub notice: Option<&'a str>,
    pub checkup_running: bool,
}

pub const MAX_TITLE: usize = 90;
/// Rows per tier in the Inventory submenu; the rest is one "and N more" line.
pub const INVENTORY_ROWS: usize = 25;
pub const SUGGESTION_ROWS: usize = 30;

fn clip(s: &str, n: usize) -> String {
    let s = s.replace('\n', " ");
    if s.chars().count() <= n {
        s
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

pub fn line(t: &str) -> Node {
    let full = t.replace('\n', " ");
    let title = clip(&full, MAX_TITLE);
    let tip = if title != full { Some(full) } else { None };
    Node::Item(Item { title, enabled: false, action: None, children: vec![], checked: false, tip })
}

pub fn act(t: &str, a: Action) -> Node {
    Node::Item(Item { title: clip(t, MAX_TITLE), enabled: true, action: Some(a), children: vec![], checked: false, tip: None })
}

pub fn sub(t: &str, children: Vec<Node>) -> Node {
    let full = t.replace('\n', " ");
    let title = clip(&full, MAX_TITLE);
    let tip = if title != full { Some(full) } else { None };
    Node::Item(Item { title, enabled: true, action: None, children, checked: false, tip })
}

fn check(t: &str, a: Action, on: bool) -> Node {
    Node::Item(Item { title: t.into(), enabled: true, action: Some(a), children: vec![], checked: on, tip: None })
}

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    json::get_str(v, k).unwrap_or("")
}

fn arr<'a>(v: &'a J, k: &str) -> Vec<&'a J> {
    json::get_arr(v, k).map(|a| a.iter().collect()).unwrap_or_default()
}

fn level_of(f: &J) -> Level {
    Level::parse(s(f, "level")).unwrap_or(Level::Info)
}

pub fn age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h {}m", secs / 3600, secs % 3600 / 60)
    } else {
        format!("{}d {}h", secs / 86_400, secs % 86_400 / 3600)
    }
}

fn is_suggestion(f: &J) -> bool {
    json::get(f, "suggestion").is_some_and(|x| !matches!(x, J::Null))
}

fn snoozed(f: &J) -> bool {
    json::get_bool(f, "snoozed") == Some(true)
}

/// The Worth a look section: iffy tier items (info findings).
fn is_worth_a_look(f: &J) -> bool {
    s(f, "check") == "tier" && level_of(f) == Level::Info
}

fn claude_item(label: &str, a: Action, claude: &Claude, run: Option<&Run>) -> Node {
    if let Some(r) = run.filter(|r| r.done.is_none()) {
        return line(&format!("{} since {}…", if r.fix { "Fixing with Claude" } else { "Asking Claude" }, fmt_hm(r.started_ms)));
    }
    match claude {
        Claude::Available => act(label, a),
        Claude::Checking => line(&format!("{label} (checking for claude…)")),
        Claude::Unavailable(why) => line(&format!("{label} (unavailable: {why})")),
    }
}

fn run_result(run: Option<&Run>) -> Option<Node> {
    match run.and_then(|r| r.done.as_ref().map(|d| (r.fix, d))) {
        Some((fix, Ok(t))) => Some(line(&format!("{}: {}", if fix { "Fix with Claude" } else { "Claude" }, t))),
        Some((fix, Err(e))) => Some(line(&format!("{} failed: {}", if fix { "Fix with Claude" } else { "Ask Claude" }, e))),
        None => None,
    }
}

fn capitalize(t: &str) -> String {
    let mut c = t.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// A size is already in the text ("2 MB", "1.5 GB").
fn has_size(t: &str) -> bool {
    let b = t.as_bytes();
    [" KB", " MB", " GB", " TB"].iter().any(|u| t.match_indices(u).any(|(i, _)| i > 0 && b[i - 1].is_ascii_digit()))
}

fn has_assessment(f: &J) -> bool {
    arr(f, "notes").iter().any(|n| s(n, "by") == "claude") || json::get(f, "verdict").is_some_and(|v| s(v, "by") == "claude")
}

/// The lines every finding and suggestion shows: what, how long, how much,
/// any verdict and notes.
fn about(f: &J, v: &View) -> Vec<Node> {
    let mut out = Vec::new();
    for part in s(f, "detail").split(" · ").filter(|p| !p.trim().is_empty()).take(6) {
        out.push(line(part.trim()));
    }
    let opened = json::get_u64(f, "opened_ms").unwrap_or(0);
    let secs = json::get_u64(f, "age_s").unwrap_or(0);
    let count = json::get_u64(f, "count").unwrap_or(1);
    out.push(line(&format!(
        "Open since {} ({}){}",
        if opened > 0 { fmt_hm(opened) } else { "unknown".into() },
        age(secs),
        if count > 1 { format!(", seen {count} times") } else { String::new() }
    )));
    if let Some(p) = json::get_u64(f, "paused_since_ms") {
        out.push(line(&format!("Paused since {}", fmt_hm(p))));
    }
    if let Some(vd) = json::get(f, "verdict").filter(|x| !matches!(x, J::Null)) {
        let by = if celador_core::verdict::is_owner(s(vd, "by")) { "You" } else { "Claude" };
        let holds = json::get_bool(vd, "holds") != Some(false);
        let text = if s(vd, "line").is_empty() { s(vd, "value") } else { s(vd, "line") };
        out.push(line(&format!("Verdict ({by}): {text}{}", if holds { "" } else { " (no longer holds)" })));
    }
    for n in arr(f, "notes") {
        let by = match s(n, "by") {
            "fix" => "Fix with Claude",
            _ => "Claude",
        };
        out.push(line(&format!("{by}: {}", s(n, "text"))));
    }
    if let Some(r) = run_result(v.runs.get(s(f, "id"))) {
        out.push(r);
    }
    out
}

fn copy_text(f: &J) -> String {
    let mut t = format!("{} [{}] {}\n{}\nfingerprint: {}\ncheck: {}", s(f, "id"), s(f, "level"), s(f, "title"), s(f, "detail"), s(f, "fingerprint"), s(f, "check"));
    if let Some(sg) = json::get(f, "suggestion").filter(|x| !matches!(x, J::Null)) {
        for t2 in arr(sg, "targets") {
            t.push_str(&format!("\ntarget: {}", s(t2, "path")));
        }
    }
    for n in arr(f, "notes") {
        t.push_str(&format!("\nnote ({}): {}", s(n, "by"), s(n, "text")));
    }
    t
}

fn ask_items(f: &J, v: &View, out: &mut Vec<Node>) {
    let id = s(f, "id").to_string();
    let run = v.runs.get(&id);
    out.push(claude_item("Ask Claude", Action::AskClaude(id.clone()), v.claude, run.filter(|r| !r.fix)));
    if has_assessment(f) {
        out.push(claude_item("Fix with Claude", Action::FixClaude(id), v.claude, run.filter(|r| r.fix)));
    }
}

/// A finding in Needs attention or Worth a look: what it is, then its
/// actions in the spec's order.
pub fn finding_node(f: &J, v: &View) -> Node {
    let id = s(f, "id").to_string();
    let a = |action: &str, arg: &str| Action::Act { finding: id.clone(), action: action.into(), arg: arg.into() };
    let mut kids = about(f, v);
    kids.push(Node::Sep);
    let acts: Vec<&str> = arr(f, "actions").into_iter().filter_map(json::as_str).collect();
    let has = |x: &str| acts.contains(&x);
    if has("force-quit") {
        let prog = if s(f, "program").is_empty() { "it".to_string() } else { s(f, "program").to_string() };
        let pid = json::get_i64(f, "pid").map(|p| format!(" (pid {p})")).unwrap_or_default();
        kids.push(sub(&format!("Force quit {prog}…"), vec![act(&format!("Force quit {prog}{pid} now"), a("force-quit", ""))]));
    }
    if has("resume") {
        kids.push(act("Resume", a("resume", "")));
    }
    if has("disable") {
        kids.push(act("Disable startup item", a("disable", "")));
    }
    if has("re-enable") {
        kids.push(act("Re-enable", a("re-enable", "")));
    }
    if has("normal") {
        kids.push(act("This is normal", a("normal", "")));
    }
    if has("not-normal") {
        kids.push(act("Not normal", a("not-normal", "")));
    }
    if has("ignore") {
        kids.push(act("Ignore", a("ignore", "")));
    }
    if has("snooze") {
        kids.push(act("Snooze 1h", a("snooze", "1h")));
        kids.push(act("Snooze 24h", a("snooze", "24h")));
    }
    ask_items(f, v, &mut kids);
    kids.push(act("Copy details", Action::Copy(copy_text(f))));
    let prefix = if level_of(f) == Level::Error { "Error: " } else { "" };
    // Iffy items sit under "Worth a look" already.
    let title = match s(f, "title").strip_prefix("Worth a look: ") {
        Some(t) => capitalize(t),
        None => s(f, "title").to_string(),
    };
    sub(&format!("{prefix}{title} — {}", age(json::get_u64(f, "age_s").unwrap_or(0))), kids)
}

/// A suggestion: confirmed ones have Approve and Dismiss; uncertain ones Ask
/// Claude and Dismiss. A pending approval says which account it waits for.
pub fn suggestion_node(f: &J, v: &View) -> Node {
    let id = s(f, "id").to_string();
    let sg = json::get(f, "suggestion").cloned().unwrap_or(J::Null);
    let a = |action: &str| Action::Act { finding: id.clone(), action: action.into(), arg: String::new() };
    let confirmed = s(&sg, "sure") == "confirmed";
    let mut kids = Vec::new();
    let full = s(f, "title");
    let (head, rest) = full.split_once(" — ").unwrap_or((full, ""));
    if !rest.is_empty() {
        kids.push(line(&capitalize(rest)));
    }
    let why = s(&sg, "why_sure");
    kids.push(line(&if confirmed { format!("Confirmed: {why}") } else { format!("Possibly left over: {why}") }));
    // The detail repeats what is already shown (the title's rest, the
    // evidence line, the paths below); only the rest is listed.
    let shown: Vec<String> = kids.iter().map(|k| k.title().to_lowercase()).collect();
    let paths: Vec<&str> = arr(&sg, "targets").iter().map(|t| s(t, "path")).collect();
    for part in s(f, "detail").split(" · ").map(str::trim).filter(|p| !p.is_empty()).take(6) {
        let lp = part.to_lowercase();
        if lp.starts_with("confirmed:") || lp.starts_with("uncertain:") || shown.iter().any(|x| x.contains(&lp) || lp.contains(x.as_str())) || paths.iter().any(|p| part.starts_with(p)) {
            continue;
        }
        kids.push(line(part));
    }
    if !s(&sg, "account").is_empty() && s(&sg, "account") != "-" {
        kids.push(line(&format!("Account: {}", s(&sg, "account"))));
    }
    let targets = arr(&sg, "targets");
    for t in targets.iter().take(5) {
        let size = json::get_u64(t, "size").map(|b| format!(" ({})", fmt_bytes(b))).unwrap_or_default();
        kids.push(line(&format!("{}{size}", s(t, "path"))));
    }
    if targets.len() > 5 {
        kids.push(line(&format!("…and {} more paths", targets.len() - 5)));
    }
    if let Some(p) = json::get(&sg, "pending").and_then(json::as_str).filter(|p| !p.is_empty()) {
        kids.push(line(p));
    }
    if let Some(vd) = json::get(f, "verdict").filter(|x| !matches!(x, J::Null)) {
        kids.push(line(&format!("Verdict ({}): {}", if celador_core::verdict::is_owner(s(vd, "by")) { "You" } else { "Claude" }, if s(vd, "line").is_empty() { s(vd, "value") } else { s(vd, "line") })));
    }
    for n in arr(f, "notes") {
        kids.push(line(&format!("Claude: {}", s(n, "text"))));
    }
    if let Some(r) = run_result(v.runs.get(&id)) {
        kids.push(r);
    }
    kids.push(Node::Sep);
    let acts: Vec<&str> = arr(f, "actions").into_iter().filter_map(json::as_str).collect();
    let pending = json::get(&sg, "pending").and_then(json::as_str).is_some_and(|p| !p.is_empty());
    if confirmed && !pending {
        match s(&sg, "kind") {
            "unused_app" => kids.push(sub("Approve: move to the Trash…", vec![act(&format!("Move {} to the Trash now", if s(&sg, "app").is_empty() { "the app" } else { s(&sg, "app") }), a("approve"))])),
            "startup_item" => kids.push(act("Approve: disable this startup item", a("approve"))),
            _ => kids.push(act("Approve: Tidy deletes it on its next pass", a("approve"))),
        }
    } else if !confirmed {
        let run = v.runs.get(&id);
        kids.push(claude_item("Ask Claude", Action::AskClaude(id.clone()), v.claude, run));
    }
    if acts.contains(&"re-enable") {
        kids.push(act("Re-enable", a("re-enable")));
    }
    kids.push(act("Dismiss", a("dismiss")));
    kids.push(act("Copy details", Action::Copy(copy_text(f))));
    let size = json::get_u64(&sg, "size").filter(|&b| b > 0 && !has_size(head)).map(|b| format!(" · {}", fmt_bytes(b))).unwrap_or_default();
    let mark = if pending {
        " (approved, waiting)"
    } else if confirmed || s(f, "title").to_lowercase().starts_with("possibly") {
        ""
    } else {
        " (possibly)"
    };
    sub(&format!("{head}{size}{mark}"), kids)
}

pub const TIERS: [(&str, &str); 4] = [("wtf", "WTF"), ("iffy", "Iffy"), ("probably_okay", "Probably okay"), ("typical", "Typical")];

fn inventory_item(it: &J) -> Node {
    let id = s(it, "id").to_string();
    let mut kids = Vec::new();
    kids.push(line(s(it, "why")));
    if !s(it, "starts").is_empty() {
        kids.push(line(&format!("Starts: {}", s(it, "starts"))));
    }
    if !s(it, "path").is_empty() {
        kids.push(line(s(it, "path")));
    }
    let users = json::str_list(it, "users").unwrap_or_default();
    kids.push(line(&format!(
        "{}{} · signed: {}",
        if users.is_empty() { s(it, "user").to_string() } else { users.join(", ") },
        match json::get_u64(it, "count") {
            Some(c) if c > 1 => format!(" ({c} copies)"),
            _ => String::new(),
        },
        if s(it, "signer").is_empty() { "unknown" } else { s(it, "signer") }
    )));
    if !s(it, "listens").is_empty() {
        kids.push(line(&format!("Listens: {}", s(it, "listens"))));
    }
    if let Some(vd) = json::get(it, "verdict").filter(|x| !matches!(x, J::Null)) {
        let holds = json::get_bool(vd, "holds") != Some(false);
        kids.push(line(&format!("Verdict ({}): {}{}", if celador_core::verdict::is_owner(s(vd, "by")) { "You" } else { "Claude" }, s(vd, "value"), if holds { "" } else { " (no longer holds)" })));
    }
    if json::get_bool(it, "unknown") == Some(true) {
        kids.push(line("Unknown to Celador"));
    }
    kids.push(Node::Sep);
    let acts: Vec<&str> = arr(it, "actions").into_iter().filter_map(json::as_str).collect();
    let finding = s(it, "finding").to_string();
    let fa = |action: &str| Action::Act { finding: finding.clone(), action: action.into(), arg: String::new() };
    if acts.contains(&"force-quit") && !finding.is_empty() {
        kids.push(sub(&format!("Force quit {}…", s(it, "name")), vec![act(&format!("Force quit {} now", s(it, "name")), fa("force-quit"))]));
    }
    if acts.contains(&"disable") && !finding.is_empty() {
        kids.push(act("Disable startup item", fa("disable")));
    }
    // "This is normal" / "Not normal" take the item id itself.
    kids.push(act("This is normal", Action::Act { finding: id.clone(), action: "normal".into(), arg: String::new() }));
    kids.push(act("Not normal", Action::Act { finding: id.clone(), action: "not-normal".into(), arg: String::new() }));
    let mem = json::get_u64(it, "mem").map(fmt_bytes).unwrap_or_else(|| "memory not readable".into());
    let (name, what) = (s(it, "name"), s(it, "what"));
    let title = if what.is_empty() {
        name.to_string()
    } else if name.is_empty() || what.to_lowercase().contains(&name.to_lowercase()) {
        what.to_string()
    } else {
        format!("{name} ({what})")
    };
    sub(&format!("{title} — {mem}"), kids)
}

fn inventory_node(v: &View) -> Node {
    let mut kids = Vec::new();
    kids.push(claude_item("Review with Claude (unknown and iffy items)", Action::ReviewClaude, v.claude, v.runs.get("review")));
    if let Some(r) = run_result(v.runs.get("review")) {
        kids.push(r);
    }
    kids.push(Node::Sep);
    let total = v.state.and_then(|st| json::get(st, "inventory")).and_then(|i| json::get_u64(i, "total"));
    match v.inventory {
        None => kids.push(line("Loading the inventory…")),
        Some(inv) => {
            let items = arr(inv, "items");
            let counts = json::get(inv, "counts").cloned().unwrap_or(J::Null);
            for (key, name) in TIERS {
                let rows: Vec<&&J> = items.iter().filter(|i| s(i, "tier") == key).collect();
                let n = json::get_u64(&counts, key).unwrap_or(rows.len() as u64);
                let mut tk: Vec<Node> = rows.iter().take(INVENTORY_ROWS).map(|i| inventory_item(i)).collect();
                // All the tier's rows, also when the daemon sent only the
                // first 25 (`per_tier`; its `row_counts` has the rest).
                let all_rows = json::get(inv, "row_counts").and_then(|c| json::get_u64(c, key)).map(|r| r as usize).unwrap_or(rows.len()).max(rows.len());
                if all_rows > INVENTORY_ROWS {
                    tk.push(line(&format!("…and {} more: celador inventory --tier {key}", all_rows - INVENTORY_ROWS)));
                } else if rows.is_empty() && n > 0 {
                    tk.push(line(&format!("{n} items: celador inventory --tier {key}")));
                }
                if tk.is_empty() {
                    kids.push(line(&format!("{name} (0)")));
                } else {
                    kids.push(sub(&format!("{name} ({n})"), tk));
                }
            }
            if json::get_u64(inv, "unknown").unwrap_or(0) > 0 {
                kids.push(line(&format!("{} unknown to Celador", json::get_u64(inv, "unknown").unwrap_or(0))));
            }
            for n in arr(inv, "notes") {
                if let Some(t) = json::as_str(n) {
                    kids.push(line(t));
                }
            }
        }
    }
    let title = match total.or_else(|| v.inventory.and_then(|i| json::get_u64(i, "total"))) {
        Some(t) => format!("Inventory ({t} running and set to start, by tier)"),
        None => "Inventory (everything running and set to start, by tier)".into(),
    };
    sub(&title, kids)
}

fn profile_title(st: &J) -> String {
    let p = json::get(st, "profile").cloned().unwrap_or(J::Null);
    let days = json::get_u64(&p, "days");
    let day = json::get_u64(&p, "learning_day");
    let hours = json::get_f64(&p, "hours");
    match (days, day) {
        (Some(d), _) if d >= 28 => format!("This Mac's profile ({d} days of data)"),
        (Some(d), Some(l)) => format!(
            "This Mac's profile: learning, day {l} of 28 ({} day{} of data{})",
            d,
            if d == 1 { "" } else { "s" },
            hours.map(|h| if h < 10.0 { format!(", {h:.1} h of samples") } else { format!(", {h:.0} h of samples") }).unwrap_or_default()
        ),
        _ => "This Mac's profile (not read yet)".into(),
    }
}

fn top_line(label: &str, list: &[&J], mem: bool) -> Node {
    if list.is_empty() {
        return line(&format!("{label}: unknown"));
    }
    let parts: Vec<String> = list
        .iter()
        .take(3)
        .map(|p| {
            if mem {
                format!("{} {}", s(p, "name"), json::get_u64(p, "mem_mb").map(|m| fmt_bytes(m << 20)).unwrap_or_else(|| "unknown".into()))
            } else {
                format!("{} {}", s(p, "name"), json::get_f64(p, "cpu_pct").map(|c| format!("{c:.0}%")).unwrap_or_else(|| "unknown".into()))
            }
        })
        .collect();
    line(&format!("{label}: {}", parts.join(", ")))
}

fn mode_line(mode: &str) -> Option<Node> {
    match mode {
        "act" => None,
        "observe" => Some(line("Emergency response: observe (records what it would do, stops nothing)")),
        "off" => Some(line("Emergency response: off")),
        m => Some(line(&format!("Emergency response: {m}"))),
    }
}

/// The whole menu, top to bottom.
pub fn build(v: &View) -> Vec<Node> {
    let mut m = Vec::new();
    let Some(st) = v.state.filter(|_| v.connected) else {
        m.push(line(&format!("Celador: can't reach the daemon ({})", v.conn_error.unwrap_or("connecting"))));
        m.push(line("It reconnects by itself when the daemon is back"));
        if let Some(n) = v.notice {
            m.push(line(n));
        }
        m.push(Node::Sep);
        m.push(act("Quit Celador", Action::Quit));
        return m;
    };
    // 1. The status line.
    m.push(line(s(st, "status_line")));
    if let Some(n) = v.notice {
        m.push(line(n));
    }
    // 2. Celador's own health and the emergency mode.
    if let Some(c) = json::get(st, "celador") {
        if s(c, "state") == "degraded" {
            let why = json::str_list(c, "why").unwrap_or_default();
            m.push(sub(&format!("Celador degraded: {}", why.first().map(String::as_str).unwrap_or("see celador status")), why.iter().map(|w| line(w)).collect()));
        }
    }
    let em = json::get(st, "emergency").cloned().unwrap_or(J::Null);
    if let Some(l) = mode_line(s(&em, "mode")) {
        m.push(l);
    }
    // 3. A suspected or ongoing emergency.
    let signals = json::str_list(&em, "signals").unwrap_or_default();
    let unavailable = json::str_list(&em, "unavailable").unwrap_or_default();
    let mut ek: Vec<Node> = signals.iter().map(|x| line(x)).collect();
    if !unavailable.is_empty() {
        ek.push(line(&format!("Unavailable: {}", unavailable.join(", "))));
    }
    if let Some(t) = json::get_str(&em, "top") {
        ek.push(line(t));
    }
    if json::get_bool(&em, "injected") == Some(true) {
        ek.push(line("(test: injected signals)"));
    }
    match s(&em, "state") {
        "suspected" => {
            ek.push(line("Nothing is stopped while it is only suspected"));
            m.push(sub(&format!("Possible hang: {}", if signals.is_empty() { "one signal".to_string() } else { signals.join("; ") }), ek));
        }
        "confirmed" => {
            let sum = json::get_str(&em, "summary").map(String::from).unwrap_or_else(|| signals.join("; "));
            m.push(sub(&format!("Emergency: {sum}"), ek));
        }
        _ => {}
    }
    // 4. Suspended by Celador.
    let suspended = arr(st, "suspended");
    if !suspended.is_empty() {
        m.push(Node::Header("Suspended by Celador".into()));
        for g in suspended {
            let procs = arr(g, "processes");
            let key = if s(g, "key").is_empty() { s(g, "group") } else { s(g, "key") }.to_string();
            let mut kids: Vec<Node> = procs.iter().take(10).map(|p| line(&format!("{} (pid {}, user {})", s(p, "name"), json::get_i64(p, "pid").unwrap_or(0), json::get_u64(p, "uid").unwrap_or(0)))).collect();
            if procs.len() > 10 {
                kids.push(line(&format!("…and {} more", procs.len() - 10)));
            }
            kids.push(Node::Sep);
            kids.push(act("Resume", Action::ResumeGroup(key.clone())));
            kids.push(sub("Force quit…", vec![act(&format!("Force quit {} now", s(g, "group")), Action::ForceQuitGroup(key))]));
            let since = json::get_u64(g, "since_ms").map(|t| format!(", since {}", fmt_hm(t))).unwrap_or_default();
            m.push(sub(&format!("{} — {} process{}{since}", s(g, "group"), procs.len(), if procs.len() == 1 { "" } else { "es" }), kids));
        }
    }
    // 5. Needs attention: errors and warnings (and lower, by the level
    //    filter), most severe and newest first.
    let open = arr(st, "open");
    let mut attention: Vec<&J> = open
        .iter()
        .copied()
        .filter(|f| !snoozed(f) && !is_suggestion(f) && !is_worth_a_look(f))
        .filter(|f| !matches!(s(f, "check"), "celador_health" | "suspended"))
        .filter(|f| level_of(f) >= v.level)
        .collect();
    attention.sort_by(|a, b| level_of(b).cmp(&level_of(a)).then(json::get_u64(b, "opened_ms").unwrap_or(0).cmp(&json::get_u64(a, "opened_ms").unwrap_or(0))));
    m.push(Node::Header("Needs attention".into()));
    if attention.is_empty() {
        m.push(line(if v.level >= Level::Error { "No errors open" } else { "Nothing needs attention" }));
    }
    for f in attention {
        m.push(finding_node(f, v));
    }
    // 6. Suggestions.
    let sugg: Vec<&J> = open.iter().copied().filter(|f| is_suggestion(f) && !snoozed(f)).collect();
    if !sugg.is_empty() {
        m.push(Node::Header("Suggestions".into()));
        for f in sugg.iter().take(SUGGESTION_ROWS) {
            m.push(suggestion_node(f, v));
        }
        if sugg.len() > SUGGESTION_ROWS {
            m.push(line(&format!("…and {} more: celador suggestions", sugg.len() - SUGGESTION_ROWS)));
        }
    }
    // 7. Worth a look: iffy items.
    let worth: Vec<&J> = open.iter().copied().filter(|f| is_worth_a_look(f) && !snoozed(f)).collect();
    if !worth.is_empty() {
        m.push(Node::Header("Worth a look".into()));
        for f in worth {
            m.push(finding_node(f, v));
        }
    }
    // 8. Chronic.
    if let Some(c) = v.chronic {
        let list = arr(c, "chronic");
        if !list.is_empty() {
            m.push(Node::Header("Chronic".into()));
            for e in list {
                let id = s(e, "id").to_string();
                let days = match (json::get_u64(e, "days"), json::get_u64(e, "of_days")) {
                    (Some(d), Some(o)) => format!(" — {d} of {o} days"),
                    _ => String::new(),
                };
                let mut kids = vec![];
                if !s(e, "typical").is_empty() {
                    kids.push(line(&format!("Usual here: {}", s(e, "typical"))));
                }
                if !s(e, "source").is_empty() {
                    kids.push(line(&format!("From: {}", s(e, "source"))));
                }
                kids.push(Node::Sep);
                kids.push(act("Ignore (I know; take it off the list)", Action::Act { finding: id.clone(), action: "ignore".into(), arg: String::new() }));
                kids.push(act("Not normal (warn about it again)", Action::Act { finding: id, action: "not-normal".into(), arg: String::new() }));
                m.push(sub(&format!("{}{days}", s(e, "title")), kids));
            }
        }
    }
    // 9. Last emergency.
    match json::get(st, "last_emergency") {
        None | Some(J::Null) => {}
        Some(J::String(t)) => m.push(line(&format!("Last emergency: {t}"))),
        Some(e) => {
            let when = json::get_u64(e, "t_ms").or_else(|| json::get_u64(e, "at_ms")).map(|t| format!("{} ", celador_core::util::fmt_time(t))).unwrap_or_default();
            let text = json::get_str(e, "summary").or_else(|| json::get_str(e, "title")).unwrap_or("see celador status");
            m.push(line(&format!("Last emergency: {when}{text}")));
        }
    }
    // 10. Top processes.
    m.push(Node::Sep);
    m.push(top_line("Top CPU", &arr(st, "top_cpu"), false));
    m.push(top_line("Top memory", &arr(st, "top_mem"), true));
    // 11. Recent events.
    let evs = arr(st, "recent_events");
    let mut ek: Vec<Node> = evs.iter().rev().take(20).map(|e| line(&format!("{}  {}", fmt_hm(json::get_u64(e, "t").unwrap_or(0)), s(e, "msg")))).collect();
    if ek.is_empty() {
        ek.push(line("None yet"));
    }
    m.push(sub("Recent events", ek));
    m.push(Node::Sep);
    // 12-16. Checkup, reports, profile, inventory.
    if v.checkup_running {
        m.push(line("Checkup running…"));
    } else {
        m.push(act("Run checkup now", Action::Checkup));
    }
    m.push(act("Open record, last 30 minutes", Action::OpenRecord));
    m.push(act("Last postmortem", Action::OpenPostmortem));
    m.push(act(&profile_title(st), Action::OpenProfile));
    m.push(inventory_node(v));
    m.push(Node::Sep);
    // 17. Level filter.
    let levels = [Level::Debug, Level::Info, Level::Warning, Level::Error];
    m.push(sub(&format!("Level filter: {}", v.level.name()), levels.iter().map(|l| check(l.name(), Action::SetLevel(*l), *l == v.level)).collect()));
    // 18. Pause, or Resume while paused.
    if json::get_bool(st, "paused") == Some(true) {
        let until = match json::get(st, "paused_until_ms") {
            Some(J::Number(n)) => format!(" (paused until {})", celador_core::util::fmt_time(*n as u64)),
            Some(J::String(_)) => " (paused until you resume)".into(),
            _ => String::new(),
        };
        m.push(act(&format!("Resume{until}"), Action::Resume));
    } else {
        m.push(sub(
            "Pause",
            vec![act("For 1 hour", Action::Pause("1h".into())), act("Until tomorrow", Action::Pause("tomorrow".into())), act("Until I resume", Action::Pause("until-resumed".into()))],
        ));
    }
    // 19. Quit.
    m.push(act("Quit Celador", Action::Quit));
    m
}

/// The icon for the state: plain, yellow, red or paused (the daemon decides
/// which; see docs/protocol.md), and "off" while the daemon can't be reached.
pub fn icon_of(state: Option<&J>, connected: bool) -> &'static str {
    match state.filter(|_| connected).map(|st| s(st, "icon")) {
        None => "off",
        Some("red") => "red",
        Some("yellow") => "yellow",
        Some("paused") => "paused",
        Some(_) => "plain",
    }
}

pub mod panel;

#[cfg(test)]
mod tests;
