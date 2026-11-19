//! The inventory as markdown or text (`celador inventory [--md]`), from the
//! daemon's JSON. Rows with the same program, job and tier in several
//! accounts are merged into one row listing the users.

use super::{Tier, TIERS};
use crate::json::{self, J};
use crate::util::fmt_bytes;

struct Row<'a> {
    first: &'a J,
    users: Vec<String>,
    count: u64,
    mem: u64,
    ids: Vec<String>,
}

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    json::get_str(v, k).unwrap_or("")
}

fn rows<'a>(items: &'a [J], tier: Tier) -> Vec<Row<'a>> {
    let mut out: Vec<Row> = Vec::new();
    for it in items.iter().filter(|i| s(i, "tier") == tier.key()) {
        let key = (s(it, "path"), s(it, "label"), s(it, "what"), s(it, "why"));
        let users: Vec<String> = json::str_list(it, "users").unwrap_or_else(|| vec![s(it, "user").to_string()]);
        let ids: Vec<String> = json::str_list(it, "ids").unwrap_or_else(|| vec![s(it, "id").to_string()]);
        let count = json::get_u64(it, "count").unwrap_or(0);
        let mem = json::get_u64(it, "mem").unwrap_or(0);
        match out.iter_mut().find(|r| (s(r.first, "path"), s(r.first, "label"), s(r.first, "what"), s(r.first, "why")) == key) {
            Some(r) => {
                for u in users {
                    if !r.users.contains(&u) {
                        r.users.push(u);
                    }
                }
                r.count += count;
                r.mem += mem;
                r.ids.extend(ids);
            }
            None => out.push(Row { first: it, users, count, mem, ids }),
        }
    }
    out.sort_by(|a, b| b.mem.cmp(&a.mem).then_with(|| s(a.first, "what").cmp(s(b.first, "what"))));
    out
}

fn users_text(u: &[String]) -> String {
    let u: Vec<&str> = u.iter().map(|x| if x.is_empty() { "?" } else { x.as_str() }).collect();
    if u.len() <= 3 {
        u.join(", ")
    } else {
        format!("{}, +{} more", u[..3].join(", "), u.len() - 3)
    }
}

fn cell(t: &str) -> String {
    t.replace('|', "\\|").replace('\n', " ")
}

fn verdict_text(v: &J) -> String {
    match json::get(v, "verdict") {
        Some(J::Object(_)) => {
            let vd = json::get(v, "verdict").unwrap();
            let holds = json::get_bool(vd, "holds").unwrap_or(false);
            format!("{} {} by {}{}", s(vd, "id"), s(vd, "value"), s(vd, "by"), if holds { "" } else { " (stale)" })
        }
        _ => String::new(),
    }
}

fn level_text(t: Tier) -> &'static str {
    match t {
        Tier::Wtf => "warning",
        Tier::Iffy => "info, worth a look",
        _ => "inventory only",
    }
}

/// Markdown (`md`) or plain text.
pub fn render(v: &J, md: bool, only: Option<Tier>) -> String {
    let items = json::get_arr(v, "items").cloned().unwrap_or_default();
    let counts = json::get(v, "counts");
    let n = |t: Tier| counts.and_then(|c| json::get_u64(c, t.key())).unwrap_or(0);
    let unknown = json::get_u64(v, "unknown").unwrap_or(0);
    let total = json::get_u64(v, "total").unwrap_or(items.len() as u64);
    let mut o = String::new();
    let when = crate::util::fmt_time(json::get_u64(v, "t_ms").unwrap_or(0));
    let cat = json::get(v, "catalog");
    let cat_line = match cat {
        Some(c) => match json::get_str(c, "error") {
            Some(e) if !e.is_empty() => format!("catalog.json: not applied ({e}); {} entries in use", json::get_u64(c, "entries").unwrap_or(0)),
            _ => format!("catalog.json: {} entries ({})", json::get_u64(c, "entries").unwrap_or(0), s(c, "path")),
        },
        None => String::new(),
    };
    if md {
        o.push_str(&format!("# Inventory, {when}\n\nEverything running and everything set to start, by tier. {total} items: WTF {}, iffy {}, probably okay {}, typical {}. Unknown to Celador: {unknown}. {cat_line}.\n", n(Tier::Wtf), n(Tier::Iffy), n(Tier::ProbablyOkay), n(Tier::Typical)));
    } else {
        o.push_str(&format!("Inventory, {when}: {total} items — WTF {}, iffy {}, probably okay {}, typical {}; unknown to Celador {unknown}\n{cat_line}\n", n(Tier::Wtf), n(Tier::Iffy), n(Tier::ProbablyOkay), n(Tier::Typical)));
    }
    for note in json::str_list(v, "notes").unwrap_or_default() {
        o.push_str(&if md { format!("\n> {note}\n") } else { format!("note: {note}\n") });
    }
    for t in TIERS {
        if only.is_some_and(|x| x != t) {
            continue;
        }
        let rs = rows(&items, t);
        if md {
            o.push_str(&format!("\n## {} ({}): {} rows, {} items\n\n", t.name(), level_text(t), rs.len(), n(t)));
            if rs.is_empty() {
                o.push_str("None.\n");
                continue;
            }
            o.push_str("| What | Why this tier | User | Memory | How it starts | Verdict | Fix | Id |\n|---|---|---|---|---|---|---|---|\n");
            for r in &rs {
                let it = r.first;
                let count = if r.count > 1 { format!(" ×{}", r.count) } else { String::new() };
                let mem = if r.mem > 0 { fmt_bytes(r.mem) } else if json::get_bool(it, "running") == Some(true) { "?".into() } else { "not running".into() };
                let fix: Vec<String> = json::get_arr(it, "actions").map(|a| a.iter().filter_map(|x| json::as_str(x).map(String::from)).collect()).unwrap_or_default();
                let unk = if json::get_bool(it, "unknown") == Some(true) { " *(unknown to Celador)*" } else { "" };
                let ids = if r.ids.len() > 2 { format!("{} +{}", r.ids[0], r.ids.len() - 1) } else { r.ids.join(" ") };
                o.push_str(&format!(
                    "| **{}**{count}{unk}<br>`{}` | {} | {} | {} | {} | {} | {} | {} |\n",
                    cell(s(it, "what")),
                    cell(if s(it, "path").is_empty() { s(it, "label") } else { s(it, "path") }),
                    cell(s(it, "why")),
                    cell(&users_text(&r.users)),
                    mem,
                    cell(s(it, "starts")),
                    cell(&verdict_text(it)),
                    if t >= Tier::Iffy { fix.join(", ") } else { String::new() },
                    ids
                ));
            }
        } else {
            o.push_str(&format!("\n{} ({}): {}\n", t.name(), level_text(t), n(t)));
            for r in &rs {
                let it = r.first;
                let count = if r.count > 1 { format!(" ×{}", r.count) } else { String::new() };
                let mem = if r.mem > 0 { format!(", {}", fmt_bytes(r.mem)) } else { String::new() };
                let unk = if json::get_bool(it, "unknown") == Some(true) { " [unknown to Celador]" } else { "" };
                o.push_str(&format!("  {} {}{count}{unk} ({}{mem})\n", r.ids[0], s(it, "what"), users_text(&r.users)));
                if t >= Tier::Iffy {
                    o.push_str(&format!("      {}\n      why: {}\n", if s(it, "path").is_empty() { s(it, "label") } else { s(it, "path") }, s(it, "why")));
                    let v = verdict_text(it);
                    if !v.is_empty() {
                        o.push_str(&format!("      verdict: {v}\n"));
                    }
                }
            }
        }
    }
    o
}
