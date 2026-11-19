//! `celador review [--tier T] [--again]`: Review with Claude. One headless
//! Claude run, as this user, over the unknown and iffy inventory items;
//! each answer is handed to the daemon as Claude's scoped verdict (the
//! daemon checks its shape and is the only writer of catalog.local.json).
//! Never run automatically, never as root, never with the other account's
//! `claude`.

use crate::{die, flag, has, try_call, Opts};
use celador_core::config::Config;
use celador_core::ffi::sys;
use celador_core::json::{self, J};
use celador_core::tier::Tier;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Read-only tools only: reading files and read-only commands.
pub const TOOLS: &str = "Read Grep Glob LS Bash(ps:*) Bash(lsof:*) Bash(launchctl print:*) Bash(launchctl list:*) Bash(codesign -dv:*) Bash(codesign -dvv:*) Bash(mdls:*) Bash(log show:*) Bash(celador inventory:*) Bash(celador status:*) Bash(celador profile:*) Bash(celador verdicts:*)";
pub const DENIED: &str = "Write Edit MultiEdit NotebookEdit WebFetch WebSearch";
const MAX_ITEMS: usize = 80;

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    json::get_str(v, k).unwrap_or("")
}

const PROMPT: &str = "You are reviewing items from Celador's inventory of this Mac, the way a careful system administrator would. \
Celador sorted everything running and everything set to start into four tiers (typical, probably okay, iffy, WTF); the items in \
items.json in the current folder are the ones it doesn't know (\"unknown to Celador\") or found iffy. README.md explains the fields. \
You may read files and run read-only commands (ps, lsof, launchctl print, codesign -dv, mdls, log show, celador inventory). Change nothing. \
For each item decide whether it is normal and safe on this Mac. Being right matters more than being loud: if you are not sure, say \
needs-owner rather than not-normal. Answer with ONLY one JSON object, no prose around it: \
{\"model\": \"<your model name>\", \"answers\": [{\"item\": \"<id from items.json>\", \"value\": \"normal|chronic|not-normal|safe-to-remove|needs-owner\", \
\"what\": \"<what it is, one short line>\", \"reasoning\": \"<why, one or two sentences>\", \"context\": []}]}. \
\"context\" is a list of conditions under which your answer holds, using ONLY these forms: \"alongside <absolute program path>\" \
(that program runs at the same time), \"ancestor <absolute program path>\" (it was started under that program), \"launchd <label>\" \
(started by that launchd job), \"account <name>\" (runs as that account). Leave it empty when the answer holds wherever it runs. \
Put any other condition in the reasoning; Celador refuses anything else.";

const README: &str = "# Review with Claude\n\nCelador's inventory items to review: `items.json`. Each item has:\n\n\
- `id`: the inventory id to answer with\n- `tier`: what Celador's catalog and signals say (typical, probably_okay, iffy, wtf)\n\
- `what`, `why`: what Celador thinks it is, and why it got that tier\n- `unknown`: true when Celador's catalog doesn't know it\n\
- `path`, `label`, `plist`, `user`, `signer`, `listens`, `starts`, `mem` (bytes), `count`\n\n\
Answer values: `normal` (belongs here), `chronic` (usual here but unhealthy), `not-normal` (doesn't belong), \
`safe-to-remove` (a leftover nothing needs), `needs-owner` (only the owner can decide).\n\n\
Your answers become verdicts scoped to the program (path, user, signing identity) or launchd job (label, plist and its hash). \
They stop applying when that identity changes. The owner's own verdicts beat yours.\n";

pub fn run(o: &Opts, sock: &str, rest: &[String]) {
    let uid = sys::geteuid();
    let account = sys::user_name(uid).unwrap_or_else(|| uid.to_string());
    let home = sys::home_of(uid).unwrap_or_else(|| die("this account has no home folder"));
    let cfg_path = format!("{}/config.json", o.dir);
    let cfg = match Config::read(&cfg_path, true) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("celador: {cfg_path} not read ({e}); using the defaults");
            Config::default()
        }
    };
    let (claude, version) = match celador_core::claude::resolve(&account, uid, &home, &cfg.claude_paths) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("celador: Review with Claude is unavailable: {e}");
            std::process::exit(5)
        }
    };
    let only = flag(rest, "--tier").map(|t| Tier::parse(&t).unwrap_or_else(|| die("--tier: typical, probably_okay, iffy or wtf")));
    let again = has(rest, "--again");
    let inv = try_call(sock, "inventory", vec![]).unwrap_or_else(|e| die(&e));
    let items = json::get_arr(&inv, "items").cloned().unwrap_or_default();
    let mut picked: Vec<J> = Vec::new();
    let mut skipped_verdict = 0;
    for it in &items {
        let tier = Tier::parse(s(it, "tier")).unwrap_or(Tier::Typical);
        let base = Tier::parse(s(it, "base_tier")).unwrap_or(tier);
        let wanted = match only {
            Some(t) => tier == t || base == t,
            None => json::get_bool(it, "unknown") == Some(true) || tier == Tier::Iffy || base == Tier::Iffy,
        };
        if !wanted {
            continue;
        }
        // Asked again only when its verdict went stale, or with --again;
        // never over the owner's own verdict.
        if let Some(v) = json::get(it, "verdict").filter(|v| matches!(v, J::Object(_))) {
            let holds = json::get_bool(v, "holds") == Some(true);
            if holds && (celador_core::verdict::is_owner(s(v, "by")) || !again) {
                skipped_verdict += 1;
                continue;
            }
        }
        picked.push(it.clone());
    }
    if picked.is_empty() {
        println!("Nothing to review: no unknown or iffy items without a verdict ({skipped_verdict} already have one; --again asks Claude about its own again).");
        return;
    }
    let truncated = picked.len().saturating_sub(MAX_ITEMS);
    picked.truncate(MAX_ITEMS);
    let stamp = celador_core::util::fmt_file_stamp(sys::now_ms());
    // The account's own Application Support; with --dev-dir, inside the
    // dev folder (tests leave nothing in the real home).
    let dir = if o.dir == crate::INSTALLED_DIR { format!("{home}/Library/Application Support/Celador/asks/review-{stamp}") } else { format!("{}/asks/{account}/review-{stamp}", o.dir) };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        die(&format!("can't make the review folder {dir}: {e}"));
    }
    let keep = ["id", "tier", "base_tier", "what", "why", "unknown", "catalog", "name", "path", "label", "plist", "user", "signer", "listens", "starts", "mem", "count", "verdict"];
    let slim: Vec<J> = picked.iter().map(|it| json::obj(keep.iter().filter_map(|k| json::get(it, k).map(|v| (*k, v.clone()))).collect())).collect();
    let write = |name: &str, text: &str| {
        if let Err(e) = std::fs::write(format!("{dir}/{name}"), text) {
            die(&format!("can't write {dir}/{name}: {e}"));
        }
    };
    write("items.json", &json::to_string(&json::arr(slim)));
    write("README.md", README);
    println!("Review with Claude ({claude}, {version}): {} items{}; bundle {dir}", picked.len(), if truncated > 0 { format!(" (the {truncated} least serious are left for the next run)") } else { String::new() });
    let t0 = Instant::now();
    let mut child = Command::new(&claude)
        .args(["-p", PROMPT, "--allowedTools", TOOLS, "--disallowedTools", DENIED])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| die(&format!("couldn't start {claude}: {e}")));
    let mut out = String::new();
    let mut err = String::new();
    let mut so = child.stdout.take().unwrap();
    let se = child.stderr.take().unwrap();
    let ho = std::thread::spawn(move || {
        let mut b = String::new();
        let _ = so.read_to_string(&mut b);
        b
    });
    let he = std::thread::spawn(move || {
        let mut b = String::new();
        let _ = se.take(64 * 1024).read_to_string(&mut b);
        b
    });
    let limit = Duration::from_secs(cfg.review_timeout_s);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if t0.elapsed() < limit => std::thread::sleep(Duration::from_millis(200)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                die(&format!("Claude didn't finish within {} s; nothing saved (bundle {dir})", limit.as_secs()));
            }
            Err(e) => die(&format!("waiting for Claude: {e}")),
        }
    };
    out.push_str(&ho.join().unwrap_or_default());
    err.push_str(&he.join().unwrap_or_default());
    write("claude-output.txt", &out);
    if !status.success() {
        die(&format!("Claude exited with {status}; nothing saved. {}", err.lines().last().unwrap_or("")));
    }
    let Some(ans) = extract_json(&out) else { die(&format!("Claude's answer had no JSON object; nothing saved (see {dir}/claude-output.txt)")) };
    let model = s(&ans, "model").to_string();
    let answers = json::get_arr(&ans, "answers").cloned().unwrap_or_default();
    let (mut saved, mut refused) = (0, 0);
    let mut lines = Vec::new();
    for a in &answers {
        let iid = s(a, "item");
        let Some(it) = picked.iter().find(|i| s(i, "id") == iid) else {
            refused += 1;
            lines.push(format!("  refused: `{iid}` is not one of the items asked about"));
            continue;
        };
        let context = json::get(a, "context").cloned().unwrap_or(J::Array(vec![]));
        let v = json::obj(vec![
            ("by", json::s("claude")),
            ("value", json::s(s(a, "value"))),
            ("subject", json::get(it, "subject").cloned().unwrap_or(J::Null)),
            ("scope", json::obj(vec![("checks", json::arr(vec![json::s(celador_core::tier::CHECK)])), ("context", context)])),
            (
                "evidence",
                json::obj(vec![
                    ("finding", json::s(&format!("review-{stamp} {iid}"))),
                    ("reasoning", json::s(&format!("{}{}", if s(a, "what").is_empty() { String::new() } else { format!("{}: ", s(a, "what")) }, s(a, "reasoning")))),
                    ("model", json::s(&model)),
                ]),
            ),
        ]);
        match try_call(sock, "save_verdict", vec![("verdict", v)]) {
            Ok(r) => {
                saved += 1;
                lines.push(format!("  saved {}: {} — {} ({})", s(&r, "verdict"), s(it, "what"), s(a, "value"), s(a, "reasoning")));
            }
            Err(e) => {
                refused += 1;
                lines.push(format!("  refused: {} — {e}", s(it, "what")));
            }
        }
    }
    let unanswered = picked.len().saturating_sub(answers.len());
    if o.json {
        println!("{}", json::to_string(&json::obj(vec![("bundle", json::s(&dir)), ("asked", json::u(picked.len() as u64)), ("saved", json::u(saved)), ("refused", json::u(refused)), ("unanswered", json::u(unanswered as u64)), ("lines", json::strs(&lines))])));
    } else {
        for l in &lines {
            println!("{l}");
        }
        println!("Claude answered {} of {} items: {saved} saved as Claude's verdicts, {refused} refused{}. Bundle: {dir}", answers.len(), picked.len(), if unanswered > 0 { format!(", {unanswered} unanswered") } else { String::new() });
    }
}

/// The answer object: the whole output, a ```json block, or the outermost
/// {...} in it.
pub fn extract_json(out: &str) -> Option<J> {
    let t = out.trim();
    if let Ok(v @ J::Object(_)) = json::parse(t) {
        return Some(v);
    }
    if let Some(i) = t.find("```json") {
        let rest = &t[i + 7..];
        if let Some(j) = rest.find("```") {
            if let Ok(v @ J::Object(_)) = json::parse(rest[..j].trim()) {
                return Some(v);
            }
        }
    }
    let (a, b) = (t.find('{')?, t.rfind('}')?);
    match json::parse(&t[a..=b]) {
        Ok(v @ J::Object(_)) => Some(v),
        _ => None,
    }
}
