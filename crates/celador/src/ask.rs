//! `celador ask <id> [--fix]`: Claude Code as the judgment layer, only when
//! the user asks (SPEC "Claude Code: the judgment layer").
//!
//! Ask: Celador writes a bundle (the finding and its evidence, the record
//! for its window, the process, matching events, the profile entry, the
//! inventory item with its catalog entry and tier signals, existing
//! verdicts, the config) to ~/Library/Application Support/Celador/asks/<id>/
//! of the account that asked, and runs that account's own `claude -p` with
//! read-only tools. Claude answers with an assessment and a verdict; this
//! command writes them as assessment.md and verdict.json (Claude itself
//! writes nothing), shows the one-line verdict on the finding (a note) and
//! hands the verdict to the daemon, which checks its shape and saves it.
//!
//! Fix (`--fix`, after an assessment exists): Claude runs as this user with
//! edit and shell access, scoped to the recommended fix. Privileged steps
//! go through `celador act` (the daemon's usual checks); anything else that
//! needs root is written out as a command for the user. Afterwards Celador
//! rechecks the finding; it closes only when Celador's own check passes.
//!
//! Never run automatically, never as root, never with the other account's
//! `claude`.

use crate::{die, has, try_call, Opts};
use celador_core::config::Config;
use celador_core::ffi::sys;
use celador_core::json::{self, J};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    json::get_str(v, k).unwrap_or("")
}

/// Read-only tools for an assessment.
pub fn read_tools(celador: &str) -> String {
    let mut t = vec!["Read", "Grep", "Glob", "LS", "Bash(ps:*)", "Bash(lsof:*)", "Bash(launchctl print:*)", "Bash(launchctl list:*)", "Bash(codesign -dv:*)", "Bash(codesign -dvv:*)", "Bash(mdls:*)", "Bash(log show:*)", "Bash(du -sh:*)", "Bash(ls:*)", "Bash(stat:*)", "Bash(file:*)", "Bash(top -l 1:*)", "Bash(vm_stat:*)", "Bash(sysctl:*)", "Bash(pgrep:*)"]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
    for c in ["celador", celador] {
        for sub in ["status", "findings", "events", "top", "record", "profile", "inventory", "verdicts", "chronic", "postmortem"] {
            t.push(format!("Bash({c} {sub}:*)"));
        }
    }
    t.join(" ")
}

pub const DENIED_ASK: &str = "Write Edit MultiEdit NotebookEdit WebFetch WebSearch";

const ASK_PROMPT: &str = "You are a careful macOS system administrator. Celador, this Mac's always-on doctor, flagged the finding described \
in this folder and the user asked you to assess it. Read README.md first, then finding.json, bundle.json and the other files. You may \
read files and run read-only commands (ps, lsof, launchctl print, codesign -dv, mdls, log show, du, celador status/findings/inventory/profile). \
Change nothing: no writes, no kills, no launchctl changes. Then answer in this exact form:\n\
1. A markdown assessment with these sections: ## What is happening, ## Likely cause, ## Is it harmful, ## Recommended fix, ## Risk of the fix, \
## Exact commands (as this user; a step that needs root is written as a sudo command for the user to run; if the fix is a Celador action, \
write the `celador act <id> <action>` command; never change Celador's config.json yourself: write the exact \
`sudo /usr/local/libexec/celadord set-config KEY VALUE` command instead).\n\
2. Then, last, one fenced ```json block with: {\"summary\": \"<one line, at most 120 characters, the verdict in plain words>\", \
\"verdict\": {\"value\": \"normal|chronic|not-normal|safe-to-remove|needs-owner\", \"context\": [], \"reasoning\": \"<one or two sentences>\", \"bound\": null}, \
\"model\": \"<your model name>\"}. \"context\" lists conditions under which the verdict holds, ONLY in these forms: \"alongside <absolute program path>\", \
\"ancestor <absolute program path>\", \"launchd <label>\", \"account <name>\"; leave it empty when it holds wherever the program runs; any other \
condition goes in the reasoning (Celador refuses anything else). \"bound\" is the level the verdict holds up to, in the finding's metric unit \
(see README.md), or null. If you are not sure, the value is needs-owner.";

const FIX_PROMPT: &str = "You are a careful macOS system administrator. Celador, this Mac's always-on doctor, flagged the finding in this \
folder; assessment.md is the assessment you (Claude) made earlier, and the user now asks you to carry out its recommended fix. Read \
README.md, finding.json and assessment.md first. Rules: you run as this user, never as root; never use sudo. Do only the recommended fix. \
Where the fix needs a privileged step Celador has (force quit a process, disable or re-enable a startup item), ask Celador for it with \
CELADOR act <id> force-quit|disable|re-enable (the daemon checks it like any other request). Anything else that needs root: don't do it; write \
the exact command for the user. Never change Celador's config.json; write the exact `sudo /usr/local/libexec/celadord set-config KEY VALUE` \
command instead. When you are done, ask Celador to check again: CELADOR act <id> recheck. End your answer with one fenced ```json block: \
{\"summary\": \"<one line: what you did>\", \"fixed\": true|false, \"root_commands\": [\"<commands for the user, if any>\"]}.";

const README: &str = "# Ask Claude: one Celador finding\n\n\
- `finding.json`: the finding (check, level, title, detail with its evidence, pid, uid, metric, actions; `suggestion` for housekeeping \
suggestions: kind, targets, how sure Celador is and why)\n\
- `bundle.json`: what Celador knows about it: `process` (pid, path, args, ancestors, CPU, memory), `inventory_item` (what it is, \
its tier and why, signer, how it starts, listeners, its app, `catalog_entry`), `verdicts` already saved about it, `verdict_subject` \
(what your verdict is saved under), `system`, `config` (Celador's effective settings: thresholds like `runaway_cpu_pct`, `hog_mb`)\n\
- `record.md`: Celador's record for the finding's window (load, memory pressure, swap, top processes)\n\
- `events.json`: Celador's events around it\n\
- `profile.md`: what is normal for this program on this Mac (Celador's machine profile), when it has one\n\n\
Metric units: the finding's `metric` is in the check's unit: % of one core (runaway_cpu, unusual_cpu), MB (hog, leak, unusual_memory), \
MB/s (io), wakeups/s, MB of disk (housekeeping suggestions).\n\n\
Verdict values: `normal` (belongs here and behaves as expected), `chronic` (usual here but unhealthy), `not-normal` (doesn't belong or \
misbehaves), `safe-to-remove` (a leftover nothing needs), `needs-owner` (only the user can decide). Your verdict is saved scoped to the \
program (path, user, signing identity), the launchd job or the path, and stops applying when that changes. The user's own verdicts beat yours. \
A verdict never hides a machine-level finding (memory pressure, swap, disk, emergencies): for those only the summary is shown.\n";

pub struct Run {
    pub out: String,
    pub err: String,
    pub ok: bool,
    pub status: String,
}

/// Run `claude -p` in `dir` with a timeout, reading its output as it comes.
pub fn run_claude(claude: &str, dir: &str, prompt: &str, allowed: &str, denied: &str, limit: Duration) -> Result<Run, String> {
    let mut args: Vec<String> = vec!["-p".into(), prompt.into(), "--allowedTools".into(), allowed.into()];
    if !denied.is_empty() {
        args.push("--disallowedTools".into());
        args.push(denied.into());
    }
    args.push("--strict-mcp-config".into());
    args.push("--no-session-persistence".into());
    let mut child = Command::new(claude).args(&args).current_dir(dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("couldn't start {claude}: {e}"))?;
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
    let t0 = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if t0.elapsed() < limit => std::thread::sleep(Duration::from_millis(200)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Claude didn't finish within {} s", limit.as_secs()));
            }
            Err(e) => return Err(format!("waiting for Claude: {e}")),
        }
    };
    Ok(Run { out: ho.join().unwrap_or_default(), err: he.join().unwrap_or_default(), ok: status.success(), status: status.to_string() })
}

/// Split Claude's answer into the markdown and the last ```json block.
pub fn split_answer(out: &str) -> (String, Option<J>) {
    if let Some(i) = out.rfind("```json") {
        let rest = &out[i + 7..];
        let end = rest.find("```").unwrap_or(rest.len());
        let j = json::parse(rest[..end].trim()).ok().filter(|v| matches!(v, J::Object(_)));
        if j.is_some() {
            return (out[..i].trim().to_string(), j);
        }
    }
    (out.trim().to_string(), crate::review::extract_json(out))
}

pub fn asks_dir(o: &Opts, account: &str, home: &str, id: &str) -> String {
    if o.dir == crate::INSTALLED_DIR {
        format!("{home}/Library/Application Support/Celador/asks/{id}")
    } else {
        format!("{}/asks/{account}/{id}", o.dir)
    }
}

/// The `celador` command Claude uses (this binary, with --dev-dir in dev).
fn celador_cmd(o: &Opts) -> String {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "celador".into());
    if o.dir == crate::INSTALLED_DIR {
        exe
    } else {
        format!("{exe} --dev-dir {}", o.dir)
    }
}

pub fn run(o: &Opts, sock: &str, rest: &[String]) {
    let uid = sys::geteuid();
    if uid == 0 {
        die("Claude never runs as root; run `celador ask` as yourself");
    }
    let account = sys::user_name(uid).unwrap_or_else(|| uid.to_string());
    let home = sys::home_of(uid).unwrap_or_else(|| die("this account has no home folder"));
    let cfg = Config::read(&format!("{}/config.json", o.dir), true).unwrap_or_default();
    let fix = has(rest, "--fix");
    let what = if fix { "Fix with Claude" } else { "Ask Claude" };
    let (claude, version) = match celador_core::claude::resolve(&account, uid, &home, &cfg.claude_paths) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("celador: {what} is unavailable: {e}");
            std::process::exit(5)
        }
    };
    if has(rest, "--available") {
        println!("{what} is available for {account}: {claude} ({version})");
        return;
    }
    let Some(id) = rest.iter().find(|a| !a.starts_with("--")).cloned() else { die("usage: celador ask <finding id> [--fix]") };
    let bundle = try_call(sock, "ask_bundle", vec![("finding", json::s(&id))]).unwrap_or_else(|e| die(&e));
    let finding = json::get(&bundle, "finding").cloned().unwrap_or(J::Null);
    let dir = asks_dir(o, &account, &home, &id);
    if fix {
        return run_fix(o, sock, &cfg, &claude, &version, &id, &dir, &finding);
    }
    if let Err(e) = std::fs::create_dir_all(&dir) {
        die(&format!("can't make {dir}: {e}"));
    }
    let write = |name: &str, text: &str| {
        if let Err(e) = std::fs::write(format!("{dir}/{name}"), text) {
            die(&format!("can't write {dir}/{name}: {e}"));
        }
    };
    write("README.md", README);
    write("finding.json", &json::to_string(&finding));
    write("bundle.json", &json::to_string(&bundle));
    // The record for the finding's window: from 10 minutes before it opened, at most 3 hours.
    let now = sys::now_ms();
    let opened = json::get_u64(&finding, "opened_ms").unwrap_or(now);
    let since_s = (now.saturating_sub(opened) / 1000 + 600).clamp(1800, 10_800);
    if let Ok(r) = try_call(sock, "record", vec![("since_s", json::u(since_s)), ("format", json::s("md"))]) {
        write("record.md", s(&r, "markdown"));
    }
    if let Ok(J::Array(evs)) = try_call(sock, "events", vec![("since_s", json::u(since_s)), ("level", json::s("debug")), ("limit", json::u(2000))]) {
        let fp = s(&finding, "fingerprint").to_string();
        let prog = s(&finding, "program").to_string();
        let keep: Vec<J> = evs.into_iter().filter(|e| s(e, "id") == id || s(e, "fingerprint") == fp || (!prog.is_empty() && s(e, "msg").contains(&prog))).take(300).collect();
        write("events.json", &json::to_string(&json::arr(keep)));
    }
    if json::get_bool(&bundle, "machine_level") != Some(true) {
        let prog = s(&finding, "program");
        if !prog.is_empty() {
            if let Ok(p) = try_call(sock, "profile", vec![("format", json::s("md")), ("program", json::s(prog))]) {
                write("profile.md", s(&p, "markdown"));
            }
        }
    }
    let celador = celador_cmd(o);
    let prompt = format!("{ASK_PROMPT}\nThe finding id is {id}. The `celador` command here is: {celador}");
    println!("Ask Claude ({claude}, {version}) about {id}: {}\nBundle: {dir}", s(&finding, "title"));
    let t0 = Instant::now();
    let r = run_claude(&claude, &dir, &prompt, &read_tools(&celador), DENIED_ASK, Duration::from_secs(cfg.ask_timeout_s)).unwrap_or_else(|e| die(&format!("{e}; nothing saved (bundle {dir})")));
    write("claude-output.txt", &r.out);
    if !r.ok {
        die(&format!("Claude exited with {}; nothing saved. {}", r.status, r.err.lines().last().unwrap_or("")));
    }
    let (md, ans) = split_answer(&r.out);
    let Some(ans) = ans else { die(&format!("Claude's answer had no JSON verdict; see {dir}/claude-output.txt")) };
    let model = s(&ans, "model").to_string();
    let summary: String = s(&ans, "summary").chars().take(160).collect();
    let by = if model.is_empty() { version.clone() } else { format!("{model}, {version}") };
    write("assessment.md", &format!("{md}\n\n---\nClaude ({by}) for Celador finding {id} ({}), {}, {} s.\n", s(&finding, "fingerprint"), celador_core::util::fmt_time(now), t0.elapsed().as_secs()));
    let v = json::get(&ans, "verdict").cloned().unwrap_or(J::Null);
    let subject = json::get(&bundle, "verdict_subject").cloned().unwrap_or(J::Null);
    let mut saved = String::new();
    let mut refused = String::new();
    if !summary.is_empty() {
        if let Err(e) = try_call(sock, "note", vec![("finding", json::s(&id)), ("by", json::s("claude")), ("text", json::s(&summary))]) {
            eprintln!("celador: the one-line verdict wasn't shown on {id}: {e}");
        }
    }
    let verdict = json::obj(vec![
        ("by", json::s("claude")),
        ("value", json::s(s(&v, "value"))),
        ("subject", subject.clone()),
        (
            "scope",
            json::obj(vec![
                ("checks", json::get(&bundle, "verdict_checks").cloned().unwrap_or(J::Array(vec![]))),
                ("context", json::get(&v, "context").cloned().unwrap_or(J::Array(vec![]))),
                ("bound", json::get(&v, "bound").cloned().unwrap_or(J::Null)),
            ]),
        ),
        ("evidence", json::obj(vec![("finding", json::s(&id)), ("observed", json::get(&finding, "metric").cloned().unwrap_or(J::Null)), ("reasoning", json::s(s(&v, "reasoning"))), ("model", json::s(&model))])),
    ]);
    write("verdict.json", &json::to_string(&verdict));
    if json::get_bool(&bundle, "machine_level") == Some(true) || matches!(subject, J::Null) {
        refused = "not saved as a verdict: this finding is about the machine itself (verdicts never hide machine-level findings); the summary is shown on it".into();
    } else {
        match try_call(sock, "save_verdict", vec![("verdict", verdict)]) {
            Ok(r) => saved = s(&r, "verdict").to_string(),
            Err(e) => refused = format!("the daemon refused the verdict: {e}"),
        }
    }
    if o.json {
        println!("{}", json::to_string(&json::obj(vec![("bundle", json::s(&dir)), ("assessment", json::s(&format!("{dir}/assessment.md"))), ("summary", json::s(&summary)), ("value", json::s(s(&v, "value"))), ("verdict", json::s(&saved)), ("refused", json::s(&refused))])));
        return;
    }
    println!("\nClaude: {summary}");
    println!("Verdict: {}{}", s(&v, "value"), if saved.is_empty() { format!(" ({refused})") } else { format!(" — saved as {saved}") });
    println!("Assessment: {dir}/assessment.md");
    println!("Fix with Claude: celador ask {id} --fix");
}

#[allow(clippy::too_many_arguments)]
fn run_fix(o: &Opts, sock: &str, cfg: &Config, claude: &str, version: &str, id: &str, dir: &str, finding: &J) {
    let a = format!("{dir}/assessment.md");
    if !std::path::Path::new(&a).exists() {
        die(&format!("Fix with Claude needs an assessment first: run `celador ask {id}`"));
    }
    let then = std::fs::read_to_string(format!("{dir}/finding.json")).ok().and_then(|t| json::parse(&t).ok()).unwrap_or(J::Null);
    if s(&then, "fingerprint") != s(finding, "fingerprint") {
        die(&format!("the assessment in {dir} is about another finding ({}); run `celador ask {id}` again", s(&then, "fingerprint")));
    }
    let celador = celador_cmd(o);
    let prompt = format!("{}\nThe finding id is {id}.", FIX_PROMPT.replace("CELADOR", &celador));
    let stamp = celador_core::util::fmt_file_stamp(sys::now_ms());
    println!("Fix with Claude ({claude}, {version}) for {id}: {}", s(finding, "title"));
    let allowed = format!("Read Grep Glob LS Edit Write MultiEdit Bash {}", read_tools(&celador));
    let r = run_claude(claude, dir, &prompt, &allowed, "WebFetch WebSearch", Duration::from_secs(cfg.ask_timeout_s * 2)).unwrap_or_else(|e| die(&e));
    let transcript = format!("{dir}/fix-{stamp}.txt");
    let _ = std::fs::write(&transcript, format!("{}\n\n--- stderr ---\n{}", r.out, r.err));
    let (_, ans) = split_answer(&r.out);
    let ans = ans.unwrap_or(J::Null);
    let claimed = json::get_bool(&ans, "fixed").unwrap_or(false);
    let summary: String = s(&ans, "summary").chars().take(200).collect();
    // Celador's own check decides, not Claude's claim.
    let _ = try_call(sock, "act", vec![("finding", json::s(id)), ("action", json::s("recheck"))]);
    let t0 = Instant::now();
    let mut closed = false;
    while t0.elapsed() < Duration::from_secs(40) {
        if let Ok(J::Array(fs)) = try_call(sock, "findings", vec![("level", json::s("debug"))]) {
            if !fs.iter().any(|f| s(f, "id") == id) {
                closed = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let check = if closed { "Celador's check passes; the finding closed".to_string() } else if claimed { "Claude reports it fixed, but Celador's check still fires; the finding stays open".to_string() } else { "Celador's check still fires; the finding stays open".to_string() };
    let note = format!("{}{}{check}", if summary.is_empty() { "Fix with Claude ran".to_string() } else { summary.clone() }, "; ");
    let _ = try_call(sock, "note", vec![("finding", json::s(id)), ("by", json::s("fix")), ("text", json::s(&note))]);
    let roots = json::str_list(&ans, "root_commands").unwrap_or_default();
    println!("\nClaude: {}", if summary.is_empty() { "(no summary)" } else { &summary });
    println!("{check}.");
    if !roots.is_empty() {
        println!("Needs root (run these yourself):");
        for c in roots {
            println!("  {c}");
        }
    }
    println!("Transcript: {transcript}");
    if !r.ok {
        eprintln!("celador: Claude exited with {}", r.status);
    }
    std::process::exit(if closed { 0 } else { 6 });
}
