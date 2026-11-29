//! celador: the command line. Asks the daemon over its socket; does
//! nothing privileged itself.

use celador_core::json::{self, J};
use celador_core::protocol;
use celador_core::util::{fmt_duration, fmt_time, parse_duration};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

mod ask;
mod review;

const DEFAULT_SOCK: &str = "/var/run/celador.sock";
pub const INSTALLED_DIR: &str = "/Library/Application Support/Celador";

const HELP: &str = "celador: this Mac's always-on doctor

usage: celador [--socket PATH | --dev-dir DIR] [--json] <command>

  doctor                         run every check now and print the checkup
  status                         current health and open findings
  findings [--level L] [--closed]
  events [--since 24h] [--level L]
  top [--since 30m]              top processes from the record
  record [--since 30m] [--md]
  postmortem [--last | --list]
  act <id> <action> [arg]        force-quit, disable, re-enable, ignore, snooze [1h|24h], recheck,
                                 normal (This is normal), not-normal; approve, dismiss (suggestions);
                                 for a group Celador suspended: resume <group>, force-quit <group>;
                                 on a profile entry (p…): not-normal [cpu|memory|threads|open-files|disk-i/o];
                                 on a chronic entry (c…): not-normal, ignore (known: off the list);
                                 on an inventory item (i…): normal, not-normal
  profile [--md] [program]       what is normal here, the chronic conditions, what changed this week
  chronic                        usual-but-unhealthy conditions
  verdicts [--stale]             saved verdicts (yours and Claude's), their scope and whether they hold
  verdict revoke <id>
  inventory [--tier T] [--md]    everything running and set to start, by tier (typical,
                                 probably_okay, iffy, wtf), with what it is and why
  suggestions                    housekeeping suggestions: startup items, unused apps, leftovers
  ask <id> [--fix]               Ask Claude about a finding or suggestion (an assessment and a verdict);
                                 --fix: Fix with Claude, after an assessment; --available: can this account ask?
  review [--tier T]              Review with Claude: one run over the unknown and iffy items;
                                 the answers are saved as Claude's verdicts
  ignore [<check|program|user|label>]  add an ignore rule (no argument: list them)
  pause [1h|tomorrow|until-resumed|<duration>]
  resume
  quit                           stop Celador until `celador start`
  start

  dev register <pid>...          (dev daemon only) mark test processes the emergency may act on
  dev inject <memory|cpu|screen|starved|reports|pressure|record|all> on|off

No command changes the config: an admin does that with sudo
(`sudo /usr/local/libexec/celadord set-config KEY VALUE`).
The socket is /var/run/celador.sock, or $CELADOR_SOCK, or --socket / --dev-dir.";

pub struct Opts {
    pub sock: String,
    pub json: bool,
    pub args: Vec<String>,
    /// The data folder (config.json): --dev-dir, else the installed one.
    pub dir: String,
}

fn parse_opts() -> Opts {
    let mut sock = std::env::var("CELADOR_SOCK").unwrap_or_else(|_| DEFAULT_SOCK.to_string());
    let mut json_out = false;
    let mut args = Vec::new();
    let mut dir = INSTALLED_DIR.to_string();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => sock = it.next().unwrap_or_else(|| die("--socket needs a path")),
            "--dev-dir" => {
                dir = it.next().unwrap_or_else(|| die("--dev-dir needs a folder"));
                sock = format!("{dir}/celador.sock");
            }
            "--json" => json_out = true,
            "-h" | "--help" | "help" => {
                println!("{HELP}");
                std::process::exit(0)
            }
            _ => args.push(a),
        }
    }
    Opts { sock, json: json_out, args, dir }
}

pub fn die(msg: &str) -> ! {
    eprintln!("celador: {msg}");
    std::process::exit(2)
}

/// Send one request and wait for its reply (skipping pushes); exits on an
/// error.
pub fn call(sock: &str, cmd: &str, fields: Vec<(&str, J)>) -> J {
    match request(sock, cmd, fields) {
        Ok(v) => v,
        Err((msg, off)) => {
            eprintln!("celador: {msg}");
            std::process::exit(off)
        }
    }
}

/// The same, returning the daemon's error instead of exiting.
pub fn try_call(sock: &str, cmd: &str, fields: Vec<(&str, J)>) -> Result<J, String> {
    request(sock, cmd, fields).map_err(|e| e.0)
}

/// Ok(data), or Err((message, exit code)).
fn request(sock: &str, cmd: &str, fields: Vec<(&str, J)>) -> Result<J, (String, i32)> {
    let mut s = UnixStream::connect(sock).map_err(|e| (format!("Celador isn't running (no daemon at {sock}: {e})."), 3))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
    let line = protocol::request(1, cmd, fields);
    writeln!(s, "{line}").map_err(|_| ("could not send the request".to_string(), 2))?;
    let mut r = BufReader::new(s);
    loop {
        let mut l = String::new();
        match r.read_line(&mut l) {
            Ok(0) => return Err(("the daemon closed the connection without answering".into(), 2)),
            Ok(_) => {}
            Err(e) => return Err((format!("no answer from the daemon: {e}"), 2)),
        }
        let Ok(v) = json::parse(l.trim()) else { continue };
        if json::get_str(&v, "type").is_some() {
            continue; // a push, not our reply
        }
        if json::get_bool(&v, "ok") == Some(true) {
            return Ok(json::get(&v, "data").cloned().unwrap_or(J::Null));
        }
        let msg = json::get_str(&v, "error").unwrap_or("error").to_string();
        return Err((msg, if json::get_bool(&v, "off") == Some(true) { 4 } else { 1 }));
    }
}

pub fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

pub fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn mark(level: &str) -> &'static str {
    match level {
        "error" => "✗",
        "warning" => "⚠",
        "info" => "ℹ",
        "debug" => "·",
        "unknown" => "?",
        _ => "✓",
    }
}

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    json::get_str(v, k).unwrap_or("")
}

fn u(v: &J, k: &str) -> u64 {
    json::get_u64(v, k).unwrap_or(0)
}

fn print_finding(f: &J) {
    let snoozed = if json::get_bool(f, "snoozed") == Some(true) { " (snoozed)" } else { "" };
    let closed = u(f, "closed_ms");
    let age = if closed > 0 { format!("closed {}", fmt_time(closed)) } else { format!("for {}", fmt_duration(u(f, "age_s"))) };
    println!("  {} {:<5} {:<8} {}  [{}]{}", mark(s(f, "level")), s(f, "id"), s(f, "level"), s(f, "title"), age, snoozed);
    let d = s(f, "detail");
    if !d.is_empty() {
        println!("          {d}");
    }
    let acts: Vec<String> = json::str_list(f, "actions").unwrap_or_default();
    println!("          fingerprint {} · actions: {}", s(f, "fingerprint"), acts.join(", "));
}

fn print_suggestion(f: &J) {
    let sg = json::get(f, "suggestion").cloned().unwrap_or(J::Null);
    let sure = s(&sg, "sure");
    println!("  {} {:<5} {}", if sure == "uncertain" { "?" } else { "ℹ" }, s(f, "id"), s(f, "title"));
    let d = s(f, "detail");
    if !d.is_empty() {
        println!("          {d}");
    }
    if let Some(p) = json::get_str(&sg, "pending") {
        println!("          approval: {p}");
    }
    if let Some(J::Array(ns)) = json::get(f, "notes") {
        for n in ns {
            println!("          {}: {}", if s(n, "by") == "fix" { "Fix with Claude" } else { "Claude" }, s(n, "text"));
        }
    }
    if let Some(v) = json::get(f, "verdict").filter(|v| matches!(v, J::Object(_))) {
        println!("          verdict {}: {}", s(v, "id"), s(v, "line"));
    }
    let acts: Vec<String> = json::str_list(f, "actions").unwrap_or_default();
    println!("          actions: {} (and Ask Claude: celador ask {})", acts.join(", "), s(f, "id"));
}

/// The checkup's housekeeping part: suggestions, what starts at login, and
/// the pass.
fn print_checkup_housekeeping(v: &J) {
    let hk = json::get(v, "housekeeping").cloned().unwrap_or(J::Null);
    let sugg = json::get_arr(&hk, "suggestions").cloned().unwrap_or_default();
    if let Some(n) = json::get_str(v, "note") {
        println!("({n})");
    }
    println!("Suggestions ({}):", sugg.len());
    if sugg.is_empty() {
        println!("  none");
    }
    for kind in ["startup_item", "unused_app", "app_leftover"] {
        for f in sugg.iter().filter(|f| s(f, "check") == kind) {
            print_suggestion(f);
        }
    }
    let at = json::get_arr(&hk, "at_login").cloned().unwrap_or_default();
    if !at.is_empty() {
        println!("\nStarts at every login and stays running ({}):", at.len());
        for a in at.iter().take(40) {
            println!("  {:<44} {:<12} {:>9}  {}", s(a, "label"), s(a, "user"), celador_core::util::fmt_bytes(u(a, "mem")), s(a, "what"));
        }
    }
    let unk = json::str_list(&hk, "last_use_unknown").unwrap_or_default();
    if !unk.is_empty() {
        println!("\nLast use unknown ({} apps; Spotlight has no last-opened date, so none is called unused): {}", unk.len(), unk.iter().map(|p| celador_core::util::basename(p).trim_end_matches(".app")).collect::<Vec<_>>().join(", "));
    }
    let nr = json::str_list(&hk, "not_readable").unwrap_or_default();
    if !nr.is_empty() {
        println!("\nNot readable ({}):", nr.len());
        for x in nr.iter().take(15) {
            println!("  {x}");
        }
    }
    let p = json::get(&hk, "pass").cloned().unwrap_or(J::Null);
    if u(&p, "last_ms") > 0 {
        println!(
            "\nHousekeeping pass {}: {} ms, {} ms CPU (+{} ms in mdls/mdfind), {} apps, {} candidate ~/Library entries, {} entries walked{}; Spotlight {}",
            fmt_time(u(&p, "last_ms")),
            u(&p, "wall_ms"),
            u(&p, "cpu_ms"),
            u(&p, "helper_cpu_ms"),
            u(&p, "apps"),
            u(&p, "candidates"),
            u(&p, "entries_walked"),
            if json::get_bool(&p, "capped") == Some(true) { " (hit the walk limit)" } else { "" },
            s(&p, "spotlight")
        );
    }
}

/// `tidy` for this account (celador_core::housekeeping::tidy::find_tidy).
pub fn find_tidy() -> Result<String, String> {
    let uid = celador_core::ffi::sys::geteuid();
    celador_core::housekeeping::tidy::find_tidy(uid, celador_core::ffi::sys::home_of(uid).as_deref(), &std::env::var("PATH").unwrap_or_default())
}

/// Run an approved leftover's `tidy paths add` calls as this user and
/// report the result to the daemon.
fn run_handoff(sock: &str, h: &J) -> String {
    use celador_core::housekeeping::tidy;
    let fid = s(h, "finding").to_string();
    let (ok, text) = tidy::run_calls(find_tidy(), &tidy::calls_of(h));
    match try_call(sock, "handoff_done", vec![("finding", json::s(&fid)), ("ok", json::b(ok)), ("output", json::s(&text))]) {
        Ok(r) => format!("{text}\n{}", s(&r, "result")),
        Err(e) => format!("{text}\n(the daemon didn't take the report: {e})"),
    }
}

fn print_profile(v: &J) {
    println!(
        "This Mac's profile: {} day(s) of data plus {:.1} h today ({:.1} h of samples in all); learning day {} of 28",
        u(v, "judged_days"),
        json::get_f64(v, "today_hours").unwrap_or(0.0),
        json::get_f64(v, "hours").unwrap_or(0.0),
        u(v, "learning_day")
    );
    let progs = json::get_arr(v, "programs").cloned().unwrap_or_default();
    println!("{} programs; the 25 with the most hours (typical / high end):\n", progs.len());
    println!("  {:<11} {:<30} {:>7}  {:<17} {:<19} {:<11}", "id", "program", "hours", "CPU", "memory", "status");
    for p in progs.iter().take(25) {
        let m = json::get(p, "metrics").cloned().unwrap_or(J::Null);
        let pair = |k: &str, f: &dyn Fn(f64) -> String| {
            let n = json::get(&m, k).cloned().unwrap_or(J::Null);
            match (json::get_f64(&n, "p50"), json::get_f64(&n, "p95")) {
                (Some(a), Some(b)) => format!("{} / {}", f(a), f(b)),
                _ => "unknown".into(),
            }
        };
        println!(
            "  {:<11} {:<30} {:>7.1}  {:<17} {:<19} {:<11}",
            s(p, "id"),
            s(p, "name").chars().take(30).collect::<String>(),
            json::get_f64(p, "hours").unwrap_or(0.0),
            pair("CPU", &|x| format!("{x:.1}%")),
            pair("memory", &|x| celador_core::util::fmt_bytes((x * 1048576.0) as u64)),
            s(p, "status")
        );
    }
    let ch = json::get_arr(v, "chronic").cloned().unwrap_or_default();
    if !ch.is_empty() {
        println!("\nChronic:");
        for c in ch {
            println!("  {} {} (from {})", s(&c, "id"), s(&c, "title"), s(&c, "source"));
        }
    }
    println!("\n`celador profile --md` prints the whole report; `celador profile <program>` one program.");
}

fn since_arg(args: &[String], default: &str) -> u64 {
    let v = flag(args, "--since").unwrap_or_else(|| default.to_string());
    parse_duration(&v).unwrap_or_else(|| die(&format!("bad duration `{v}` (try 30m, 24h)")))
}

fn main() {
    celador_core::ffi::sys::default_signal(libc::SIGPIPE);
    let o = parse_opts();
    let Some(cmd) = o.args.first().cloned() else {
        println!("{HELP}");
        return;
    };
    let rest = &o.args[1..];
    let sock = o.sock.as_str();
    let out = |v: &J| println!("{}", json::to_string(v));
    match cmd.as_str() {
        "status" => {
            let v = call(sock, "status", vec![]);
            if o.json {
                return out(&v);
            }
            let health = s(&v, "health");
            let mode = if json::get_bool(&v, "dev") == Some(true) {
                "dev"
            } else if json::get_bool(&v, "root") == Some(true) {
                "root"
            } else {
                "unprivileged"
            };
            println!("Celador {} ({mode}): {} {} · icon {}", s(&v, "version"), mark(health), health, s(&v, "icon"));
            println!("  {}", s(&v, "status_line"));
            let cel = json::get(&v, "celador").cloned().unwrap_or(J::Null);
            if s(&cel, "state") == "ok" {
                println!("  Celador: ok");
            } else {
                println!("  Celador: degraded ({})", json::str_list(&cel, "why").unwrap_or_default().join("; "));
            }
            let em = json::get(&v, "emergency").cloned().unwrap_or(J::Null);
            println!("  emergency response: mode {}, state {}", s(&em, "mode"), s(&em, "state"));
            let sigs = json::str_list(&em, "signals").unwrap_or_default();
            if !sigs.is_empty() {
                println!("    signals: {}", sigs.join("; "));
            }
            let un = json::str_list(&em, "unavailable").unwrap_or_default();
            if !un.is_empty() {
                println!("    unavailable: {}", un.join("; "));
            }
            if let Some(t) = json::get_str(&em, "top") {
                println!("    {t}");
            }
            if let Some(sm) = json::get_str(&em, "summary") {
                println!("    {sm}");
            }
            let gate = json::get(&v, "act_gate").cloned().unwrap_or(J::Null);
            if s(&em, "mode") == "observe" {
                println!(
                    "  gate to act: {:.1} of {} days in observe; {} suspected or confirmed emergencies recorded in observe",
                    json::get_f64(&gate, "days_in_observe").unwrap_or(0.0),
                    u(&gate, "days_needed"),
                    u(&gate, "emergencies_in_observe")
                );
            }
            if let Some(J::Array(groups)) = json::get(&v, "suspended") {
                if !groups.is_empty() {
                    println!("\nSuspended by Celador:");
                }
                for g in groups {
                    let procs: Vec<String> = json::get_arr(g, "processes").cloned().unwrap_or_default().iter().map(|p| format!("{} ({})", s(p, "name"), json::get_i64(p, "pid").unwrap_or(0))).collect();
                    println!("  {} since {}: {}", s(g, "group"), fmt_time(u(g, "since_ms")), procs.join(", "));
                }
            }
            if json::get_bool(&v, "paused") == Some(true) {
                match json::get(&v, "paused_until_ms") {
                    Some(J::Number(t)) => println!("  paused until {}", fmt_time(*t as u64)),
                    _ => println!("  paused until resumed"),
                }
            }
            let c = json::get(&v, "counts").cloned().unwrap_or(J::Null);
            println!("  open: {} errors, {} warnings, {} info", u(&c, "error"), u(&c, "warning"), u(&c, "info"));
            println!("  processes: {} ({} not measurable without root)", u(&v, "processes"), u(&v, "restricted"));
            if let Some(J::Array(a)) = json::get(&v, "open") {
                if !a.is_empty() {
                    println!("\nOpen findings:");
                }
                for f in a {
                    print_finding(f);
                }
            }
            if let Some(e) = json::get(&v, "last_emergency").filter(|x| !matches!(x, J::Null)) {
                println!("\nLast emergency: {}", s(e, "summary"));
            }
            let me = json::get(&v, "self").cloned().unwrap_or(J::Null);
            println!(
                "\nDaemon pid {}: up {}, {} ms CPU, {:.1} MB, last sample {} µs",
                json::get_i64(&me, "pid").unwrap_or(0),
                fmt_duration(u(&me, "uptime_s")),
                u(&me, "cpu_ms"),
                u(&me, "footprint") as f64 / 1048576.0,
                u(&me, "last_sample_us")
            );
            if let Some(sm) = json::get(&me, "sampling") {
                let secs = |k: &str| u(sm, k) as f64 / 1000.0;
                println!(
                    "Sampling: system every {} s, processes every {} s{}",
                    secs("system_ms"),
                    secs("process_ms"),
                    if json::get_bool(sm, "fast") == Some(true) { " (a live resource warning or a suspected emergency is open)" } else { "" }
                );
            }
        }
        "doctor" => {
            let v = call(sock, "checkup", vec![]);
            if o.json {
                return out(&v);
            }
            println!("Celador checkup — {}\n", fmt_time(u(&v, "t_ms")));
            if let Some(J::Array(areas)) = json::get(&v, "areas") {
                for a in areas {
                    println!("{}", s(a, "area"));
                    if let Some(J::Array(items)) = json::get(a, "items") {
                        for i in items {
                            println!("  {} {}", mark(s(i, "status")), s(i, "text"));
                        }
                    }
                    println!();
                }
            }
            print_checkup_housekeeping(&v);
            println!("\n{} errors, {} warnings", u(&v, "errors"), u(&v, "warnings"));
        }
        "findings" => {
            let level = flag(rest, "--level").unwrap_or_else(|| "info".into());
            let v = call(sock, "findings", vec![("level", json::s(&level)), ("closed", json::b(has(rest, "--closed")))]);
            if o.json {
                return out(&v);
            }
            match &v {
                J::Array(a) if a.is_empty() => println!("No findings at {level} or above."),
                J::Array(a) => a.iter().for_each(print_finding),
                _ => {}
            }
        }
        "events" => {
            let level = flag(rest, "--level").unwrap_or_else(|| "info".into());
            let v = call(sock, "events", vec![("since_s", json::u(since_arg(rest, "24h"))), ("level", json::s(&level))]);
            if o.json {
                return out(&v);
            }
            if let J::Array(a) = &v {
                for e in a {
                    let id = s(e, "id");
                    println!(
                        "{} {} {:<8} {:<9} {}{}",
                        mark(s(e, "level")),
                        fmt_time(u(e, "t")),
                        s(e, "level"),
                        s(e, "kind"),
                        if id.is_empty() { String::new() } else { format!("[{id}] ") },
                        s(e, "msg")
                    );
                }
                if a.is_empty() {
                    println!("No events.");
                }
            }
        }
        "top" => {
            let v = call(sock, "top", vec![("since_s", json::u(since_arg(rest, "30m")))]);
            if o.json {
                return out(&v);
            }
            println!("From {} process samples.\n", u(&v, "samples"));
            println!("By CPU (average)                       pid   user  avg CPU  peak CPU  peak memory");
            for r in json::get_arr(&v, "by_cpu").cloned().unwrap_or_default() {
                println!(
                    "  {:<32} {:>7} {:>6} {:>7.1}% {:>8.0}% {:>9} MB",
                    s(&r, "name"),
                    json::get_i64(&r, "pid").unwrap_or(0),
                    u(&r, "uid"),
                    json::get_f64(&r, "avg_cpu").unwrap_or(0.0),
                    json::get_f64(&r, "max_cpu").unwrap_or(0.0),
                    u(&r, "max_mem_mb")
                );
            }
            println!("\nBy memory (peak)                       pid   user  peak memory  avg CPU");
            for r in json::get_arr(&v, "by_mem").cloned().unwrap_or_default() {
                println!(
                    "  {:<32} {:>7} {:>6} {:>9} MB {:>7.1}%",
                    s(&r, "name"),
                    json::get_i64(&r, "pid").unwrap_or(0),
                    u(&r, "uid"),
                    u(&r, "max_mem_mb"),
                    json::get_f64(&r, "avg_cpu").unwrap_or(0.0)
                );
            }
        }
        "record" => {
            let md = has(rest, "--md");
            let v = call(sock, "record", vec![("since_s", json::u(since_arg(rest, "30m"))), ("format", json::s(if md { "md" } else { "json" }))]);
            if md && !o.json {
                println!("{}", s(&v, "markdown"));
            } else {
                out(&v);
            }
        }
        "postmortem" => {
            let list = has(rest, "--list");
            let v = call(sock, "postmortem", vec![("last", json::b(!list))]);
            if o.json {
                return out(&v);
            }
            if list {
                for f in json::str_list(&v, "files").unwrap_or_default() {
                    println!("{f}");
                }
            } else if let Some(p) = json::get_str(&v, "path") {
                println!("{p}\n\n{}", s(&v, "markdown"));
            } else {
                println!("No postmortems.");
            }
        }
        "act" => {
            if rest.len() < 2 {
                die("usage: celador act <id> <action> [arg]");
            }
            let mut f = vec![("finding", json::s(&rest[0])), ("action", json::s(&rest[1]))];
            if let Some(a) = rest.get(2) {
                f.push(("arg", json::s(a)));
            }
            let v = call(sock, "act", f);
            // An approved leftover of this account: this Celador runs tidy
            // (as this user, never root) and reports what it said.
            if let Some(h) = json::get(&v, "handoff").cloned() {
                let r = run_handoff(sock, &h);
                if o.json {
                    return out(&json::obj(vec![("result", json::s(s(&v, "result"))), ("tidy", json::s(&r))]));
                }
                println!("{}\n{r}", s(&v, "result"));
                return;
            }
            if o.json {
                return out(&v);
            }
            if let Some(r) = json::str_list(&v, "results") {
                println!("{}: {}", s(&v, "group"), r.join("; "));
                return;
            }
            let msg = json::get_str(&v, "result").or_else(|| json::get_str(&v, "rule")).map(String::from);
            match msg {
                Some(m) => println!("{m}"),
                None => match json::get_u64(&v, "until_ms") {
                    Some(t) => println!("Snoozed until {}", fmt_time(t)),
                    None => out(&v),
                },
            }
        }
        "ignore" => {
            if let Some(fp) = rest.first() {
                let v = call(sock, "ignore", vec![("fingerprint", json::s(fp))]);
                if o.json {
                    return out(&v);
                }
                println!("Ignoring {} ({} open finding(s) closed)", s(&v, "rule"), u(&v, "closed"));
            } else {
                let v = call(sock, "ignores", vec![]);
                if o.json {
                    return out(&v);
                }
                println!("Yours:");
                for r in json::str_list(&v, "user").unwrap_or_default() {
                    println!("  {r}");
                }
                println!("Defaults (config):");
                for r in json::str_list(&v, "default").unwrap_or_default() {
                    println!("  {r}");
                }
            }
        }
        "pause" => {
            let until = rest.first().cloned().unwrap_or_else(|| "until-resumed".into());
            let v = call(sock, "pause", vec![("until", json::s(&until))]);
            if o.json {
                return out(&v);
            }
            println!("Paused {}.", s(&v, "label"));
        }
        "resume" => {
            let v = call(sock, "resume", vec![]);
            println!("{}", s(&v, "result"));
        }
        "quit" => {
            call(sock, "quit", vec![]);
            println!("Celador quit. It stays off, across restarts, until `celador start` or Celador.app.");
        }
        "start" => {
            let v = call(sock, "start", vec![]);
            println!("{}", if s(&v, "result") == "started" { "Celador started." } else { "Celador is already running." });
        }
        "dev" => match rest.first().map(|s| s.as_str()) {
            Some("register") => {
                let pids: Vec<J> = rest[1..].iter().filter_map(|p| p.parse::<i64>().ok()).map(json::i).collect();
                out(&call(sock, "dev_register", vec![("pids", json::arr(pids))]));
            }
            Some("inject") => {
                let sig = rest.get(1).cloned().unwrap_or_else(|| die("usage: celador dev inject <signal> on|off"));
                let on = rest.get(2).map(|s| s != "off").unwrap_or(true);
                out(&call(sock, "dev_inject", vec![("signal", json::s(&sig)), ("on", json::b(on))]));
            }
            _ => die("usage: celador dev register <pid>... | celador dev inject <signal> on|off"),
        },
        "profile" => {
            let md = has(rest, "--md");
            let program = rest.iter().find(|a| !a.starts_with("--")).cloned();
            let mut f = vec![("format", json::s(if md { "md" } else { "json" }))];
            if let Some(p) = &program {
                f.push(("program", json::s(p)));
            }
            let v = call(sock, "profile", f);
            if md && !o.json {
                println!("{}", s(&v, "markdown"));
            } else if o.json || program.is_some() {
                out(&v);
            } else {
                print_profile(&v);
            }
        }
        "chronic" => {
            let v = call(sock, "chronic", vec![]);
            if o.json {
                return out(&v);
            }
            let list = json::get_arr(&v, "chronic").cloned().unwrap_or_default();
            let open = json::get_arr(&v, "open").cloned().unwrap_or_default();
            if list.is_empty() && open.is_empty() {
                println!("Nothing chronic yet.");
            }
            for c in &list {
                println!("  {} {} — {} of {} days (from {})", s(c, "id"), s(c, "title"), u(c, "days"), u(c, "of_days"), s(c, "source"));
            }
            for f in &open {
                println!("  now: [{}] {}", s(f, "id"), s(f, "title"));
            }
        }
        "verdicts" => {
            let v = call(sock, "verdicts", vec![("stale", json::b(has(rest, "--stale")))]);
            if o.json {
                return out(&v);
            }
            match &v {
                J::Array(a) if a.is_empty() => println!("No verdicts saved."),
                J::Array(a) => {
                    for x in a {
                        let st = json::get(x, "stale").filter(|z| !matches!(z, J::Null)).map(|z| format!(" (stale: {})", s(z, "why"))).unwrap_or_default();
                        let rv = if json::get_bool(x, "revoked") == Some(true) { " (revoked)" } else { "" };
                        println!("  {}{st}{rv}", s(x, "summary"));
                    }
                }
                _ => {}
            }
        }
        "verdict" => match (rest.first().map(|x| x.as_str()), rest.get(1)) {
            (Some("revoke"), Some(id)) => {
                let v = call(sock, "revoke_verdict", vec![("verdict", json::s(id))]);
                println!("{}", s(&v, "result"));
            }
            _ => die("usage: celador verdict revoke <id>"),
        },
        "ask" => ask::run(&o, sock, rest),
        "suggestions" => {
            let v = call(sock, "findings", vec![("level", json::s("info"))]);
            let list: Vec<J> = match v {
                J::Array(a) => a.into_iter().filter(|f| celador_core::housekeeping::is_suggestion(s(f, "check"))).collect(),
                _ => vec![],
            };
            if o.json {
                return out(&J::Array(list));
            }
            if list.is_empty() {
                println!("No suggestions open (`celador doctor` runs the housekeeping pass now).");
            }
            for f in &list {
                print_suggestion(f);
            }
        }
        "review" => review::run(&o, sock, rest),
        "inventory" => {
            let only = flag(rest, "--tier").map(|t| celador_core::tier::Tier::parse(&t).unwrap_or_else(|| die("--tier: typical, probably_okay, iffy or wtf")));
            let mut f = vec![];
            if let Some(t) = only {
                f.push(("tier", json::s(t.key())));
            }
            let mut v = call(sock, "inventory", f);
            // A full inventory that left the typical rows out (reply size):
            // fetch them on their own.
            let typical = json::get(&v, "counts").and_then(|c| json::get_u64(c, "typical")).unwrap_or(0);
            let has_typical = json::get_arr(&v, "items").is_some_and(|a| a.iter().any(|i| json::get_str(i, "tier") == Some("typical")));
            if only.is_none() && typical > 0 && !has_typical {
                let t = call(sock, "inventory", vec![("tier", json::s("typical"))]);
                let extra = json::get_arr(&t, "items").cloned().unwrap_or_default();
                if let Some(J::Array(a)) = json::get(&v, "items").cloned() {
                    let mut a = a;
                    a.extend(extra);
                    json::set(&mut v, "items", J::Array(a));
                }
                if let Some(J::Array(n)) = json::get(&v, "notes").cloned() {
                    let n: Vec<J> = n.into_iter().filter(|x| !json::as_str(x).unwrap_or("").contains("typical rows left out")).collect();
                    json::set(&mut v, "notes", J::Array(n));
                }
            }
            if o.json {
                return out(&v);
            }
            print!("{}", celador_core::tier::report::render(&v, has(rest, "--md"), only));
        }
        _ => die(&format!("unknown command `{cmd}`; see `celador --help`")),
    }
}
