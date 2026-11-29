//! celadord: the Celador daemon.
//!
//!   celadord run [--dev] [--data-dir DIR] [--socket PATH]
//!   celadord print-config
//!   celadord set-config KEY VALUE [--data-dir DIR]
//!   celadord version

mod ask;
mod daemon;
mod housekeeping;
mod io;
mod prof;
mod server;
mod state;
mod tiers;

use celador_core::config::Config;
use celador_core::emergency::{Emergency, KillPolicy};
use celador_core::ffi::{kq, launch, sock, sys};
use celador_core::findings::FindingStore;
use celador_core::json;
use celador_core::protocol::{self, Cmd};
use celador_core::sample::{ProcSampler, SysReader, SysSample};
use celador_core::session::Session;
use celador_core::suspended::SuspendedList;
use daemon::{tag, up_ms, Daemon, Paths, K_LISTEN, K_SIGNAL, K_WAKE};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::time::Duration;

#[global_allocator]
static ALLOC: celador_core::ffi::alloc::Counting = celador_core::ffi::alloc::Counting;

const ROOT_DATA: &str = "/Library/Application Support/Celador";
const ROOT_SOCK: &str = "/var/run/celador.sock";

struct Args {
    dev: bool,
    data_dir: Option<String>,
    socket: Option<String>,
    rest: Vec<String>,
}

fn usage() -> ! {
    eprintln!(
        "usage: celadord run [--dev] [--data-dir DIR] [--socket PATH]\n       celadord print-config\n       celadord set-config KEY VALUE [--data-dir DIR]   (as root: sudo)\n       celadord check-config [--data-dir DIR]\n       celadord check-catalog FILE   (is a catalog.json valid; how many entries)\n       celadord groups   (contributor groups as formed now, read-only)\n       celadord fixture-days DATA_DIR SPEC.json   (live tests: fixture profile digests)\n       celadord version"
    );
    std::process::exit(2)
}

fn parse_args() -> (String, Args) {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_else(|| usage());
    let mut a = Args { dev: false, data_dir: None, socket: None, rest: vec![] };
    while let Some(x) = it.next() {
        match x.as_str() {
            "--dev" => a.dev = true,
            "--data-dir" => a.data_dir = Some(it.next().unwrap_or_else(|| usage())),
            "--socket" => a.socket = Some(it.next().unwrap_or_else(|| usage())),
            _ => a.rest.push(x),
        }
    }
    (cmd, a)
}

/// One malloc magazine and MallocNanoZone=0: the daemon's few allocations
/// otherwise spread over per-CPU magazines and hold ~1.5 MB more dirty
/// memory. These must be set before the process starts, so re-exec once.
fn tune_malloc() {
    use std::os::unix::process::CommandExt;
    if std::env::var_os("MallocMaxMagazines").is_some() || std::env::var_os("CELADOR_NO_REEXEC").is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let err = std::process::Command::new(exe).args(std::env::args_os().skip(1)).env("MallocMaxMagazines", "1").env("MallocNanoZone", "0").exec();
    eprintln!("celadord: re-exec for malloc tuning failed ({err}); continuing");
}

fn main() {
    let (cmd, args) = parse_args();
    if cmd == "run" {
        tune_malloc();
    }
    match cmd.as_str() {
        "version" => println!("celadord {}", server::VERSION),
        "print-config" => println!("{}", json::to_string(&Config::default().to_json())),
        "set-config" => std::process::exit(set_config(&args)),
        "groups" => groups_dump(),
        "fixture-days" => std::process::exit(fixture_days(&args)),
        "check-config" => {
            let dir = args.data_dir.clone().unwrap_or_else(|| ROOT_DATA.to_string());
            match Config::read(&format!("{dir}/config.json"), false) {
                Ok(c) => {
                    println!("config.json is valid; emergency mode {}; overrides {}", c.emergency_mode_name(), json::to_string(&c.overrides()));
                    std::process::exit(0)
                }
                Err(e) => {
                    eprintln!("celadord: config.json not valid: {e}");
                    std::process::exit(1)
                }
            }
        }
        "check-catalog" => {
            let f = args.rest.first().cloned().unwrap_or_else(|| usage());
            let homes = vec!["/Users/a".to_string()];
            match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| celador_core::tier::catalog::Catalog::parse(&t, &homes)) {
                Ok(c) => {
                    println!("{f} is valid: {} entries, {} system names", c.entries.len(), c.system_names.len());
                    std::process::exit(0)
                }
                Err(e) => {
                    eprintln!("celadord: {f} not valid: {e}");
                    std::process::exit(1)
                }
            }
        }
        "run" => std::process::exit(run(args)),
        _ => usage(),
    }
}

/// `celadord groups`: the contributor groups as the emergency response would
/// form them now, largest memory first (read-only; for verification).
fn groups_dump() {
    let cfg = Config::default();
    let mut sampler = ProcSampler::new();
    sampler.sample(sys::now_ms(), sys::uptime_ns(), 60_000);
    std::thread::sleep(Duration::from_millis(1000));
    let now = sys::now_ms();
    sampler.sample(now, sys::uptime_ns(), 60_000);
    let pol = KillPolicy { self_pid: sys::getpid(), protect: cfg.protect.clone(), dev: false, registered: Default::default() };
    let table = sampler.table();
    let t0 = sys::uptime_ns();
    let mut g = celador_core::groups::build(table, &cfg, &pol, now);
    let build_us = (sys::uptime_ns() - t0) / 1000;
    // What the load, memory pressure and swap growth findings would name.
    let mut name = |uid: u32| sys::user_name(uid).unwrap_or_else(|| format!("user {uid}"));
    for r in [celador_core::emergency::Resource::Memory, celador_core::emergency::Resource::Cpu] {
        let w = celador_core::who::top(&g, table, r, celador_core::who::TOP, &mut name);
        println!("{}", celador_core::who::detail(&w, r));
    }
    println!("(groups built in {:.1} ms)\n", build_us as f64 / 1000.0);
    g.sort_by_key(|a| std::cmp::Reverse(a.mem));
    let mut by_how: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    for x in &g {
        let e = by_how.entry(x.how).or_default();
        e.0 += 1;
        e.1 += x.members.len();
    }
    println!("{} processes ({} not measurable), {} groups", table.len(), sampler.restricted, g.len());
    for (how, (n, m)) in &by_how {
        println!("  by {how}: {n} groups, {m} processes");
    }
    println!("\n{:<34} {:<12} {:>9} {:>7} {:>7}  never-signalled members", "group (owner)", "formed by", "memory", "CPU%", "procs");
    if let Ok(name) = std::env::var("CELADOR_GROUP") {
        for x in g.iter().filter(|x| x.name == name) {
            for &m in &x.members {
                let p = &table[m];
                println!("  {} {} ppid {} uid {} {} {} coal {:?} resp {:?}", if m == x.owner { "*" } else { " " }, p.pid, p.ppid, p.uid, celador_core::util::fmt_bytes(p.footprint), p.path, p.coalition, p.responsible);
            }
        }
        return;
    }
    for x in g.iter().take(25) {
        let helpers: Vec<String> = x.members.iter().filter(|m| !x.signal.contains(m)).map(|&m| table[m].name.to_string()).take(3).collect();
        println!("{:<34} {:<12} {:>9} {:>7.1} {:>7}  {}", x.name.chars().take(34).collect::<String>(), x.how, celador_core::util::fmt_bytes(x.mem), x.cpu, x.members.len(), helpers.join(", "));
    }
}

/// `celadord set-config KEY VALUE`: check the key and value against the
/// defaults and write config.json in one step (root:admin 640 when root).
/// The running daemon picks it up by itself within a few seconds.
fn set_config(a: &Args) -> i32 {
    let [key, value] = a.rest.as_slice() else {
        eprintln!("usage: celadord set-config KEY VALUE");
        return 2;
    };
    let dir = a.data_dir.clone().unwrap_or_else(|| ROOT_DATA.to_string());
    let path = format!("{dir}/config.json");
    if a.data_dir.is_none() && sys::geteuid() != 0 {
        eprintln!("celadord: config.json is root's; run this with sudo");
        return 1;
    }
    let (key, v) = match Config::value_from_text(key, value) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("celadord: {e}");
            return 1;
        }
    };
    let mut cur = match std::fs::read_to_string(&path) {
        Ok(t) if !t.trim().is_empty() => match json::parse(&t) {
            Ok(v @ json::J::Object(_)) => v,
            _ => {
                eprintln!("celadord: {path} is not a JSON object; fix or remove it first");
                return 1;
            }
        },
        _ => json::obj(vec![]),
    };
    // Normalise any dotted spelling of the same key.
    if let json::J::Object(m) = &mut cur {
        let dotted: Vec<String> = m.keys().filter(|k| k.replace('.', "_") == key && **k != key).cloned().collect();
        for k in dotted {
            m.remove(&k);
        }
    }
    json::set(&mut cur, &key, v);
    let mut check = Config::default();
    if let Err(e) = check.apply_json(&cur) {
        eprintln!("celadord: the result would not be valid: {e}");
        return 1;
    }
    let text = json::to_string(&cur);
    let tmp = format!("{path}.tmp");
    if let Err(e) = std::fs::write(&tmp, format!("{text}\n")).and_then(|_| std::fs::rename(&tmp, &path)) {
        eprintln!("celadord: cannot write {path}: {e}");
        return 1;
    }
    if sys::geteuid() == 0 && a.data_dir.is_none() {
        sock::set_mode_owner(&path, 0o640, Some(0), Some(80));
    }
    println!("{path}: {key} = {}", json::to_string(json::get(&cur, &key).unwrap_or(&json::J::Null)));
    0
}

/// Listening sockets: from launchd (socket activation) or bound here.
fn listeners(paths: &Paths, dev: bool, euid: u32) -> Result<(Vec<UnixListener>, bool), String> {
    let fds = launch::activate_socket("Listeners");
    if !fds.is_empty() {
        return Ok((fds.into_iter().map(sock::listener_from_fd).collect(), true));
    }
    let _ = std::fs::remove_file(&paths.sock);
    let l = UnixListener::bind(&paths.sock).map_err(|e| format!("cannot bind {}: {e}", paths.sock))?;
    if euid == 0 && !dev {
        sock::set_mode_owner(&paths.sock, 0o660, Some(0), Some(80)); // root:admin
    } else {
        sock::set_mode_owner(&paths.sock, 0o600, None, None);
    }
    Ok((vec![l], false))
}

/// While "off": answer the connections that woke us. Returns true if one of
/// them was `start` (the flag is then removed and the daemon runs).
fn serve_while_off(ls: &[UnixListener], paths: &Paths, cfg: &Config) -> bool {
    let mut started = false;
    let t0 = std::time::Instant::now();
    for l in ls {
        let _ = l.set_nonblocking(true);
    }
    loop {
        let mut any = false;
        for l in ls {
            let Ok((s, _)) = l.accept() else { continue };
            any = true;
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let uid = sock::peer_uid(s.as_raw_fd()).unwrap_or(u32::MAX);
            let Ok(mut w) = s.try_clone() else { continue };
            if !protocol::caller_allowed(uid, cfg) {
                let _ = writeln!(w, "{}", protocol::err(&json::J::Null, &format!("user {uid} may not use Celador")));
                continue;
            }
            let mut r = BufReader::new(s);
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let (id, cmd) = protocol::parse_request(line.trim(), cfg.dev);
            if let Ok(Cmd::Start) = cmd {
                let _ = std::fs::remove_file(&paths.off);
                let _ = writeln!(w, "{}", protocol::ok(&id, json::obj(vec![("result", json::s("started"))])));
                started = true;
            } else {
                let v = json::obj(vec![
                    ("id", id),
                    ("ok", json::b(false)),
                    ("off", json::b(true)),
                    ("error", json::s("Celador is off. Run `celador start` (or open Celador.app) to turn it back on.")),
                ]);
                let _ = writeln!(w, "{}", json::to_string(&v));
            }
        }
        if !any {
            if started || t0.elapsed() >= Duration::from_millis(600) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    started
}

fn run(a: Args) -> i32 {
    let euid = sys::geteuid();
    let dir = a.data_dir.clone().unwrap_or_else(|| if a.dev { format!("{}/celador-dev", std::env::temp_dir().display()) } else { ROOT_DATA.to_string() });
    let sock_default = if a.dev || a.data_dir.is_some() { None } else { Some(ROOT_SOCK.to_string()) };
    let paths = Paths::new(&dir, a.socket.as_deref().or(sock_default.as_deref()));
    sys::set_umask(0o027);
    if let Err(e) = std::fs::create_dir_all(&paths.dir) {
        eprintln!("celadord: cannot create {}: {e}", paths.dir);
        return 1;
    }
    if euid == 0 && !a.dev {
        sock::set_mode_owner(&paths.dir, 0o750, Some(0), Some(80));
    }
    // Config: a bad file keeps the defaults and is shown as not applied.
    let (mut cfg, cfg_err) = match Config::read(&paths.config, a.dev) {
        Ok(c) => (c, None),
        Err(e) => (Config { dev: a.dev, ..Config::default() }, Some(e)),
    };
    cfg.dev = a.dev;
    sys::raise_nofile(4096);
    sys::ignore_signal(libc::SIGPIPE);

    let (ls, activated) = match listeners(&paths, a.dev, euid) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("celadord: {e}");
            return 1;
        }
    };

    // Quit leaves an "off" flag: exit again unless a connection says start.
    let mut from_off = false;
    if std::path::Path::new(&paths.off).exists() {
        if !activated || !serve_while_off(&ls, &paths, &cfg) {
            eprintln!("celadord: Celador is off (quit by the user); exiting. `celador start` turns it back on.");
            if !activated {
                let _ = std::fs::remove_file(&paths.sock);
            }
            return 0;
        }
        from_off = true;
    }

    let mut store = FindingStore::new(&cfg.ignores);
    store.close_grace_ms = (cfg.proc_interval_s * 1000 + 5000).max(20_000);
    store.set_quiet(cfg.quiet_period_s, &cfg.quiet_checks);
    let st = state::State::load(&paths.state, &mut store);
    let boot_session = sys::boot_session_uuid().unwrap_or_default();
    let prev = Session::load(&paths.session);
    let (suspended, cleared) = SuspendedList::load(&paths.suspended, &boot_session);
    let (ss, ps) = celador_core::ring::Ring::slots_for(cfg.ring_hours, cfg.sys_interval_s, cfg.proc_interval_s);
    let workers = match io::start(io::IoSetup {
        ring_path: paths.ring.clone(),
        sys_slots: ss,
        proc_slots: ps,
        events_path: paths.events.clone(),
        events_max: cfg.events_max_bytes,
        postmortems: paths.postmortems.clone(),
        queue: cfg.io_queue as usize,
        log_read_per_file: cfg.log_read_per_file,
        log_read_total: cfg.log_read_total,
        log_max_behind: cfg.log_max_behind,
        patterns: cfg.log_patterns.clone(),
        seen_reports: Default::default(),
    }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("celadord: {e}");
            return 1;
        }
    };
    let kq = match kq::Kq::new() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("celadord: kqueue: {e}");
            return 1;
        }
    };
    let now = sys::now_ms();
    let boot_ms = sys::boot_time_ms();
    let up = up_ms();
    let self_pid = sys::getpid();
    let session = Session {
        boot_session: boot_session.clone(),
        boot_ms,
        daemon_session: format!("{self_pid}-{now}"),
        started_ms: now,
        state: if st.pause_until_ms > now { "paused".into() } else { "running".into() },
        clean_stop: String::new(),
        clean_stop_ms: 0,
        last_sample_ms: 0,
    };
    let prof = prof::ProfState::load(&paths.dir, prof::day_cap(&cfg), now);
    let hk = housekeeping::HkState::load(st.hk.as_ref(), &cfg);
    let mut d = Daemon {
        hk,
        prof,
        tiers: tiers::TierState::new(&cfg, &paths.dir),
        sysr: SysReader::new(&cfg.disk_path),
        policy: KillPolicy { self_pid, protect: cfg.protect.clone(), dev: cfg.dev, registered: Default::default() },
        cfg,
        paths,
        kq,
        listeners: ls,
        activated,
        clients: Default::default(),
        w: workers,
        pending: Default::default(),
        next_token: 0,
        sampler: ProcSampler::new(),
        last_sys: SysSample::default(),
        store,
        state: st,
        state_dirty: true,
        session,
        session_dirty: true,
        suspended,
        suspended_dirty: true,
        sysc: Default::default(),
        procc: Default::default(),
        proc_obs: None,
        jobc: Default::default(),
        repc: Default::default(),
        logc: Default::default(),
        gwc: Default::default(),
        known: Default::default(),
        items: Vec::new(),
        plist_ids: Default::default(),
        job_pids: Default::default(),
        job_labels: Default::default(),
        workers_lost: Default::default(),
        minutes: 0,
        jobs_seen: 0,
        emergency: Emergency::default(),
        boot_ms,
        started_ms: now,
        self_pid,
        euid,
        report_dirs: Vec::new(),
        unreadable: Vec::new(),
        log_files: 0,
        recent: Default::default(),
        logstream: None,
        logstream_retry_up: 0,
        logstream_cpu_ns: 0,
        gw: None,
        ping_seq: 0,
        debug_rate: Default::default(),
        exit_code: None,
        health: Default::default(),
        distress_report: None,
        late_streak: 0,
        busy_until_up: 0,
        own_cpu: Default::default(),
        console_uid: sys::console_uid(),
        power: (None, None),
        power_next_up: 0,
        account_switch_pending: false,
        accountw: Default::default(),
        powerw: Default::default(),
        last_wall_up: (now, up),
        reset_pending: false,
        flush_tag: 0,
        flush_sent_up: None,
        classify_prev: None,
        dev_evidence: false,
        classify_deadline_up: up + 25_000,
        next_sys: up,
        next_proc: up,
        next_flush: up + 15_000,
        next_minute: up + 60_000,
        next_gw: up + 3_000,
        gw_beats: Vec::new(),
        gw_beats_pending: false,
        gw_http: None,
        next_ping: up + 10_000,
        next_rescan: up + 300_000,
        rescanned_for: Default::default(),
        next_config: up + 3_000,
        last_minute_up: up,
        top_scratch: Vec::with_capacity(2048),
        top_idx: Vec::with_capacity(64),
        proc_buf: None,
        sample_us_last: 0,
        sample_us_max: 0,
        proc_ticks: 0,
        who: None,
        accounts: Default::default(),
        emergency_top: None,
        sample_allocs: 0,
        sys_us_last: 0,
        lat_sys: Default::default(),
        lat_proc: Default::default(),
        lat_proc_sample: Default::default(),
        tick_last: Default::default(),
        tick_max: Default::default(),
    };
    if let Some(e) = cfg_err {
        d.health.config_error = Some(e.clone());
        d.health.mark("config.json not applied", now, e);
    }
    if d.cfg.emergency_mode_name() == "observe" {
        if d.state.observe_since_ms == 0 {
            d.state.observe_since_ms = now;
        } else if d.state.emergency_rev != celador_core::emergency::EMERGENCY_REV {
            // An update changed the emergency code: the 7 days count again
            // (SPEC "Build order").
            let was = celador_core::util::fmt_time(d.state.observe_since_ms);
            d.state.observe_since_ms = now;
            d.info("emergency", format!("The emergency code changed (revision {} -> {}): the 7 days in observe count again from now (they had counted since {was})", d.state.emergency_rev, celador_core::emergency::EMERGENCY_REV));
        }
    } else {
        d.state.observe_since_ms = 0;
    }
    if d.state.emergency_rev != celador_core::emergency::EMERGENCY_REV {
        d.state.emergency_rev = celador_core::emergency::EMERGENCY_REV;
        d.state_dirty = true;
    }
    for (i, l) in d.listeners.iter().enumerate() {
        let _ = l.set_nonblocking(true);
        d.kq.add_read(l.as_raw_fd(), tag(K_LISTEN, i));
    }
    d.kq.add_read(d.w.wake_fd, tag(K_WAKE, 0));
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        sys::ignore_signal(sig);
        d.kq.add_signal(sig, tag(K_SIGNAL, sig as usize));
    }

    // Findings restored from state.json were judged by the build that ran
    // before: re-judge the crash ones against their reports' dates, and the
    // session-end ones against the evidence they record.
    d.close_stale_restored_reports();
    d.reclassify_restored_ends();
    d.rescan();
    d.open_report_dirs();
    // The first report scan: files since the last session's last sample
    // are new (and are evidence for the postmortem).
    let since = prev.as_ref().map(|p| p.last_sample_ms.max(p.started_ms)).unwrap_or(u64::MAX);
    let dirs = d.report_dirs.iter().map(|r| r.path.clone()).collect();
    d.w.io(io::IoJob::Reports { dirs, report: prev.is_some(), since_ms: since });
    // Dev only: a fixture for the evidence of the previous session's end
    // (live test 5, no real reboot): dev-evidence.json in the data folder.
    let fixture = if d.cfg.dev { std::fs::read_to_string(format!("{}/dev-evidence.json", d.paths.dir)).ok().and_then(|t| json::parse(&t).ok()) } else { None };
    match (prev, fixture) {
        (Some(p), Some(f)) => {
            let ev = celador_core::session::Evidence {
                shutdown_record_ms: json::get_u64(&f, "shutdown_record_ms"),
                failure_reports: json::str_list(&f, "failure_reports").unwrap_or_default(),
                stall_reports: json::str_list(&f, "stall_reports").unwrap_or_default(),
                other_reports: json::str_list(&f, "other_reports").unwrap_or_default(),
                shutdown_cause: json::get_i64(&f, "shutdown_cause"),
            };
            d.dev_evidence = true;
            d.info("info", "dev: using dev-evidence.json for the previous session's end".into());
            d.classify_prev = Some((p, Some(ev), false));
        }
        (Some(p), None) => {
            let new_boot = p.boot_session != d.session.boot_session;
            d.classify_prev = Some((p, None, new_boot));
            if new_boot {
                d.request_shutdown_cause();
            }
        }
        (None, _) => d.info("info", "Celador started (first start in this data folder)".into()),
    }
    if cleared > 0 {
        d.info("emergency", format!("A new boot session: cleared {cleared} suspended processes from the list (they are gone)."));
    }
    if !d.suspended.items.is_empty() {
        // A daemon restart leaves them suspended: re-check and reopen.
        let n = d.suspended.items.len();
        // Kept only if it is the same process (start time, user) and still
        // stopped; one that exited, was reaped or was resumed by someone
        // else is dropped.
        d.suspended.items.retain(|s| celador_core::ffi::proc::kinfo_of(s.pid).is_some_and(|k| k.start_us == s.start_us && k.uid == s.uid && !k.zombie && k.stopped));
        let gone = n - d.suspended.items.len();
        d.info("emergency", format!("Celador restarted with {} suspended processes still stopped{}", d.suspended.items.len(), if gone > 0 { format!(" ({gone} gone or changed, dropped)") } else { String::new() }));
        d.suspended_findings(now);
    }
    d.prof_start(now);
    if from_off {
        // Started again after a Quit: bring the menu bar app back too.
        d.start_apps();
    }
    d.save_dirty();
    if d.cfg.log_stream && !d.paused(now) {
        d.start_logstream();
    }
    eprintln!(
        "celadord {} running ({}), data {}, socket {}{}, emergency mode {}",
        server::VERSION,
        if d.cfg.dev {
            "dev"
        } else if euid == 0 {
            "root"
        } else {
            "unprivileged"
        },
        d.paths.dir,
        d.paths.sock,
        if d.activated { " (launchd socket activation)" } else { "" },
        d.cfg.emergency_mode_name()
    );
    d.run()
}

/// Dev only: write fixture digests for the live tests.
/// `celadord fixture-days <data-dir> <spec.json>`; the spec is
/// {"days": n, "programs": [{"path", "uid", "cpu", "mem_mb", "hours"}],
///  "findings": [{"check", "path", "uid", "level", "open_s", "metric", "title", "days"}]}
/// and the digests are the n days before today.
fn fixture_days(args: &Args) -> i32 {
    use celador_core::profile::day::{self, DayAcc, FpDay};
    let (Some(dir), Some(spec)) = (args.rest.first(), args.rest.get(1)) else {
        eprintln!("usage: celadord fixture-days <data-dir> <spec.json>");
        return 2;
    };
    let v = match std::fs::read_to_string(spec).ok().and_then(|t| json::parse(&t).ok()) {
        Some(v) => v,
        None => {
            eprintln!("{spec}: not JSON");
            return 2;
        }
    };
    let n = json::get_u64(&v, "days").unwrap_or(5).min(60) as i64;
    let progs: Vec<(String, u32, f64, f64, f64)> = json::get_arr(&v, "programs")
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|p| {
            (
                json::get_str(p, "path").unwrap_or("").to_string(),
                json::get_u64(p, "uid").unwrap_or(501) as u32,
                json::get_f64(p, "cpu").unwrap_or(1.0),
                json::get_f64(p, "mem_mb").unwrap_or(10.0),
                json::get_f64(p, "hours").unwrap_or(24.0),
            )
        })
        .collect();
    let finds = json::get_arr(&v, "findings").cloned().unwrap_or_default();
    let today = day::local_date(celador_core::ffi::sys::now_ms());
    let dir_days = format!("{dir}/profile/days");
    if let Err(e) = std::fs::create_dir_all(&dir_days) {
        eprintln!("{dir_days}: {e}");
        return 1;
    }
    for i in 1..=n {
        let date = day::days_date(day::date_days(today) - i);
        let refs: Vec<(&str, u32, f64, f64, f64)> = progs.iter().map(|(a, b, c, d, e)| (a.as_str(), *b, *c, *d, *e)).collect();
        let mut d = DayAcc::fixture(date, &refs);
        for f in &finds {
            if (i as u64) > json::get_u64(f, "days").unwrap_or(n as u64) {
                continue;
            }
            let path = json::get_str(f, "path").unwrap_or("");
            let program = celador_core::util::basename(path).to_string();
            let uid = json::get_u64(f, "uid").unwrap_or(501) as u32;
            let check = json::get_str(f, "check").unwrap_or("").to_string();
            d.fps.push(FpDay {
                fp: format!("{check}|{program}|{uid}|"),
                check,
                program,
                uid,
                label: String::new(),
                path: path.to_string(),
                title: json::get_str(f, "title").unwrap_or("").to_string(),
                level: json::get_u64(f, "level").unwrap_or(2) as u8,
                open_s: json::get_u64(f, "open_s").unwrap_or(40_000) as u32,
                max_metric: json::get_f64(f, "metric").unwrap_or(0.0) as f32,
            });
        }
        let path = format!("{dir_days}/{}.bin", day::fmt_date(date));
        if let Err(e) = std::fs::write(&path, d.encode()) {
            eprintln!("{path}: {e}");
            return 1;
        }
        println!("{path}");
    }
    0
}
