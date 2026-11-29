//! The daemon's event thread: one kqueue loop. Timers come from the kevent
//! timeout (on the uptime clock, which stops while the Mac sleeps), file
//! changes from EVFILT_VNODE, clients, the log stream and the worker wake
//! pipe from EVFILT_READ. Every disk read or write goes to the I/O thread,
//! every subprocess to the helper thread (io.rs).

use crate::io::{HelperJob, IoDone, IoJob, Workers};
use crate::state::State;
use celador_core::checks::{gateway::GatewayCheck, jobs::JobChecks, logs::LogChecks, process::ProcChecks, reports::ReportChecks, system::SystemChecks};
use celador_core::classify::KnownServices;
use celador_core::config::Config;
use celador_core::emergency::{Action, Emergency, Inputs, KillPolicy, Op, Phase, Resource, Screen};
use celador_core::ffi::{kq, sys};
use celador_core::findings::{Event, FindingStore, IgnoreCtx, Level, Observation};
use celador_core::json::{self, J};
use celador_core::launchd::LaunchItem;
use celador_core::sample::{Proc, ProcSampler, SysReader, SysSample};
use celador_core::session::Session;
use celador_core::suspended::{Suspended, SuspendedList};
use celador_core::who::{self, Who};
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::net::UnixListener;
use std::process::Child;

pub const K_LISTEN: usize = 1;
pub const K_CLIENT: usize = 2;
pub const K_REPORT: usize = 3;
pub const K_LOGSTREAM: usize = 4;
pub const K_GATEWAY: usize = 5;
pub const K_SIGNAL: usize = 6;
pub const K_WAKE: usize = 7;

/// Events handled per kqueue wake (bounded work per iteration).
pub const MAX_EVENTS_PER_WAKE: usize = 64;
/// Groups per resource in the panel's share list (`top`'s `groups`).
pub const SHARE_GROUPS: usize = 16;

pub fn tag(kind: usize, v: usize) -> usize {
    (kind << 32) | (v & 0xffff_ffff)
}

pub fn up_ms() -> u64 {
    sys::uptime_ns() / 1_000_000
}

pub struct Paths {
    pub dir: String,
    pub sock: String,
    pub config: String,
    pub state: String,
    pub session: String,
    pub suspended: String,
    pub ring: String,
    pub events: String,
    pub off: String,
    pub postmortems: String,
    pub disabled: String,
}

impl Paths {
    pub fn new(dir: &str, sock: Option<&str>) -> Paths {
        Paths {
            dir: dir.to_string(),
            sock: sock.map(String::from).unwrap_or_else(|| format!("{dir}/celador.sock")),
            config: format!("{dir}/config.json"),
            state: format!("{dir}/state.json"),
            session: format!("{dir}/session.json"),
            suspended: format!("{dir}/suspended.json"),
            ring: format!("{dir}/ring.bin"),
            events: format!("{dir}/events.log"),
            off: format!("{dir}/off"),
            postmortems: format!("{dir}/postmortems"),
            disabled: format!("{dir}/disabled"),
        }
    }
}

pub struct Client {
    pub stream: std::os::unix::net::UnixStream,
    pub uid: u32,
    pub pid: i32,
    pub rbuf: Vec<u8>,
    pub wbuf: Vec<u8>,
    pub app: bool,
    pub subscribed: bool,
    /// (seq, sent at uptime ms) of the outstanding ping
    pub ping: Option<(u64, u64)>,
    pub misses: u32,
    pub main_late_ms: u64,
}

pub struct ReportDir {
    pub path: String,
    pub fd: Option<i32>,
}

pub struct LogStream {
    pub child: Child,
    pub fd: i32,
    pub carry: Vec<u8>,
}

pub struct Gateway {
    pub probe: celador_core::ffi::net::HttpProbe,
    pub deadline_up: u64,
}

/// A reply owed to a client once a worker finishes.
pub struct Pending {
    pub fd: i32,
    pub id: J,
    pub what: PendingKind,
}

pub enum PendingKind {
    Reply,
    /// launchctl bootout/bootstrap finished for a disable/enable.
    Launchctl { msg: String, uid: u32 },
    ShutdownCause,
    /// Day-1 seeds: Spotlight's last-used dates of these apps.
    Mdls { apps: Vec<String> },
    /// The sysadmin judgement's daily refresh of the same dates.
    TierMdls { apps: Vec<String> },
    /// launchd's run counter of a failing job (`launchctl print`).
    LaunchdRuns { label: String },
    /// `launchctl kickstart` of the menu bar app after a start from off.
    AppStart { uid: u32 },
    /// The housekeeping pass.
    HkScan,
    /// The re-check before an approved leftover goes to Tidy.
    HkRecheck { fid: String, uid: u32 },
    /// An approved unused app on its way to the Trash.
    HkTrash { fid: String, uid: u32 },
}

/// The parts of one process tick, in µs, so a slow tick names its cause.
pub const TICK_PARTS: [&str; 6] = ["sample", "prof_fold", "record", "launchd", "checks", "findings"];

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TickParts {
    pub t_ms: u64,
    pub us: [u64; 6],
    /// Where the process sample's pass spent its time (per kind of read,
    /// own CPU and page-ins, how far it got).
    pub pass: celador_core::sample::PassStats,
}

impl TickParts {
    pub fn total_us(&self) -> u64 {
        self.us.iter().sum()
    }
    /// The part that took longest and its time (µs).
    pub fn slowest(&self) -> (&'static str, u64) {
        let i = (0..self.us.len()).max_by_key(|&i| self.us[i]).unwrap_or(0);
        (TICK_PARTS[i], self.us[i])
    }
    pub fn to_json(&self) -> J {
        let (part, us) = self.slowest();
        json::obj(vec![
            ("t_ms", json::u(self.t_ms)),
            ("total_us", json::u(self.total_us())),
            ("slowest_part", json::s(part)),
            ("slowest_part_us", json::u(us)),
            ("parts_us", json::obj(TICK_PARTS.iter().zip(self.us).map(|(k, v)| (*k, json::u(v))).collect())),
            ("sample_pass", self.pass.to_json()),
        ])
    }
}

/// Sample latency of one sample type since the daemon started (SPEC
/// "Budgets": p50, p95, p99 and max, with the process count at the time).
/// A preallocated ring of the last `LAT_N` durations: recording allocates
/// nothing; the percentiles are computed only when status asks.
pub const LAT_N: usize = 4096;
pub struct Latency {
    pub us: Box<[u32; LAT_N]>,
    pub n: u64,
    pub max_us: u64,
    pub procs_sum: u64,
    pub procs_at_max: u32,
}

impl Default for Latency {
    fn default() -> Self {
        Latency { us: Box::new([0; LAT_N]), n: 0, max_us: 0, procs_sum: 0, procs_at_max: 0 }
    }
}

impl Latency {
    pub fn record(&mut self, us: u64, procs: u32) {
        self.us[(self.n % LAT_N as u64) as usize] = us.min(u32::MAX as u64) as u32;
        self.n += 1;
        self.procs_sum += procs as u64;
        if us >= self.max_us {
            self.max_us = us;
            self.procs_at_max = procs;
        }
    }
    /// (p50, p95, p99) in µs over the kept window.
    pub fn percentiles(&self) -> (u32, u32, u32) {
        let k = (self.n as usize).min(LAT_N);
        if k == 0 {
            return (0, 0, 0);
        }
        let mut v: Vec<u32> = self.us[..k].to_vec();
        v.sort_unstable();
        let at = |p: usize| v[((k * p).div_ceil(100)).saturating_sub(1).min(k - 1)];
        (at(50), at(95), at(99))
    }
    pub fn to_json(&self) -> J {
        let (p50, p95, p99) = self.percentiles();
        json::obj(vec![
            ("samples", json::u(self.n)),
            ("window", json::u(self.n.min(LAT_N as u64))),
            ("p50_us", json::u(p50 as u64)),
            ("p95_us", json::u(p95 as u64)),
            ("p99_us", json::u(p99 as u64)),
            ("max_us", json::u(self.max_us)),
            ("procs_avg", json::u(self.procs_sum.checked_div(self.n).unwrap_or(0))),
            ("procs_at_max", json::u(self.procs_at_max as u64)),
        ])
    }
}

/// Celador's own health: what passed its limits recently.
#[derive(Default)]
pub struct Health {
    /// (what, last time, count) of each problem
    pub marks: HashMap<&'static str, (u64, u64, String)>,
    pub sample_ms: VecDeque<u32>,
    pub config_error: Option<String>,
    pub catalog_error: Option<String>,
    /// The slowest process tick over `degraded_sample_ms` in the last 10
    /// minutes, with its parts.
    pub slow_tick: Option<TickParts>,
}

impl Health {
    /// Keep a tick past the limit if it is the slowest of the last 10 minutes.
    pub fn tick(&mut self, t: TickParts, limit_ms: u64) {
        if t.total_us() / 1000 <= limit_ms {
            return;
        }
        let keep = match &self.slow_tick {
            Some(s) => t.t_ms.saturating_sub(s.t_ms) >= 600_000 || t.total_us() >= s.total_us(),
            None => true,
        };
        if keep {
            self.slow_tick = Some(t);
        }
    }
    pub fn mark(&mut self, what: &'static str, now: u64, detail: String) {
        let e = self.marks.entry(what).or_insert((0, 0, String::new()));
        e.0 = now;
        e.1 += 1;
        e.2 = detail;
    }
    pub fn sample(&mut self, ms: u32) {
        if self.sample_ms.len() >= 120 {
            self.sample_ms.pop_front();
        }
        self.sample_ms.push_back(ms);
    }
    pub fn p95(&self) -> u32 {
        let mut v: Vec<u32> = self.sample_ms.iter().copied().collect();
        if v.is_empty() {
            return 0;
        }
        v.sort_unstable();
        v[(v.len() * 95 / 100).min(v.len() - 1)]
    }
    /// Reasons Celador is degraded now (problems in the last 10 minutes).
    pub fn reasons(&self, now: u64, cfg: &Config) -> Vec<String> {
        let mut r: Vec<String> = Vec::new();
        for (what, (t, n, d)) in &self.marks {
            // The live config error is reported below, once.
            if *what == "config.json not applied" && self.config_error.is_some() {
                continue;
            }
            if *what == "catalog.json not applied" && self.catalog_error.is_some() {
                continue;
            }
            if now.saturating_sub(*t) < 600_000 {
                r.push(format!("{what} ({n}x, last: {d})"));
            }
        }
        r.sort();
        let p95 = self.p95();
        if p95 as u64 > cfg.degraded_sample_ms {
            r.push(format!("process samples slow: p95 {p95} ms"));
        }
        if let Some(e) = &self.config_error {
            r.push(format!("config.json not applied: {e}"));
        }
        if let Some(e) = &self.catalog_error {
            r.push(format!("catalog.json not applied: {e}"));
        }
        // What the slowest recent process tick spent its time on.
        if let Some(t) = self.slow_tick.filter(|t| !r.is_empty() && now.saturating_sub(t.t_ms) < 600_000) {
            let (part, us) = t.slowest();
            let at = celador_core::util::fmt_time(t.t_ms);
            let mut line = format!("slowest process tick {} ms at {}, most in {part} ({} ms)", t.total_us() / 1000, at.get(11..).unwrap_or(&at), us / 1000);
            if part == "sample" && t.pass.wall_ns > 0 {
                line.push_str(&format!(": {}", t.pass.summary()));
            }
            r.push(line);
        }
        r
    }
}

pub struct Daemon {
    pub cfg: Config,
    pub paths: Paths,
    pub kq: kq::Kq,
    pub listeners: Vec<UnixListener>,
    pub activated: bool,
    pub clients: HashMap<i32, Client>,
    pub w: Workers,
    pub pending: HashMap<u64, Pending>,
    pub next_token: u64,
    pub sysr: SysReader,
    pub sampler: ProcSampler,
    pub last_sys: SysSample,
    pub store: FindingStore,
    pub state: State,
    pub state_dirty: bool,
    pub session: Session,
    pub session_dirty: bool,
    pub suspended: SuspendedList,
    pub suspended_dirty: bool,
    pub sysc: SystemChecks,
    pub procc: ProcChecks,
    /// This tick's process-check observations, held for the profile checks'
    /// reconcile so the two fold into one finding per process.
    pub proc_obs: Option<Vec<Observation>>,
    pub jobc: JobChecks,
    pub repc: ReportChecks,
    pub logc: LogChecks,
    pub gwc: GatewayCheck,
    pub known: KnownServices,
    pub items: Vec<LaunchItem>,
    pub plist_ids: HashMap<String, celador_core::guard::PlistId>,
    pub job_labels: HashMap<i32, String>,
    pub workers_lost: HashMap<u32, u64>,
    pub minutes: u64,
    pub job_pids: HashSet<i32>,
    pub jobs_seen: usize,
    pub emergency: Emergency,
    pub policy: KillPolicy,
    pub boot_ms: u64,
    pub started_ms: u64,
    pub self_pid: i32,
    pub euid: u32,
    pub report_dirs: Vec<ReportDir>,
    pub unreadable: Vec<String>,
    pub log_files: usize,
    /// Last 20 info-and-above events, for status pushes.
    pub recent: VecDeque<Event>,
    pub logstream: Option<LogStream>,
    pub logstream_retry_up: u64,
    pub logstream_cpu_ns: u64,
    pub gw: Option<Gateway>,
    pub ping_seq: u64,
    pub debug_rate: HashMap<String, u64>,
    pub exit_code: Option<i32>,
    pub health: Health,
    /// A qualifying report (WindowServer/loginwindow hang or spin, Jetsam):
    /// (uptime ms seen, description).
    pub distress_report: Option<(u64, String)>,
    pub late_streak: u32,
    pub busy_until_up: u64,
    /// The event thread's CPU clock at the start and end of recent loop
    /// iterations: how much of a late timer Celador's own computing explains.
    pub own_cpu: celador_core::emergency::OwnCpu,
    pub console_uid: Option<u32>,
    /// (power source, Low Power Mode), polled every 30 s.
    pub power: (Option<u8>, Option<bool>),
    pub power_next_up: u64,
    pub account_switch_pending: bool,
    pub accountw: celador_core::record::AccountWatch,
    pub powerw: celador_core::record::PowerWatch,
    pub last_wall_up: (u64, u64),
    pub reset_pending: bool,
    pub flush_tag: u64,
    pub flush_sent_up: Option<(u64, u64)>,
    /// Set until the first report scan (and shutdown cause) arrive, to
    /// classify how the previous session ended.
    pub classify_prev: Option<(Session, Option<celador_core::session::Evidence>, bool)>,
    pub classify_deadline_up: u64,
    /// Dev: the previous session's evidence came from a fixture.
    pub dev_evidence: bool,
    // timers (uptime ms)
    pub next_sys: u64,
    pub next_proc: u64,
    pub next_flush: u64,
    pub next_minute: u64,
    pub next_gw: u64,
    pub gw_beats: Vec<celador_core::checks::gateway::Beat>,
    pub gw_beats_pending: bool,
    pub gw_http: Option<Result<(), String>>,
    pub next_ping: u64,
    pub next_rescan: u64,
    pub rescanned_for: std::collections::HashSet<String>,
    pub next_config: u64,
    pub last_minute_up: u64,
    pub top_scratch: Vec<usize>,
    pub top_idx: Vec<usize>,
    pub proc_buf: Option<Box<[u8; celador_core::ring::PROC_SLOT]>>,
    pub sample_us_last: u64,
    pub sample_us_max: u64,
    pub proc_ticks: u64,
    /// The top contributor groups (memory, CPU) and the process tick they
    /// were built on: named in the load, memory pressure and swap growth
    /// findings and while a hang is suspected (who.rs).
    pub who: Option<(u64, Vec<Who>, Vec<Who>)>,
    /// Account names by uid, looked up once per account.
    pub accounts: HashMap<u32, String>,
    /// While a hang is suspected or confirmed: the top groups for the
    /// pressured resource.
    pub emergency_top: Option<(Resource, Vec<Who>)>,
    pub sample_allocs: u64,
    pub sys_us_last: u64,
    /// Sample latency per sample type: the system sample (with its checks
    /// and emergency decision) and the process tick (sample, profile fold,
    /// record, checks).
    pub lat_sys: Latency,
    pub lat_proc: Latency,
    /// The process sample alone (`sample_procs`, part 0 of the tick).
    pub lat_proc_sample: Latency,
    /// The last process tick's parts, and the slowest since start.
    pub tick_last: TickParts,
    pub tick_max: TickParts,
    /// The machine profile (card 1b).
    pub prof: crate::prof::ProfState,
    pub tiers: crate::tiers::TierState,
    pub hk: crate::housekeeping::HkState,
}

/// Ignore-rule context: uptime and "is X running".
pub struct Ctx<'a> {
    pub uptime_s: u64,
    pub table: &'a [Proc],
}

impl IgnoreCtx for Ctx<'_> {
    fn uptime_s(&self) -> u64 {
        self.uptime_s
    }
    fn is_running(&self, name: &str) -> bool {
        self.table.iter().any(|p| &*p.name == name)
    }
}

/// Both samples run every `alert_interval_s` only while an emergency is
/// suspected or a warning or error from a live resource check is open and
/// not snoozed (`checks::is_live`). Tier, startup-item, new-item, crash and
/// other report findings don't speed sampling up.
pub fn fast_sampling(phase: Phase, open: &[celador_core::findings::Finding], now: u64) -> bool {
    phase != Phase::Normal || open.iter().any(|f| f.is_open() && !f.snoozed(now) && f.level >= Level::Warning && celador_core::checks::is_live(&f.check))
}

pub fn sample_interval_ms(fast: bool, normal_s: u64, alert_s: u64) -> u64 {
    if fast {
        alert_s.min(normal_s) * 1000
    } else {
        normal_s * 1000
    }
}

impl Daemon {
    pub fn paused(&self, now: u64) -> bool {
        self.state.pause_until_ms > now
    }

    /// 2 s sampling (SPEC "Sampling"): see `fast_sampling`.
    pub fn alert(&self, now: u64) -> bool {
        fast_sampling(self.emergency.phase, &self.store.open, now)
    }

    fn interval(&self, normal_s: u64, now: u64) -> u64 {
        sample_interval_ms(self.alert(now), normal_s, self.cfg.alert_interval_s)
    }

    pub fn token(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    /// Log events, push them to subscribers, and push the new state.
    pub fn emit(&mut self, evs: Vec<Event>) {
        if evs.is_empty() {
            return;
        }
        let mut visible = false;
        for e in &evs {
            if !self.w.io(IoJob::Event(e.clone())) {
                self.health.mark("I/O queue full", sys::now_ms(), "an events.log line was dropped".into());
            }
            if e.level >= Level::Info {
                visible = true;
                self.recent.push_back(e.clone());
                if self.recent.len() > 20 {
                    self.recent.pop_front();
                }
                let line = celador_core::protocol::push("event", celador_core::events::event_to_json(e));
                self.broadcast(&line);
            }
        }
        self.state_dirty = true;
        if visible {
            self.push_state();
        }
    }

    pub fn info(&mut self, kind: &'static str, msg: String) {
        let e = Event::new(sys::now_ms(), Level::Info, kind, msg);
        self.emit(vec![e]);
    }

    pub fn action_event(&mut self, uid: u32, msg: String) {
        let who = if uid == u32::MAX { "Celador".to_string() } else { format!("user {uid}") };
        let e = Event::new(sys::now_ms(), Level::Info, "action", format!("{msg} (asked by {who})"));
        self.emit(vec![e]);
    }

    /// Debug notes (near-misses, log counts): at most one per key per 10 min.
    pub fn debug(&mut self, notes: Vec<String>) {
        let now = sys::now_ms();
        for n in notes {
            let key: String = n.split(':').next().unwrap_or(&n).chars().take(40).collect();
            let last = self.debug_rate.get(&key).copied().unwrap_or(0);
            if now.saturating_sub(last) >= 600_000 {
                self.debug_rate.insert(key, now);
                self.w.io(IoJob::Event(Event::new(now, Level::Debug, "debug", n)));
            }
        }
        if self.debug_rate.len() > 2000 {
            self.debug_rate.retain(|_, t| now.saturating_sub(*t) < 600_000);
        }
    }

    pub fn reconcile(&mut self, now: u64, obs: Vec<Observation>, ran: &[&str]) {
        // A catalog group's members get no per-process new-program or
        // long-running info (the group is judged as one).
        let obs = celador_core::classify::drop_grouped_info(obs, self.sampler.table());
        let obs = self.judge_obs(obs);
        // One finding per process (checks::overlap): the process checks'
        // observations wait for the profile checks', which proc_tick runs
        // next; the two are reconciled together.
        if ran == celador_core::checks::process::CHECKS {
            self.proc_obs = Some(obs);
            return;
        }
        if ran == celador_core::checks::profile::CHECKS {
            if let Some(fixed) = self.proc_obs.take() {
                return self.reconcile_procs(now, fixed, obs);
            }
        }
        self.reconcile_judged(now, obs, ran);
    }

    fn reconcile_judged(&mut self, now: u64, obs: Vec<Observation>, ran: &[&str]) {
        let ctx = Ctx { uptime_s: now.saturating_sub(self.boot_ms) / 1000, table: self.sampler.table() };
        let evs = self.store.reconcile(now, obs, ran, &ctx);
        self.emit(evs);
    }

    /// The process checks and the profile checks of one tick, both already
    /// judged: after ignores, a profile check and a fixed check about the
    /// same process fold into one finding (checks::overlap), then each list
    /// is reconciled with its own checks.
    fn reconcile_procs(&mut self, now: u64, mut fixed: Vec<Observation>, mut prof: Vec<Observation>) {
        use celador_core::checks::{overlap, process, profile};
        let ctx = Ctx { uptime_s: now.saturating_sub(self.boot_ms) / 1000, table: self.sampler.table() };
        fixed.retain(|o| !self.store.ignored(o, &ctx));
        prof.retain(|o| !self.store.ignored(o, &ctx));
        overlap::fold(&mut fixed, &mut prof, &self.store.open);
        let mut evs = self.store.reconcile(now, fixed, process::CHECKS, &ctx);
        evs.extend(self.store.reconcile(now, prof, profile::CHECKS, &ctx));
        self.emit(evs);
    }

    /// At start: close restored crash and crash_loop findings whose latest
    /// report is older than the report window before this start (an older
    /// build's judgment must not outlive the update for its ttl).
    pub fn close_stale_restored_reports(&mut self) {
        let mtime = |p: &str| std::fs::metadata(p).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_millis() as u64);
        let ids = celador_core::checks::reports::stale_restored(&self.store.open, self.started_ms, &self.cfg, &mtime);
        if ids.is_empty() {
            return;
        }
        let now = sys::now_ms();
        let mut evs = Vec::new();
        for id in &ids {
            evs.extend(self.store.close(id, now, "stale"));
        }
        self.state_dirty = true;
        self.emit(evs);
    }

    /// At start: re-classify restored unclean_end and shutdown_stall errors
    /// with the current code from the evidence their detail records. One
    /// the current code calls info closes as `reclassified` (the close event
    /// names the new verdict) and the info takes its place; the postmortem
    /// file stays as written.
    pub fn reclassify_restored_ends(&mut self) {
        // A shutdownStall report is known by its name: no file is read here.
        let rs = celador_core::session::rejudge_restored(&self.store.open, &self.cfg, &|_| None);
        let now = sys::now_ms();
        for r in rs {
            let evs = celador_core::session::close_rejudged(&mut self.store, now, &r);
            self.emit(evs);
            if let Some(msg) = r.info {
                self.info("info", msg);
            }
            if let Some((o, seen_ms)) = r.finding {
                let fp = o.fingerprint();
                self.add_event_findings(now, vec![o]);
                // It ends when the restored finding would have.
                if let Some(f) = self.store.open.iter_mut().find(|f| f.fp == fp) {
                    f.seen_ms = f.seen_ms.min(seen_ms);
                }
            }
            self.state_dirty = true;
        }
    }

    pub fn add_event_findings(&mut self, now: u64, obs: Vec<Observation>) {
        let obs = self.judge_obs(obs);
        let ctx = Ctx { uptime_s: now.saturating_sub(self.boot_ms) / 1000, table: self.sampler.table() };
        let evs = self.store.add_events(now, obs, &ctx);
        self.emit(evs);
    }

    pub fn next_deadline(&self) -> u64 {
        let mut d = self.next_sys.min(self.next_proc).min(self.next_flush).min(self.next_minute).min(self.next_ping).min(self.next_rescan).min(self.next_config).min(self.tier_deadline()).min(self.hk_deadline());
        if self.cfg.gateway_enabled {
            d = d.min(self.next_gw);
        }
        if let Some(g) = &self.gw {
            d = d.min(g.deadline_up);
        }
        if self.logstream.is_none() && self.logstream_retry_up > 0 {
            d = d.min(self.logstream_retry_up);
        }
        if self.classify_prev.is_some() {
            d = d.min(self.classify_deadline_up);
        }
        let now = sys::now_ms();
        if self.state.pause_until_ms > now && self.state.pause_until_ms != u64::MAX {
            d = d.min(up_ms() + (self.state.pause_until_ms - now));
        }
        d
    }

    pub fn run(&mut self) -> i32 {
        let mut evs = vec![kq::empty_event(); MAX_EVENTS_PER_WAKE];
        loop {
            let up = up_ms();
            let wait = self.next_deadline().saturating_sub(up);
            let n = self.kq.wait(&mut evs, Some(wait));
            let t0 = up_ms();
            let cpu0 = sys::thread_cpu_ns();
            let pg0 = sys::self_pageins();
            self.own_cpu.mark(t0, cpu0);
            for ev in evs.iter().take(n) {
                let kind = ev.udata as usize >> 32;
                let val = ev.udata as usize & 0xffff_ffff;
                match kind {
                    K_LISTEN => self.on_accept(val),
                    K_CLIENT => self.on_client(val as i32, ev.filter),
                    K_REPORT => self.on_report_dir(),
                    K_LOGSTREAM => self.on_logstream(),
                    K_GATEWAY => self.on_gateway(ev.filter),
                    K_WAKE => self.on_workers(),
                    K_SIGNAL => {
                        let sig = ev.ident as i32;
                        self.clean_stop(if sig == libc::SIGTERM { "stopped by launchd (SIGTERM)" } else { "stopped by a signal" });
                        self.info("info", format!("Celador stopping (signal {sig})"));
                        self.exit_code = Some(0);
                    }
                    _ => {}
                }
                if self.exit_code.is_some() {
                    break;
                }
            }
            if self.exit_code.is_none() {
                self.on_timers();
            }
            self.busy_until_up = up_ms();
            let cpu1 = sys::thread_cpu_ns();
            self.own_cpu.mark(self.busy_until_up, cpu1);
            let busy = self.busy_until_up.saturating_sub(t0);
            if busy > 1000 {
                // Its own CPU time and page-ins say how much of it was
                // Celador computing and how much waiting on the system.
                let pg = sys::self_pageins().saturating_sub(pg0);
                self.health.mark("event loop busy", sys::now_ms(), format!("{busy} ms in one iteration, {} ms of it own CPU, {pg} own page-ins", cpu1.saturating_sub(cpu0) / 1_000_000));
            }
            if let Some(code) = self.exit_code {
                self.shutdown();
                return code;
            }
        }
    }

    fn on_timers(&mut self) {
        let now = sys::now_ms();
        let up = up_ms();
        // Sleep/wake: the uptime clock stops while asleep, the wall clock
        // doesn't. A jump resets every sustained timer (and the grace).
        let (w0, u0) = self.last_wall_up;
        if w0 > 0 && now.saturating_sub(w0) > up.saturating_sub(u0) + 10_000 {
            self.reset_pending = true;
            self.sysc.reset_timers();
            self.late_streak = 0;
            // The full reset includes the screen signal's miss counts.
            for c in self.clients.values_mut() {
                c.misses = 0;
            }
            // Sleep is not a gateway stall (verify 2026-11-18, f60).
            self.gwc.on_wake(now, up);
            self.info("info", format!("The Mac woke (asleep about {})", celador_core::util::fmt_duration((now - w0 - (up - u0)) / 1000)));
        }
        self.last_wall_up = (now, up);
        if self.state.pause_until_ms != 0 && self.state.pause_until_ms <= now {
            self.resume("the pause ended by itself");
        }
        if let Some((_, _, _)) = &self.classify_prev {
            if up >= self.classify_deadline_up {
                self.finish_classify();
            }
        }
        if up >= self.next_config {
            self.next_config = up + 3_000;
            let p = self.paths.config.clone();
            self.w.io(IoJob::ConfigCheck { path: p });
        }
        if up >= self.next_sys {
            let late = up - self.next_sys;
            // Lateness Celador caused itself is what its event thread spent
            // computing since the deadline (its CPU clock); time it spent
            // waiting on the system (blocked in kernel calls, paging in,
            // given no CPU) is not Celador's own busy time.
            let own_cpu_ms = self.own_cpu.since(self.next_sys, sys::thread_cpu_ns());
            self.next_sys = up + self.interval(self.cfg.sys_interval_s, now);
            self.sys_tick(now, up, late, own_cpu_ms);
        }
        if up >= self.next_proc {
            self.next_proc = up + self.interval(self.cfg.proc_interval_s, now);
            self.proc_tick(now);
        }
        if up >= self.next_minute {
            let mins = if self.last_minute_up == 0 { 1.0 } else { (up - self.last_minute_up) as f64 / 60_000.0 };
            self.last_minute_up = up;
            self.next_minute = up + 60_000;
            self.minute_tick(now, mins);
        }
        if up >= self.next_ping {
            self.next_ping = up + self.cfg.app_ping_s * 1000;
            self.ping_apps(up, now);
        }
        if self.cfg.gateway_enabled && up >= self.next_gw {
            self.next_gw = up + self.cfg.gateway_interval_s * 1000;
            if !self.paused(now) {
                let files: Vec<(u32, String)> = self
                    .cfg
                    .watched_uids
                    .iter()
                    .filter_map(|&u| sys::home_of(u).map(|h| (u, celador_core::util::expand_home(&self.cfg.gateway_heartbeat_file, &h))))
                    .collect();
                self.gw_beats_pending = self.w.io(IoJob::GatewayState { files });
                self.gateway_start(up);
            }
        }
        if let Some(g) = &self.gw {
            if up >= g.deadline_up {
                self.gateway_done(Err(format!("no HTTP response within {} ms", self.cfg.gateway_timeout_ms)));
            }
        }
        if self.logstream.is_none() && self.logstream_retry_up > 0 && up >= self.logstream_retry_up {
            self.logstream_retry_up = 0;
            self.start_logstream();
        }
        if up >= self.next_rescan {
            self.next_rescan = up + 300_000;
            self.rescan();
        }
        self.tier_timers(up, now);
        self.hk_timers(up, now);
        if up >= self.next_flush {
            self.next_flush = up + self.cfg.flush_interval_s * 1000;
            self.flush(false);
        }
        if let Some((tag, sent)) = self.flush_sent_up {
            if up.saturating_sub(sent) > self.cfg.flush_deadline_ms {
                self.health.mark("record flush late", now, format!("flush {tag} not done after {} ms", up - sent));
                self.flush_sent_up = None;
            }
        }
        self.save_dirty();
    }

    /// Start a best-effort flush of the record on the I/O thread.
    pub fn flush(&mut self, urgent: bool) {
        self.flush_tag += 1;
        self.session.last_sample_ms = self.last_sys.t_ms.max(self.session.last_sample_ms);
        self.session_dirty = true;
        if self.w.io(IoJob::Flush { tag: self.flush_tag }) {
            if urgent || self.flush_sent_up.is_none() {
                self.flush_sent_up = Some((self.flush_tag, up_ms()));
            }
        } else {
            self.health.mark("I/O queue full", sys::now_ms(), "a record flush was deferred".into());
        }
    }

    pub fn save_dirty(&mut self) {
        self.save_verdicts();
        if self.state_dirty || self.store.dirty {
            let bytes = json::to_string(&self.state.to_json(&self.store)).into_bytes();
            if self.w.io(IoJob::Write { path: self.paths.state.clone(), bytes, mode: 0o640 }) {
                self.state_dirty = false;
                self.store.dirty = false;
            }
        }
        if self.session_dirty {
            let bytes = json::to_string(&self.session.to_json()).into_bytes();
            if self.w.io(IoJob::Write { path: self.paths.session.clone(), bytes, mode: 0o640 }) {
                self.session_dirty = false;
            }
        }
        if self.suspended_dirty {
            let bytes = json::to_string(&self.suspended.to_json()).into_bytes();
            if self.w.io(IoJob::Write { path: self.paths.suspended.clone(), bytes, mode: 0o640 }) {
                self.suspended_dirty = false;
            }
        }
    }

    pub fn set_session_state(&mut self, st: &str) {
        if self.session.state != st {
            self.session.state = st.into();
            self.session_dirty = true;
        }
    }

    fn sys_tick(&mut self, now: u64, up: u64, late: u64, own_cpu_ms: u64) {
        if self.paused(now) {
            return;
        }
        let t0 = sys::uptime_ns();
        // Daemon starved: more than late_ms late, three in a row, not
        // explained by the CPU time Celador's own thread used.
        let (streak, self_late) = celador_core::emergency::starved_tick(self.late_streak, late, own_cpu_ms, &self.cfg);
        self.late_streak = streak;
        if self_late {
            self.health.mark("timer late because Celador was busy", now, format!("{late} ms, {own_cpu_ms} ms of it own CPU"));
        }
        let nprocs = self.sampler.table().len() as u32;
        let mut s = self.sysr.read(now, sys::uptime_ns(), late.min(u32::MAX as u64) as u32, nprocs);
        if self.cfg.dev && self.emergency.injected.pressure {
            // Dev only (`dev_inject pressure`): memory pressure reads critical.
            s.pressure = Some(4);
        }
        if up >= self.power_next_up {
            self.power_next_up = up + self.cfg.power_poll_s * 1000;
            self.poll_power();
        }
        s.power = self.power.0;
        s.low_power = self.power.1;
        s.new_per_s = self.sampler.new_per_s;
        let flags = (self.alert(now) as u8) | (((self.emergency.phase != Phase::Normal) as u8) << 1);
        if !self.w.io(IoJob::Sys(celador_core::ring::SysRec::from_sample(&s, flags))) {
            self.health.mark("I/O queue full", now, "a system sample was not recorded".into());
        }
        let mut notes = Vec::new();
        let mut ev = self.sysc.eval(&s, &self.cfg, &mut notes);
        if who::wanted(&ev.obs) {
            let (m, c) = self.top_groups(now);
            who::annotate(&mut ev.obs, &m, &c);
        }
        self.prof_fold_sys(&s, now);
        self.last_sys = s;
        self.reconcile(now, ev.obs, celador_core::checks::system::CHECKS);
        self.debug(notes);
        self.sys_us_last = (sys::uptime_ns() - t0) / 1000;
        self.lat_sys.record(self.sys_us_last, nprocs);
        self.emergency_tick(now, up);
    }

    /// The top contributor groups for memory and CPU, built at most once per
    /// process sample (read-only: grouping only, never the dev registry).
    pub fn top_groups(&mut self, now: u64) -> (Vec<Who>, Vec<Who>) {
        if let Some((t, m, c)) = &self.who {
            if *t == self.proc_ticks {
                return (m.clone(), c.clone());
            }
        }
        let pol = KillPolicy { self_pid: self.self_pid, protect: self.cfg.protect.clone(), dev: false, registered: Default::default() };
        let table = self.sampler.table();
        let groups = celador_core::groups::build(table, &self.cfg, &pol, now);
        let accounts = &mut self.accounts;
        let mut name = |uid: u32| accounts.entry(uid).or_insert_with(|| sys::user_name(uid).unwrap_or_else(|| format!("user {uid}"))).clone();
        let m = who::top(&groups, table, Resource::Memory, who::TOP, &mut name);
        let c = who::top(&groups, table, Resource::Cpu, who::TOP, &mut name);
        self.who = Some((self.proc_ticks, m.clone(), c.clone()));
        (m, c)
    }

    /// The menu bar panel's share list (`top`'s `groups`): every account's
    /// and root's contributor groups, merged by name and account, the top
    /// `SHARE_GROUPS` by CPU and by memory. Built only when a client asks
    /// for `top` (the panel asks while it is open), never on a timer.
    pub fn share_groups(&mut self, now: u64) -> J {
        let pol = KillPolicy { self_pid: self.self_pid, protect: self.cfg.protect.clone(), dev: false, registered: Default::default() };
        let table = self.sampler.table();
        let groups = celador_core::groups::build(table, &self.cfg, &pol, now);
        let accounts = &mut self.accounts;
        let mut name = |uid: u32| accounts.entry(uid).or_insert_with(|| sys::user_name(uid).unwrap_or_else(|| format!("user {uid}"))).clone();
        let m = who::top(&groups, table, Resource::Memory, SHARE_GROUPS, &mut name);
        let c = who::top(&groups, table, Resource::Cpu, SHARE_GROUPS, &mut name);
        let restricted = table.iter().filter(|p| p.restricted).count();
        // Each line's processes the panel's hero may offer to force quit
        // with `force_quit`: what `force_quit` itself would allow (outside
        // the never-kill and protect lists; in dev mode only registered test
        // processes), of root or a watched account.
        let (policy, never, watched) = (&self.policy, &self.cfg.never_kill_paths, &self.cfg.watched_uids);
        let may = |p: &Proc| policy.check(p).is_ok() && !never.iter().any(|x| !x.is_empty() && p.path.starts_with(x.as_str())) && (p.uid == 0 || watched.contains(&p.uid));
        let line = |w: &who::Who, r: Resource| {
            let (idx, n) = who::procs(w, &groups, table, r, now, who::PROCS, &may);
            let ps: Vec<&Proc> = idx.iter().map(|&i| &table[i]).collect();
            who::to_json_with(w, &ps, n, now)
        };
        json::obj(vec![
            ("cpu", json::arr(c.iter().map(|w| line(w, Resource::Cpu)).collect())),
            ("memory", json::arr(m.iter().map(|w| line(w, Resource::Memory)).collect())),
            ("processes", json::u(table.len() as u64)),
            ("not_readable", json::u(restricted as u64)),
        ])
    }

    /// The resource a suspected or confirmed hang names its top groups for:
    /// the resource signal, else memory at warn or worse, else CPU when the
    /// load is above its warning level, else memory.
    fn hang_resource(&self) -> Resource {
        if let Some(r) = self.emergency.last_signals.resource() {
            return r;
        }
        let s = &self.last_sys;
        if matches!(s.pressure, Some(2) | Some(4)) {
            return Resource::Memory;
        }
        if s.load1().is_some_and(|l| l > self.cfg.load_warn_factor * s.ncpu as f64) {
            return Resource::Cpu;
        }
        Resource::Memory
    }

    /// ". Top memory: …" for an event, or nothing.
    fn top_suffix(&self) -> String {
        match &self.emergency_top {
            Some((r, w)) if !w.is_empty() => format!(". {}", who::detail(w, *r)),
            _ => String::new(),
        }
    }

    pub fn sample_procs(&mut self, now: u64) {
        let leak_step = (self.cfg.leak_s * 1000 / 6).max(1000);
        self.sampler.budget_ms = self.cfg.proc_budget_ms;
        self.sampler.sample(now, sys::uptime_ns(), leak_step);
        let notes = std::mem::take(&mut self.sampler.notes);
        if !notes.is_empty() {
            self.debug(notes);
        }
    }

    fn proc_tick(&mut self, now: u64) {
        if self.paused(now) {
            return;
        }
        let t0 = sys::uptime_ns();
        let mut parts = TickParts { t_ms: now, us: [0; 6], pass: Default::default() };
        let mut mark = t0;
        let mut lap = |i: usize, parts: &mut TickParts| {
            let t = sys::uptime_ns();
            parts.us[i] = t.saturating_sub(mark) / 1000;
            mark = t;
        };
        let a0 = celador_core::ffi::alloc::allocations();
        self.sample_procs(now);
        self.sample_allocs = (celador_core::ffi::alloc::allocations() - a0) as u64;
        lap(0, &mut parts);
        parts.pass = self.sampler.pass;
        self.prof_fold(now);
        lap(1, &mut parts);
        {
            let table = self.sampler.table();
            celador_core::ring::pick_top(table, &mut self.top_scratch, &mut self.top_idx);
            let mut b = self.proc_buf.take().unwrap_or_else(|| Box::new([0u8; celador_core::ring::PROC_SLOT]));
            celador_core::ring::encode_proc(now, self.sampler.restricted, table, &self.top_idx, &mut b);
            if !self.w.io(IoJob::Proc(b)) {
                self.health.mark("I/O queue full", now, "a process sample was not recorded".into());
            }
        }
        lap(2, &mut parts);
        if self.proc_ticks.is_multiple_of(4) {
            // The launchd job list costs ~3 ms (one IPC round trip).
            let jobs = celador_core::ffi::launch::jobs();
            self.jobs_seen = jobs.len();
            self.job_pids = jobs.iter().filter_map(|j| j.pid).collect();
            self.job_labels = jobs.iter().filter_map(|j| j.pid.map(|p| (p, j.label.clone()))).collect();
            // A failing job with no known plist may be new: rescan the
            // launchd folders now instead of at the next 5-minute rescan,
            // once per such label.
            let mut new_label = false;
            for j in jobs.iter().filter(|j| j.last_exit != 0) {
                if !self.items.iter().any(|i| i.label == j.label) && self.rescanned_for.len() < 512 && self.rescanned_for.insert(j.label.clone()) {
                    new_label = true;
                }
            }
            if new_label {
                self.next_rescan = up_ms();
            }
            // A job an open tier finding covers (WTF: its program is
            // missing) gets no second finding.
            let covered: HashSet<String> = self.store.open.iter().filter(|f| f.check == celador_core::tier::CHECK && !f.label.is_empty()).map(|f| f.label.clone()).collect();
            let obs = self.jobc.eval(now, &jobs, &self.items, &self.cfg, &covered);
            self.reconcile(now, obs, celador_core::checks::jobs::CHECKS);
            self.poll_job_runs(now);
        }
        lap(3, &mut parts);
        // Catalog groups (the iOS Simulator), decided once per process and
        // catalog load.
        celador_core::classify::mark_groups(self.sampler.table_mut(), &self.tiers.catalog, self.tiers.catalog_loaded_ms + 1);
        // Local model servers (catalog `model_server`), decided once per
        // process and catalog load; judged against the memory pressure.
        celador_core::classify::mark_model_servers(self.sampler.table_mut(), &self.tiers.catalog, &self.cfg, self.tiers.catalog_loaded_ms + 1);
        self.procc.pressure = self.last_sys.pressure;
        let ctx = celador_core::checks::process::ProcCtx { known: &self.known, job_pids: &self.job_pids, self_pid: self.self_pid };
        let obs = self.procc.eval(now, self.sampler.table_mut(), &self.cfg, &ctx);
        lap(4, &mut parts);
        let us = (sys::uptime_ns() - t0) / 1000;
        self.sample_us_last = us;
        self.sample_us_max = self.sample_us_max.max(us);
        let np = self.sampler.table().len() as u32;
        self.lat_proc.record(us, np);
        self.lat_proc_sample.record(parts.us[0], np);
        self.health.sample((us / 1000) as u32);
        self.proc_ticks += 1;
        self.reconcile(now, obs, celador_core::checks::process::CHECKS);
        self.prof_checks(now);
        // Held for the profile checks' reconcile; if that didn't take them,
        // on their own.
        if let Some(obs) = self.proc_obs.take() {
            self.reconcile_judged(now, obs, celador_core::checks::process::CHECKS);
        }
        self.prune_suspended(now);
        self.w.io(IoJob::LogPoll);
        lap(5, &mut parts);
        self.tick_last = parts;
        if parts.total_us() >= self.tick_max.total_us() {
            self.tick_max = parts;
        }
        self.health.tick(parts, self.cfg.degraded_sample_ms);
    }

    fn minute_tick(&mut self, now: u64, mins: f64) {
        if self.paused(now) {
            return;
        }
        // Idle holders, every 10 minutes (read-only: grouping only).
        self.minutes += 1;
        if self.minutes % 10 == 1 {
            let pol = celador_core::emergency::KillPolicy { self_pid: self.self_pid, protect: self.cfg.protect.clone(), dev: false, registered: Default::default() };
            let table = self.sampler.table();
            let groups = celador_core::groups::build(table, &self.cfg, &pol, now);
            let labels = &self.job_labels;
            let obs = celador_core::groups::idle_holders(table, &groups, &self.cfg, now, self.last_sys.mem_total, &|pid| labels.get(&pid).cloned());
            self.reconcile(now, obs, &["idle_holder"]);
        }
        // Kanban workers lost within this minute (from the gateway's log).
        let lost = std::mem::take(&mut self.workers_lost);
        let obs: Vec<_> = lost.into_iter().filter_map(|(uid, n)| celador_core::checks::gateway::workers_lost(uid, n, now, &self.cfg)).collect();
        if !obs.is_empty() {
            self.add_event_findings(now, obs);
        }
        // New log files (a new day's log, a new agent) are followed within
        // a minute; the glob is cheap and runs on the I/O thread's terms.
        let targets = self.log_targets();
        self.w.io(IoJob::LogTargets(targets));
        self.prof_minute(now, mins);
        let mut notes = Vec::new();
        let jp = self.prof.judged.clone();
        let min_minutes = self.cfg.log_profile_min_minutes as f32;
        let obs = self.logc.eval_minute(mins, &self.cfg, &mut notes, &|k| jp.log_rate(k, min_minutes).map(|r| r as f64));
        self.reconcile(now, obs, celador_core::checks::logs::CHECKS);
        self.debug(notes);
        // Celador's own health, shown apart from the machine's findings.
        let reasons = self.health.reasons(now, &self.cfg);
        let obs: Vec<Observation> = if reasons.is_empty() {
            vec![]
        } else {
            vec![Observation::new("celador_health", "celador", Level::Warning, format!("Celador degraded: {}", reasons.join("; ")))]
        };
        self.reconcile(now, obs, &["celador_health"]);
        // Log stream cost.
        if let Some(ls) = &self.logstream {
            if let Some(u) = celador_core::ffi::proc::rusage(ls.child.id() as i32, sys::timebase()) {
                self.logstream_cpu_ns = u.cpu_ns;
            }
        }
    }

    fn ping_apps(&mut self, up: u64, now: u64) {
        if self.paused(now) {
            return;
        }
        let mut lines: Vec<(i32, String)> = Vec::new();
        for (fd, c) in self.clients.iter_mut() {
            if !c.app {
                continue;
            }
            if let Some((_, sent)) = c.ping {
                if up.saturating_sub(sent) >= self.cfg.app_ping_s * 1000 - 50 {
                    c.misses += 1;
                    c.ping = None;
                }
            }
            self.ping_seq += 1;
            c.ping = Some((self.ping_seq, up));
            lines.push((*fd, celador_core::protocol::push("ping", json::obj(vec![("seq", json::u(self.ping_seq)), ("timeout_s", json::u(self.cfg.app_ping_s))]))));
        }
        for (fd, l) in lines {
            self.send(fd, &l);
        }
    }

    /// Power source and Low Power Mode, recorded once when either changes.
    fn poll_power(&mut self) {
        use celador_core::ffi::power;
        if let Some(line) = self.powerw.update(power::source(), power::low_power_mode()) {
            self.info("info", line);
        }
        self.power = self.powerw.current();
    }

    /// Every change of the account on screen is recorded; 3 or more within
    /// 5 minutes is "repeated account switching" (info, not a signal).
    fn on_account_switch(&mut self, from: Option<u32>, to: Option<u32>) {
        let name = |u: Option<u32>| match u {
            None | Some(0) => "the login window".to_string(),
            Some(u) => sys::user_name(u).map(|n| format!("{n} ({u})")).unwrap_or_else(|| format!("user {u}")),
        };
        let lines = self.accountw.switched(sys::now_ms(), &name(from), &name(to), self.cfg.account_switch_count, self.cfg.account_switch_window_s);
        for l in lines {
            self.info("info", l);
        }
    }

    /// The screen signal's input: the app in the console session.
    fn screen(&mut self) -> Screen {
        let cu = sys::console_uid();
        if cu != self.console_uid {
            if self.console_uid.is_some() {
                // Only the screen signal starts again (SPEC "Signals"): the
                // app in the console session changes. Nothing else resets.
                self.account_switch_pending = true;
                for c in self.clients.values_mut() {
                    c.misses = 0;
                }
                self.on_account_switch(self.console_uid, cu);
            }
            self.console_uid = cu;
        }
        let Some(cu) = cu.filter(|&u| u != 0) else { return Screen::Unavailable };
        let apps: Vec<&Client> = self.clients.values().filter(|c| c.app && c.uid == cu).collect();
        if apps.is_empty() {
            return Screen::Unavailable;
        }
        let m = apps.iter().map(|c| c.misses).min().unwrap_or(0);
        if m > 0 {
            Screen::Missed(m)
        } else {
            Screen::Answering
        }
    }

    fn emergency_tick(&mut self, now: u64, up: u64) {
        let screen = self.screen();
        if let Some((t, _)) = &self.distress_report {
            if up.saturating_sub(*t) > self.cfg.reports_signal_s * 1000 {
                self.distress_report = None;
            }
        }
        let s = self.last_sys;
        let i = Inputs {
            now_ms: now,
            up_ms: up,
            pressure: s.pressure,
            load1: s.load1(),
            ncpu: s.ncpu,
            mem_total: s.mem_total,
            mem_available: s.mem_available,
            screen,
            late_streak: self.late_streak,
            report: self.distress_report.as_ref().map(|x| x.1.clone()),
            reset: std::mem::take(&mut self.reset_pending),
            account_switched: std::mem::take(&mut self.account_switch_pending),
        };
        let was = self.emergency.phase;
        let actions = {
            let table = self.sampler.table_mut();
            self.emergency.evaluate(&i, table, &self.cfg, &self.known, &self.policy)
        };
        self.emergency_top = if self.emergency.phase != Phase::Normal {
            let r = self.hang_resource();
            let (m, c) = self.top_groups(now);
            Some((r, if r == Resource::Memory { m } else { c }))
        } else {
            None
        };
        for a in actions {
            self.on_emergency_action(now, a);
        }
        // Session state follows the emergency phase.
        let st = match self.emergency.phase {
            Phase::Incident => "emergency",
            Phase::Suspect => "suspect",
            Phase::Normal => "running",
        };
        self.set_session_state(st);
        if was != self.emergency.phase {
            self.next_sys = self.next_sys.min(up + self.cfg.alert_interval_s * 1000);
            self.next_proc = self.next_proc.min(up + self.cfg.alert_interval_s * 1000);
            self.push_state();
        }
    }

    fn emergency_finding(&mut self, now: u64) {
        let summary = self.emergency.summary();
        let detail = match &self.emergency_top {
            Some((r, w)) if !w.is_empty() => format!("{summary} · {}", who::detail(w, *r)),
            _ => summary.clone(),
        };
        let o = Observation::new("emergency", "machine", Level::Error, summary).detail(detail).ttl(self.cfg.emergency_ttl_s);
        self.add_event_findings(now, vec![o]);
        self.state.last_emergency = Some(self.emergency_json());
        self.state_dirty = true;
    }

    fn on_emergency_action(&mut self, now: u64, a: Action) {
        match a {
            Action::Suspect { reason } => {
                let distress = self.emergency.last_signals.distress();
                let e = Event::new(now, if distress { Level::Warning } else { Level::Info }, "emergency", format!("Possible hang: {reason}{}", self.top_suffix()));
                self.emit(vec![e]);
                if distress {
                    let mut o = Observation::new("possible_hang", "machine", Level::Warning, format!("Possible hang: {reason}"));
                    if let Some((r, w)) = self.emergency_top.as_ref().filter(|x| !x.1.is_empty()) {
                        o.title = format!("{}; {}", o.title, who::short(w));
                        o.detail = who::detail(w, *r);
                    }
                    self.reconcile(now, vec![o], &[]);
                }
            }
            Action::SuspectCleared { reason, lasted_s } => {
                let e = Event::new(now, Level::Info, "emergency", format!("Suspected emergency cleared after {} without confirming: {reason}", celador_core::util::fmt_duration(lasted_s)));
                self.emit(vec![e]);
                let ids: Vec<String> = self.store.open.iter().filter(|f| f.check == "possible_hang").map(|f| f.id.clone()).collect();
                for id in ids {
                    let ev = self.store.close(&id, now, "cleared");
                    self.emit(ev);
                }
            }
            Action::NoResource { reason } => {
                let o = Observation::new("screen_hang", "screen", Level::Error, "Screen not responding, no resource under pressure".into())
                    .detail(format!("{reason}. Nothing was force quit or suspended: no resource is under pressure, so stopping processes would relieve nothing."))
                    .ttl(3600);
                self.add_event_findings(now, vec![o]);
            }
            Action::Confirmed { incident, resource, reason, continued } => {
                let mode = self.cfg.emergency_mode_name();
                let e = Event::new(
                    now,
                    Level::Error,
                    "emergency",
                    format!(
                        "Emergency {} (incident {incident}, {} pressure, mode {mode}): {reason}{}",
                        if continued { "confirmed again" } else { "confirmed" },
                        resource.name(),
                        self.top_suffix()
                    ),
                );
                self.emit(vec![e]);
                self.emergency_finding(now);
            }
            Action::Flush => self.flush(true),
            Action::Act(groups) => {
                let mut evs = Vec::new();
                let incident = self.emergency.incident.as_ref().map(|x| x.id).unwrap_or(0);
                let mut done = Vec::new();
                for mut g in groups {
                    for t in g.targets.iter_mut() {
                        t.result = self.signal_verified(t.pid, t.start_us, &t.path, t.uid, g.op);
                        evs.push(Event::new(
                            now,
                            Level::Error,
                            "emergency",
                            format!(
                                "{} {} (pid {}, user {}, {:.0}% CPU, {} MB) in group {} [{}; group {}, {:.0}% of the pressured resource]: {} — {}",
                                g.op.verb(),
                                t.name,
                                t.pid,
                                t.uid,
                                t.cpu_pct,
                                t.mem_mb,
                                g.name,
                                g.how,
                                celador_core::util::fmt_bytes(g.mem),
                                g.share * 100.0,
                                g.why,
                                t.result
                            ),
                        ));
                        if g.op == Op::Suspend && t.result.starts_with("suspended") {
                            self.suspended.items.push(Suspended {
                                pid: t.pid,
                                start_us: t.start_us,
                                path: t.path.clone(),
                                name: t.name.clone(),
                                uid: t.uid,
                                group: g.name.clone(),
                                group_key: g.key.clone(),
                                incident,
                                t_ms: now,
                            });
                            self.suspended_dirty = true;
                        }
                    }
                    for h in &g.helpers {
                        evs.push(Event::new(now, Level::Info, "emergency", format!("counted toward group {} but never signalled: {h}", g.name)));
                    }
                    done.push(g);
                }
                if let Some(inc) = self.emergency.incident.as_mut() {
                    for g in done {
                        if let Some(x) = inc.acts.iter_mut().find(|x| x.key == g.key) {
                            *x = g;
                        }
                    }
                }
                self.emit(evs);
                self.emergency_finding(now);
                self.suspended_findings(now);
                self.flush(true);
            }
            Action::WouldAct(groups) => {
                let evs = groups
                    .iter()
                    .map(|g| {
                        Event::new(
                            now,
                            Level::Error,
                            "emergency",
                            format!(
                                "observe mode: would have {} group {} ({}; {} processes: {}) — {}",
                                g.op.verb(),
                                g.name,
                                g.how,
                                g.targets.len(),
                                g.targets.iter().map(|t| format!("{} ({})", t.name, t.pid)).collect::<Vec<_>>().join(", "),
                                g.why
                            ),
                        )
                    })
                    .collect();
                self.emit(evs);
                self.emergency_finding(now);
            }
            Action::NoContributor { resource, largest } => {
                let e = Event::new(
                    now,
                    Level::Error,
                    "emergency",
                    format!(
                        "{} pressure confirmed, no contributor above the floor; nothing force quit or suspended. Largest groups: {}",
                        resource.name(),
                        largest.iter().map(|(n, s)| format!("{n} {s}")).collect::<Vec<_>>().join(", ")
                    ),
                );
                self.emit(vec![e]);
                self.emergency_finding(now);
            }
            Action::Respawned { group, pid, name, path } => {
                // The launchd job that restarted it: from the plist inventory,
                // else from launchd's own job list (a plist added since the
                // last rescan).
                let label = self
                    .items
                    .iter()
                    .find(|it| it.program == path)
                    .map(|it| it.label.clone())
                    .or_else(|| self.job_labels.get(&pid).cloned())
                    .or_else(|| {
                        // Rare (a respawn): ask launchd now rather than wait
                        // for the next job-list refresh.
                        celador_core::ffi::launch::jobs().into_iter().find(|j| j.pid == Some(pid)).map(|j| j.label)
                    })
                    .unwrap_or_default();
                let job = if label.is_empty() { "no launchd job found for it".to_string() } else { format!("restarted by launchd job {label}") };
                let e = Event::new(now, Level::Warning, "emergency", format!("{name} (pid {pid}, group {group}) came back after it was force quit ({job}); not force quit again in this incident"));
                self.emit(vec![e]);
                if !label.is_empty() {
                    let o = Observation::new("respawn", &name, Level::Warning, format!("{name} came back after an emergency force quit ({job})")).label(&label).action("disable").ttl(3600);
                    self.add_event_findings(now, vec![o]);
                }
            }
            Action::Stopped { why } => {
                let e = Event::new(now, Level::Error, "emergency", format!("Emergency response stopped: {why}"));
                self.emit(vec![e]);
                self.emergency_finding(now);
            }
            Action::Closed { incident } => {
                let summary = self.emergency.summary();
                self.info("emergency", format!("Emergency incident {incident} closed ({} s below the recovery levels): {summary}", self.cfg.recovery_s));
                self.state.last_emergency = Some(self.emergency_json());
                self.state_dirty = true;
                self.suspended_findings(now);
            }
        }
    }

    pub fn emergency_json(&self) -> J {
        let Some(inc) = &self.emergency.incident else { return J::Null };
        let g = |v: &[celador_core::emergency::GroupAct]| {
            json::arr(
                v.iter()
                    .map(|g| {
                        json::obj(vec![
                            ("group", json::s(&g.name)),
                            ("how", json::s(&g.how)),
                            ("op", json::s(g.op.verb())),
                            ("tier", json::u(g.tier as u64)),
                            ("mem", json::u(g.mem)),
                            ("cpu_pct", json::n(g.cpu)),
                            ("why", json::s(&g.why)),
                            ("helpers", json::strs(&g.helpers)),
                            (
                                "processes",
                                json::arr(
                                    g.targets
                                        .iter()
                                        .map(|t| {
                                            json::obj(vec![
                                                ("pid", json::i(t.pid as i64)),
                                                ("name", json::s(&t.name)),
                                                ("path", json::s(&t.path)),
                                                ("uid", json::u(t.uid as u64)),
                                                ("cpu_pct", json::n(t.cpu_pct)),
                                                ("mem_mb", json::u(t.mem_mb)),
                                                ("result", json::s(&t.result)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                            ("t_ms", json::u(g.t_ms)),
                        ])
                    })
                    .collect(),
            )
        };
        json::obj(vec![
            ("incident", json::u(inc.id)),
            ("started_ms", json::u(inc.started_ms)),
            ("open", json::b(inc.open)),
            ("resource", json::s(inc.resource.map(|r| r.name()).unwrap_or(""))),
            ("reason", json::s(&inc.reason)),
            ("summary", json::s(&self.emergency.summary())),
            ("stopped", inc.stopped.as_deref().map(json::s).unwrap_or(J::Null)),
            ("acted", g(&inc.acts)),
            ("would_have", g(&inc.would)),
            ("unavailable", json::strs(&inc.unavailable)),
        ])
    }

    /// Re-read the process and signal it only if its start time, program
    /// path and user still match and the policy allows it.
    pub fn signal_verified(&mut self, pid: i32, start_us: u64, path: &str, uid: u32, op: Op) -> String {
        let sig = match op {
            Op::Kill => libc::SIGKILL,
            Op::Suspend => libc::SIGSTOP,
        };
        self.signal_checked(pid, start_us, path, uid, sig)
    }

    pub fn signal_checked(&mut self, pid: i32, start_us: u64, path: &str, uid: u32, sig: i32) -> String {
        let Some(k) = celador_core::ffi::proc::kinfo_of(pid) else { return "already gone".into() };
        let mut pb = [0u8; 4096];
        let cur_path = celador_core::ffi::proc::path(pid, &mut pb).unwrap_or("").to_string();
        if k.start_us != start_us {
            return "refused: the pid now belongs to another process (start time changed)".into();
        }
        if !path.is_empty() && cur_path != path {
            return format!("refused: its program path changed ({cur_path})");
        }
        if k.uid != uid {
            return format!("refused: its user changed ({})", k.uid);
        }
        let mut p = Proc::fake(pid, celador_core::ffi::proc::comm_str(&k.comm));
        p.ppid = k.ppid;
        p.uid = k.uid;
        p.start_us = k.start_us;
        p.path = std::sync::Arc::from(cur_path.as_str());
        p.name = std::sync::Arc::from(celador_core::util::basename(&cur_path));
        if sig != libc::SIGCONT {
            if let Err(e) = self.policy.check(&p) {
                return format!("refused: {e}");
            }
            if self.cfg.never_kill_paths.iter().any(|x| !x.is_empty() && cur_path.starts_with(x.as_str())) {
                return "refused: on the never-kill list".into();
            }
        }
        match sys::kill(pid, sig) {
            Ok(()) => match sig {
                libc::SIGKILL => "killed (SIGKILL)".into(),
                libc::SIGSTOP => "suspended (SIGSTOP)".into(),
                libc::SIGCONT => "resumed (SIGCONT)".into(),
                _ => format!("signal {sig} sent"),
            },
            Err(e) => format!("failed: {}", celador_core::ffi::net::strerror(e)),
        }
    }

    /// One finding per suspended group, open until it is resumed, force
    /// quit, or its processes exit by themselves. Error while the incident
    /// is open, a warning after.
    pub fn suspended_findings(&mut self, now: u64) {
        let open_inc = self.emergency.incident.as_ref().is_some_and(|i| i.open);
        let mut obs = Vec::new();
        for (name, key, members) in self.suspended.groups() {
            let when = celador_core::util::fmt_hm(members[0].t_ms);
            let o = Observation::new("suspended", &name, if open_inc { Level::Error } else { Level::Warning }, format!("Celador suspended {name} at {when}: Resume or Force quit"))
                .label(&key)
                .detail(format!(
                    "{} processes: {}. `celador act <id> resume {name}` or `celador act <id> force-quit {name}`",
                    members.len(),
                    members.iter().map(|s| format!("{} ({})", s.name, s.pid)).collect::<Vec<_>>().join(", ")
                ));
            let mut o = o.action("force-quit").action("resume");
            o.uid = members[0].uid;
            obs.push(o);
        }
        self.reconcile(now, obs, &["suspended"]);
    }

    /// Drop suspended processes that exited by themselves.
    fn prune_suspended(&mut self, now: u64) {
        if self.suspended.items.is_empty() {
            return;
        }
        let before = self.suspended.items.len();
        let mut gone = Vec::new();
        self.suspended.items.retain(|s| {
            let k = celador_core::ffi::proc::kinfo_of(s.pid).filter(|k| k.start_us == s.start_us && !k.zombie);
            match k {
                None => gone.push(format!("{} ({}) exited", s.name, s.pid)),
                Some(k) if !k.stopped => gone.push(format!("{} ({}) was resumed outside Celador", s.name, s.pid)),
                _ => {}
            }
            k.is_some_and(|k| k.stopped)
        });
        if self.suspended.items.len() != before {
            self.suspended_dirty = true;
            self.info("emergency", format!("no longer suspended, dropped from the list: {}", gone.join(", ")));
        }
        self.suspended_findings(now);
    }

    /// Resume (SIGCONT) or force quit every process of a suspended group,
    /// after the identity re-check. Changed or gone processes are dropped
    /// from the list and recorded, never signalled.
    pub fn release_group(&mut self, key: &str, kill: bool, uid: u32) -> Vec<String> {
        let items = self.suspended.take_group(key);
        self.suspended_dirty = true;
        let mut out = Vec::new();
        for s in items {
            let sig = if kill { libc::SIGKILL } else { libc::SIGCONT };
            let r = self.signal_checked(s.pid, s.start_us, &s.path, s.uid, sig);
            // A force-quit stopped process: wake it so it can die cleanly.
            if kill && r.starts_with("killed") {
                let _ = sys::kill(s.pid, libc::SIGCONT);
            }
            out.push(format!("{} ({}): {r}", s.name, s.pid));
        }
        let what = if kill { "force quit suspended group" } else { "resumed suspended group" };
        self.action_event(uid, format!("{what} {}: {}", key, out.join(", ")));
        let now = sys::now_ms();
        self.suspended_findings(now);
        out
    }

    pub fn resume_all_suspended(&mut self, why: &str) {
        let keys: Vec<String> = self.suspended.groups().into_iter().map(|g| g.1).collect();
        for k in keys {
            self.release_group(&k, false, u32::MAX);
        }
        if !self.suspended.items.is_empty() {
            self.suspended.items.clear();
            self.suspended_dirty = true;
        }
        let _ = why;
    }

    pub fn pause(&mut self, until: u64, label: &str, uid: u32) {
        self.resume_all_suspended("pause");
        self.state.pause_until_ms = until;
        self.state_dirty = true;
        self.sampler.reset();
        self.emergency = Emergency { injected: std::mem::take(&mut self.emergency.injected), next_id: self.emergency.next_id, ..Emergency::default() };
        self.late_streak = 0;
        self.stop_logstream();
        if let Some(g) = self.gw.take() {
            self.kq.del_read(g.probe.fd);
            self.kq.del_write(g.probe.fd);
            drop(g);
        }
        let ids: Vec<String> = self.store.open.iter().map(|f| f.id.clone()).collect();
        let _ = ids; // open findings stay, marked paused in the status
        self.set_session_state("paused");
        self.action_event(uid, format!("Paused {label}. No samples, checks, findings, pings or emergency response until it ends."));
        self.push_state();
    }

    pub fn resume(&mut self, why: &str) {
        self.state.pause_until_ms = 0;
        self.state_dirty = true;
        self.sampler.reset();
        self.sysc.reset_timers();
        self.procc = ProcChecks::default();
        // Reports that arrived during the pause are not news.
        let dirs = self.report_dirs.iter().map(|d| d.path.clone()).collect();
        self.w.io(IoJob::Reports { dirs, report: false, since_ms: 0 });
        let up = up_ms();
        self.next_sys = up;
        self.next_proc = up;
        if self.cfg.log_stream {
            self.start_logstream();
        }
        self.set_session_state("running");
        self.info("action", format!("Resumed ({why})."));
        self.push_state();
    }

    /// Write the clean-stop record (quit, update, SIGTERM) at once.
    pub fn clean_stop(&mut self, reason: &str) {
        self.session.clean_stop = reason.into();
        self.session.clean_stop_ms = sys::now_ms();
        self.session.last_sample_ms = self.last_sys.t_ms.max(self.session.last_sample_ms);
        self.session_dirty = true;
    }

    fn shutdown(&mut self) {
        self.flush(true);
        self.save_dirty();
        self.prof_save_today();
        self.stop_logstream();
        // Flush pending replies (e.g. the answer to `quit`).
        let fds: Vec<i32> = self.clients.keys().copied().collect();
        for fd in fds {
            if let Some(c) = self.clients.get_mut(&fd) {
                let _ = c.stream.set_nonblocking(false);
                let _ = c.stream.set_write_timeout(Some(std::time::Duration::from_millis(200)));
                use std::io::Write;
                let _ = c.stream.write_all(&c.wbuf);
                c.wbuf.clear();
            }
        }
        // Give the I/O thread a short deadline to finish its queue.
        let t0 = std::time::Instant::now();
        while self.w.depth() > 0 && t0.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        if !self.activated {
            let _ = std::fs::remove_file(&self.paths.sock);
        }
    }

    // ---------------- worker results ----------------

    fn on_workers(&mut self) {
        self.w.drain_wake();
        // Bounded: at most 256 results per wake.
        for _ in 0..256 {
            let Ok(d) = self.w.done.try_recv() else { break };
            self.on_done(d);
        }
    }

    fn on_done(&mut self, d: IoDone) {
        let now = sys::now_ms();
        match d {
            IoDone::Flushed { tag, ok, ms } => {
                if !ok {
                    self.health.mark("record flush failed", now, format!("fsync failed after {ms} ms"));
                }
                if self.flush_sent_up.is_some_and(|(t, _)| t <= tag) {
                    self.flush_sent_up = None;
                }
                if ms > self.cfg.flush_deadline_ms {
                    self.health.mark("record flush late", now, format!("{ms} ms"));
                }
            }
            IoDone::WriteFailed { path, err } => self.health.mark("failed write", now, format!("{path}: {err}")),
            IoDone::Reply { token, data } => {
                if let Some(p) = self.pending.remove(&token) {
                    let line = match data {
                        Ok(v) => celador_core::protocol::ok(&p.id, v),
                        Err(e) => celador_core::protocol::err(&p.id, &e),
                    };
                    self.send(p.fd, &line);
                }
            }
            IoDone::Logs { hits, files, bytes } => {
                self.log_files = files;
                let _ = bytes;
                for h in hits {
                    self.logc.register(&h.key, &h.display, &h.label, h.uid);
                    for _ in 0..h.matched.saturating_sub(1) {
                        self.logc.hit(&h.key, &h.display, "");
                    }
                    if h.matched > 0 {
                        let first = h.lines.first().cloned().unwrap_or_default();
                        self.logc.hit(&h.key, &h.display, &first);
                    }
                    if h.workers_lost > 0 {
                        *self.workers_lost.entry(h.uid.unwrap_or(u32::MAX)).or_default() += h.workers_lost;
                    }
                    if h.skipped > 0 {
                        self.logc.skipped(&h.key, &h.display, h.skipped);
                        self.health.mark("log fell behind and was skipped", now, format!("{}: {}", h.display, celador_core::util::fmt_bytes(h.skipped)));
                    }
                }
            }
            IoDone::Reports { new, unreadable } => {
                self.unreadable = unreadable;
                self.on_reports(now, new);
            }
            IoDone::Launchd(items, ids) => {
                self.items = items;
                self.plist_ids = ids;
                self.known = KnownServices::from_items(&self.items);
                for p in self.sampler.table_mut() {
                    p.st.known = None;
                }
                let targets = self.log_targets();
                self.w.io(IoJob::LogTargets(targets));
                self.prof_on_items(now);
            }
            IoDone::Profile(p) => self.prof_on_profile(p),
            IoDone::SeedFiles { files, jetsam, unreadable, stopped } => self.prof_on_seed_files(files, jetsam, unreadable, stopped),
            IoDone::Config { text } => self.on_config(now, text),
            IoDone::TierFiles { files, apps, dev_use } => self.tier_on_files(files, apps, dev_use),
            IoDone::Catalog(r) => self.tier_on_catalog(r),
            IoDone::GatewayState(beats) => {
                self.gw_beats = beats;
                self.gw_beats_pending = false;
                if self.gw.is_none() {
                    if let Some(r) = self.gw_http.take() {
                        self.gateway_cycle(r);
                    }
                }
            }
            IoDone::PostmortemWritten(r) => match r {
                Ok(p) => self.info("info", format!("Postmortem written: {p}")),
                Err(e) => self.health.mark("failed write", now, format!("postmortem: {e}")),
            },
            IoDone::Hk { token, out, ms } => {
                if let Some(p) = self.pending.remove(&token) {
                    self.hk_done(p, *out, ms);
                }
            }
            IoDone::Helper { token, result, ms, timed_out } => {
                if timed_out {
                    self.health.mark("helper timed out", now, format!("after {ms} ms"));
                }
                if let Some(p) = self.pending.remove(&token) {
                    match p.what {
                        PendingKind::Mdls { apps } => self.prof_on_mdls(apps, result),
                        PendingKind::TierMdls { apps } => self.tier_on_mdls(apps, result),
                        PendingKind::LaunchdRuns { label } => self.jobc.set_print(&label, now, result.ok().as_deref(), &self.cfg),
                        PendingKind::Launchctl { msg, uid } => {
                            let tail = match &result {
                                Ok(_) => String::new(),
                                Err(e) => format!(" (launchctl: {e})"),
                            };
                            let full = format!("{msg}{tail}");
                            self.action_event(uid, full.clone());
                            self.send(p.fd, &celador_core::protocol::ok(&p.id, json::obj(vec![("result", json::s(&full))])));
                            self.rescan();
                        }
                        PendingKind::AppStart { uid } => match &result {
                            Ok(_) => self.info("info", format!("Celador.app started for user {uid} (launchctl kickstart; a no-op if it was already running)")),
                            Err(e) => self.debug(vec![format!("Celador.app not started for user {uid} (not logged in, or its job isn't loaded): {e}")]),
                        },
                        PendingKind::ShutdownCause => {
                            let cause = result.ok().and_then(|t| parse_shutdown_cause(&t));
                            if let Some((_, ev, _)) = self.classify_prev.as_mut() {
                                let e = ev.get_or_insert_with(Default::default);
                                e.shutdown_cause = cause;
                            }
                            if let Some((_, _, waiting)) = self.classify_prev.as_mut() {
                                *waiting = false;
                            }
                            self.maybe_finish_classify();
                        }
                        PendingKind::HkScan | PendingKind::HkRecheck { .. } | PendingKind::HkTrash { .. } => {}
                        PendingKind::Reply => {
                            let line = match result {
                                Ok(t) => celador_core::protocol::ok(&p.id, json::s(&t)),
                                Err(e) => celador_core::protocol::err(&p.id, &e),
                            };
                            self.send(p.fd, &line);
                        }
                    }
                }
            }
        }
    }

    fn on_reports(&mut self, now: u64, new: Vec<crate::io::NewReport>) {
        use celador_core::checks::reports::{Kind, Report};
        let mut obs = Vec::new();
        let mut failure = Vec::new();
        let mut stall = Vec::new();
        let mut other = Vec::new();
        for r in new {
            match r.kind {
                Kind::Panic => failure.push(r.name.clone()),
                Kind::ShutdownStall => stall.push(r.name.clone()),
                Kind::Hang | Kind::Spin | Kind::Jetsam => other.push(r.name.clone()),
                _ => {}
            }
            if let Some(why) = celador_core::checks::reports::distress(r.kind, &r.program, &r.name, r.jetsam.as_ref(), &self.cfg) {
                self.distress_report = Some((up_ms(), why));
            }
            if r.kind == Kind::Other {
                self.debug(vec![format!("report: {}", r.name)]);
                continue;
            }
            if r.kind == Kind::Crash {
                self.prof_on_crash(&r.program);
            }
            let rep = Report { kind: r.kind, program: r.program, path: r.path, t_ms: r.mtime_ms, jetsam: r.jetsam };
            obs.extend(self.repc.on_report(&rep, &self.cfg));
        }
        // The dev fixture (live test 5) is the whole evidence: the machine's
        // real reports would make the result depend on this Mac's day.
        let dev_ev = self.dev_evidence;
        if let Some((_, ev, _)) = self.classify_prev.as_mut() {
            let e = ev.get_or_insert_with(Default::default);
            if !dev_ev {
                e.failure_reports.extend(failure);
                e.stall_reports.extend(stall);
                e.other_reports.extend(other);
            }
            self.maybe_finish_classify();
        }
        if !obs.is_empty() && !self.paused(now) {
            self.add_event_findings(now, obs);
        }
    }

    fn on_config(&mut self, now: u64, text: Result<String, String>) {
        let parsed = text.and_then(|t| {
            let mut c = Config { dev: self.cfg.dev, ..Config::default() };
            if t.trim().is_empty() {
                return Ok(c);
            }
            let v = json::parse(&t).map_err(|e| format!("not valid JSON ({e})"))?;
            c.apply_json(&v)?;
            Ok(c)
        });
        match parsed {
            Ok(c) => {
                let changed = self.cfg.changed_keys(&c);
                let had_error = self.health.config_error.take().is_some();
                // Applied: "not applied" is over at once.
                self.health.marks.remove("config.json not applied");
                if !changed.is_empty() {
                    self.policy.protect = c.protect.clone();
                    self.store.base_ignores = c.ignores.iter().filter_map(|s| celador_core::findings::IgnoreRule::parse(s)).collect();
                    self.store.set_quiet(c.quiet_period_s, &c.quiet_checks);
                    let restart_stream = c.log_stream != self.cfg.log_stream;
                    self.cfg = c;
                    self.info("action", format!("config.json applied without a restart; changed: {}", changed.join(", ")));
                    if restart_stream {
                        if self.cfg.log_stream {
                            self.start_logstream();
                        } else {
                            self.stop_logstream();
                        }
                    }
                    self.push_state();
                } else if had_error {
                    self.info("action", "config.json is valid again".into());
                }
            }
            Err(e) => {
                if self.health.config_error.as_deref() != Some(e.as_str()) {
                    let ev = Event::new(now, Level::Warning, "action", format!("config.json not applied: {e}; keeping the last good config"));
                    self.emit(vec![ev]);
                    self.health.mark("config.json not applied", now, e.clone());
                }
                self.health.config_error = Some(e);
                self.push_state();
            }
        }
    }

    fn maybe_finish_classify(&mut self) {
        if let Some((_, Some(_), false)) = &self.classify_prev {
            self.finish_classify();
        }
    }

    /// Classify how the previous session ended (SPEC "Postmortem").
    pub fn finish_classify(&mut self) {
        let Some((prev, ev, _)) = self.classify_prev.take() else { return };
        let mut ev = ev.unwrap_or_default();
        // utmpx: a system shutdown record after the last sample.
        let last = prev.last_sample_ms.max(prev.started_ms);
        if !self.dev_evidence {
            ev.shutdown_record_ms = sys::boot_shutdown_records(20).into_iter().filter(|(t, ms)| *t == sys::UT_SHUTDOWN_TIME && *ms + 1000 >= last && *ms <= self.boot_ms + 1000).map(|x| x.1).max();
        }
        // Dev fixture: the session is treated as a new boot session.
        let boot_session = if self.dev_evidence { format!("{}-dev-fixture", self.session.boot_session) } else { self.session.boot_session.clone() };
        let c = celador_core::session::classify(Some(&prev), &boot_session, &ev);
        let now = sys::now_ms();
        let gap = if prev.last_sample_ms > 0 && self.boot_ms > prev.last_sample_ms {
            format!(" (last sample {} before this boot)", celador_core::util::fmt_duration((self.boot_ms - prev.last_sample_ms) / 1000))
        } else {
            String::new()
        };
        match c.level {
            None => self.info("info", format!("{}{gap}", c.title)),
            Some(Level::Info) => self.info("info", format!("{}{gap}. Evidence: {}", c.title, c.evidence.join("; "))),
            Some(level) => {
                let check = if c.kind == celador_core::session::EndKind::DaemonUnexpected { "celador_restart" } else { "unclean_end" };
                let mut o = Observation::new(check, "session", level, format!("{}{gap}", c.title)).detail(c.evidence.join("; ")).ttl(self.cfg.report_error_ttl_s);
                if c.postmortem {
                    o.detail.push_str(&format!(". Postmortem: {}/{}.md", self.paths.postmortems, celador_core::util::fmt_file_stamp(prev.last_sample_ms.max(prev.started_ms))));
                }
                self.add_event_findings(now, vec![o]);
            }
        }
        if c.postmortem {
            let open = self.store.sorted_open().into_iter().cloned().collect();
            self.w.io(IoJob::Postmortem {
                dir: self.paths.postmortems.clone(),
                events: self.paths.events.clone(),
                open,
                end_ms: prev.last_sample_ms.max(prev.started_ms),
                title: c.title.clone(),
                evidence: c.evidence.clone(),
            });
        }
    }

    // ---------------- watched things ----------------

    pub fn report_dir_list(&self) -> Vec<String> {
        if !self.cfg.report_dirs.is_empty() {
            return self.cfg.report_dirs.clone();
        }
        let mut v = vec!["/Library/Logs/DiagnosticReports".to_string()];
        for &u in &self.cfg.watched_uids {
            if let Some(h) = sys::home_of(u) {
                v.push(format!("{h}/Library/Logs/DiagnosticReports"));
            }
        }
        v
    }

    pub fn open_report_dirs(&mut self) {
        for (i, path) in self.report_dir_list().into_iter().enumerate() {
            let fd = sys::open_evtonly(&path);
            if let Some(fd) = fd {
                self.kq.add_vnode(fd, tag(K_REPORT, i));
            }
            self.report_dirs.push(ReportDir { path, fd });
        }
    }

    /// A report folder changed: files dated before the daemon started are
    /// history (the first scan took them; the profile's seeds count them),
    /// never findings.
    fn on_report_dir(&mut self) {
        let dirs = self.report_dirs.iter().map(|d| d.path.clone()).collect();
        self.w.io(IoJob::Reports { dirs, report: true, since_ms: self.started_ms });
    }

    /// Log files to follow: the configured globs in each configured
    /// account's home (from the account record), plus every launchd job's
    /// stdout/stderr.
    pub fn log_targets(&self) -> Vec<(String, String, String, Option<u32>)> {
        let mut out: Vec<(String, String, String, Option<u32>)> = Vec::new();
        for &u in &self.cfg.watched_uids {
            let Some(h) = sys::home_of(u) else { continue };
            for g in &self.cfg.log_globs {
                if !g.starts_with("~/") {
                    continue;
                }
                for f in celador_core::util::glob_path(&celador_core::util::expand_home(g, &h)) {
                    if !out.iter().any(|x| x.0 == f) {
                        out.push((f.clone(), celador_core::util::basename(&f).to_string(), String::new(), Some(u)));
                    }
                }
            }
        }
        for g in self.cfg.log_globs.iter().filter(|g| g.starts_with('/')) {
            for f in celador_core::util::glob_path(g) {
                if !out.iter().any(|x| x.0 == f) {
                    out.push((f.clone(), celador_core::util::basename(&f).to_string(), String::new(), None));
                }
            }
        }
        for it in &self.items {
            for f in [&it.stdout, &it.stderr] {
                if !f.is_empty() && !out.iter().any(|x| &x.0 == f) {
                    let uid = it.domain.strip_prefix("gui/").and_then(|u| u.parse().ok());
                    out.push((f.clone(), celador_core::util::basename(f).to_string(), it.label.clone(), uid));
                }
            }
        }
        out.truncate(400);
        out
    }

    pub fn rescan(&mut self) {
        let dirs = celador_core::launchd::job_dirs(&self.cfg.launchd_dirs, &self.cfg.watched_uids);
        self.w.io(IoJob::Launchd { dirs });
        for (i, d) in self.report_dirs.iter_mut().enumerate() {
            if d.fd.is_none() {
                if let Some(fd) = sys::open_evtonly(&d.path) {
                    self.kq.add_vnode(fd, tag(K_REPORT, i));
                    d.fd = Some(fd);
                }
            }
        }
    }

    pub fn start_logstream(&mut self) {
        use std::os::unix::io::AsRawFd;
        use std::process::{Command, Stdio};
        if self.logstream.is_some() || !self.cfg.log_stream || self.paused(sys::now_ms()) {
            return;
        }
        let child = Command::new("/usr/bin/log")
            .args(["stream", "--style", "ndjson", "--predicate", "messageType == fault"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        match child {
            Ok(mut c) => {
                let out = c.stdout.take().unwrap();
                let fd = out.as_raw_fd();
                std::mem::forget(out); // the fd is owned by LogStream now
                sys::set_nonblocking(fd);
                self.kq.add_read(fd, tag(K_LOGSTREAM, 0));
                self.logstream = Some(LogStream { child: c, fd, carry: Vec::new() });
            }
            Err(e) => {
                self.health.mark("log stream can't start", sys::now_ms(), e.to_string());
                self.logstream_retry_up = up_ms() + 300_000;
            }
        }
    }

    pub fn stop_logstream(&mut self) {
        if let Some(mut ls) = self.logstream.take() {
            self.kq.del_read(ls.fd);
            sys::close(ls.fd);
            let _ = ls.child.kill();
            let _ = ls.child.wait();
        }
    }

    fn on_logstream(&mut self) {
        let Some(mut ls) = self.logstream.take() else { return };
        let mut buf = [0u8; 16384];
        let mut eof = false;
        let mut read = 0usize;
        // Per-iteration cap; the rest waits for the next wake.
        while read < 256 * 1024 {
            let n = celador_core::ffi::net::read(ls.fd, &mut buf);
            if n == 0 {
                eof = true;
                break;
            }
            if n < 0 {
                if celador_core::ffi::net::errno() != libc::EAGAIN {
                    eof = true;
                }
                break;
            }
            let n = n as usize;
            read += n;
            let mut start = 0;
            for i in 0..n {
                if buf[i] == b'\n' {
                    ls.carry.extend_from_slice(&buf[start..i]);
                    if let Some(p) = fault_process(&ls.carry) {
                        let msg = fault_message(&ls.carry);
                        self.logc.hit(&format!("fault:{p}"), &p, &msg);
                    }
                    ls.carry.clear();
                    start = i + 1;
                }
            }
            if start < n && ls.carry.len() < 65536 {
                ls.carry.extend_from_slice(&buf[start..n]);
            }
        }
        if eof {
            self.kq.del_read(ls.fd);
            sys::close(ls.fd);
            let _ = ls.child.kill();
            let _ = ls.child.wait();
            self.logstream_retry_up = up_ms() + 60_000;
            self.health.mark("log stream ended", sys::now_ms(), "restarting in 60 s".into());
        } else {
            self.logstream = Some(ls);
        }
    }

    pub fn gateway_start(&mut self, up: u64) {
        if self.gw.is_some() {
            return;
        }
        match celador_core::ffi::net::HttpProbe::start(self.cfg.gateway_port as u16, &self.cfg.gateway_path) {
            Ok(probe) => {
                self.kq.add_write_oneshot(probe.fd, tag(K_GATEWAY, 0));
                self.gw = Some(Gateway { probe, deadline_up: up + self.cfg.gateway_timeout_ms });
            }
            Err(e) => self.gateway_done(Err(e)),
        }
    }

    fn on_gateway(&mut self, filter: i16) {
        use celador_core::ffi::net::ProbeStep;
        let Some(g) = self.gw.as_mut() else { return };
        let step = if filter == kq::FILT_WRITE { g.probe.on_writable() } else { g.probe.on_readable() };
        match step {
            ProbeStep::WantRead => {
                let fd = g.probe.fd;
                self.kq.add_read(fd, tag(K_GATEWAY, 0));
            }
            ProbeStep::Pending => {}
            ProbeStep::Done(r) => self.gateway_done(r),
        }
    }

    /// Ok(status line): the gateway answered (any HTTP status is a response).
    pub fn gateway_done(&mut self, r: Result<String, String>) {
        if let Some(g) = self.gw.take() {
            self.kq.del_read(g.probe.fd);
            self.kq.del_write(g.probe.fd);
            drop(g); // closes the fd
        }
        match &r {
            Ok(line) if !line.contains(" 2") => self.debug(vec![format!("gateway answered `{line}` (counts as a response)")]),
            Err(e) => self.debug(vec![format!("gateway: {e}")]),
            _ => {}
        }
        let r = r.map(|_| ());
        if self.gw_beats_pending {
            // The heartbeat read is still on the I/O thread: decide when it lands.
            self.gw_http = Some(r);
        } else {
            self.gateway_cycle(r);
        }
    }

    /// The HTTP probe and the heartbeat records are both in: decide.
    fn gateway_cycle(&mut self, http: Result<(), String>) {
        use celador_core::checks::gateway::{Cycle, GatewayNote};
        self.gw_beats_pending = false;
        let now = sys::now_ms();
        let beats = std::mem::take(&mut self.gw_beats);
        let table = self.sampler.table();
        let cycles: Vec<Cycle> = beats
            .iter()
            .map(|b| {
                let alive = celador_core::checks::gateway::is_alive(b, table);
                Cycle { beat: b, alive, http: if b.uid as u64 == self.cfg.gateway_http_uid { Some(http.clone()) } else { None } }
            })
            .collect();
        let (obs, notes) = self.gwc.on_cycle(now, up_ms(), &cycles, &self.cfg);
        // The gateway's last heartbeat goes in the record (for the postmortem).
        for c in &cycles {
            if let (true, Some(t)) = (c.alive, c.beat.updated_ms) {
                self.w.io(IoJob::Event(Event::new(now, Level::Debug, "debug", format!("gateway heartbeat (user {}): {}", c.beat.uid, celador_core::util::fmt_time(t)))));
            }
        }
        drop(cycles);
        self.gw_beats = beats;
        self.reconcile(now, obs, celador_core::checks::gateway::CHECKS);
        for n in notes {
            match n {
                GatewayNote::Recovered { uid, secs } => self.info("info", format!("Hermes gateway (user {uid}) recovered after {}", celador_core::util::fmt_duration(secs))),
                GatewayNote::NotRunning { uid } => self.info("info", format!("Hermes gateway (user {uid}) is not running")),
                GatewayNote::Running { uid } => self.debug(vec![format!("Hermes gateway (user {uid}) is running")]),
            }
        }
    }

    /// Read launchd's run counter of the failing jobs that need it, on the
    /// helper thread (`launchctl print`, the daemon's own domain: system as
    /// root, gui/<uid> in dev). Only jobs whose pids don't already show the
    /// relaunches, a few per job-list read.
    fn poll_job_runs(&mut self, now: u64) {
        let domain = if self.euid == 0 { "system".to_string() } else { format!("gui/{}", self.euid) };
        for label in self.jobc.take_polls() {
            let token = self.token();
            let ok = self.w.helper(HelperJob { token, program: "/bin/launchctl", args: vec!["print".into(), format!("{domain}/{label}")], timeout: std::time::Duration::from_secs(5) });
            if ok {
                self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::LaunchdRuns { label } });
            } else {
                self.jobc.runs_failed(&label, now);
            }
        }
    }

    /// After a start from off (Quit, then `celador start` or opening the
    /// app): start the menu bar app again in each configured account that has
    /// a GUI session. A fixed program and argument shape (`launchctl kickstart
    /// gui/<uid>/<tray_label>`), on the helper thread with a timeout; an
    /// account that isn't logged in just fails, quietly. In dev mode only the
    /// daemon's own account and a dev label.
    pub fn start_apps(&mut self) {
        let label = self.cfg.tray_label.clone();
        let uids: Vec<u32> = if self.cfg.dev {
            if !label.starts_with(&self.cfg.dev_label_prefix) {
                return;
            }
            vec![sys::geteuid()]
        } else {
            self.cfg.allowed_uids.clone()
        };
        for uid in uids {
            let token = self.token();
            if self.w.helper(HelperJob { token, program: "/bin/launchctl", args: vec!["kickstart".into(), format!("gui/{uid}/{label}")], timeout: std::time::Duration::from_secs(5) }) {
                self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::AppStart { uid } });
            }
        }
    }

    /// Ask the helper for the previous shutdown cause the system logged.
    pub fn request_shutdown_cause(&mut self) {
        let start = celador_core::util::fmt_time(self.boot_ms.saturating_sub(5_000));
        let end = celador_core::util::fmt_time(self.boot_ms + 300_000);
        let token = self.token();
        let ok = self.w.helper(HelperJob {
            token,
            program: "/usr/bin/log",
            args: vec![
                "show".into(),
                "--style".into(),
                "compact".into(),
                "--start".into(),
                start,
                "--end".into(),
                end,
                "--predicate".into(),
                "eventMessage CONTAINS \"Previous shutdown cause\"".into(),
            ],
            timeout: std::time::Duration::from_secs(20),
        });
        if ok {
            self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::ShutdownCause });
        } else if let Some((_, _, waiting)) = self.classify_prev.as_mut() {
            *waiting = false;
        }
    }
}

/// "Previous shutdown cause: 5" -> 5
pub fn parse_shutdown_cause(text: &str) -> Option<i64> {
    let k = "Previous shutdown cause:";
    let i = text.rfind(k)? + k.len();
    text[i..].split_whitespace().next()?.trim_end_matches(|c: char| !c.is_ascii_digit()).parse().ok()
}

/// "processImagePath":"\/usr\/libexec\/runningboardd" -> "runningboardd"
pub fn fault_process(line: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(line).ok()?;
    let k = "\"processImagePath\":\"";
    let i = s.find(k)? + k.len();
    let rest = &s[i..];
    let end = rest.find('"')?;
    let path = rest[..end].replace("\\/", "/");
    Some(celador_core::util::basename(&path).to_string()).filter(|x| !x.is_empty())
}

fn fault_message(line: &[u8]) -> String {
    let s = String::from_utf8_lossy(line);
    let k = "\"eventMessage\":\"";
    match s.find(k) {
        Some(i) => s[i + k.len()..].chars().take(200).collect::<String>().split("\",\"").next().unwrap_or("").to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Health, Latency, TickParts, LAT_N};

    #[test]
    fn latency_percentiles_and_max_with_the_process_count() {
        let mut l = Latency::default();
        assert_eq!(l.percentiles(), (0, 0, 0));
        for us in 1..=100u64 {
            l.record(us * 10, 900 + (us % 2) as u32);
        }
        l.record(50_000, 1200);
        let (p50, p95, p99) = l.percentiles();
        assert_eq!((p50, p95, p99), (510, 960, 1000));
        assert_eq!(l.max_us, 50_000);
        assert_eq!(l.procs_at_max, 1200);
        // The ring wraps: only the last LAT_N count, the max since start stays.
        for _ in 0..LAT_N {
            l.record(7, 1000);
        }
        assert_eq!(l.percentiles(), (7, 7, 7));
        assert_eq!(l.max_us, 50_000);
        assert_eq!(l.n, 101 + LAT_N as u64);
    }

    #[test]
    fn a_slow_process_tick_names_its_slowest_part() {
        // Verify 2026-11-17: a 9.1 s process tick opened "Celador degraded"
        // and nothing said which part of the tick took the time.
        let cfg = celador_core::config::Config::default();
        let mut h = Health::default();
        let t0 = 1_800_000_000_000u64;
        // A normal tick isn't kept.
        h.tick(TickParts { t_ms: t0, us: [6_000, 300, 50, 3_000, 900, 400], ..Default::default() }, cfg.degraded_sample_ms);
        assert!(h.slow_tick.is_none());
        let slow = TickParts { t_ms: t0 + 1_000, us: [8_950_000, 120_000, 100, 4_000, 60_000, 3_000], ..Default::default() };
        assert_eq!(slow.slowest(), ("sample", 8_950_000));
        h.tick(slow, cfg.degraded_sample_ms);
        // A faster slow tick within 10 minutes doesn't replace it.
        h.tick(TickParts { t_ms: t0 + 60_000, us: [200_000, 0, 0, 0, 0, 0], ..Default::default() }, cfg.degraded_sample_ms);
        assert_eq!(h.slow_tick, Some(slow));
        // Alone it doesn't make Celador degraded; with a reason it explains it.
        assert!(h.reasons(t0 + 2_000, &cfg).is_empty());
        h.mark("timer late because Celador was busy", t0 + 1_500, "9127 ms".into());
        let r = h.reasons(t0 + 2_000, &cfg);
        let last = r.last().unwrap();
        assert!(last.starts_with("slowest process tick 9137 ms at "), "{last}");
        assert!(last.ends_with(", most in sample (8950 ms)"), "{last}");
        let j = celador_core::json::to_string(&slow.to_json());
        assert!(j.contains("\"slowest_part\":\"sample\"") && j.contains("\"prof_fold\":120000"), "{j}");
        // Past 10 minutes it is no longer mentioned.
        assert!(!h.reasons(t0 + 700_000, &cfg).iter().any(|x| x.contains("slowest")));

        // With the sample's pass stats, the reason says where the sample's
        // time went: waiting (wall far above own CPU), which read, own
        // page-ins, and whether the budget cut the pass.
        let mut h = Health::default();
        let mut pass = celador_core::sample::PassStats { wall_ns: 1_020_000_000, cpu_ns: 40_000_000, read: 412, carried: 2_188, pageins: 3, ..Default::default() };
        pass.read_ns[2] = 700_000_000;
        pass.slowest = (3, 4242, 300_000_000);
        h.tick(TickParts { t_ms: t0, us: [1_020_000, 100, 10, 0, 500, 100], pass }, cfg.degraded_sample_ms);
        h.mark("event loop busy", t0, "1100 ms in one iteration, 50 ms of it own CPU".into());
        let r = h.reasons(t0 + 1_000, &cfg);
        let last = r.last().unwrap();
        assert!(
            last.ends_with("most in sample (1020 ms): wall 1020 ms, CPU 40 ms, rusage 700 ms, slowest read threads pid 4242 300 ms, 3 own page-ins, read 412 of 2600 (budget)"),
            "{last}"
        );
    }

    #[test]
    fn fault_line_parsing() {
        let l = br#"{"messageType":"Fault","processImagePath":"\/usr\/libexec\/runningboardd","eventMessage":"Two equal instances","x":1}"#;
        assert_eq!(super::fault_process(l).as_deref(), Some("runningboardd"));
        assert_eq!(super::fault_message(l), "Two equal instances");
    }

    #[test]
    fn shutdown_cause() {
        assert_eq!(super::parse_shutdown_cause("2026-11-17 16:31:02.1 kernel: Previous shutdown cause: 5"), Some(5));
        assert_eq!(super::parse_shutdown_cause("x Previous shutdown cause: -128\n"), Some(-128));
        assert_eq!(super::parse_shutdown_cause("nothing"), None);
    }

    // SPEC "Sampling" (PM decision 2026-11-18): only a warning or error from a
    // live resource check, or a suspected emergency, switches to 2 s.
    mod sampling {
        use super::super::{fast_sampling, sample_interval_ms};
        use celador_core::emergency::Phase;
        use celador_core::findings::{FindingStore, Level, NoCtx, Observation};

        const T0: u64 = 1_800_000_000_000;

        /// (system, process) intervals in ms with the default 5 s / 15 s / 2 s.
        fn intervals(phase: Phase, s: &FindingStore, now: u64) -> (u64, u64) {
            let cfg = celador_core::config::Config::default();
            let fast = fast_sampling(phase, &s.open, now);
            (sample_interval_ms(fast, cfg.sys_interval_s, cfg.alert_interval_s), sample_interval_ms(fast, cfg.proc_interval_s, cfg.alert_interval_s))
        }

        fn store_with(obs: Vec<Observation>) -> FindingStore {
            let mut s = FindingStore::new(&[]);
            s.add_events(T0, obs, &NoCtx);
            s
        }

        const SLOW: (u64, u64) = (5_000, 15_000);
        const FAST: (u64, u64) = (2_000, 2_000);

        #[test]
        fn tier_and_startup_item_warnings_keep_normal_sampling() {
            // The installed daemon 2026-11-18: three WTF startup-item
            // warnings (dnsmasq, Grammarly, GoogleUpdater) held it at 2 s.
            let s = store_with(vec![
                Observation::new(celador_core::tier::CHECK, "dnsmasq", Level::Warning, "dnsmasq: WTF".into()),
                Observation::new(celador_core::housekeeping::CHECK_STARTUP, "GoogleUpdater", Level::Warning, "launchd job whose program is gone".into()),
                Observation::new("new_item", "Grammarly", Level::Warning, "new startup item".into()),
                Observation::new("launchd_loop", "x", Level::Warning, "launchd job keeps failing".into()),
                Observation::new("listens_all", "y", Level::Warning, "listens on all interfaces".into()),
            ]);
            assert_eq!(s.open.len(), 5);
            assert_eq!(intervals(Phase::Normal, &s, T0), SLOW);
        }

        #[test]
        fn crash_report_warnings_keep_normal_sampling() {
            let s = store_with(vec![
                Observation::new("crash", "Illustrator", Level::Warning, "Illustrator crashed".into()),
                Observation::new("crash_loop", "Illustrator", Level::Warning, "crashed 3 times".into()),
                Observation::new("hang", "Safari", Level::Error, "Safari hung".into()),
                Observation::new("jetsam", "machine", Level::Error, "system memory kill".into()),
            ]);
            assert_eq!(intervals(Phase::Normal, &s, T0), SLOW);
        }

        #[test]
        fn live_resource_warnings_switch_both_samples_to_2s() {
            for check in ["hog", "runaway_cpu", "memory_pressure", "load", "unusual_memory", "not_normal", "gateway", "log_spike"] {
                let s = store_with(vec![Observation::new(check, "p", Level::Warning, "w".into())]);
                assert_eq!(intervals(Phase::Normal, &s, T0), FAST, "{check}");
            }
            // An info from a live check doesn't, nor a snoozed warning.
            let mut s = store_with(vec![Observation::new("long_running", "p", Level::Info, "i".into())]);
            assert_eq!(intervals(Phase::Normal, &s, T0), SLOW);
            s.add_events(T0, vec![Observation::new("memory_pressure", "machine", Level::Warning, "w".into())], &NoCtx);
            assert_eq!(intervals(Phase::Normal, &s, T0), FAST);
            let id = s.open.iter().find(|f| f.check == "memory_pressure").unwrap().id.clone();
            s.snooze(&id, T0 + 3_600_000);
            assert_eq!(intervals(Phase::Normal, &s, T0 + 1_000), SLOW);
        }

        #[test]
        fn a_suspected_emergency_switches_to_2s() {
            let s = store_with(vec![Observation::new(celador_core::tier::CHECK, "dnsmasq", Level::Warning, "WTF".into())]);
            assert_eq!(intervals(Phase::Suspect, &s, T0), FAST);
            assert_eq!(intervals(Phase::Incident, &FindingStore::new(&[]), T0), FAST);
            assert_eq!(intervals(Phase::Normal, &FindingStore::new(&[]), T0), SLOW);
        }

        #[test]
        fn closing_the_last_live_warning_returns_to_normal_sampling() {
            let proc_checks = celador_core::checks::process::CHECKS;
            let mut s = store_with(vec![Observation::new(celador_core::housekeeping::CHECK_STARTUP, "dnsmasq", Level::Warning, "launchd job whose program is gone".into())]);
            s.reconcile(T0, vec![Observation::new("hog", "big", Level::Warning, "big holds 7 GB".into())], proc_checks, &NoCtx);
            assert_eq!(intervals(Phase::Normal, &s, T0), FAST);
            // The hog stops being observed: it closes after the grace period.
            s.reconcile(T0 + 30_000, vec![], proc_checks, &NoCtx);
            assert!(!s.open.iter().any(|f| f.check == "hog"));
            assert_eq!(s.open.len(), 1, "the startup-item warning stays open");
            assert_eq!(intervals(Phase::Normal, &s, T0 + 30_000), SLOW);
        }

        #[test]
        fn the_live_list_is_the_spec_list() {
            use celador_core::checks::is_live;
            for c in celador_core::checks::system::CHECKS.iter().chain(celador_core::checks::process::CHECKS).chain(celador_core::checks::gateway::CHECKS).chain(celador_core::checks::logs::CHECKS) {
                assert!(is_live(c), "{c}");
            }
            for c in ["tier", "startup_item", "unused_app", "app_leftover", "new_item", "new_program", "crash", "crash_loop", "jetsam", "hang", "panic", "launchd_loop", "idle_holder", "listens_all", "duplicate_server", "emergency", "celador_health", "workers_lost"] {
                assert!(!is_live(c), "{c}");
            }
        }
    }
}
