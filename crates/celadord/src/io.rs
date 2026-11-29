//! The I/O thread and the helper thread. The event thread never waits on
//! a disk write, a file read, a subprocess or a slow client: it hands that
//! work to these threads through fixed-size queues and gets the results
//! back through a channel plus a byte on a wake pipe (watched by kqueue).
//! A full queue is never waited on: the job is dropped (or deferred by the
//! caller) and counted as Celador degradation.

use celador_core::checks::logs::line_matches;
use celador_core::checks::reports::{classify, Kind};
use celador_core::events::EventLog;
use celador_core::findings::{Event, Finding, Level};
use celador_core::launchd::{self, LaunchItem};
use celador_core::ring::{Ring, SysRec, PROC_SLOT};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc::{sync_channel, Receiver, Sender, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// A client reply the I/O thread builds (reads of the record and logs).
#[derive(Clone, Debug)]
pub enum Query {
    /// `groups`: the panel's share list, built on the event thread from
    /// the live process table (the I/O thread adds it to the reply as is).
    Top { since_s: u64, groups: celador_core::json::J },
    Record { since_s: u64, md: bool, open: Vec<Finding> },
    Events { since_s: u64, min: Level, limit: usize },
    Postmortem { last: bool },
    /// The profile report: the kept digests plus today so far.
    Profile(Box<ProfileQuery>),
}

#[derive(Clone, Debug)]
pub struct ProfileQuery {
    pub dir: String,
    /// Today's accumulator, encoded (a copy of the struct would leave its
    /// pages dirty in the daemon's heap).
    pub today: Vec<u8>,
    pub judged: std::sync::Arc<celador_core::profile::Profile>,
    pub seeds: celador_core::profile::seed::Seeds,
    pub items: Vec<celador_core::profile::report::KnownItem>,
    pub chronic_open: Vec<(String, String)>,
    /// Every ignore rule: the Chronic list leaves out what one covers.
    pub ignores: Vec<celador_core::findings::IgnoreRule>,
    pub keep: Vec<(String, String, u32)>,
    pub opts: celador_core::profile::Opts,
    pub md: bool,
    pub program: Option<String>,
}

/// The profile's recompute, on the I/O thread.
#[derive(Clone, Debug)]
pub struct Recompute {
    pub dir: String,
    pub out: String,
    /// Today's date: digests from today on are not complete days.
    pub today: u32,
    pub keep: Vec<(String, String, u32)>,
    pub opts: celador_core::profile::Opts,
}

pub enum IoJob {
    Sys(SysRec),
    Proc(Box<[u8; PROC_SLOT]>),
    /// Flush the record (fsync); `tag` comes back in Flushed.
    Flush { tag: u64 },
    Event(Event),
    /// Atomic write (tmp + rename) with a mode.
    Write { path: String, bytes: Vec<u8>, mode: u32 },
    Query { token: u64, q: Query },
    /// Follow log files: the current target list (path, display, label, uid).
    LogTargets(Vec<(String, String, String, Option<u32>)>),
    /// Read newly written bytes of every followed file, within the caps.
    LogPoll,
    /// Scan the report folders for files not seen yet.
    Reports { dirs: Vec<String>, report: bool, since_ms: u64 },
    /// Read the launchd folders and identify each plist (for the root
    /// boundary: device, inode, size, mtime, hash at inventory time).
    Launchd { dirs: Vec<(String, String)> },
    /// Has config.json changed? (stat; read it when it did)
    ConfigCheck { path: String },
    /// Read each account's gateway heartbeat record (uid, path).
    GatewayState { files: Vec<(u32, String)> },
    Postmortem { dir: String, events: String, open: Vec<Finding>, end_ms: u64, title: String, evidence: Vec<String> },
    /// Write a day's accumulator (a digest, or today's so far).
    SaveDay { path: String, day: Box<celador_core::profile::DayAcc> },
    Recompute(Box<Recompute>),
    /// Day-1 seeds: report names and dates in these folders (uid of the
    /// account, or None for /Library), plus the Jetsam reports' reasons.
    SeedScan { dirs: Vec<(String, Option<u32>)> },
    /// Sysadmin judgement: the file signals of these program files, whether
    /// these apps exist, and (dev only) the fixture last-used dates.
    TierFiles { paths: Vec<String>, apps: Vec<String>, dev_use: Option<String> },
    /// Has catalog.json changed? (stat; read and parse it when it did)
    CatalogCheck { path: String, homes: Vec<String> },
}

pub struct NewReport {
    pub name: String,
    pub path: String,
    pub mtime_ms: u64,
    pub kind: Kind,
    pub program: String,
    pub jetsam: Option<celador_core::checks::reports::JetsamKills>,
}

/// A JetsamEvent body is read up to this size (they are 0.4-2.5 MB here).
const JETSAM_CAP: u64 = 8 << 20;

pub struct LogHit {
    pub key: String,
    pub display: String,
    pub label: String,
    pub uid: Option<u32>,
    pub lines: Vec<String>,
    pub matched: u64,
    pub skipped: u64,
    /// `Managed worker lost` lines (the gateway's log): Kanban workers lost.
    pub workers_lost: u64,
}

pub enum IoDone {
    Flushed { tag: u64, ok: bool, ms: u64 },
    WriteFailed { path: String, err: String },
    Reply { token: u64, data: Result<celador_core::json::J, String> },
    Logs { hits: Vec<LogHit>, files: usize, bytes: u64 },
    Reports { new: Vec<NewReport>, unreadable: Vec<String> },
    Launchd(Vec<LaunchItem>, HashMap<String, celador_core::guard::PlistId>),
    Config { text: Result<String, String> },
    GatewayState(Vec<celador_core::checks::gateway::Beat>),
    PostmortemWritten(Result<String, String>),
    Profile(Box<celador_core::profile::Profile>),
    /// `stopped`: crash reports left out because launchd stopped the
    /// service (`reports::sigterm_timeout`), not a crash.
    SeedFiles { files: Vec<(String, u64, Option<u32>)>, jetsam: Vec<(String, u64, celador_core::checks::reports::JetsamKills)>, unreadable: Vec<String>, stopped: u32 },
    TierFiles { files: Vec<(String, celador_core::tier::FileInfo)>, apps: Vec<(String, bool)>, dev_use: Vec<(String, u64)> },
    Catalog(Result<Box<celador_core::tier::Catalog>, String>),
    /// From the helper thread.
    Helper { token: u64, result: Result<String, String>, ms: u64, timed_out: bool },
    Hk { token: u64, out: Box<HkOut>, ms: u64 },
}

pub struct HelperJob {
    pub token: u64,
    pub program: &'static str,
    pub args: Vec<String>,
    pub timeout: Duration,
}

/// Work for the helper thread: a fixed subprocess, or a housekeeping task
/// (the pass, or the re-check right before an approved action), run at
/// background QoS with its own deadline.
pub enum HelperTask {
    Run(HelperJob),
    Hk { token: u64, task: Box<HkTask> },
}

pub enum HkTask {
    Scan(celador_core::housekeeping::scan::ScanInput),
    RecheckLeftover { s: celador_core::housekeeping::Suggestion, inp: celador_core::housekeeping::scan::ScanInput },
    Trash { s: celador_core::housekeeping::Suggestion, app_dirs: Vec<String>, trash: String },
}

pub enum HkOut {
    Scan(celador_core::housekeeping::scan::ScanOut),
    Recheck(Result<(), String>),
    Trash(Result<String, String>),
}

/// Handle the event thread holds.
pub struct Workers {
    io: SyncSender<IoJob>,
    helper: SyncSender<HelperTask>,
    pub done: Receiver<IoDone>,
    pub wake_fd: i32,
    pub dropped: u64,
    pub helper_dropped: u64,
    pub io_depth: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Dev test hook (live test 7): the record can't be written; a flush
    /// hangs for 5 s and fails, events wait in memory.
    pub fail_record: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Event lines waiting in memory (written once writing works).
    pub event_backlog: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Workers {
    /// Queue a job; false (and counted) when the queue is full.
    pub fn io(&mut self, j: IoJob) -> bool {
        match self.io.try_send(j) {
            Ok(()) => {
                self.io_depth.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped += 1;
                false
            }
        }
    }
    pub fn helper(&mut self, j: HelperJob) -> bool {
        self.helper_task(HelperTask::Run(j))
    }
    pub fn helper_hk(&mut self, token: u64, task: HkTask) -> bool {
        self.helper_task(HelperTask::Hk { token, task: Box::new(task) })
    }
    fn helper_task(&mut self, j: HelperTask) -> bool {
        match self.helper.try_send(j) {
            Ok(()) => true,
            Err(_) => {
                self.helper_dropped += 1;
                false
            }
        }
    }
    pub fn depth(&self) -> usize {
        self.io_depth.load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Drain the wake pipe (call when kqueue says it is readable).
    pub fn drain_wake(&self) {
        let mut b = [0u8; 256];
        while celador_core::ffi::net::read(self.wake_fd, &mut b) > 0 {}
    }
}

/// Read at most `cap` bytes of a file as text.
fn read_capped(path: &str, cap: u64) -> std::io::Result<String> {
    let f = File::open(path)?;
    let mut v = Vec::new();
    f.take(cap).read_to_end(&mut v)?;
    Ok(String::from_utf8_lossy(&v).into_owned())
}

fn wake(fd: i32) {
    let _ = celador_core::ffi::net::write(fd, b"x");
}

pub struct IoSetup {
    pub ring_path: String,
    pub sys_slots: u64,
    pub proc_slots: u64,
    pub events_path: String,
    pub events_max: u64,
    pub postmortems: String,
    pub queue: usize,
    pub log_read_per_file: u64,
    pub log_read_total: u64,
    pub log_max_behind: u64,
    pub patterns: Vec<String>,
    pub seen_reports: HashMap<String, u64>,
}

/// Start both threads. The ring is opened here first so a failure is
/// reported at start.
pub fn start(s: IoSetup) -> Result<Workers, String> {
    let ring = Ring::open(&s.ring_path, s.sys_slots, s.proc_slots).map_err(|e| format!("cannot open {}: {e}", s.ring_path))?;
    let mut fds = [0i32; 2];
    // SAFETY: pipe() fills two fds.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err("pipe failed".into());
    }
    celador_core::ffi::sys::set_nonblocking(fds[0]);
    celador_core::ffi::sys::set_nonblocking(fds[1]);
    let (io_tx, io_rx) = sync_channel::<IoJob>(s.queue.max(16));
    let (h_tx, h_rx) = sync_channel::<HelperTask>(16);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<IoDone>();
    let depth = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let w = fds[1];
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backlog = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let done = done_tx.clone();
        let depth = depth.clone();
        let fail = fail.clone();
        let backlog = backlog.clone();
        std::thread::Builder::new()
            .name("celador-io".into())
            .stack_size(256 * 1024)
            .spawn(move || io_thread(s, ring, io_rx, done, w, depth, fail, backlog))
            .map_err(|e| e.to_string())?;
    }
    std::thread::Builder::new()
        .name("celador-helper".into())
        .stack_size(512 * 1024)
        .spawn(move || helper_thread(h_rx, done_tx, w))
        .map_err(|e| e.to_string())?;
    Ok(Workers { io: io_tx, helper: h_tx, done: done_rx, wake_fd: fds[0], dropped: 0, helper_dropped: 0, io_depth: depth, fail_record: fail, event_backlog: backlog })
}

struct Followed {
    path: String,
    key: String,
    display: String,
    label: String,
    uid: Option<u32>,
    file: File,
    offset: u64,
    ino: u64,
    carry: Vec<u8>,
}

fn atomic_write(path: &str, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = format!("{path}.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
    f.write_all(bytes)?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// One scan of the report folders. A name stays in `seen` for as long as
/// its file is there, so an old report is never news again at a later scan
/// (pruning by the file's date made every report older than the window
/// "new" at each scan). Only files dated `since_ms` or later are reported
/// (`report`): live scans pass the daemon's start, so a report written
/// before it is history (the profile's seeds read those), not a finding.
pub fn scan_reports(seen: &mut HashMap<String, u64>, dirs: Vec<String>, report: bool, since_ms: u64) -> (Vec<NewReport>, Vec<String>) {
    const CAP: usize = 5000;
    let mut new = Vec::new();
    let mut unreadable = Vec::new();
    let mut listed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Prune only after a complete listing of every folder.
    let mut complete = true;
    for dir in dirs {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    unreadable.push(format!("{dir}: {e}"));
                    complete = false;
                }
                continue;
            }
        };
        let mut n = 0;
        for e in rd.flatten() {
            n += 1;
            if n > CAP {
                complete = false;
                break;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if seen.contains_key(&name) {
                listed.insert(name);
                continue;
            }
            let Ok(md) = e.metadata() else {
                complete = false;
                continue;
            };
            if !md.is_file() {
                continue;
            }
            let mtime = md.mtime().max(0) as u64 * 1000;
            seen.insert(name.clone(), mtime);
            listed.insert(name.clone());
            if !report || mtime + 1000 < since_ms {
                continue;
            }
            let path = format!("{dir}/{name}");
            let line = celador_core::checks::reports::first_line(&path);
            if let Some((kind, program)) = classify(&name, &line) {
                // launchd stopping a service writes a "crash" report too.
                let kind = celador_core::checks::reports::not_a_crash(kind, &name, &path);
                let jetsam = (kind == Kind::Jetsam).then(|| match celador_core::checks::reports::jetsam_kills_file(&path, JETSAM_CAP) {
                    Ok(k) => k,
                    Err(_) => celador_core::checks::reports::JetsamKills { partial: true, ..Default::default() },
                });
                new.push(NewReport { name, path, mtime_ms: mtime.max(1), kind, program, jetsam });
            }
        }
    }
    if complete {
        seen.retain(|n, _| listed.contains(n));
    }
    (new, unreadable)
}

#[allow(clippy::too_many_arguments)]
fn io_thread(
    s: IoSetup,
    mut ring: Ring,
    rx: Receiver<IoJob>,
    done: Sender<IoDone>,
    wfd: i32,
    depth: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
    backlog: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut events = EventLog::open(&s.events_path, s.events_max);
    let mut files: Vec<Followed> = Vec::new();
    let mut initialized = false;
    let mut seen = s.seen_reports;
    let mut buf = vec![0u8; 64 * 1024];
    let mut cfg_sig: Option<(u64, u64, i64)> = None;
    let mut cat_sig: Option<(u64, u64, i64)> = None;
    let mut cat_reported_missing = false;
    let mut tier_cache = celador_core::tier::files::Cache::default();
    let send = |d: IoDone| {
        let _ = done.send(d);
        wake(wfd);
    };
    loop {
        // Waiting event lines are retried at least every 2 s.
        let job = match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(j) => j,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                events.fail = fail.load(Relaxed);
                events.retry();
                backlog.store(events.backlog(), Relaxed);
                continue;
            }
            Err(_) => break,
        };
        depth.fetch_sub(1, Relaxed);
        let failing = fail.load(Relaxed);
        events.fail = failing;
        match job {
            IoJob::Sys(r) if !failing => ring.push_sys(&r),
            IoJob::Proc(b) if !failing => ring.push_proc_slot(&b),
            IoJob::Sys(_) | IoJob::Proc(_) => {}
            IoJob::Flush { tag } => {
                let t0 = Instant::now();
                let ok = if failing {
                    std::thread::sleep(Duration::from_secs(5));
                    false
                } else {
                    ring.flush_checked() && events.retry()
                };
                send(IoDone::Flushed { tag, ok, ms: t0.elapsed().as_millis() as u64 });
            }
            IoJob::Event(e) => {
                events.append(&e);
                backlog.store(events.backlog(), Relaxed);
            }
            IoJob::Write { path, bytes, mode } => {
                if let Err(e) = atomic_write(&path, &bytes, mode) {
                    send(IoDone::WriteFailed { path, err: e.to_string() });
                }
            }
            IoJob::Query { token, q } => {
                let data = run_query(&ring, &s.events_path, &s.postmortems, q);
                send(IoDone::Reply { token, data });
            }
            IoJob::LogTargets(targets) => {
                files.retain(|lf| match std::fs::metadata(&lf.path) {
                    Ok(m) => m.ino() == lf.ino && targets.iter().any(|t| t.0 == lf.path),
                    Err(_) => false,
                });
                for (path, display, label, uid) in targets {
                    if files.iter().any(|l| l.path == path) {
                        continue;
                    }
                    let Ok(file) = File::open(&path) else { continue };
                    let Ok(md) = file.metadata() else { continue };
                    // First sight: follow from the end. Reappeared after
                    // rotation: from the start.
                    let offset = if initialized { 0 } else { md.len() };
                    files.push(Followed { key: format!("file:{path}"), path, display, label, uid, file, offset, ino: md.ino(), carry: Vec::new() });
                }
                initialized = true;
            }
            IoJob::LogPoll => {
                let (hits, bytes) = poll_logs(&mut files, &mut buf, &s.patterns, s.log_read_per_file, s.log_read_total, s.log_max_behind);
                send(IoDone::Logs { hits, files: files.len(), bytes });
            }
            IoJob::Reports { dirs, report, since_ms } => {
                let (new, unreadable) = scan_reports(&mut seen, dirs, report, since_ms);
                send(IoDone::Reports { new, unreadable });
            }
            IoJob::GatewayState { files } => {
                let mut beats = Vec::new();
                for (uid, path) in files {
                    let mut b = match read_capped(&path, 256 * 1024) {
                        Ok(t) => celador_core::checks::gateway::parse_state(uid, &t),
                        Err(e) => celador_core::checks::gateway::Beat { uid, error: format!("{path}: {e}"), ..Default::default() },
                    };
                    if b.error.is_empty() && b.pid.is_none() {
                        b.error = format!("{path}: no pid");
                    }
                    beats.push(b);
                }
                send(IoDone::GatewayState(beats));
            }
            IoJob::Launchd { dirs } => {
                let items = launchd::scan(&dirs);
                let mut ids = HashMap::new();
                for it in &items {
                    let owner = it.domain.strip_prefix("gui/").and_then(|u| u.parse().ok());
                    if let Ok((id, _)) = celador_core::guard::identify(&it.plist, owner) {
                        ids.insert(it.plist.clone(), id);
                    }
                }
                send(IoDone::Launchd(items, ids));
            }
            IoJob::TierFiles { paths, apps, dev_use } => {
                let files = paths.into_iter().map(|p| {
                    let fi = celador_core::tier::files::file_info(&p, &mut tier_cache);
                    (p, fi)
                }).collect();
                let apps = celador_core::tier::files::apps_exist(&apps);
                let dev_use = dev_use.and_then(|p| read_capped(&p, 256 * 1024).ok()).and_then(|t| celador_core::json::parse(&t).ok()).map(|v| match v {
                    celador_core::json::J::Object(m) => m.into_iter().filter_map(|(k, v)| celador_core::json::as_f64(&v).map(|ms| (k, ms as u64))).collect(),
                    _ => Vec::new(),
                }).unwrap_or_default();
                send(IoDone::TierFiles { files, apps, dev_use });
            }
            IoJob::CatalogCheck { path, homes } => {
                let sig = std::fs::metadata(&path).ok().map(|m| (m.ino(), m.len(), m.mtime_nsec() + m.mtime() * 1_000_000_000));
                if sig != cat_sig || cat_sig.is_none() && !cat_reported_missing {
                    cat_reported_missing = sig.is_none();
                    cat_sig = sig;
                    let r = match read_capped(&path, 4 * 1024 * 1024) {
                        Ok(t) => celador_core::tier::Catalog::parse(&t, &homes).map(Box::new),
                        Err(e) => Err(format!("{path}: {e}")),
                    };
                    send(IoDone::Catalog(r));
                }
            }
            IoJob::ConfigCheck { path } => {
                let sig = std::fs::metadata(&path).ok().map(|m| (m.ino(), m.len(), m.mtime_nsec() + m.mtime() * 1_000_000_000));
                if sig != cfg_sig {
                    cfg_sig = sig;
                    // The event thread compares with what it runs, so an
                    // unchanged file applies nothing.
                    let text = match std::fs::read_to_string(&path) {
                        Ok(t) => Ok(t),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
                        Err(e) => Err(e.to_string()),
                    };
                    send(IoDone::Config { text });
                }
            }
            IoJob::SaveDay { path, day } => {
                let bytes = day.encode();
                if let Some(parent) = std::path::Path::new(&path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = atomic_write(&path, &bytes, 0o640) {
                    send(IoDone::WriteFailed { path, err: e.to_string() });
                }
            }
            IoJob::Recompute(r) => {
                let p = recompute(&r.dir, r.today, &r.keep, &r.opts, None);
                if let Err(e) = atomic_write(&r.out, &p.encode(), 0o640) {
                    send(IoDone::WriteFailed { path: r.out.clone(), err: e.to_string() });
                }
                prune_digests(&r.dir, r.today, r.opts.keep_days as i64 + 7);
                send(IoDone::Profile(Box::new(p)));
            }
            IoJob::SeedScan { dirs } => {
                let mut files = Vec::new();
                let mut jetsam = Vec::new();
                let mut unreadable = Vec::new();
                let mut stopped = 0u32;
                let now = celador_core::ffi::sys::now_ms();
                for (dir, uid) in dirs {
                    let rd = match std::fs::read_dir(&dir) {
                        Ok(r) => r,
                        Err(e) => {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                unreadable.push(format!("{dir}: {e}"));
                            }
                            continue;
                        }
                    };
                    for e in rd.flatten().take(5000) {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let Ok(md) = e.metadata() else { continue };
                        if !md.is_file() {
                            continue;
                        }
                        let mtime = md.mtime().max(0) as u64 * 1000;
                        if now.saturating_sub(mtime) > 28 * 86_400_000 {
                            continue;
                        }
                        if name.to_ascii_lowercase().starts_with("jetsamevent") && jetsam.len() < 20 {
                            let path = format!("{dir}/{name}");
                            let k = match celador_core::checks::reports::jetsam_kills_file(&path, JETSAM_CAP) {
                                Ok(k) => k,
                                Err(_) => celador_core::checks::reports::JetsamKills { partial: true, ..Default::default() },
                            };
                            jetsam.push((name.clone(), mtime, k));
                        } else if classify(&name, "").is_some_and(|(k, _)| k == Kind::Crash) && celador_core::checks::reports::not_a_crash(Kind::Crash, &name, &format!("{dir}/{name}")) == Kind::Other {
                            stopped += 1;
                            continue;
                        }
                        files.push((name, mtime, uid));
                    }
                }
                send(IoDone::SeedFiles { files, jetsam, unreadable, stopped });
            }
            IoJob::Postmortem { dir, events: ev, open, end_ms, title, evidence } => {
                let refs: Vec<&Finding> = open.iter().collect();
                let r = celador_core::report::write_postmortem(&dir, &ring, &ev, &refs, end_ms, &title, &evidence).map_err(|e| e.to_string());
                send(IoDone::PostmortemWritten(r));
            }
        }
    }
    let _ = ring.flush_checked();
}

/// Points per series in `top`'s reply (the panel's graphs are ~330 pt wide).
const SERIES_POINTS: usize = 120;

fn run_query(ring: &Ring, events_path: &str, pm_dir: &str, q: Query) -> Result<celador_core::json::J, String> {
    use celador_core::json;
    let now = celador_core::ffi::sys::now_ms();
    Ok(match q {
        Query::Top { since_s, groups } => {
            let from = now.saturating_sub(since_s * 1000);
            let recs = ring.read_proc(from, now);
            let (cpu, mem) = celador_core::report::top(&recs, 15);
            let sys = ring.read_sys(from, now);
            json::obj(vec![
                ("samples", json::u(recs.len() as u64)),
                ("by_cpu", json::arr(cpu.iter().map(celador_core::report::top_row_json).collect())),
                ("by_mem", json::arr(mem.iter().map(celador_core::report::top_row_json).collect())),
                ("series", celador_core::report::series_json(&sys, &recs, SERIES_POINTS)),
                ("groups", groups),
            ])
        }
        Query::Record { since_s, md, open } => {
            let from = now.saturating_sub(since_s * 1000);
            if md {
                let refs: Vec<&Finding> = open.iter().collect();
                json::obj(vec![("markdown", json::s(&celador_core::report::record_md(ring, events_path, &refs, from, now)))])
            } else {
                celador_core::report::record_json(ring, from, now)
            }
        }
        Query::Events { since_s, min, limit } => {
            let evs = celador_core::events::read_events(events_path, now.saturating_sub(since_s * 1000), min, limit.clamp(1, 5000));
            json::arr(evs.iter().map(celador_core::events::event_to_json).collect())
        }
        Query::Profile(q) => {
            let today = celador_core::profile::DayAcc::decode(&q.today, usize::MAX, 0).unwrap_or_else(|| celador_core::profile::DayAcc::new(celador_core::profile::day::local_date(now), now, 1, 0));
            let view = recompute(&q.dir, today.date, &q.keep, &q.opts, Some(&today));
            let r = celador_core::profile::report::ReportIn {
                view: &view,
                judged: &q.judged,
                seeds: &q.seeds,
                items: &q.items,
                chronic_open: &q.chronic_open,
                ignores: &q.ignores,
                today_hours: (today.proc_s / 3600.0) as f32,
                now,
                program: q.program.as_deref(),
            };
            if q.md {
                json::obj(vec![("markdown", json::s(&celador_core::profile::report::report_md(&r)))])
            } else {
                celador_core::profile::report::report_json(&r)
            }
        }
        Query::Postmortem { last } => {
            let mut files = celador_core::util::glob_dir(pm_dir, "*.md");
            files.sort();
            if last {
                match files.last() {
                    Some(p) => json::obj(vec![("path", json::s(p)), ("markdown", json::s(&std::fs::read_to_string(p).unwrap_or_default()))]),
                    None => json::obj(vec![("path", json::J::Null)]),
                }
            } else {
                json::obj(vec![("files", json::strs(&files))])
            }
        }
    })
}

/// The digests in `dir/days` (yyyy-mm-dd.bin) before `before` (a date).
pub fn digest_dates(dir: &str, before: u32) -> Vec<u32> {
    let mut v: Vec<u32> = celador_core::util::glob_dir(&format!("{dir}/days"), "*.bin")
        .iter()
        .filter_map(|p| celador_core::profile::day::parse_date(celador_core::util::basename(p).trim_end_matches(".bin")))
        .filter(|d| *d < before)
        .collect();
    v.sort_unstable();
    v
}

/// Recompute the profile from the digests (one read at a time).
pub fn recompute(dir: &str, today: u32, keep: &[(String, String, u32)], o: &celador_core::profile::Opts, today_acc: Option<&celador_core::profile::DayAcc>) -> celador_core::profile::Profile {
    let dates = digest_dates(dir, today);
    let load = |d: u32| -> Option<celador_core::profile::DayAcc> {
        let b = std::fs::read(format!("{dir}/days/{}.bin", celador_core::profile::day::fmt_date(d))).ok()?;
        celador_core::profile::DayAcc::decode(&b, usize::MAX, 0)
    };
    let kf = |path: &str, name: &str, uid: u32| keep.iter().any(|(p, n, u)| *u == uid && (p == path || n == name));
    let mut o = o.clone();
    o.now_ms = celador_core::ffi::sys::now_ms();
    celador_core::profile::model::recompute(&dates, &load, today_acc, &kf, &o)
}

/// Delete digests older than `keep` days before `today`.
fn prune_digests(dir: &str, today: u32, keep: i64) {
    use celador_core::profile::day::{date_days, fmt_date};
    for d in digest_dates(dir, today) {
        if date_days(today) - date_days(d) > keep {
            let _ = std::fs::remove_file(format!("{dir}/days/{}.bin", fmt_date(d)));
        }
    }
}

/// Read newly written bytes within the per-file and total caps. A file that
/// fell further behind than `max_behind` is skipped to its end and the
/// skipped bytes are reported.
fn poll_logs(files: &mut [Followed], buf: &mut [u8], patterns: &[String], per_file: u64, total: u64, max_behind: u64) -> (Vec<LogHit>, u64) {
    let mut hits = Vec::new();
    let mut read_total = 0u64;
    for lf in files.iter_mut() {
        let Ok(md) = lf.file.metadata() else { continue };
        let size = md.len();
        if size < lf.offset {
            lf.offset = 0; // truncated
            lf.carry.clear();
        }
        let mut skipped = 0;
        if size - lf.offset > max_behind {
            skipped = size - lf.offset;
            lf.offset = size;
            lf.carry.clear();
        }
        let mut matched = 0u64;
        let mut workers_lost = 0u64;
        let mut lines: Vec<String> = Vec::new();
        if size > lf.offset && read_total < total && lf.file.seek(SeekFrom::Start(lf.offset)).is_ok() {
            let mut left = (size - lf.offset).min(per_file).min(total - read_total);
            while left > 0 {
                let want = (left as usize).min(buf.len());
                let n = match lf.file.read(&mut buf[..want]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                lf.offset += n as u64;
                left -= n as u64;
                read_total += n as u64;
                let mut start = 0;
                for i in 0..n {
                    if buf[i] == b'\n' {
                        lf.carry.extend_from_slice(&buf[start..i]);
                        let text = String::from_utf8_lossy(&lf.carry);
                        if text.contains(celador_core::checks::gateway::WORKER_LOST) {
                            workers_lost += 1;
                        }
                        if line_matches(&text, patterns) {
                            matched += 1;
                            if lines.is_empty() {
                                lines.push(text.chars().take(300).collect());
                            }
                        }
                        lf.carry.clear();
                        start = i + 1;
                    }
                }
                if start < n && lf.carry.len() < 8192 {
                    lf.carry.extend_from_slice(&buf[start..n]);
                }
            }
        }
        if matched > 0 || skipped > 0 || workers_lost > 0 {
            hits.push(LogHit { key: lf.key.clone(), display: lf.display.clone(), label: lf.label.clone(), uid: lf.uid, lines, matched, skipped, workers_lost });
        }
    }
    (hits, read_total)
}

fn helper_thread(rx: Receiver<HelperTask>, done: Sender<IoDone>, wfd: i32) {
    let account = |u: u32| celador_core::ffi::sys::user_name(u).unwrap_or_else(|| u.to_string());
    while let Ok(t) = rx.recv() {
        let t0 = Instant::now();
        match t {
            HelperTask::Run(j) => {
                let (result, timed_out) = run_with_timeout(j.program, &j.args, j.timeout);
                let _ = done.send(IoDone::Helper { token: j.token, result, ms: t0.elapsed().as_millis() as u64, timed_out });
            }
            HelperTask::Hk { token, task } => {
                // The pass runs at background QoS (low CPU priority,
                // throttled disk I/O), then the thread goes back to normal.
                celador_core::ffi::sys::set_thread_background(true);
                let out = match *task {
                    HkTask::Scan(inp) => HkOut::Scan(celador_core::housekeeping::scan::scan(&inp, &account)),
                    HkTask::RecheckLeftover { s, inp } => HkOut::Recheck(celador_core::housekeeping::scan::recheck_leftover(&s, &inp)),
                    HkTask::Trash { s, app_dirs, trash } => HkOut::Trash(celador_core::housekeeping::scan::trash_app(&s, &app_dirs, &trash)),
                };
                celador_core::ffi::sys::set_thread_background(false);
                let _ = done.send(IoDone::Hk { token, out: Box::new(out), ms: t0.elapsed().as_millis() as u64 });
            }
        }
        wake(wfd);
    }
}

/// Run a fixed program with fixed arguments and a timeout. The program is
/// always an absolute path chosen by the daemon, never a string a client
/// sent.
pub fn run_with_timeout(program: &str, args: &[String], timeout: Duration) -> (Result<String, String>, bool) {
    celador_core::housekeeping::run_capped(program, args, timeout, OUTPUT_CAP)
}

/// A helper's output is kept up to this size (the rest is read and dropped).
pub const OUTPUT_CAP: usize = 4 << 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_timeout_kills_the_child() {
        let (r, to) = run_with_timeout("/bin/sleep", &["5".into()], Duration::from_millis(200));
        assert!(to && r.is_err());
        let (r, to) = run_with_timeout("/bin/echo", &["hi".into()], Duration::from_secs(5));
        assert!(!to);
        assert_eq!(r.unwrap().trim(), "hi");
    }

    #[test]
    fn an_old_crash_report_is_never_news_at_later_scans() {
        // Verify 2026-11-17: a 2021 crash report opened "Adobe Illustrator
        // crashed" and then "crashed 4 times in 15m" from one file.
        let d = std::env::temp_dir().join(format!("celador-reports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let old = d.join("Adobe Illustrator_2021-05-20_16176_MacBook-Air.crash");
        std::fs::write(&old, "Process:               Adobe Illustrator [16176]\n").unwrap();
        let t2021 = std::time::UNIX_EPOCH + Duration::from_secs(1_621_500_000);
        File::options().write(true).open(&old).unwrap().set_modified(t2021).unwrap();
        assert!(classify("Adobe Illustrator_2021-05-20_16176_MacBook-Air.crash", "Process:               Adobe Illustrator [16176]").is_some_and(|(k, _)| k == Kind::Crash));
        let dirs = || vec![d.to_string_lossy().into_owned()];
        let start = celador_core::ffi::sys::now_ms();
        // A fresh install: the first scan only seeds; then live scans.
        let cfg = celador_core::config::Config::default();
        let mut rc = celador_core::checks::reports::ReportChecks::default();
        let mut obs = Vec::new();
        let mut feed = |n: Vec<NewReport>| {
            let k = n.len();
            for r in n {
                let rep = celador_core::checks::reports::Report { kind: r.kind, program: r.program, path: r.path, t_ms: r.mtime_ms, jetsam: r.jetsam };
                obs.extend(rc.on_report(&rep, &cfg).into_iter().map(|o| o.check));
            }
            k
        };
        let mut seen = HashMap::new();
        assert_eq!(feed(scan_reports(&mut seen, dirs(), false, u64::MAX).0), 0);
        for _ in 0..5 {
            let (n, u) = scan_reports(&mut seen, dirs(), true, start);
            assert!(u.is_empty());
            assert_eq!(feed(n), 0, "re-reported");
        }
        // Even with no date cutoff, a name seen once stays seen while the
        // file is there.
        for _ in 0..3 {
            assert_eq!(feed(scan_reports(&mut seen, dirs(), true, 0).0), 0);
        }
        // A daemon that never saw the folder: the live cutoff (its start)
        // keeps the old file out on first sight too.
        let mut fresh = HashMap::new();
        assert_eq!(feed(scan_reports(&mut fresh, dirs(), true, start).0), 0);
        drop(feed);
        assert!(obs.is_empty(), "{obs:?}");
        // A new report is news once.
        let newf = d.join("tccd-2026-11-18-100000.ips");
        std::fs::write(&newf, r#"{"app_name":"tccd","bug_type":"309","name":"tccd"}"#).unwrap();
        let (n, _) = scan_reports(&mut seen, dirs(), true, start);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].program, "tccd");
        assert!(scan_reports(&mut seen, dirs(), true, start).0.is_empty());
        // A removed file leaves `seen`.
        std::fs::remove_file(&newf).unwrap();
        let _ = scan_reports(&mut seen, dirs(), true, start);
        assert!(!seen.contains_key("tccd-2026-11-18-100000.ips"));
        assert!(seen.contains_key("Adobe Illustrator_2021-05-20_16176_MacBook-Air.crash"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn log_follow_caps_and_skips_far_behind() {
        let d = std::env::temp_dir().join(format!("celador-io-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("a.log");
        std::fs::write(&p, "").unwrap();
        let f = File::open(&p).unwrap();
        let ino = f.metadata().unwrap().ino();
        let mut files = vec![Followed { path: p.to_string_lossy().into(), key: "file:a".into(), display: "a.log".into(), label: String::new(), uid: Some(501), file: f, offset: 0, ino, carry: vec![] }];
        let mut buf = vec![0u8; 4096];
        let pats = vec!["ERROR".to_string()];
        let mut text = String::new();
        for i in 0..100 {
            text.push_str(&format!("{i} ERROR boom\n"));
        }
        std::fs::write(&p, &text).unwrap();
        let (h, n) = poll_logs(&mut files, &mut buf, &pats, 1 << 20, 1 << 20, 1 << 20);
        assert_eq!(h[0].matched, 100);
        assert_eq!(n as usize, text.len());
        // Per-file cap: only 100 bytes per poll.
        std::fs::write(&p, format!("{text}{text}")).unwrap();
        let (_, n) = poll_logs(&mut files, &mut buf, &pats, 100, 1 << 20, 1 << 20);
        assert_eq!(n, 100);
        // Far behind: skipped to the end and counted.
        let big = "x".repeat(10_000);
        std::fs::write(&p, format!("{text}{text}{big}")).unwrap();
        let (h, _) = poll_logs(&mut files, &mut buf, &pats, 100, 1 << 20, 5_000);
        assert!(h[0].skipped > 5_000);
        let _ = std::fs::remove_dir_all(&d);
    }
}
