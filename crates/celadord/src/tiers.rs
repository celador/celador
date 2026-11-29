//! The sysadmin judgement inside the daemon (SPEC "Sysadmin judgement"):
//! the inventory of everything running and everything set to start, its
//! tiers, the tier findings (WTF = warning, iffy = info), catalog.json
//! reloads and the app last-used dates.
//!
//! Costs: a pass runs every `tier_interval_s` (5 minutes), not per sample.
//! Signatures (csops) are cached per program file, file signals are read on
//! the I/O thread and cached per path, Spotlight dates are read once a day
//! on the helper thread. The pass itself only walks the process table.

use crate::daemon::{up_ms, Daemon, Pending, PendingKind};
use crate::io::{HelperJob, IoJob};
use celador_core::ffi::cs::{self, Signing};
use celador_core::ffi::{listen, sys};
use celador_core::findings::{Level, Observation};
use celador_core::json::{self, J};
use celador_core::tier::{self, AppUse, Catalog, Env, FileInfo, Item, Judgement, Starts, Tier};
use std::collections::HashMap;
use std::sync::Arc;

pub const DEFAULT_CATALOG: &str = "/usr/local/share/celador/catalog.json";

#[derive(Default, Clone)]
pub struct Summary {
    pub t_ms: u64,
    pub counts: [u32; 4],
    pub unknown: u32,
    pub total: u32,
    pub pass_us: u64,
    /// Listener reads refused because they need root (other users'
    /// processes, unprivileged daemon only).
    pub listen_unreadable: u32,
    /// Listener reads that failed otherwise (as root: every failure; most
    /// likely a process that exited between the process list and the read).
    pub listen_failed: u32,
}

/// Merge one process's listener read into its inventory row. A failed read
/// makes the row's listeners unknown, whoever owns the process: an empty
/// list would claim "listens on nothing".
pub fn merge_listens(row: &mut Option<Vec<listen::Listener>>, read: Option<Vec<listen::Listener>>) {
    match read {
        Some(ls) => {
            if let Some(v) = row.as_mut() {
                for l in ls {
                    if !v.contains(&l) {
                        v.push(l);
                    }
                }
            }
        }
        None => *row = None,
    }
}

/// Count a failed listener read: (needs root, failed otherwise).
pub fn count_listen_failure(uid: u32, euid: u32, counts: &mut (u32, u32)) {
    if euid != 0 && uid != euid {
        counts.0 += 1;
    } else {
        counts.1 += 1;
    }
}

/// The inventory's notes about unread listeners. "Needs root" only from an
/// unprivileged daemon.
pub fn listen_notes(euid: u32, needs_root: u32, failed: u32) -> Vec<String> {
    let mut v = Vec::new();
    if needs_root > 0 && euid != 0 {
        v.push(format!("network listeners not readable for {needs_root} processes of other users (needs root; the installed daemon reads them all)"));
    }
    if failed > 0 {
        v.push(format!("network listeners couldn't be read for {failed} processes (exited during the pass or refused)"));
    }
    v
}

pub struct TierState {
    pub catalog: Arc<Catalog>,
    pub catalog_path: String,
    pub catalog_error: Option<String>,
    pub catalog_loaded_ms: u64,
    /// File signals per program path, with the pass that last needed it.
    pub files: HashMap<String, (FileInfo, u64)>,
    pub apps_exist: HashMap<String, bool>,
    /// Spotlight's last-used date per app (None: macOS has none).
    pub app_use: HashMap<String, Option<u64>>,
    pub app_use_ms: u64,
    pub dev_use: Vec<(String, u64)>,
    /// Signature per program file: (pid, start) it was read from.
    pub sign: HashMap<String, (i32, u64, Option<Signing>)>,
    pub next_up: u64,
    pub next_catalog_up: u64,
    pub next_mdls_up: u64,
    /// A TierFiles job is out.
    pub pending: bool,
    /// The follow-up read for launchd programs that arrived with a rescan
    /// was already made for this pass.
    pub followed_up: bool,
    /// Inventory requests waiting for the pass: (fd, request id, tier filter).
    /// Inventory requests waiting for the pass: (fd, id, (tier, rows per tier)).
    pub waiters: Vec<(i32, J, (Option<Tier>, Option<usize>))>,
    pub last: Summary,
    pub passes: u64,
    pub users: HashMap<u32, String>,
}

impl TierState {
    pub fn new(cfg: &celador_core::config::Config, data_dir: &str) -> TierState {
        let up = up_ms();
        TierState {
            catalog: Arc::new(Catalog::default()),
            catalog_path: catalog_path(cfg, data_dir),
            catalog_error: None,
            catalog_loaded_ms: 0,
            files: HashMap::new(),
            apps_exist: HashMap::new(),
            app_use: HashMap::new(),
            app_use_ms: 0,
            dev_use: Vec::new(),
            sign: HashMap::new(),
            // The first pass waits for the launchd scan and the catalog.
            next_up: up + 20_000,
            next_catalog_up: up,
            next_mdls_up: up + 15_000,
            pending: false,
            followed_up: false,
            waiters: Vec::new(),
            last: Summary::default(),
            passes: 0,
            users: HashMap::new(),
        }
    }
}

pub fn catalog_path(cfg: &celador_core::config::Config, data_dir: &str) -> String {
    if !cfg.catalog_file.is_empty() {
        cfg.catalog_file.clone()
    } else if cfg.dev {
        format!("{data_dir}/catalog.json")
    } else {
        DEFAULT_CATALOG.to_string()
    }
}

/// Every .app in /Applications (one level of folders too) and each
/// account's ~/Applications.
fn app_list(uids: &[u32]) -> Vec<String> {
    let mut apps = celador_core::util::glob_dir("/Applications", "*.app");
    if let Ok(rd) = std::fs::read_dir("/Applications") {
        for e in rd.flatten() {
            let p = format!("/Applications/{}", e.file_name().to_string_lossy());
            if !p.ends_with(".app") && e.file_type().is_ok_and(|t| t.is_dir()) {
                apps.extend(celador_core::util::glob_dir(&p, "*.app"));
            }
        }
    }
    for &u in uids {
        if let Some(h) = sys::home_of(u) {
            apps.extend(celador_core::util::glob_dir(&format!("{h}/Applications"), "*.app"));
        }
    }
    apps.truncate(600);
    apps
}

impl Daemon {
    fn tier_homes(&self) -> Vec<String> {
        self.cfg.watched_uids.iter().filter_map(|&u| sys::home_of(u)).collect()
    }

    fn user_of(&mut self, uid: u32) -> String {
        self.tiers.users.entry(uid).or_insert_with(|| sys::user_name(uid).unwrap_or_else(|| uid.to_string())).clone()
    }

    /// Timers: catalog.json check (10 s), Spotlight dates (daily), passes.
    pub fn tier_timers(&mut self, up: u64, now: u64) {
        if up >= self.tiers.next_catalog_up {
            self.tiers.next_catalog_up = up + 10_000;
            let path = self.tiers.catalog_path.clone();
            let homes = self.tier_homes();
            self.w.io(IoJob::CatalogCheck { path, homes });
        }
        if up >= self.tiers.next_mdls_up {
            self.tiers.next_mdls_up = up + 86_400_000;
            self.tier_mdls();
        }
        if up >= self.tiers.next_up {
            self.tiers.next_up = up + self.cfg.tier_interval_s * 1000;
            if !self.paused(now) {
                self.tier_start(None);
            }
        }
    }

    pub fn tier_deadline(&self) -> u64 {
        self.tiers.next_up.min(self.tiers.next_catalog_up).min(self.tiers.next_mdls_up)
    }

    fn tier_mdls(&mut self) {
        let apps = app_list(&self.cfg.watched_uids);
        if apps.is_empty() {
            return;
        }
        let token = self.token();
        let mut args: Vec<String> = ["-raw", "-nullMarker", "(null)", "-name", "kMDItemLastUsedDate"].iter().map(|s| s.to_string()).collect();
        args.extend(apps.iter().cloned());
        if self.w.helper(HelperJob { token, program: "/usr/bin/mdls", args, timeout: std::time::Duration::from_secs(20) }) {
            self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::TierMdls { apps } });
        } else {
            self.tiers.next_mdls_up = up_ms() + 600_000;
        }
    }

    pub fn tier_on_mdls(&mut self, apps: Vec<String>, r: Result<String, String>) {
        match r {
            Ok(out) => {
                self.tiers.app_use = celador_core::tier::files::parse_last_used(&apps, &out).into_iter().collect();
                self.tiers.app_use_ms = sys::now_ms();
            }
            Err(e) => {
                self.health.mark("helper failed", sys::now_ms(), format!("mdls (app last-used dates): {e}"));
                self.tiers.next_mdls_up = up_ms() + 3_600_000;
            }
        }
    }

    pub fn tier_on_catalog(&mut self, r: Result<Box<Catalog>, String>) {
        let now = sys::now_ms();
        match r {
            Ok(c) => {
                let n = c.entries.len();
                let first = self.tiers.catalog_loaded_ms == 0;
                self.tiers.catalog = Arc::from(c);
                self.tiers.catalog_loaded_ms = now;
                if self.tiers.catalog_error.take().is_some() || !first {
                    self.info("action", format!("catalog.json applied without a restart: {n} entries ({})", self.tiers.catalog_path));
                }
                self.health.marks.remove("catalog.json not applied");
                self.health.catalog_error = None;
                // Judge again soon with the new knowledge.
                self.tiers.next_up = self.tiers.next_up.min(up_ms() + 1_000);
            }
            Err(e) => {
                let kept = if self.tiers.catalog_loaded_ms == 0 { "tiers come from the signals alone".to_string() } else { format!("keeping the last good one ({} entries)", self.tiers.catalog.entries.len()) };
                let msg = format!("{e}; {kept}");
                if self.tiers.catalog_error.as_deref() != Some(msg.as_str()) {
                    self.emit(vec![celador_core::findings::Event::new(now, Level::Warning, "action", format!("catalog.json not applied: {msg}"))]);
                }
                self.health.mark("catalog.json not applied", now, msg.clone());
                self.health.catalog_error = Some(msg.clone());
                self.tiers.catalog_error = Some(msg);
                self.tiers.next_up = self.tiers.next_up.min(up_ms() + 1_000);
            }
        }
        self.push_state();
    }

    /// Start a pass: read the file signals of every program first (on the
    /// I/O thread); the pass runs when they arrive. `reply`: an inventory
    /// request waiting for it.
    pub fn tier_start(&mut self, reply: Option<(i32, J, (Option<Tier>, Option<usize>))>) {
        let asked = reply.is_some();
        if let Some(r) = reply {
            self.tiers.waiters.push(r);
        }
        if self.tiers.pending {
            return;
        }
        if asked {
            // A request sees the launchd folders as they are now: the scan
            // is queued ahead of the file signals on the same I/O thread.
            self.rescan();
        }
        let mut paths: Vec<String> = Vec::with_capacity(1024);
        let mut seen = std::collections::HashSet::new();
        for p in self.sampler.table() {
            if !p.path.is_empty() && seen.insert(p.path.clone()) {
                paths.push(p.path.to_string());
            }
        }
        for it in &self.items {
            if !it.program.is_empty() && seen.insert(Arc::from(it.program.as_str())) {
                paths.push(it.program.clone());
            }
        }
        let homes = self.tier_homes();
        let mut apps: Vec<String> = self.tiers.catalog.entries.iter().filter_map(|e| e.app.as_deref()).flat_map(|a| if let Some(r) = a.strip_prefix("~/") { homes.iter().map(|h| format!("{h}/{r}")).collect::<Vec<_>>() } else { vec![a.to_string()] }).collect();
        apps.sort();
        apps.dedup();
        let dev_use = self.cfg.dev.then(|| format!("{}/dev-app-use.json", self.paths.dir));
        if self.w.io(IoJob::TierFiles { paths, apps, dev_use }) {
            self.tiers.pending = true;
        } else {
            self.health.mark("I/O queue full", sys::now_ms(), "a tier pass was deferred".into());
            self.tiers.next_up = up_ms() + 30_000;
            let w = std::mem::take(&mut self.tiers.waiters);
            for (fd, id, _) in w {
                self.send(fd, &celador_core::protocol::err(&id, "the I/O queue is full; try again in a moment"));
            }
        }
    }

    pub fn tier_on_files(&mut self, files: Vec<(String, FileInfo)>, apps: Vec<(String, bool)>, dev_use: Vec<(String, u64)>) {
        self.tiers.pending = false;
        self.tiers.passes += 1;
        let pass = self.tiers.passes;
        for (p, f) in files {
            self.tiers.files.insert(p, (f, pass));
        }
        // A rescan that arrived meanwhile may have brought launchd jobs
        // whose programs weren't read yet: read those first (once).
        let missing: Vec<String> = self.items.iter().filter(|i| !i.program.is_empty() && !self.tiers.files.contains_key(&i.program)).map(|i| i.program.clone()).collect();
        if !missing.is_empty() && !self.tiers.followed_up {
            let apps = self.tiers.apps_exist.keys().cloned().collect();
            let dev_use = self.cfg.dev.then(|| format!("{}/dev-app-use.json", self.paths.dir));
            if self.w.io(IoJob::TierFiles { paths: missing, apps, dev_use }) {
                self.tiers.pending = true;
                self.tiers.followed_up = true;
                return;
            }
        }
        self.tiers.followed_up = false;
        // Forget paths no pass has needed for a while.
        if self.tiers.files.len() > 1500 {
            self.tiers.files.retain(|_, (_, n)| pass.saturating_sub(*n) < 12);
        }
        self.tiers.apps_exist = apps.into_iter().collect();
        self.tiers.dev_use = dev_use;
        let now = sys::now_ms();
        let (items, judged) = self.tier_pass(now);
        if !self.paused(now) {
            let mut obs = self.tier_observations(&items, &judged);
            obs.extend(self.first_checkup_observations(&items, &judged));
            self.reconcile(now, obs, &[tier::CHECK, crate::housekeeping::CHECK_LISTENS_ALL, crate::housekeeping::CHECK_DUP_SERVER]);
        }
        let waiters = std::mem::take(&mut self.tiers.waiters);
        if !waiters.is_empty() {
            for (fd, id, (filter, per_tier)) in waiters {
                let v = self.inventory_json(&items, &judged, filter, per_tier);
                self.send(fd, &celador_core::protocol::ok(&id, v));
            }
        }
        self.push_state();
    }

    /// Build the inventory items from the process table and the launchd
    /// jobs, and judge each.
    pub fn tier_pass(&mut self, now: u64) -> (Vec<Item>, Vec<Judgement>) {
        let t0 = sys::uptime_ns();
        let homes = self.tier_homes();
        let scanned: std::collections::HashSet<&str> = self.items.iter().map(|i| i.label.as_str()).collect();
        let jobs_exit: HashMap<String, i64> = celador_core::ffi::launch::jobs().into_iter().map(|j| (j.label, j.last_exit)).collect();
        let table = self.sampler.table();
        let find = |pid: i32| table.binary_search_by_key(&pid, |p| p.pid).ok().map(|i| &table[i]);
        let mut groups: HashMap<(Arc<str>, u32, String), usize> = HashMap::new();
        let mut items: Vec<Item> = Vec::with_capacity(900);
        let mut fds = listen::fd_buf();
        let mut listen_counts = (0u32, 0u32);
        let mut sign_reads: Vec<(usize, i32, u64)> = Vec::new();
        // Which launchd job each process is: launchd's own pid list (the
        // daemon's domain), else a direct child of launchd whose program is
        // the job's (as written or with symlinks resolved), or whose command
        // line names the job's script. Children of a job's process aren't
        // the job (so "Disable" on them never disables their parent's job).
        let mut by_prog: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, li) in self.items.iter().enumerate() {
            if !li.program.is_empty() {
                by_prog.entry(li.program.as_str()).or_default().push(i);
                if let Some(r) = self.tiers.files.get(&li.program).and_then(|(f, _)| f.real.as_deref()) {
                    by_prog.entry(r).or_default().push(i);
                }
            }
        }
        let dom_uid = |d: &str| d.strip_prefix("gui/").and_then(|u| u.parse::<u32>().ok()).unwrap_or(0);
        let script = |li: &celador_core::launchd::LaunchItem, a: &str| li.args.iter().skip(1).any(|x| x.starts_with('/') && x.len() > 4 && a.contains(x.as_str()));
        let mut labels: HashMap<i32, String> = HashMap::new();
        for p in table {
            if let Some(l) = self.job_labels.get(&p.pid).filter(|l| scanned.contains(l.as_str())) {
                labels.insert(p.pid, l.clone());
                continue;
            }
            if p.ppid != 1 {
                continue;
            }
            let args = p.st.args.as_deref();
            let mut cands: Vec<usize> = by_prog.get(&*p.path).cloned().unwrap_or_default();
            if let Some(a) = args {
                for (i, li) in self.items.iter().enumerate() {
                    if script(li, a) && !cands.contains(&i) {
                        cands.push(i);
                    }
                }
            }
            cands.retain(|&i| dom_uid(&self.items[i].domain) == p.uid);
            if cands.len() > 1 {
                if let Some(a) = args {
                    cands.retain(|&i| script(&self.items[i], a));
                }
            }
            if cands.len() == 1 {
                labels.insert(p.pid, self.items[cands[0]].label.clone());
            }
        }
        for p in table {
            let label = labels.get(&p.pid).cloned().unwrap_or_default();
            // The app that started it, and the job it runs under.
            let mut app_parent = None;
            let mut under = None;
            let mut cur = p;
            for _ in 0..32 {
                if cur.ppid <= 1 {
                    break;
                }
                match find(cur.ppid) {
                    Some(q) => cur = q,
                    None => break,
                }
                if under.is_none() {
                    under = labels.get(&cur.pid).cloned();
                }
                if app_parent.is_none() && cur.path.contains(".app/Contents/MacOS/") {
                    app_parent = celador_core::tier::files::outer_app(&cur.path);
                }
            }
            let key = (p.path.clone(), p.uid, label.clone());
            let idx = match groups.get(&key) {
                Some(&i) => i,
                None => {
                    let i = items.len();
                    groups.insert(key, i);
                    let path = p.path.to_string();
                    let starts = if !label.is_empty() {
                        Starts::Launchd
                    } else if let Some(l) = under {
                        Starts::UnderJob(l)
                    } else if let Some(a) = app_parent {
                        Starts::App(a)
                    } else if p.has_tty {
                        Starts::Terminal
                    } else {
                        Starts::Other
                    };
                    items.push(Item {
                        key: format!("p|{path}|{}|{label}", p.uid),
                        name: if path.is_empty() { p.name.to_string() } else { celador_core::util::basename(&path).to_string() },
                        path,
                        uid: Some(p.uid),
                        running: true,
                        label,
                        starts: Some(starts),
                        listens: Some(Vec::new()),
                        ..Default::default()
                    });
                    sign_reads.push((i, p.pid, p.start_us));
                    i
                }
            };
            let it = &mut items[idx];
            it.count += 1;
            it.mem += p.footprint;
            if it.pids.len() < 8 {
                it.pids.push((p.pid, p.start_us));
            }
            if p.pid > 0 {
                let read = listen::listeners(p.pid, &mut fds);
                if read.is_none() {
                    count_listen_failure(p.uid, self.euid, &mut listen_counts);
                }
                merge_listens(&mut it.listens, read);
            }
        }
        // Signatures, cached per program file.
        for (i, pid, start) in sign_reads {
            let path = items[i].path.clone();
            let cached = self.tiers.sign.get(&path).filter(|(cp, cs, _)| table.binary_search_by_key(cp, |p| p.pid).ok().is_some_and(|j| table[j].start_us == *cs)).map(|x| x.2.clone());
            let s = match cached {
                Some(s) => s,
                None => {
                    let s = cs::signing(pid);
                    if !path.is_empty() {
                        self.tiers.sign.insert(path, (pid, start, s.clone()));
                    }
                    s
                }
            };
            items[i].signing = s;
        }
        if self.tiers.sign.len() > 2000 {
            self.tiers.sign.clear();
        }
        // Launchd jobs: attach to their running group, or list as set to
        // start.
        for li in &self.items {
            let uid = li.domain.strip_prefix("gui/").and_then(|u| u.parse().ok()).or(if li.domain == "system" { Some(0) } else { None });
            let plist_hash = self.plist_ids.get(&li.plist).map(|x| x.hash.clone()).unwrap_or_default();
            let at_load = li.run_at_load || li.keepalive;
            let exit = jobs_exit.get(&li.label).copied().filter(|&e| e != 0);
            let mut attached = false;
            for it in items.iter_mut().filter(|it| it.running && it.label == li.label && uid.is_none_or(|u| it.uid == Some(u))) {
                it.plist = li.plist.clone();
                it.plist_hash = plist_hash.clone();
                it.domain = li.domain.clone();
                it.at_load = at_load;
                it.last_exit = exit;
                attached = true;
            }
            if !attached {
                items.push(Item {
                    key: format!("l|{}|{}", li.domain, li.label),
                    path: li.program.clone(),
                    name: if li.program.is_empty() { li.label.clone() } else { celador_core::util::basename(&li.program).to_string() },
                    uid,
                    label: li.label.clone(),
                    plist: li.plist.clone(),
                    plist_hash,
                    domain: li.domain.clone(),
                    at_load,
                    last_exit: exit,
                    listens: Some(Vec::new()),
                    ..Default::default()
                });
            }
        }
        // File signals, the owning app and its use; then judge.
        let cat = self.tiers.catalog.clone();
        let mut judged = Vec::with_capacity(items.len());
        let mut counts = [0u32; 4];
        let mut unknown = 0;
        for i in 0..items.len() {
            let uid = items[i].uid;
            items[i].user = match uid {
                Some(u) => self.user_of(u),
                None => String::new(),
            };
            items[i].file = self.tiers.files.get(&items[i].path).map(|(f, _)| f.clone()).or_else(|| (items[i].path.is_empty()).then(FileInfo::default));
            let it = &items[i];
            let home = uid.and_then(sys::home_of).or_else(|| homes.first().cloned()).unwrap_or_default();
            let entry_app = cat.find(it, &homes).and_then(|e| e.app.clone()).map(|a| celador_core::util::expand_home(&a, &home));
            let file_app = it.file.as_ref().and_then(|f| f.app.clone());
            let (app, exists) = match (&entry_app, &file_app) {
                (Some(a), _) => (a.clone(), self.tiers.apps_exist.get(a).copied()),
                (None, Some(a)) => (a.clone(), it.file.as_ref().map(|f| f.app_exists)),
                (None, None) => (String::new(), None),
            };
            let app_use = if app.is_empty() {
                Some(AppUse::NoApp)
            } else if let Some((_, ms)) = self.tiers.dev_use.iter().find(|(a, _)| *a == app) {
                Some(AppUse::Last(*ms))
            } else {
                match self.tiers.app_use.get(&app) {
                    Some(Some(ms)) => Some(AppUse::Last(*ms)),
                    Some(None) => Some(AppUse::Unknown),
                    None => Some(AppUse::NoApp),
                }
            };
            let it = &mut items[i];
            it.app = app;
            it.app_exists = exists;
            it.app_use = app_use;
            let env = Env { now_ms: now, homes: &homes, unused_days: self.cfg.unused_days, verdict_factor: self.cfg.verdict_factor };
            let ctx = crate::prof::VCtx { table: self.sampler.table(), jobs: &self.job_labels };
            let j = tier::judge(it, &cat, &self.prof.verdicts, &ctx, &env);
            counts[j.tier as usize] += 1;
            if j.unknown {
                unknown += 1;
            }
            judged.push(j);
        }
        // Verdicts that no longer fit what they were about: kept, stale.
        let stale: Vec<(String, String)> = judged.iter().filter_map(|j| j.verdict.as_ref()).filter_map(|v| v.stale.clone().map(|w| (v.id.clone(), w))).collect();
        for (id, why) in stale {
            if self.prof.verdicts.get(&id).is_some_and(|v| v.active()) {
                self.prof.verdicts.mark_stale(&id, &why, now);
                self.action_event(u32::MAX, format!("verdict {id} no longer holds: {why}; judged again"));
            }
        }
        self.tiers.last = Summary { t_ms: now, counts, unknown, total: items.len() as u32, pass_us: (sys::uptime_ns() - t0) / 1000, listen_unreadable: listen_counts.0, listen_failed: listen_counts.1 };
        (items, judged)
    }

    /// WTF items are warnings, iffy items info findings, each with its fix
    /// actions. Nothing here is ever an error.
    pub fn tier_observations(&self, items: &[Item], judged: &[Judgement]) -> Vec<Observation> {
        let mut obs = Vec::new();
        for (it, j) in items.iter().zip(judged) {
            let Some(level) = j.tier.level() else { continue };
            let head = if j.tier == Tier::Wtf { "WTF" } else { "Worth a look" };
            let title = if j.reason.is_empty() { format!("{head}: {}", j.what) } else { format!("{head}: {} — {}", j.what, j.reason) };
            let mut o = Observation::new(tier::CHECK, &it.name, level, title)
                .detail(format!(
                    "{} · {} · {}{} · inventory {}",
                    if it.path.is_empty() { it.label.as_str() } else { it.path.as_str() },
                    { let st = it.starts_text(); if st.is_empty() { "set to start".to_string() } else { st } },
                    j.why,
                    if it.mem > 0 { format!(" · holds {}", celador_core::util::fmt_bytes(it.mem)) } else { String::new() },
                    it.id()
                ))
                .label(&it.label);
            o.uid = it.uid.unwrap_or(u32::MAX);
            o.path = it.path.clone();
            if let Some(&(pid, start)) = it.pids.first().filter(|_| it.running) {
                o = o.with_proc(pid, start, it.uid.unwrap_or(u32::MAX));
            }
            if !it.label.is_empty() && !it.plist.starts_with("/System/") {
                o = o.action("disable");
            }
            // This is normal / Not normal come first in the menu's order
            // after the fix actions.
            obs.push(o.verdict_actions());
        }
        obs
    }

    /// The inventory reply: every item (or one tier), most serious first.
    /// The same program and job with the same judgement in several accounts
    /// is one row listing the users. If the reply would come near the
    /// client's buffer, the typical rows are left out with a note (ask for
    /// `tier: typical` on its own). `per_tier`: at most that many rows of
    /// each tier (the biggest), as the menu shows them; `counts` still
    /// counts them all.
    pub fn inventory_json(&self, items: &[Item], judged: &[Judgement], filter: Option<Tier>, per_tier: Option<usize>) -> J {
        let mut idx: Vec<usize> = (0..items.len()).filter(|&i| filter.is_none_or(|t| judged[i].tier == t)).collect();
        idx.sort_by(|&a, &b| judged[b].tier.cmp(&judged[a].tier).then(items[b].mem.cmp(&items[a].mem)));
        let finding = |it: &Item| self.store.open.iter().find(|f| f.check == tier::CHECK && f.detail.contains(&it.id())).map(|f| f.id.clone());
        // Merge rows.
        let mut rows: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut at: HashMap<(Tier, &str, &str, &str, &str), usize> = HashMap::new();
        for &i in &idx {
            let k = (judged[i].tier, items[i].path.as_str(), items[i].label.as_str(), judged[i].what.as_str(), judged[i].why.as_str());
            match at.get(&k) {
                Some(&r) => rows[r].1.push(i),
                None => {
                    at.insert(k, rows.len());
                    rows.push((i, vec![i]));
                }
            }
        }
        let mut row_counts = [0usize; 4];
        for (first, _) in &rows {
            row_counts[judged[*first].tier as usize] += 1;
        }
        if let Some(k) = per_tier {
            let mut n = [0usize; 4];
            rows.retain(|(first, _)| {
                let t = judged[*first].tier as usize;
                n[t] += 1;
                n[t] <= k
            });
        }
        let row_json = |(first, all): &(usize, Vec<usize>)| {
            let (it, j) = (&items[*first], &judged[*first]);
            let mut v = j.to_json(it, finding(it).as_deref());
            if let J::Object(m) = &mut v {
                m.remove("key");
                if j.tier < Tier::Iffy && !j.unknown {
                    m.remove("subject");
                }
                if all.len() > 1 {
                    let mut users: Vec<String> = Vec::new();
                    for &i in all {
                        if !users.contains(&items[i].user) {
                            users.push(items[i].user.clone());
                        }
                    }
                    m.insert("users".into(), json::strs(&users));
                    m.insert("ids".into(), json::arr(all.iter().map(|&i| json::s(&items[i].id())).collect()));
                    m.insert("count".into(), json::u(all.iter().map(|&i| items[i].count as u64).sum()));
                    m.insert("mem".into(), json::u(all.iter().map(|&i| items[i].mem).sum()));
                }
            }
            v
        };
        let mut out: Vec<J> = rows.iter().map(row_json).collect();
        let l = &self.tiers.last;
        let mut notes = Vec::new();
        let size: usize = out.iter().map(|r| json::to_string(r).len() + 1).sum();
        let cap = (self.cfg.client_outbuf_bytes as usize) * 3 / 4;
        if size > cap {
            let before = out.len();
            out.retain(|r| json::get_str(r, "tier") != Some(Tier::Typical.key()));
            notes.push(format!("{} typical rows left out to keep the reply under {} KB; `celador inventory --tier typical` lists them", before - out.len(), cap >> 10));
        }
        notes.extend(listen_notes(self.euid, l.listen_unreadable, l.listen_failed));
        if self.tiers.app_use_ms == 0 {
            notes.push("app last-opened dates not read yet (Spotlight, once a day)".into());
        } else {
            let known = self.tiers.app_use.values().filter(|v| v.is_some()).count();
            notes.push(format!("app last-opened dates: {known} of {} apps have one (a missing date is unknown, not unused)", self.tiers.app_use.len()));
        }
        if let Some(e) = &self.tiers.catalog_error {
            notes.push(format!("catalog.json not applied: {e}"));
        }
        json::obj(vec![
            ("t_ms", json::u(l.t_ms)),
            ("total", json::u(l.total as u64)),
            ("counts", json::obj(tier::TIERS.iter().map(|t| (t.key(), json::u(l.counts[*t as usize] as u64))).collect())),
            ("unknown", json::u(l.unknown as u64)),
            ("pass_ms", json::n((l.pass_us as f64 / 100.0).round() / 10.0)),
            (
                "catalog",
                json::obj(vec![
                    ("path", json::s(&self.tiers.catalog_path)),
                    ("entries", json::u(self.tiers.catalog.entries.len() as u64)),
                    ("loaded_ms", json::u(self.tiers.catalog_loaded_ms)),
                    ("error", self.tiers.catalog_error.as_deref().map(json::s).unwrap_or(J::Null)),
                ]),
            ),
            ("notes", json::strs(&notes)),
            // Rows per tier before `per_tier` cut them (merged rows, so
            // fewer than `counts` when an item runs in several accounts).
            ("row_counts", json::obj(tier::TIERS.iter().map(|t| (t.key(), json::u(row_counts[*t as usize] as u64))).collect())),
            ("rows", json::u(out.len() as u64)),
            ("items", json::arr(out)),
        ])
    }

    /// The state object's summary for the menu.
    pub fn tier_status(&self) -> J {
        let l = &self.tiers.last;
        json::obj(vec![
            ("t_ms", json::u(l.t_ms)),
            ("counts", json::obj(tier::TIERS.iter().map(|t| (t.key(), json::u(l.counts[*t as usize] as u64))).collect())),
            ("unknown", json::u(l.unknown as u64)),
            ("total", json::u(l.total as u64)),
            ("catalog_entries", json::u(self.tiers.catalog.entries.len() as u64)),
            ("catalog_error", self.tiers.catalog_error.as_deref().map(json::s).unwrap_or(J::Null)),
        ])
    }

    /// An inventory item by its id, judged now from the cached signals
    /// (for "This is normal" / "Not normal" on an item with no finding).
    pub fn tier_item(&mut self, id: &str) -> Option<(Item, Judgement)> {
        let now = sys::now_ms();
        let (items, judged) = self.tier_pass(now);
        items.into_iter().zip(judged).find(|(it, _)| it.id() == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(port: u16) -> listen::Listener {
        listen::Listener { port, all: true, loopback: false, addr: "0.0.0.0".into() }
    }

    #[test]
    fn a_failed_listener_read_is_unknown_and_named_right_as_root() {
        // Verify 2026-11-17: the root daemon said 20 processes "of other
        // users (needs root ...)", and left a root process whose read
        // failed as read-and-empty.
        let mut counts = (0, 0);
        let mut row = Some(vec![]);
        count_listen_failure(0, 0, &mut counts);
        merge_listens(&mut row, None);
        assert_eq!(row, None, "a root process with a failed read is unknown, not empty");
        for uid in [0, 501, 502, 501, 0] {
            count_listen_failure(uid, 0, &mut counts);
        }
        assert_eq!(counts, (0, 6));
        let n = listen_notes(0, counts.0, counts.1);
        assert_eq!(n, vec!["network listeners couldn't be read for 6 processes (exited during the pass or refused)".to_string()]);
        assert!(!n.iter().any(|x| x.contains("needs root")));
        // Unprivileged: other users' processes need root; its own failed
        // reads are the other kind.
        let mut c2 = (0, 0);
        for uid in [0, 502, 501] {
            count_listen_failure(uid, 501, &mut c2);
        }
        assert_eq!(c2, (2, 1));
        let n = listen_notes(501, c2.0, c2.1);
        assert_eq!(n.len(), 2);
        assert!(n[0].contains("2 processes of other users (needs root"));
        assert!(n[1].contains("1 processes (exited during the pass or refused)"));
        // A good read merges; an unknown row stays unknown.
        let mut row = Some(vec![l(80)]);
        merge_listens(&mut row, Some(vec![l(80), l(443)]));
        assert_eq!(row.as_ref().map(|v| v.len()), Some(2));
        merge_listens(&mut row, None);
        merge_listens(&mut row, Some(vec![l(22)]));
        assert_eq!(row, None);
    }
}
