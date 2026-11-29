//! The machine profile inside the daemon: folding every process sample
//! into today's accumulator, the daily roll-up and recompute (on the I/O
//! thread), the profile checks, new startup items, day-1 seeds, verdicts
//! (catalog.local.json) and the precedence judge in front of the findings.

use crate::daemon::{up_ms, Daemon, Pending, PendingKind};
use crate::io::{HelperJob, IoJob, ProfileQuery, Query, Recompute};
use celador_core::checks::profile::NotNormal;
use celador_core::ffi::{cs, sys};
use celador_core::findings::{Finding, Level, Observation};
use celador_core::json::{self, J};
use celador_core::profile::day::{self, local_date, part_of_day, DayAcc, Exclusions};
use celador_core::profile::model::{is_machine_check, Profile};
use celador_core::profile::report::KnownItem;
use celador_core::profile::seed::{self, Seed, Seeds};
use celador_core::profile::Opts;
use celador_core::sample::Proc;
use celador_core::verdict::{self, Context, Identity, ProgRef, Store, Subject, Value, Verdict};
use std::collections::HashMap;
use std::sync::Arc;

pub struct ProfPaths {
    pub dir: String,
    pub days: String,
    pub today: String,
    pub seeds: String,
    pub known: String,
    pub profile: String,
    pub catalog_local: String,
}

impl ProfPaths {
    pub fn new(data: &str) -> ProfPaths {
        ProfPaths {
            dir: format!("{data}/profile"),
            days: format!("{data}/profile/days"),
            today: format!("{data}/profile/today.bin"),
            seeds: format!("{data}/profile/seeds.json"),
            known: format!("{data}/profile/known.json"),
            profile: format!("{data}/profile.bin"),
            catalog_local: format!("{data}/catalog.local.json"),
        }
    }
}

pub struct ProfState {
    pub p: ProfPaths,
    pub day: DayAcc,
    /// The profile the checks judge by (complete days).
    pub judged: Arc<Profile>,
    pub seeds: Seeds,
    pub seeds_taken: bool,
    /// Parts of the day-1 seeds still being read.
    pub seeds_waiting: u8,
    pub ages_pending: bool,
    pub items: Vec<KnownItem>,
    pub items_loaded: bool,
    pub verdicts: Store,
    pub not_normal: Vec<NotNormal>,
    pub last_fold_up: u64,
    pub last_sys_up: u64,
    pub next_save_up: u64,
    pub sign_cache: HashMap<(i32, u64), Option<cs::Signing>>,
    /// A day older than today found in today.bin at start: written as its
    /// digest.
    pub finish_old: Option<DayAcc>,
    pub fold_us: u64,
    pub recomputes: u64,
    /// The crash part of older seeds is being re-read (`seed::CRASH_REV`).
    pub crash_rescan: bool,
}

impl ProfState {
    pub fn load(data: &str, cap: usize, now: u64) -> ProfState {
        let p = ProfPaths::new(data);
        let _ = std::fs::create_dir_all(&p.days);
        let today = local_date(now);
        let judged = std::fs::read(&p.profile).ok().and_then(|b| Profile::decode(&b)).unwrap_or_default();
        let mut finish_old = None;
        let day = match std::fs::read(&p.today).ok().and_then(|b| DayAcc::decode(&b, cap, 1)) {
            Some(d) if d.date == today => d,
            Some(d) => {
                finish_old = Some(d);
                DayAcc::new(today, now, cap, 1)
            }
            None => DayAcc::new(today, now, cap, 1),
        };
        let (seeds, seeds_taken) = match std::fs::read_to_string(&p.seeds).ok().and_then(|t| json::parse(&t).ok()) {
            Some(v) => (Seeds::from_json(&v), true),
            None => (Seeds::default(), false),
        };
        let (items, items_loaded) = match std::fs::read_to_string(&p.known).ok().and_then(|t| json::parse(&t).ok()) {
            Some(v) => (
                json::get_arr(&v, "items")
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|x| KnownItem {
                        label: json::get_str(x, "label").unwrap_or("").into(),
                        plist: json::get_str(x, "plist").unwrap_or("").into(),
                        first_seen_ms: json::get_u64(x, "first_seen_ms").unwrap_or(0),
                        seeded: json::get_bool(x, "seeded").unwrap_or(false),
                    })
                    .collect(),
                true,
            ),
            None => (Vec::new(), false),
        };
        let verdicts = match std::fs::read_to_string(&p.catalog_local) {
            Ok(t) => Store::load_text(&t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::default(),
            Err(e) => Store { load_error: Some(format!("catalog.local.json not readable ({e}); saving nothing over it")), ..Default::default() },
        };
        let mut s = ProfState {
            p,
            day,
            judged: Arc::new(judged),
            seeds,
            seeds_taken,
            seeds_waiting: 0,
            ages_pending: false,
            items,
            items_loaded,
            verdicts,
            not_normal: Vec::new(),
            last_fold_up: 0,
            last_sys_up: 0,
            next_save_up: 0,
            sign_cache: HashMap::new(),
            finish_old,
            fold_us: 0,
            recomputes: 0,
            crash_rescan: false,
        };
        s.merge_seed_chronic();
        s.rebuild_not_normal();
        s
    }

    fn merge_seed_chronic(&mut self) {
        if self.seeds.chronic.is_empty() {
            return;
        }
        let mut p = (*self.judged).clone();
        for c in &self.seeds.chronic {
            if !p.chronic.iter().any(|x| x.fp == c.fp) {
                p.chronic.push(c.clone());
            }
        }
        p.reindex();
        self.judged = Arc::new(p);
    }

    pub fn rebuild_not_normal(&mut self) {
        self.not_normal = self
            .verdicts
            .verdicts
            .iter()
            .filter(|v| v.active() && v.value == Value::NotNormal && v.checks.iter().any(|c| c == "not_normal"))
            .filter_map(|v| match &v.subject {
                Subject::Program { path, uid, .. } => Some(NotNormal {
                    path: path.clone(),
                    uid: *uid,
                    metric: day::METRIC_NAMES.iter().position(|m| m.eq_ignore_ascii_case(&v.metric)).unwrap_or(1) as u8,
                    bound: v.bound.unwrap_or(0.0),
                    id: v.id.clone(),
                }),
                _ => None,
            })
            .collect();
    }

    pub fn known_json(&self) -> J {
        json::obj(vec![
            ("version", json::u(1)),
            (
                "items",
                json::arr(
                    self.items
                        .iter()
                        .map(|i| json::obj(vec![("label", json::s(&i.label)), ("plist", json::s(&i.plist)), ("first_seen_ms", json::u(i.first_seen_ms)), ("seeded", json::b(i.seeded))]))
                        .collect(),
                ),
            ),
        ])
    }
}

/// The context predicates, over the process table and launchd's jobs.
pub struct VCtx<'a> {
    pub table: &'a [Proc],
    pub jobs: &'a HashMap<i32, String>,
}

impl VCtx<'_> {
    fn parent(&self, pid: i32) -> Option<&Proc> {
        let i = self.table.binary_search_by_key(&pid, |p| p.pid).ok()?;
        let p = &self.table[i];
        let j = self.table.binary_search_by_key(&p.ppid, |q| q.pid).ok()?;
        Some(&self.table[j])
    }
}

impl Context for VCtx<'_> {
    fn running(&self, r: &ProgRef) -> bool {
        self.table.iter().any(|p| *p.path == r.path)
    }
    fn ancestor(&self, pid: i32, r: &ProgRef) -> bool {
        let mut cur = pid;
        for _ in 0..32 {
            match self.parent(cur) {
                Some(p) if p.pid > 1 => {
                    if *p.path == r.path {
                        return true;
                    }
                    cur = p.pid;
                }
                _ => return false,
            }
        }
        false
    }
    fn launchd(&self, pid: i32, label: &str) -> bool {
        let mut cur = pid;
        for _ in 0..32 {
            if self.jobs.get(&cur).is_some_and(|l| l == label) {
                return true;
            }
            match self.parent(cur) {
                Some(p) if p.pid > 1 => cur = p.pid,
                _ => return false,
            }
        }
        false
    }
    fn account(&self, uid: u32) -> Option<String> {
        sys::user_name(uid)
    }
}

fn opts(cfg: &celador_core::config::Config) -> Opts {
    Opts {
        cap: cfg.profile_cap as usize,
        keep_days: cfg.profile_days as usize,
        outlier_factor: cfg.profile_outlier_factor,
        chronic_min_days: cfg.chronic_min_days as u32,
        chronic_frac: cfg.chronic_frac,
        chronic_crashes_per_day: cfg.chronic_crashes_per_day,
        provisional_h: cfg.profile_provisional_h,
        now_ms: 0,
    }
}

/// Today's accumulator holds up to twice the profile's cap (this Mac runs
/// ~600 program-user pairs at once: one per system account for daemons
/// like distnoted); the 512 cap applies to profile.bin at the recompute.
pub fn day_cap(cfg: &celador_core::config::Config) -> usize {
    cfg.profile_cap as usize * 2
}

/// The level a verdict was judged at, in the check's unit.
fn bound_text(check: &str, v: f64) -> String {
    use celador_core::profile::report::fmt_metric;
    match check {
        "hog" | "leak" | "unusual_memory" => fmt_metric(1, v as f32),
        "runaway_cpu" | "unusual_cpu" => fmt_metric(0, v as f32),
        "thread_growth" => format!("{v:.0} threads"),
        "fd_growth" => format!("{v:.0} open files"),
        "unusual_io" => fmt_metric(4, v as f32),
        _ => format!("{v:.1}"),
    }
}

/// Is this finding about a program (not the machine)?
pub fn program_level(f: &Finding) -> bool {
    !is_machine_check(&f.check) && f.check != "celador_health"
}

impl Daemon {
    /// After a process sample: fold every process into today's record.
    pub fn prof_fold(&mut self, now: u64) {
        let t0 = sys::uptime_ns();
        let up = up_ms();
        let dt = if self.prof.last_fold_up == 0 { self.cfg.proc_interval_s as f64 } else { ((up - self.prof.last_fold_up) as f64 / 1000.0).min(2.0 * self.cfg.proc_interval_s as f64) };
        self.prof.last_fold_up = up;
        let ex = Exclusions::from_findings(&self.store.open);
        let open: Vec<(&str, u32)> = self.store.open.iter().filter(|f| program_level(f)).map(|f| (f.program.as_str(), f.uid)).collect();
        let verdicts = &self.prof.verdicts;
        let judged = &self.prof.judged;
        let keep = |path: &str, name: &str, uid: u32| open.iter().any(|(n, u)| *u == uid && *n == name) || verdicts.has_program(path, uid) || judged.chronic.iter().any(|c| c.uid == uid && c.program == name);
        let (table, prev) = self.sampler.tables_mut();
        self.prof.day.fold_procs(now, dt, table, prev, &ex, &keep);
        // Link new records to the computed profile.
        let jp = self.prof.judged.clone();
        for a in self.prof.day.progs.iter_mut().filter(|a| a.norm == day::UNLINKED) {
            a.norm = jp.find(&a.path, a.uid).unwrap_or(day::NOT_IN_PROFILE);
        }
        for (path, uid) in std::mem::take(&mut self.procc.restart_events) {
            let name = celador_core::util::basename(&path).to_string();
            self.prof.day.on_restart(&path, uid, ex.restarts_excluded(&name, uid));
        }
        if self.prof.ages_pending {
            self.prof.ages_pending = false;
            self.prof_seed_ages(now);
        }
        self.prof.fold_us = (sys::uptime_ns() - t0) / 1000;
    }

    /// The profile checks, after the fixed ones.
    pub fn prof_checks(&mut self, now: u64) {
        let jp = self.prof.judged.clone();
        let obs = {
            let table = self.sampler.table_mut();
            celador_core::checks::profile::eval(now, table, &mut self.prof.day, &jp, &self.cfg, &self.prof.not_normal, self.self_pid)
        };
        let ran: Vec<&str> = celador_core::checks::profile::CHECKS.to_vec();
        self.reconcile(now, obs, &ran);
    }

    /// After a system sample: the machine by part of day, and the day's end.
    pub fn prof_fold_sys(&mut self, s: &celador_core::sample::SysSample, now: u64) {
        let today = local_date(now);
        if today != self.prof.day.date {
            self.prof_roll(now, today);
        }
        let up = up_ms();
        let dt = if self.prof.last_sys_up == 0 { self.cfg.sys_interval_s as f64 } else { ((up - self.prof.last_sys_up) as f64 / 1000.0).min(2.0 * self.cfg.sys_interval_s as f64) };
        self.prof.last_sys_up = up;
        let (_, _, _, h, ..) = sys::local_time((now / 1000) as i64);
        let ex = Exclusions::from_findings(&self.store.open);
        self.prof.day.fold_sys(s, dt, part_of_day(h), &ex);
    }

    /// Once a minute: finding time, log error counts, and today's save.
    pub fn prof_minute(&mut self, now: u64, mins: f64) {
        let open: Vec<Finding> = self.store.open.clone();
        self.prof.day.fold_findings(&open, (mins * 60.0).round() as u32, now);
        for (key, display, label, uid, count, _) in self.logc.minute_counts() {
            let uf = open.iter().any(|f| f.check == "log_spike" && f.program == display && f.label == label && Some(f.uid) == uid.or(Some(u32::MAX)));
            self.prof.day.fold_log(&key, &display, &label, uid, count, mins, uf);
        }
        let up = up_ms();
        if up >= self.prof.next_save_up {
            self.prof.next_save_up = up + self.cfg.profile_save_s * 1000;
            self.prof_save_today();
        }
    }

    pub fn prof_save_today(&mut self) {
        let bytes = self.prof.day.encode();
        if !self.w.io(IoJob::Write { path: self.prof.p.today.clone(), bytes, mode: 0o640 }) {
            self.health.mark("I/O queue full", sys::now_ms(), "today's profile record was not saved".into());
        }
    }

    /// The day ended: write it as that day's digest and recompute.
    pub fn prof_roll(&mut self, now: u64, today: u32) {
        let gen = self.prof.day.gen.wrapping_add(1);
        let cap = day_cap(&self.cfg);
        let old = std::mem::replace(&mut self.prof.day, DayAcc::new(today, now, cap, gen));
        // Reported new programs stay reported until the profile has them
        // (the recompute below drops those it has).
        self.prof.day.new_seen = old.new_seen.clone();
        let path = format!("{}/{}.bin", self.prof.p.days, day::fmt_date(old.date));
        let note = format!("profile: {} saved as a digest ({} programs, {:.1} h of samples); recomputing", day::fmt_date(old.date), old.progs.len(), old.proc_s / 3600.0);
        self.w.io(IoJob::SaveDay { path, day: Box::new(old) });
        self.prof_save_today();
        self.prof_recompute();
        self.debug(vec![note]);
    }

    fn prof_keep(&self) -> Vec<(String, String, u32)> {
        let mut keep: Vec<(String, String, u32)> = self.store.open.iter().filter(|f| program_level(f)).map(|f| (f.path.clone(), f.program.clone(), f.uid)).collect();
        for v in self.prof.verdicts.verdicts.iter().filter(|v| !v.revoked) {
            if let Subject::Program { path, uid, .. } = &v.subject {
                keep.push((path.clone(), celador_core::util::basename(path).to_string(), *uid));
            }
        }
        for c in &self.prof.judged.chronic {
            keep.push((c.path.clone(), c.program.clone(), c.uid));
        }
        keep
    }

    pub fn prof_recompute(&mut self) {
        let r = Recompute { dir: self.prof.p.dir.clone(), out: self.prof.p.profile.clone(), today: self.prof.day.date, keep: self.prof_keep(), opts: opts(&self.cfg) };
        if !self.w.io(IoJob::Recompute(Box::new(r))) {
            self.health.mark("I/O queue full", sys::now_ms(), "the profile recompute was deferred".into());
        }
    }

    pub fn prof_on_profile(&mut self, p: Box<Profile>) {
        self.prof.recomputes += 1;
        self.prof.judged = Arc::from(p);
        self.prof.merge_seed_chronic();
        let jp = self.prof.judged.clone();
        self.prof.day.relink(&|path, uid| jp.find(path, uid));
        self.push_state();
    }

    /// At start: finish an old day, recompute, and take the day-1 seeds.
    pub fn prof_start(&mut self, now: u64) {
        if let Some(old) = self.prof.finish_old.take() {
            let path = format!("{}/{}.bin", self.prof.p.days, day::fmt_date(old.date));
            if !std::path::Path::new(&path).exists() {
                self.w.io(IoJob::SaveDay { path, day: Box::new(old) });
            }
        }
        self.prof.next_save_up = up_ms() + self.cfg.profile_save_s * 1000;
        self.prof_recompute();
        if let Some(e) = self.prof.verdicts.load_error.clone() {
            self.health.mark("catalog.local.json not readable", now, e);
        }
        if !self.prof.seeds_taken {
            self.prof_take_seeds(now);
        } else if self.prof.seeds.crash_rev < seed::CRASH_REV {
            // Seeds from an older build counted launchd stopping a service
            // as a crash: read the crash reports again, once.
            self.prof.crash_rescan = true;
            let dirs = self.seed_dirs();
            self.w.io(IoJob::SeedScan { dirs });
        }
    }

    /// The report folders the seeds read: /Library's and each watched
    /// account's (or `report_dirs`).
    fn seed_dirs(&self) -> Vec<(String, Option<u32>)> {
        let mut dirs: Vec<(String, Option<u32>)> = vec![("/Library/Logs/DiagnosticReports".into(), None), ("/Library/Logs/DiagnosticReports/Retired".into(), None)];
        for &u in &self.cfg.watched_uids {
            if let Some(h) = sys::home_of(u) {
                dirs.push((format!("{h}/Library/Logs/DiagnosticReports"), Some(u)));
            }
        }
        if !self.cfg.report_dirs.is_empty() {
            dirs = self.cfg.report_dirs.iter().map(|d| (d.clone(), None)).collect();
        }
        dirs
    }

    fn prof_take_seeds(&mut self, now: u64) {
        self.prof.seeds = Seeds { taken_ms: now, crash_rev: seed::CRASH_REV, ..Default::default() };
        // Crash and memory-kill reports (names and dates; Jetsam reasons).
        let dirs = self.seed_dirs();
        self.prof.seeds_waiting = 2;
        self.w.io(IoJob::SeedScan { dirs });
        // launchd job states.
        for j in celador_core::ffi::launch::jobs().iter().filter(|j| j.last_exit != 0) {
            self.prof.seeds.items.push(Seed {
                subject: j.label.clone(),
                uid: None,
                source: seed::SRC_LAUNCHD.into(),
                text: format!("last ended with {}{}", celador_core::launchd::describe_status(j.last_exit), if j.pid.is_some() { ", running again now" } else { "" }),
            });
        }
        // App last-used dates (Spotlight), on the helper thread.
        let mut apps: Vec<String> = celador_core::util::glob_dir("/Applications", "*.app");
        for &u in &self.cfg.watched_uids {
            if let Some(h) = sys::home_of(u) {
                apps.extend(celador_core::util::glob_dir(&format!("{h}/Applications"), "*.app"));
            }
        }
        apps.truncate(400);
        if apps.is_empty() {
            self.prof.seeds_waiting -= 1;
        } else {
            let token = self.token();
            let mut args: Vec<String> = ["-raw", "-nullMarker", "(null)", "-name", "kMDItemCFBundleIdentifier", "-name", "kMDItemLastUsedDate"].iter().map(|s| s.to_string()).collect();
            args.extend(apps.iter().cloned());
            if self.w.helper(HelperJob { token, program: "/usr/bin/mdls", args, timeout: std::time::Duration::from_secs(20) }) {
                self.pending.insert(token, Pending { fd: -1, id: J::Null, what: PendingKind::Mdls { apps } });
            } else {
                self.prof.seeds_waiting -= 1;
                self.prof.seeds.notes.push("app last-used dates: the helper queue was full".into());
            }
        }
        // Process ages: at the next process sample.
        self.prof.ages_pending = true;
    }

    fn prof_seed_ages(&mut self, now: u64) {
        let mut oldest: HashMap<(Arc<str>, u32), (u64, u32)> = HashMap::new();
        for p in self.sampler.table() {
            let e = oldest.entry((if p.path.is_empty() { p.name.clone() } else { p.path.clone() }, p.uid)).or_insert((u64::MAX, 0));
            e.0 = e.0.min(p.start_us);
            e.1 += 1;
        }
        let mut long: Vec<((Arc<str>, u32), (u64, u32))> = oldest.into_iter().filter(|(_, (s, _))| (now * 1000).saturating_sub(*s) >= 86_400_000_000).collect();
        long.sort_by_key(|x| x.1 .0);
        let n = long.len();
        for ((path, uid), (start, copies)) in long.into_iter().take(300) {
            self.prof.seeds.items.push(Seed {
                subject: path.to_string(),
                uid: Some(uid),
                source: seed::SRC_AGE.into(),
                text: format!("running since {} ({}{})", celador_core::util::fmt_time(start / 1000), celador_core::util::fmt_duration((now * 1000 - start) / 1_000_000), if copies > 1 { format!(", {copies} copies") } else { String::new() }),
            });
        }
        if n > 300 {
            self.prof.seeds.notes.push(format!("process ages: {n} programs running for more than a day; the 300 oldest are listed"));
        }
        self.prof_seeds_maybe_done();
    }

    pub fn prof_on_seed_files(&mut self, files: Vec<(String, u64, Option<u32>)>, jetsam: Vec<(String, u64, celador_core::checks::reports::JetsamKills)>, unreadable: Vec<String>, stopped: u32) {
        let now = sys::now_ms();
        let (mut items, chronic) = seed::crash_seeds(&files, now, 28, self.cfg.chronic_min_days as u32, self.cfg.chronic_crashes_per_day);
        for (name, mtime, k) in jetsam {
            let sys_kills = k.system(&self.cfg.jetsam_memory_reasons);
            items.push(Seed {
                subject: "memory".into(),
                uid: None,
                source: seed::SRC_JETSAM.into(),
                text: format!("{} {}: {}{}", celador_core::util::fmt_time(mtime), name, k.summary(), if sys_kills > 0 { " — system memory kills" } else { " — no system memory kills" }),
            });
        }
        let mut notes: Vec<String> = unreadable.into_iter().map(|u| format!("reports: {u}")).collect();
        if stopped > 0 {
            notes.push(format!("reports: {stopped} crash report{} left out: launchd stopped the service (SIGTERM timeout), not a crash", if stopped == 1 { "" } else { "s" }));
        }
        if self.prof.crash_rescan {
            // Older seeds: swap in the fresh read, save, and recompute so
            // the judged profile drops the chronic entries that went away.
            self.prof.crash_rescan = false;
            let before = self.prof.seeds.chronic.len();
            self.prof.seeds.replace_reports(items, chronic, notes);
            let after = self.prof.seeds.chronic.len();
            let bytes = json::to_string(&self.prof.seeds.to_json()).into_bytes();
            self.w.io(IoJob::Write { path: self.prof.p.seeds.clone(), bytes, mode: 0o640 });
            self.prof_recompute();
            self.info("info", format!("Crash history read again: {stopped} report{} were launchd stopping a service, not crashes; chronic crash entries from the history: {before} → {after}", if stopped == 1 { " was" } else { "s" }));
            return;
        }
        self.prof.seeds.items.extend(items);
        self.prof.seeds.chronic.extend(chronic);
        self.prof.seeds.notes.extend(notes);
        self.prof.seeds_waiting = self.prof.seeds_waiting.saturating_sub(1);
        self.prof_seeds_maybe_done();
    }

    pub fn prof_on_mdls(&mut self, apps: Vec<String>, r: Result<String, String>) {
        match r {
            Ok(out) => {
                let (s, known, unknown) = seed::parse_mdls(&apps, &out);
                self.prof.seeds.items.extend(s);
                self.prof.seeds.apps_known = known;
                self.prof.seeds.apps_unknown = unknown;
            }
            Err(e) => self.prof.seeds.notes.push(format!("app last-used dates: {e}")),
        }
        self.prof.seeds_waiting = self.prof.seeds_waiting.saturating_sub(1);
        self.prof_seeds_maybe_done();
    }

    fn prof_seeds_maybe_done(&mut self) {
        if self.prof.seeds_waiting > 0 || self.prof.ages_pending || self.prof.seeds_taken {
            return;
        }
        self.prof.seeds_taken = true;
        self.prof.merge_seed_chronic();
        let bytes = json::to_string(&self.prof.seeds.to_json()).into_bytes();
        let _ = std::fs::create_dir_all(&self.prof.p.dir);
        self.w.io(IoJob::Write { path: self.prof.p.seeds.clone(), bytes, mode: 0o640 });
        let n = self.prof.seeds.items.len();
        self.info("info", format!("Profile seeded from macOS history: {n} items (crash and memory-kill reports, launchd job states, app last-used dates, process ages)"));
    }

    /// After each launchd folder scan: what normally exists, and what is new.
    pub fn prof_on_items(&mut self, now: u64) {
        let mut changed = false;
        let first = !self.prof.items_loaded;
        for it in &self.items {
            if !self.prof.items.iter().any(|k| k.label == it.label && k.plist == it.plist) {
                self.prof.items.push(KnownItem { label: it.label.clone(), plist: it.plist.clone(), first_seen_ms: now, seeded: first });
                changed = true;
            }
        }
        self.prof.items_loaded = true;
        if changed || first {
            let _ = std::fs::create_dir_all(&self.prof.p.dir);
            let bytes = json::to_string(&self.prof.known_json()).into_bytes();
            self.w.io(IoJob::Write { path: self.prof.p.known.clone(), bytes, mode: 0o640 });
        }
        let obs = celador_core::checks::profile::new_items(&self.prof.items, &self.items, now, &self.cfg);
        if !obs.is_empty() && !self.paused(now) {
            self.add_event_findings(now, obs);
        }
    }

    pub fn prof_on_crash(&mut self, program: &str) {
        let uf = self.store.open.iter().any(|f| (f.check == "crash_loop" || f.check == "crash") && f.program == program && f.level >= Level::Warning);
        self.prof.day.on_crash(program, u32::MAX, uf);
    }

    // ---------------- precedence ----------------

    fn identity_of(&mut self, o: &Observation) -> Option<Identity> {
        let mut id = Identity { uid: o.uid, pid: o.pid, ..Default::default() };
        if o.pid > 0 {
            let t = self.sampler.table();
            if let Ok(i) = t.binary_search_by_key(&o.pid, |p| p.pid) {
                let p = &t[i];
                if p.start_us == o.start_us || o.start_us == 0 {
                    id.path = p.path.to_string();
                    id.uid = p.uid;
                    let key = (p.pid, p.start_us);
                    if self.prof.sign_cache.len() > 512 {
                        self.prof.sign_cache.clear();
                    }
                    id.signing = self.prof.sign_cache.entry(key).or_insert_with(|| cs::signing(key.0)).clone();
                }
            }
        }
        if id.path.is_empty() {
            id.path = o.path.clone();
        }
        if !o.label.is_empty() {
            id.label = o.label.clone();
            if let Some(it) = self.items.iter().find(|i| i.label == o.label) {
                id.plist = it.plist.clone();
                id.plist_hash = self.plist_ids.get(&it.plist).map(|x| x.hash.clone()).unwrap_or_default();
            }
        }
        (!id.path.is_empty() || !id.label.is_empty()).then_some(id)
    }

    /// Apply verdicts and chronic conditions (SPEC precedence) before the
    /// findings see the observations.
    pub fn judge_obs(&mut self, obs: Vec<Observation>) -> Vec<Observation> {
        if obs.is_empty() {
            return obs;
        }
        let ids: Vec<Option<Identity>> = if self.prof.verdicts.verdicts.is_empty() { vec![None; obs.len()] } else { obs.iter().map(|o| self.identity_of(o)).collect() };
        let keyed: Vec<((i32, String, String, u32), Option<Identity>)> = obs.iter().zip(ids).map(|(o, i)| ((o.pid, o.path.clone(), o.label.clone(), o.uid), i)).collect();
        let ident = |o: &Observation| keyed.iter().find(|(k, _)| k.0 == o.pid && k.1 == o.path && k.2 == o.label && k.3 == o.uid).and_then(|(_, i)| i.clone());
        let jp = self.prof.judged.clone();
        let j = {
            let ctx = VCtx { table: self.sampler.table(), jobs: &self.job_labels };
            celador_core::profile::judge::judge(obs, &self.prof.verdicts, Some(&jp), &ident, &ctx, self.cfg.verdict_factor, self.cfg.chronic_worse_factor)
        };
        let now = sys::now_ms();
        for (id, why) in j.stale {
            if self.prof.verdicts.get(&id).is_some_and(|v| v.active()) {
                self.prof.verdicts.mark_stale(&id, &why, now);
                self.action_event(u32::MAX, format!("verdict {id} no longer holds: {why}; judged again"));
                self.prof.rebuild_not_normal();
            }
        }
        j.obs
    }

    pub fn save_verdicts(&mut self) {
        if self.prof.verdicts.dirty && self.prof.verdicts.load_error.is_none() {
            let bytes = json::to_string(&self.prof.verdicts.to_json(sys::now_ms())).into_bytes();
            if self.w.io(IoJob::Write { path: self.prof.p.catalog_local.clone(), bytes, mode: 0o640 }) {
                self.prof.verdicts.dirty = false;
            }
        }
    }

    // ---------------- The owner's verdicts ----------------

    pub fn subject_for(&mut self, f: &Finding) -> Result<Subject, String> {
        if f.pid > 0 {
            let t = self.sampler.table();
            if let Ok(i) = t.binary_search_by_key(&f.pid, |p| p.pid) {
                let p = t[i].clone();
                if p.start_us == f.start_us && !p.path.is_empty() {
                    let s = cs::signing(p.pid).unwrap_or_default();
                    let signed = s.signed();
                    return Ok(Subject::Program {
                        path: p.path.to_string(),
                        uid: p.uid,
                        team: if signed { s.team.clone() } else { String::new() },
                        ident: if signed { s.ident.clone() } else { String::new() },
                        cdhash: if signed { String::new() } else { s.cdhash },
                    });
                }
            }
        }
        if !f.label.is_empty() {
            if let Some(it) = self.items.iter().find(|i| i.label == f.label) {
                return Ok(Subject::Launchd {
                    label: it.label.clone(),
                    plist: it.plist.clone(),
                    plist_hash: self.plist_ids.get(&it.plist).map(|x| x.hash.clone()).unwrap_or_default(),
                    program: it.program.clone(),
                });
            }
        }
        if f.path.starts_with('/') && f.uid != u32::MAX {
            return Ok(Subject::Program { path: f.path.clone(), uid: f.uid, team: String::new(), ident: String::new(), cdhash: String::new() });
        }
        Err(format!("{}: no program or launchd job Celador can name for a verdict (the process may have exited)", f.id))
    }

    /// "This is normal" / "Not normal" from the menu or `celador act`.
    pub fn act_verdict(&mut self, uid: u32, fid: &str, normal: bool, arg: &str) -> Result<J, String> {
        let now = sys::now_ms();
        if let Some(c) = self.prof.judged.chronic.iter().find(|c| c.id() == fid).cloned() {
            if normal {
                return Err(format!("{fid} is already usual here (chronic); \"This is normal\" applies to a finding"));
            }
            if !self.prof.verdicts.not_chronic(&c.fp) {
                self.prof.verdicts.not_chronic.push((c.fp.clone(), now));
                self.prof.verdicts.dirty = true;
            }
            self.action_event(uid, format!("not normal: {} is no longer treated as chronic", c.title));
            self.save_verdicts();
            return Ok(json::obj(vec![("result", json::s(&format!("{} is a warning again whenever it happens", c.title)))]));
        }
        if let Some(p) = self.prof.judged.progs.iter().find(|p| p.id() == fid).cloned() {
            if normal {
                return Err(format!("{fid} is a profile entry: it is already what Celador learned as normal"));
            }
            let mi = if arg.is_empty() { 1 } else { day::METRIC_NAMES.iter().take(day::NI).position(|m| m.eq_ignore_ascii_case(arg) || m.replace(' ', "-") == arg).ok_or(format!("metric `{arg}`: CPU, memory, threads, open-files or disk-I/O"))? };
            let bound = p.m[mi].p50.ok_or(format!("{}'s {} is unknown in the profile", p.name, day::METRIC_NAMES[mi]))? as f64;
            let v = Verdict {
                id: String::new(),
                by: celador_core::verdict::OWNER.into(),
                at_ms: now,
                value: Value::NotNormal,
                subject: Subject::Program { path: p.path.to_string(), uid: p.uid, team: String::new(), ident: String::new(), cdhash: String::new() },
                checks: vec!["not_normal".into()],
                context: vec![],
                bound: Some(bound),
                bound_text: celador_core::profile::report::fmt_metric(mi, bound as f32),
                metric: day::METRIC_NAMES[mi].into(),
                finding: fid.into(),
                observed: bound,
                reasoning: "You: not normal (profile entry)".into(),
                model: String::new(),
                stale: None,
                revoked: false,
                version: String::new(),
            };
            let id = self.prof.verdicts.save(v, now)?;
            self.prof.rebuild_not_normal();
            self.action_event(uid, format!("not normal: {}'s {} (typical {}) — verdict {id}", p.name, day::METRIC_NAMES[mi], celador_core::profile::report::fmt_metric(mi, bound as f32)));
            self.save_verdicts();
            self.next_proc = up_ms();
            return Ok(json::obj(vec![("result", json::s(&format!("saved {id}: {} at {} or more opens a warning", p.name, day::METRIC_NAMES[mi]))), ("verdict", json::s(&id))]));
        }
        if self.store.get(fid).is_none() && fid.len() == 9 && fid.starts_with('i') {
            return self.act_verdict_item(uid, fid, normal);
        }
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding, profile entry, chronic entry or inventory item {fid}"))?;
        if !program_level(&f) {
            return Err(format!("{fid} is about the machine itself ({}); verdicts never hide machine-level findings (use ignore or snooze)", f.check));
        }
        let subject = self.subject_for(&f)?;
        let fam = celador_core::profile::judge::family(&f.check);
        let checks: Vec<String> = if fam.is_empty() { vec![f.check.clone()] } else { fam.iter().map(|s| s.to_string()).collect() };
        let v = Verdict {
            id: String::new(),
            by: celador_core::verdict::OWNER.into(),
            at_ms: now,
            value: if normal { Value::Normal } else { Value::NotNormal },
            subject,
            checks,
            context: vec![],
            bound: (f.metric > 0.0).then_some(f.metric),
            bound_text: if f.metric > 0.0 { bound_text(&f.check, f.metric) } else { String::new() },
            metric: String::new(),
            finding: f.id.clone(),
            observed: f.metric,
            reasoning: format!("You: {} ({})", if normal { "this is normal" } else { "not normal" }, f.title),
            model: String::new(),
            stale: None,
            revoked: false,
            version: String::new(),
        };
        let id = self.prof.verdicts.save(v, now)?;
        let mut closed = false;
        if normal && f.is_open() {
            let evs = self.store.close(&f.id, now, &format!("this is normal ({id})"));
            closed = !evs.is_empty();
            self.emit(evs);
        }
        self.prof.rebuild_not_normal();
        self.action_event(uid, format!("{} {}: verdict {id} ({})", if normal { "this is normal:" } else { "not normal:" }, f.title, self.prof.verdicts.get(&id).map(|v| v.summary()).unwrap_or_default()));
        self.save_verdicts();
        self.next_proc = up_ms();
        self.tiers.next_up = up_ms();
        self.next_sys = up_ms();
        Ok(json::obj(vec![
            ("result", json::s(&if normal { format!("saved {id}; {} closed; it is judged again past {}x that level or if the program changes", f.id, self.cfg.verdict_factor) } else { format!("saved {id}; {} stays a finding", f.id) })),
            ("verdict", json::s(&id)),
            ("closed", json::b(closed)),
        ]))
    }

    /// "This is normal" / "Not normal" on an inventory item (its tier).
    fn act_verdict_item(&mut self, uid: u32, iid: &str, normal: bool) -> Result<J, String> {
        let now = sys::now_ms();
        let (it, j) = self.tier_item(iid).ok_or_else(|| format!("no finding or inventory item {iid} (run `celador inventory` for the current ids)"))?;
        let v = Verdict {
            id: String::new(),
            by: celador_core::verdict::OWNER.into(),
            at_ms: now,
            value: if normal { Value::Normal } else { Value::NotNormal },
            subject: it.subject(),
            checks: vec![celador_core::tier::CHECK.into()],
            context: vec![],
            bound: None,
            bound_text: String::new(),
            metric: String::new(),
            finding: iid.into(),
            observed: 0.0,
            reasoning: format!("You: {} ({}, was {})", if normal { "this is normal" } else { "not normal" }, j.what, j.tier.name().to_lowercase()),
            model: String::new(),
            stale: None,
            revoked: false,
            version: String::new(),
        };
        let id = self.prof.verdicts.save(v, now)?;
        self.action_event(uid, format!("{} {} ({iid}): verdict {id}", if normal { "this is normal:" } else { "not normal:" }, j.what));
        self.save_verdicts();
        self.tiers.next_up = up_ms();
        Ok(json::obj(vec![("result", json::s(&format!("saved {id}: {} is {} here; judged again past a change of its identity", j.what, if normal { "normal" } else { "not normal" }))), ("verdict", json::s(&id))]))
    }

    pub fn save_verdict_cmd(&mut self, uid: u32, v: &J) -> Result<J, String> {
        // The owner's verdicts come from their own actions (This is normal /
        // Not normal); a verdict handed over the socket is Claude's, so a Fix
        // with Claude run can't save one in the owner's name ("owner", or
        // the older "john", is refused here).
        if json::get_str(v, "by").is_some_and(|b| b != "claude") {
            return Err("save_verdict saves Claude's verdicts (by: claude); the owner's come from `celador act <id> normal|not-normal`".into());
        }
        let vd = Verdict::from_json(v)?;
        let now = sys::now_ms();
        let summary_by = vd.by.clone();
        let id = self.prof.verdicts.save(vd, now)?;
        self.prof.rebuild_not_normal();
        let s = self.prof.verdicts.get(&id).map(|v| v.summary()).unwrap_or_default();
        self.action_event(uid, format!("verdict saved ({summary_by}): {s}"));
        self.save_verdicts();
        self.tiers.next_up = up_ms();
        Ok(json::obj(vec![("verdict", json::s(&id)), ("summary", json::s(&s))]))
    }

    pub fn revoke_verdict_cmd(&mut self, uid: u32, id: &str) -> Result<J, String> {
        self.prof.verdicts.revoke(id)?;
        self.prof.rebuild_not_normal();
        self.action_event(uid, format!("verdict {id} revoked"));
        self.save_verdicts();
        self.tiers.next_up = up_ms();
        Ok(json::obj(vec![("result", json::s(&format!("{id} revoked")))]))
    }

    pub fn verdicts_json(&self, stale_only: bool) -> J {
        json::arr(
            self.prof
                .verdicts
                .verdicts
                .iter()
                .filter(|v| !stale_only || v.stale.is_some())
                .map(|v| {
                    let mut j = v.to_json();
                    json::set(&mut j, "summary", json::s(&v.summary()));
                    json::set(&mut j, "holds", json::b(v.active()));
                    j
                })
                .collect(),
        )
    }

    // ---------------- the report ----------------

    pub fn chronic_open(&self) -> Vec<(String, String)> {
        self.store.open.iter().filter(|f| f.chronic.is_some()).map(|f| (f.id.clone(), f.title.clone())).collect()
    }

    pub fn profile_query(&self, md: bool, program: Option<String>) -> Query {
        Query::Profile(Box::new(ProfileQuery {
            dir: self.prof.p.dir.clone(),
            today: self.prof.day.encode(),
            judged: self.prof.judged.clone(),
            seeds: self.prof.seeds.clone(),
            items: self.prof.items.clone(),
            chronic_open: self.chronic_open(),
            ignores: self.store.all_ignores(),
            keep: self.prof_keep(),
            opts: opts(&self.cfg),
            md,
            program,
        }))
    }

    pub fn chronic_json(&self) -> J {
        let ignores = self.store.all_ignores();
        let list = celador_core::profile::report::chronic_list(&self.prof.judged, &self.prof.seeds, &ignores);
        json::obj(vec![
            ("chronic", json::arr(list.into_iter().map(celador_core::profile::report::chronic_json).collect())),
            ("open", json::arr(self.store.open.iter().filter(|f| f.chronic.is_some()).map(|f| f.to_json()).collect())),
            ("not_chronic", json::arr(self.prof.verdicts.not_chronic.iter().map(|(f, _)| json::s(f)).collect())),
        ])
    }

    /// The profile part of the state object (the menu's learning day).
    pub fn profile_status(&self) -> J {
        let p = &self.prof.judged;
        json::obj(vec![
            ("days", json::u(p.days.len() as u64)),
            ("learning_day", json::u(celador_core::profile::report::learning_day(p))),
            ("hours", json::n((p.machine_hours * 10.0).round() / 10.0)),
            ("today_hours", json::n(((self.prof.day.proc_s / 3600.0) * 10.0).round() / 10.0)),
            ("programs", json::u(p.progs.len() as u64)),
            ("provisional", json::u(p.progs.iter().filter(|x| x.provisional).count() as u64)),
            ("today_programs", json::u(self.prof.day.progs.len() as u64)),
            ("chronic", json::u(celador_core::profile::report::chronic_list(p, &self.prof.seeds, &self.store.all_ignores()).len() as u64)),
            ("verdicts", json::u(self.prof.verdicts.verdicts.iter().filter(|v| v.active()).count() as u64)),
            ("computed_ms", json::u(p.computed_ms)),
            ("seeded", json::b(self.prof.seeds_taken)),
            ("fold_us", json::u(self.prof.fold_us)),
        ])
    }
}

#[allow(dead_code)]
fn _assert_send() {
    fn s<T: Send>() {}
    s::<Box<Profile>>();
    s::<verdict::Store>();
}
