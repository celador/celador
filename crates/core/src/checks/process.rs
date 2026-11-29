//! Per-process checks on every process sample: runaway CPU, memory hog,
//! leak, restart loops, leftover dev processes, long-running processes,
//! disk I/O and wakeups. Processes the kernel won't measure (other users',
//! unprivileged) are skipped silently for the measured checks. Thread and
//! open-file growth past a program's own normal arrive with the machine
//! profile (card 1b); card 1 has no baselines.

use crate::classify::{self, KnownServices};
use crate::config::Config;
use crate::findings::{Level, Observation};
use crate::sample::Proc;
use crate::util::{fmt_bytes, fmt_duration};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

pub const CHECKS: &[&str] = &["runaway_cpu", "hog", "leak", "restart_loop", "leftover", "long_running", "io", "wakeups"];

#[derive(Default)]
pub struct ProcChecks {
    restarts: HashMap<(Arc<str>, u32), VecDeque<u64>>,
    /// Instances under launchd (ppid 1) per program path and user at the
    /// last sample, and exits not yet matched by a new instance: a restart is
    /// a new instance that replaces one that exited. Many instances started
    /// and still running (a program daemonizing again and again) are not
    /// restarts.
    live: HashMap<(Arc<str>, u32), Vec<(i32, u64)>>,
    exits: HashMap<(Arc<str>, u32), u32>,
    samples: u64,
    /// Restarts counted since the daemon last took them (the profile's
    /// restarts per day), bounded.
    pub restart_events: Vec<(Arc<str>, u32)>,
    /// VM memory settings (a VM's process is judged against its VM's
    /// configured guest memory).
    pub vm: crate::vmmem::VmMemory,
    /// Memory pressure at the last system sample (1 normal, 2 warn, 4
    /// critical): a local model server is a hog or a leak only above normal.
    pub pressure: Option<u8>,
}

fn since(slot: &mut u64, hot: bool, now: u64) -> u64 {
    if hot {
        if *slot == 0 {
            *slot = now.max(1);
        }
        now.saturating_sub(*slot) / 1000
    } else {
        *slot = 0;
        0
    }
}

pub fn proc_obs(check: &'static str, p: &Proc, level: Level, title: String) -> Observation {
    let mut o = Observation::new(check, &p.name, level, title);
    o.path = p.path.to_string();
    o.with_proc(p.pid, p.start_us, p.uid).detail(format!(
        "pid {} · user {} · {} · started {}",
        p.pid,
        p.uid,
        if p.path.is_empty() { "path unknown" } else { &p.path },
        crate::util::fmt_time(p.start_us / 1000)
    ))
}

/// Decide once per process whether launchd runs it on purpose.
pub fn mark_known(p: &mut Proc, known: &KnownServices) -> bool {
    if let Some(k) = p.st.known {
        return k;
    }
    let args = if KnownServices::needs_args(p) { Some(p.args()) } else { None };
    let k = known.is_known(p, args.as_deref());
    p.st.known = Some(k);
    k
}

fn long_running_candidate(p: &Proc, self_pid: i32) -> bool {
    p.uid >= 500
        && p.uid != u32::MAX - 1
        && !p.has_tty
        && !p.path.is_empty()
        && !p.in_app_bundle()
        && !classify::is_system_path(&p.path)
        && !classify::is_celador(p, self_pid)
        // One of a catalog group (the iOS Simulator): the group is judged
        // as one, never its members one by one.
        && p.st.group.is_none()
}

/// A process's name in titles: a file named only by its version is named
/// after its folder (Claude Code's `versions/2.1.328` is `claude`).
fn nm(p: &Proc) -> &str {
    crate::util::program_name(&p.name, &p.path)
}

/// The running Hermes gateway's identity: its session, coalition and
/// responsible process. Processes sharing any of these are in its tree.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayTree {
    pub pids: HashSet<i32>,
    pub sids: HashSet<i32>,
    pub coalitions: HashSet<u64>,
}

impl GatewayTree {
    pub fn find(table: &mut [Proc], cfg: &Config) -> GatewayTree {
        let mut g = GatewayTree::default();
        for p in table.iter_mut() {
            if !(KnownServices::needs_args(p) || p.name.contains("hermes")) {
                continue;
            }
            let a = p.args();
            if cfg.gateway_match.iter().any(|m| a.contains(m.as_str())) {
                g.pids.insert(p.pid);
                g.sids.insert(p.sid);
                if let Some(c) = p.coalition {
                    g.coalitions.insert(c);
                }
            }
        }
        g
    }
    pub fn contains(&self, p: &Proc) -> bool {
        self.pids.contains(&p.pid)
            || (p.sid > 1 && self.sids.contains(&p.sid))
            || p.coalition.is_some_and(|c| self.coalitions.contains(&c))
            || p.responsible.is_some_and(|r| self.pids.contains(&r))
    }
}

/// Why a dev-tool process is NOT a leftover, or None when it is one. All of
/// the spec's tests must pass for a leftover:
/// parent quit; no launchd job; no live terminal or multiplexer session and
/// no nohup; not in the live gateway's tree; uses resources (over the
/// memory floor or over the CPU floor averaged over the last hour).
pub fn not_leftover(p: &Proc, table: &[Proc], now: u64, cfg: &Config, gw: &GatewayTree, job_pids: &HashSet<i32>) -> Option<&'static str> {
    if p.ppid != 1 {
        return Some("its parent is running");
    }
    if p.uid < 500 {
        return Some("a system account");
    }
    if p.st.known == Some(true) || job_pids.contains(&p.pid) || job_pids.contains(&p.sid) {
        return Some("belongs to a launchd job");
    }
    // launchd starts each job as a session leader; so does setsid.
    if p.sid == p.pid {
        return Some("a session leader (started by launchd or setsid)");
    }
    if p.sid > 0 && table.binary_search_by_key(&p.sid, |q| q.pid).is_ok() {
        return Some("its terminal or multiplexer session is live");
    }
    if p.hup_ignored {
        return Some("started with nohup (ignores hangups)");
    }
    if gw.contains(p) {
        return Some("in the live Hermes gateway's tree");
    }
    if p.restricted {
        return Some("its resource use can't be read");
    }
    let mem_ok = p.footprint > cfg.leftover_min_mb << 20;
    let cpu_ok = p.cpu_hour(now) > cfg.leftover_cpu_pct;
    if !mem_ok && !cpu_ok {
        return Some("under the resource floor");
    }
    None
}

/// The leak rule: steady growth across the history window faster than
/// `leak_mb_per_hour`. (growth MB, span s, MB/hour), or None.
fn leak_rate(p: &Proc, cfg: &Config) -> Option<(f64, u64, f64)> {
    let h = p.st.leak;
    if h.n < 3 || p.footprint < cfg.leak_min_mb * 1024 * 1024 {
        return None;
    }
    let last = h.n as usize - 1;
    let span_s = (h.t[last] - h.t[0]) as u64;
    if span_s < cfg.leak_s {
        return None;
    }
    let growth_mb = h.mem[last] as f64 - h.mem[0] as f64;
    let rate = growth_mb / (span_s as f64 / 3600.0);
    let steady = (1..=last).all(|k| h.mem[k] as f64 >= h.mem[k - 1] as f64 - growth_mb.abs() * 0.05);
    (steady && rate >= cfg.leak_mb_per_hour).then_some((growth_mb, span_s, rate))
}

/// Extra context the process checks need from the daemon.
pub struct ProcCtx<'a> {
    pub known: &'a KnownServices,
    pub job_pids: &'a HashSet<i32>,
    pub self_pid: i32,
}

impl ProcChecks {
    pub fn eval(&mut self, now: u64, table: &mut [Proc], cfg: &Config, ctx: &ProcCtx) -> Vec<Observation> {
        let mut out = Vec::new();
        self.samples += 1;
        let first = self.samples == 1;

        // Phase 1: decide "known service" where a check needs it.
        for p in table.iter_mut() {
            let orphan_dev = p.ppid == 1 && p.uid >= 500 && classify::is_dev_tool(p, cfg);
            if orphan_dev || long_running_candidate(p, ctx.self_pid) {
                mark_known(p, ctx.known);
            }
        }
        let needs_gw = table.iter().any(|p| p.ppid == 1 && p.uid >= 500 && classify::is_dev_tool(p, cfg) && p.age_s(now) >= cfg.leftover_age_s);
        let gw = if needs_gw { GatewayTree::find(table, cfg) } else { GatewayTree::default() };

        // Exits since the last sample of programs running under launchd.
        let mut live: HashMap<(Arc<str>, u32), Vec<(i32, u64)>> = HashMap::new();
        for p in table.iter().filter(|p| p.ppid == 1 && !p.path.is_empty() && !classify::is_system_path(&p.path)) {
            live.entry((p.path.clone(), p.uid)).or_default().push((p.pid, p.start_us));
        }
        for (k, was) in &self.live {
            let now_set = live.get(k);
            let gone = was.iter().filter(|x| !now_set.is_some_and(|v| v.contains(x))).count() as u32;
            if gone > 0 {
                *self.exits.entry(k.clone()).or_default() += gone;
            }
        }
        self.live = live;

        let mb = 1024.0 * 1024.0;
        for i in 0..table.len() {
            let parent_known = match table.binary_search_by_key(&table[i].ppid, |q| q.pid) {
                Ok(j) => table[j].st.known.unwrap_or(false),
                Err(_) => false,
            };
            let age = table[i].age_s(now);
            let dev = classify::is_dev_tool(&table[i], cfg);
            let leftover = dev && age >= cfg.leftover_age_s && not_leftover(&table[i], table, now, cfg, &gw, ctx.job_pids).is_none();
            // A VM's process the hog or leak rule would flag: its VM's
            // configured guest memory (read only then; cached).
            let vm_mib = if !table[i].restricted && classify::is_vm(&table[i], cfg) && (table[i].footprint >= cfg.hog_mb << 20 || leak_rate(&table[i], cfg).is_some()) {
                self.vm.for_proc(table, i, now)
            } else {
                None
            };
            // Under the ceiling (configured + margin): neither hog nor leak.
            let vm_ok = vm_mib.is_some_and(|m| table[i].footprint <= (m + cfg.vm_margin_mb) << 20);
            let vm_note = vm_mib.map(|m| format!("; its VM is configured for {}", crate::vmmem::fmt_mib(m))).unwrap_or_default();
            // A local model server (catalog `model_server`) holds its loaded
            // model by design: neither hog nor leak while memory pressure is
            // normal. Above normal the usual rules apply and the title says
            // what it is.
            let model = table[i].st.model_server.clone();
            let model_ok = model.is_some() && self.pressure == Some(1);
            let model_is = model.as_ref().map(|m| format!(", the {m} local model server,")).unwrap_or_default();
            let model_note = match (&model, self.pressure) {
                (Some(_), Some(pr)) => format!(" with memory pressure {}", crate::sample::pressure_name(pr)),
                _ => String::new(),
            };
            let p = &mut table[i];

            // Restart loops: launchd keeps starting the same program.
            if !p.st.restart_counted {
                p.st.restart_counted = true;
                if !first && p.ppid == 1 && !p.path.is_empty() && !classify::is_system_path(&p.path) {
                    let key = (p.path.clone(), p.uid);
                    if let Some(e) = self.exits.get_mut(&key).filter(|e| **e > 0) {
                        *e -= 1;
                        if self.restart_events.len() < 1024 {
                            self.restart_events.push(key.clone());
                        }
                        self.restarts.entry(key).or_default().push_back(now);
                    }
                }
            }

            if leftover {
                out.push(
                    proc_obs(
                        "leftover",
                        p,
                        Level::Warning,
                        format!("Leftover {} (nothing owns it any more) running for {}, {}", nm(p), fmt_duration(age), fmt_bytes(p.footprint)),
                    )
                    .lasting(age)
                    .metric(p.footprint as f64 / mb),
                );
            }

            // Long-running user process that isn't a known service: info.
            if !leftover
                && age >= cfg.long_running_info_s
                && long_running_candidate(p, ctx.self_pid)
                && p.st.known == Some(false)
                && !parent_known
            {
                let mut o = proc_obs("long_running", p, Level::Info, format!("{} has been running for {} (not a known service)", nm(p), fmt_duration(age))).lasting(age);
                o.program = nm(p).to_string();
                out.push(o);
            }

            if p.restricted {
                continue;
            }

            // Hysteresis: a reported runaway holds until it drops under runaway_cpu_clear_pct.
            let reported = p.st.cpu_hot_since != 0 && now.saturating_sub(p.st.cpu_hot_since) / 1000 >= cfg.runaway_s;
            let d = since(&mut p.st.cpu_hot_since, p.cpu_pct > cfg.runaway_cpu_pct || reported && p.cpu_pct > cfg.runaway_cpu_clear_pct, now);
            if d >= cfg.runaway_s && p.st.cpu_hot_since != 0 {
                out.push(
                    proc_obs("runaway_cpu", p, Level::Warning, format!("{} using {:.0}% CPU for {}", nm(p), p.cpu_pct, fmt_duration(d)))
                        .metric(p.cpu_pct)
                        .lasting(d),
                );
            }

            if p.footprint >= cfg.hog_mb * 1024 * 1024 && !vm_ok && !model_ok {
                // An interpreter is named with what it runs (the fingerprint
                // stays the program's name). A per-program check, so "This
                // is normal" applies (the MLX server holding its model).
                let who = match KnownServices::needs_args(p).then(|| p.args()).and_then(|a| classify::script_name(&p.name, &a)) {
                    Some(s) => format!("{} ({s})", nm(p)),
                    None => nm(p).to_string(),
                };
                out.push(proc_obs("hog", p, Level::Warning, format!("{who}{model_is} holds {} of memory{vm_note}{model_note}", fmt_bytes(p.footprint))).metric(p.footprint as f64 / mb).verdict_actions());
            }

            // Leak: steady growth across the history window.
            if let Some((growth_mb, span_s, rate)) = leak_rate(p, cfg).filter(|_| !vm_ok && !model_ok) {
                out.push(
                    proc_obs(
                        "leak",
                        p,
                        Level::Warning,
                        format!("{}{model_is} grew {} in {} ({:.1} GB/hour){vm_note}{model_note}", nm(p), fmt_bytes((growth_mb * mb) as u64), fmt_duration(span_s), rate / 1024.0),
                    )
                    .metric(rate)
                    .lasting(span_s),
                );
            }

            let d = since(&mut p.st.io_hot_since, p.disk_bps > cfg.io_mb_per_s * mb, now);
            if d >= cfg.io_s && p.st.io_hot_since != 0 {
                out.push(
                    proc_obs("io", p, Level::Warning, format!("{} doing {:.0} MB/s disk I/O for {}", nm(p), p.disk_bps / mb, fmt_duration(d)))
                        .metric(p.disk_bps / mb)
                        .lasting(d),
                );
            }

            let d = since(&mut p.st.wake_hot_since, p.wakeups_ps > cfg.wakeups_per_s, now);
            if d >= cfg.wakeups_s && p.st.wake_hot_since != 0 {
                out.push(
                    proc_obs("wakeups", p, Level::Warning, format!("{} waking the CPU {:.0} times a second for {}", nm(p), p.wakeups_ps, fmt_duration(d)))
                        .metric(p.wakeups_ps)
                        .lasting(d),
                );
            }
        }

        // Restart loops
        let win = cfg.restart_loop_window_s * 1000;
        let live = &self.live;
        self.exits.retain(|k, e| *e > 0 && live.contains_key(k) || *e > 0 && self.restarts.contains_key(k));
        self.restarts.retain(|_, q| {
            while q.front().is_some_and(|&t| now.saturating_sub(t) > win) {
                q.pop_front();
            }
            !q.is_empty()
        });
        for ((path, uid), q) in &self.restarts {
            if q.len() as u64 >= cfg.restart_loop_count {
                let name = crate::util::basename(path);
                let mut o = Observation::new("restart_loop", name, Level::Warning, format!("{} restarted {} times in {}", crate::util::program_name(name, path), q.len(), fmt_duration(cfg.restart_loop_window_s)))
                    .metric(q.len() as f64)
                    .detail(path.to_string());
                o.uid = *uid;
                o.path = path.to_string();
                out.push(o);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Level;

    const T0: u64 = 1_800_000_000_000;

    fn cfg() -> Config {
        Config::default()
    }
    fn run_with(c: &mut ProcChecks, now: u64, t: &mut [Proc], known: &KnownServices, jobs: &HashSet<i32>) -> Vec<Observation> {
        t.sort_by_key(|p| p.pid);
        c.eval(now, t, &cfg(), &ProcCtx { known, job_pids: jobs, self_pid: 99_999 })
    }
    fn run(c: &mut ProcChecks, now: u64, t: &mut [Proc]) -> Vec<Observation> {
        run_with(c, now, t, &KnownServices::default(), &HashSet::new())
    }
    fn has(o: &[Observation], check: &str) -> Option<Level> {
        o.iter().find(|x| x.check == check).map(|x| x.level)
    }
    fn young(pid: i32, name: &str, now: u64) -> Proc {
        let mut p = Proc::fake(pid, name);
        p.start_us = now * 1000 - 60_000_000;
        p.ppid = 500;
        p
    }

    #[test]
    fn runaway_cpu_after_ten_minutes() {
        let mut c = ProcChecks::default();
        let mut t = vec![young(10, "burn", T0)];
        t[0].cpu_pct = 99.0;
        assert!(has(&run(&mut c, T0, &mut t), "runaway_cpu").is_none());
        assert!(has(&run(&mut c, T0 + 599_000, &mut t), "runaway_cpu").is_none());
        let o = run(&mut c, T0 + 600_000, &mut t);
        assert_eq!(has(&o, "runaway_cpu"), Some(Level::Warning));
        let f = o.iter().find(|x| x.check == "runaway_cpu").unwrap();
        assert_eq!(f.pid, 10);
        assert_eq!(f.uid, 501);
        assert!(f.actions.contains(&"force-quit"));
        t[0].cpu_pct = 10.0;
        assert!(has(&run(&mut c, T0 + 615_000, &mut t), "runaway_cpu").is_none());
    }

    #[test]
    fn a_reported_runaway_holds_until_it_drops_under_the_clear_level() {
        // mediaanalysisd on 2026-11-20: 179% for 10 minutes, then dips to 95%
        // and 75%, closing and reopening.
        let mut c = ProcChecks::default();
        let mut t = vec![young(10, "burn", T0)];
        t[0].cpu_pct = 75.0;
        assert!(has(&run(&mut c, T0, &mut t), "runaway_cpu").is_none());
        assert!(has(&run(&mut c, T0 + 700_000, &mut t), "runaway_cpu").is_none(), "75% never opens one");
        t[0].cpu_pct = 99.0;
        run(&mut c, T0 + 715_000, &mut t);
        assert_eq!(has(&run(&mut c, T0 + 1_315_000, &mut t), "runaway_cpu"), Some(Level::Warning));
        t[0].cpu_pct = 75.0;
        let o = run(&mut c, T0 + 1_330_000, &mut t);
        assert_eq!(has(&o, "runaway_cpu"), Some(Level::Warning), "a dip to 75% holds it");
        assert!(o.iter().any(|x| x.check == "runaway_cpu" && x.duration_s == 615), "the duration keeps counting");
        t[0].cpu_pct = 55.0;
        assert!(has(&run(&mut c, T0 + 1_345_000, &mut t), "runaway_cpu").is_none(), "under 60% it clears");
        t[0].cpu_pct = 75.0;
        assert!(has(&run(&mut c, T0 + 1_360_000, &mut t), "runaway_cpu").is_none(), "and needs 80% again to start");
    }

    #[test]
    fn restricted_processes_are_skipped_silently() {
        let mut c = ProcChecks::default();
        let mut p = young(10, "rootthing", T0);
        p.restricted = true;
        p.uid = 0;
        p.cpu_pct = 0.0;
        p.footprint = 0;
        let mut t = vec![p];
        for k in 0..100 {
            assert!(run(&mut c, T0 + k * 15_000, &mut t).is_empty());
        }
    }

    #[test]
    fn hog_and_leak() {
        let mut c = ProcChecks::default();
        let mut t = vec![young(10, "big", T0)];
        t[0].footprint = 7 << 30;
        assert_eq!(has(&run(&mut c, T0, &mut t), "hog"), Some(Level::Warning));
        // Leak: +512 MB every 5 minutes.
        let mut t = vec![young(11, "leaky", T0)];
        let mut found = None;
        for k in 0..=8u64 {
            let now = T0 + k * 300_000;
            t[0].footprint = (1u64 << 30) + k * (512 << 20);
            let fp = t[0].footprint;
            t[0].st.leak.push(now, fp, 300_000);
            let o = run(&mut c, now, &mut t);
            if let Some(l) = has(&o, "leak") {
                found = Some((k, l));
                break;
            }
        }
        let (k, l) = found.expect("leak found");
        assert_eq!(l, Level::Warning);
        assert_eq!(k, 6, "after 30 minutes of history");
        let mut c2 = ProcChecks::default();
        let mut t = vec![young(12, "flat", T0)];
        t[0].footprint = 2 << 30;
        for k in 0..10u64 {
            let now = T0 + k * 300_000;
            let fp = t[0].footprint;
            t[0].st.leak.push(now, fp, 300_000);
            assert!(has(&run(&mut c2, now, &mut t), "leak").is_none());
        }
    }

    #[test]
    fn hog_names_the_script_and_offers_this_is_normal() {
        // A real case: `python3.14 holds 18.7 GB` (a local MLX model server)
        // had force-quit, ignore, snooze and no normal.
        let mut c = ProcChecks::default();
        let mut t = vec![young(971, "python3.14", T0)];
        t[0].footprint = 19112 << 20;
        t[0].st.args = Some(Arc::from("/Users/alice/.local/share/uv/tools/mlx-lm/bin/python /Users/alice/.local/bin/mlx_lm.server --model example-model --port 8899"));
        let o = run(&mut c, T0, &mut t);
        let h = o.iter().find(|x| x.check == "hog").expect("hog");
        assert_eq!(h.title, "python3.14 (mlx_lm.server) holds 18.7 GB of memory");
        assert_eq!(h.actions, vec!["force-quit", "not-normal", "normal", "ignore", "snooze"]);
        assert_eq!(h.program, "python3.14");
        assert!(h.fingerprint().starts_with("hog|python3.14|"), "{}", h.fingerprint());
        // Not an interpreter: the name alone.
        let mut t = vec![young(10, "big", T0)];
        t[0].footprint = 7 << 30;
        t[0].st.args = Some(Arc::from("/opt/big/big --serve /data"));
        let o = run(&mut ProcChecks::default(), T0, &mut t);
        assert_eq!(o.iter().find(|x| x.check == "hog").unwrap().title, "big holds 7.0 GB of memory");
    }

    #[test]
    fn a_local_model_server_is_no_hog_or_leak_while_memory_pressure_is_normal() {
        // Real case (2026-11-19): Ollama's llama-server, ~36 GB per model
        // load, opened a hog four times in 31 minutes with pressure normal.
        let cat = crate::tier::Catalog::parse(include_str!("../../../../catalog/catalog.json"), &["/Users/alice".to_string()]).unwrap();
        let llama = || {
            let mut p = young(21615, "llama-server", T0);
            p.path = Arc::from("/Applications/Ollama.app/Contents/Resources/llama-server");
            p.uid = 502;
            p.footprint = 36 << 30;
            vec![p]
        };
        let mut t = llama();
        classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
        assert_eq!(t[0].st.model_server.as_deref(), Some("Ollama"));
        let mut c = ProcChecks { pressure: Some(1), ..Default::default() };
        let o = run(&mut c, T0, &mut t);
        assert!(o.is_empty(), "pressure normal: nothing opens: {o:?}");
        // Warn pressure: the usual rule, and the title says what it is.
        c.pressure = Some(2);
        let o = run(&mut c, T0 + 15_000, &mut t);
        let h = o.iter().find(|x| x.check == "hog").expect("hog under warn pressure");
        assert_eq!(h.title, "llama-server, the Ollama local model server, holds 36.0 GB of memory with memory pressure warn");
        assert_eq!(h.level, Level::Warning);
        assert!(h.fingerprint().starts_with("hog|llama-server|502|"), "{}", h.fingerprint());
        // Unknown pressure is not normal: the usual rule.
        c.pressure = None;
        assert_eq!(has(&run(&mut c, T0 + 30_000, &mut t), "hog"), Some(Level::Warning));
        // Not a model server: a hog under normal pressure as before.
        let mut t = llama();
        t[0].path = Arc::from("/opt/big/llama-server");
        classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
        assert_eq!(t[0].st.model_server, None);
        let o = run(&mut ProcChecks { pressure: Some(1), ..Default::default() }, T0, &mut t);
        assert_eq!(o.iter().find(|x| x.check == "hog").unwrap().title, "llama-server holds 36.0 GB of memory");

        // Leak (f411 "grew 8.4 GB in 30m"): none while normal, the usual
        // rule under warn.
        let mut c = ProcChecks { pressure: Some(1), ..Default::default() };
        let mut t = llama();
        t[0].footprint = 1 << 30;
        classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
        let mut leak = None;
        for k in 0..=12u64 {
            let now = T0 + k * 300_000;
            t[0].footprint = (1u64 << 30) + k * (512 << 20);
            let fp = t[0].footprint;
            t[0].st.leak.push(now, fp, 300_000);
            classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
            if k == 8 {
                c.pressure = Some(4);
            }
            let o = run(&mut c, now, &mut t);
            if k < 8 {
                assert!(o.is_empty(), "k={k}: {o:?}");
            } else if let Some(l) = o.iter().find(|x| x.check == "leak") {
                leak = Some(l.title.clone());
                break;
            }
        }
        let leak = leak.expect("a leak under critical pressure");
        assert!(leak.starts_with("llama-server, the Ollama local model server, grew "), "{leak}");
        assert!(leak.ends_with(" with memory pressure critical"), "{leak}");

        // mlx_lm.server in uv's Python, matched by its command.
        let mut t = vec![young(971, "python3.14", T0)];
        t[0].path = Arc::from("/Users/alice/.local/share/uv/python/cpython-3.14.0-macos-aarch64-none/bin/python3.14");
        t[0].footprint = 19112 << 20;
        t[0].st.args = Some(Arc::from("/Users/alice/.local/share/uv/tools/mlx-lm/bin/python /Users/alice/.local/bin/mlx_lm.server --model example-model --port 8899"));
        classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
        assert_eq!(t[0].st.model_server.as_deref(), Some("MLX LM"));
        assert!(run(&mut ProcChecks { pressure: Some(1), ..Default::default() }, T0, &mut t).is_empty());
        let o = run(&mut ProcChecks { pressure: Some(2), ..Default::default() }, T0, &mut t);
        assert_eq!(o.iter().find(|x| x.check == "hog").unwrap().title, "python3.14 (mlx_lm.server), the MLX LM local model server, holds 18.7 GB of memory with memory pressure warn");
        // A small process is not decided yet (its command isn't read).
        let mut t = vec![young(972, "python3.14", T0)];
        t[0].footprint = 50 << 20;
        classify::mark_model_servers(&mut t, &cat, &cfg(), 1);
        assert_eq!((t[0].st.model_gen, t[0].st.args.is_none()), (0, true));
    }

    #[test]
    fn fixed_thresholds_fire_from_the_first_sample() {
        // No baselines in card 1: a hog is a hog on the very first sample.
        let mut c = ProcChecks::default();
        let mut t = vec![young(10, "big", T0)];
        t[0].footprint = 7 << 30;
        assert_eq!(has(&run(&mut c, T0, &mut t), "hog"), Some(Level::Warning));
    }

    #[test]
    fn io_and_wakeups_need_five_minutes() {
        let mut c = ProcChecks::default();
        let mut t = vec![young(10, "disky", T0)];
        t[0].disk_bps = 200.0 * 1024.0 * 1024.0;
        t[0].wakeups_ps = 5000.0;
        let o = run(&mut c, T0, &mut t);
        assert!(has(&o, "io").is_none() && has(&o, "wakeups").is_none());
        let o = run(&mut c, T0 + 300_000, &mut t);
        assert_eq!(has(&o, "io"), Some(Level::Warning));
        assert_eq!(has(&o, "wakeups"), Some(Level::Warning));
    }

    /// An orphaned node, 5 hours old, 400 MB, whose session leader is gone.
    fn orphan(pid: i32) -> Proc {
        let mut p = Proc::fake(pid, "node");
        p.ppid = 1;
        p.sid = 7000 + pid; // a shell that has exited
        p.start_us = (T0 - 5 * 3_600_000) * 1000;
        p.footprint = 400 << 20;
        p
    }

    fn leftovers(o: &[Observation]) -> Vec<i32> {
        o.iter().filter(|x| x.check == "leftover").map(|x| x.pid).collect()
    }

    #[test]
    fn leftover_needs_every_test_to_pass() {
        let mut c = ProcChecks::default();
        let real = orphan(10);
        let mut child = orphan(11);
        child.ppid = 300; // its parent is running
        let mut young_one = orphan(12);
        young_one.start_us = (T0 - 3_600_000) * 1000;
        let mut leader = orphan(13);
        leader.sid = 13; // a launchd job / setsid session leader
        let mut tmux = orphan(14);
        tmux.sid = 900; // session leader alive (tmux pane shell)
        let mut shell = Proc::fake(900, "zsh");
        shell.ppid = 899;
        let mut nohup = orphan(15);
        nohup.hup_ignored = true;
        let mut small = orphan(16);
        small.footprint = 100 << 20;
        small.cpu_ns = 0;
        let mut busy_small = orphan(17);
        busy_small.footprint = 50 << 20;
        busy_small.cpu_ns = (0.05 * 5.0 * 3600.0 * 1e9) as u64; // 5% of a core over 5 h
        let mut jobproc = orphan(18);
        jobproc.sid = 4242;
        let mut t = vec![real, child, young_one, leader, tmux, shell, nohup, small, busy_small, jobproc];
        let jobs: HashSet<i32> = [4242].into_iter().collect();
        let o = run_with(&mut c, T0, &mut t, &KnownServices::default(), &jobs);
        assert_eq!(leftovers(&o), vec![10, 17]);
        assert_eq!(has(&o, "leftover"), Some(Level::Warning));
    }

    #[test]
    fn processes_in_the_live_gateway_tree_are_not_leftovers() {
        let mut c = ProcChecks::default();
        let mut gw = Proc::fake(50, "python3.12");
        gw.ppid = 1;
        gw.sid = 50;
        gw.coalition = Some(77);
        gw.st.args = Some(Arc::from("python3 -m hermes_cli.main gateway run"));
        let mut worker = orphan(51);
        worker.coalition = Some(77);
        let mut other = orphan(52);
        other.coalition = Some(78);
        let mut t = vec![gw, worker, other];
        let o = run(&mut c, T0, &mut t);
        assert_eq!(leftovers(&o), vec![52]);
    }

    #[test]
    fn a_known_launchd_service_is_not_a_leftover() {
        use crate::launchd::LaunchItem;
        let item = LaunchItem {
            label: "x".into(),
            plist: "p".into(),
            program: "/usr/local/bin/node".into(),
            args: vec![],
            keepalive: true,
            run_at_load: true,
            stdout: String::new(),
            stderr: String::new(),
            domain: "gui/501".into(),
        };
        let known = KnownServices::from_items(&[item]);
        let mut c = ProcChecks::default();
        let mut t = vec![orphan(10)];
        let o = run_with(&mut c, T0, &mut t, &known, &HashSet::new());
        assert!(leftovers(&o).is_empty());
    }

    #[test]
    fn long_running_is_info_only_and_exclusions() {
        let mut c = ProcChecks::default();
        let mut p = Proc::fake(20, "mytool");
        p.ppid = 400;
        p.start_us = (T0 - 25 * 3_600_000) * 1000;
        let mut app = p.clone();
        app.pid = 21;
        app.path = Arc::from("/Applications/Foo.app/Contents/MacOS/Foo");
        let mut tty = p.clone();
        tty.pid = 22;
        tty.has_tty = true;
        let mut sys = p.clone();
        sys.pid = 23;
        sys.path = Arc::from("/usr/libexec/thing");
        let mut t = vec![p, app, tty, sys];
        let o = run(&mut c, T0, &mut t);
        let l: Vec<_> = o.iter().filter(|x| x.check == "long_running").collect();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].level, Level::Info);
        let o = run(&mut c, T0 + 40 * 3_600_000, &mut t);
        assert_eq!(has(&o, "long_running"), Some(Level::Info), "never a warning, however long");
    }

    #[test]
    fn simulator_processes_are_never_long_running_and_a_version_named_one_is_titled_after_its_folder() {
        let cat = crate::tier::Catalog::parse(include_str!("../../../../catalog/catalog.json"), &["/Users/alice".to_string()]).unwrap();
        let mk = |pid: i32, path: &str| {
            let mut p = Proc::fake(pid, crate::util::basename(path));
            p.path = Arc::from(path);
            p.ppid = 400;
            p.start_us = (T0 - 30 * 3_600_000) * 1000;
            p
        };
        let mut t = vec![
            mk(40, "/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.1.434.0.X/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 27.0.simruntime/Contents/Resources/RuntimeRoot/usr/libexec/xpcproxy_sim"),
            mk(41, "/Library/Developer/CoreSimulator/Volumes/iOS_23F77/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 26.5.simruntime/Contents/Resources/RuntimeRoot/System/Library/Frameworks/StoreKit.framework/Support/storekitd"),
            mk(42, "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Resources/Platforms/iphoneos/usr/libexec/dtdeviceinfod"),
            mk(43, "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/XPCServices/SimLaunchHost.arm64.xpc/Contents/MacOS/SimLaunchHost.arm64"),
            mk(44, "/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A/XPCServices/CoreDeviceService.xpc/Contents/MacOS/CoreDeviceService"),
            mk(45, "/Users/alice/Library/Developer/XCTestDevices/B898/data/Containers/Bundle/Application/1C90/Ficha.app/Ficha"),
            mk(46, "/Users/alice/.local/share/claude/versions/2.1.328"),
            mk(47, "/opt/x/bin/plain"),
        ];
        classify::mark_groups(&mut t, &cat, 1);
        assert!(t[..6].iter().all(|p| p.st.group.as_deref() == Some("iOS Simulator (Xcode)")), "{:?}", t.iter().map(|p| &p.st.group).collect::<Vec<_>>());
        let mut c = ProcChecks::default();
        let o = run(&mut c, T0, &mut t);
        let l: Vec<_> = o.iter().filter(|x| x.check == "long_running").collect();
        assert_eq!(l.iter().map(|x| x.pid).collect::<Vec<_>>(), vec![46, 47], "{l:?}");
        assert!(l[0].title.starts_with("claude has been running for 1d 6h"), "{}", l[0].title);
        assert_eq!(l[0].program, "claude");
        assert_eq!(l[0].path, "/Users/alice/.local/share/claude/versions/2.1.328");
        assert!(l[1].title.starts_with("plain has been running"), "{}", l[1].title);
    }

    #[test]
    fn known_service_is_not_long_running() {
        use crate::launchd::LaunchItem;
        let item = LaunchItem {
            label: "x".into(),
            plist: "p".into(),
            program: "/usr/local/bin/svc".into(),
            args: vec![],
            keepalive: true,
            run_at_load: true,
            stdout: String::new(),
            stderr: String::new(),
            domain: "gui/501".into(),
        };
        let known = KnownServices::from_items(&[item]);
        let mut p = Proc::fake(30, "svc");
        p.start_us = (T0 - 30 * 3_600_000) * 1000;
        let mut kid = Proc::fake(31, "helper");
        kid.ppid = 30;
        kid.start_us = p.start_us;
        let mut t = vec![p, kid];
        let mut c = ProcChecks::default();
        let o = run_with(&mut c, T0, &mut t, &known, &HashSet::new());
        assert!(has(&o, "long_running").is_none(), "{o:?}");
    }

    #[test]
    fn restart_loop() {
        let mut c = ProcChecks::default();
        let mut t = vec![Proc::fake(5, "other")];
        run(&mut c, T0, &mut t); // first sample: nothing counts
        let mut last = vec![];
        for k in 0..6 {
            let mut p = Proc::fake(100 + k, "flappy");
            p.ppid = 1;
            p.start_us = (T0 + k as u64 * 60_000) * 1000;
            let mut t = vec![p];
            last = run(&mut c, T0 + k as u64 * 60_000, &mut t);
        }
        assert_eq!(has(&last, "restart_loop"), Some(Level::Warning));
        assert_eq!(last.iter().find(|o| o.check == "restart_loop").unwrap().uid, 501);
        let mut t: Vec<Proc> = vec![];
        let o = run(&mut c, T0 + 20 * 60_000, &mut t);
        assert!(has(&o, "restart_loop").is_none(), "window passed");

        // A program that daemonizes again and again, every copy still
        // running, is not restarting.
        let mut c = ProcChecks::default();
        let mut t = vec![Proc::fake(5, "other")];
        run(&mut c, T0, &mut t);
        let mut t: Vec<Proc> = vec![];
        let mut last = vec![];
        for k in 0..10 {
            let mut p = Proc::fake(200 + k, "lsp-daemon");
            p.ppid = 1;
            p.start_us = (T0 + k as u64 * 30_000) * 1000;
            t.push(p);
            last = run(&mut c, T0 + k as u64 * 30_000, &mut t);
        }
        assert!(has(&last, "restart_loop").is_none());
    }
    // Verify 2026-11-18 12:10 (f79, f80): colima's Virtualization helper at
    // 6.0 GB with `memory: 6` in colima.yaml was a hog and a leak; the
    // guest's page cache had filled its allotment.
    const HELPER: &str = "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine";

    fn vm_home(name: &str, colima_yaml: Option<&str>) -> (ProcChecks, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("celador-vmcheck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".colima/default")).unwrap();
        if let Some(y) = colima_yaml {
            std::fs::write(d.join(".colima/default/colima.yaml"), y).unwrap();
        }
        let mut c = ProcChecks::default();
        c.vm.homes = Some([(crate::ffi::sys::geteuid(), d.clone())].into_iter().collect());
        (c, d)
    }

    /// colima, its hostagent and the VM helper in one coalition.
    fn colima_table(now: u64, helper_mb: u64) -> Vec<Proc> {
        let uid = crate::ffi::sys::geteuid();
        let mut t = vec![young(998, "colima", now), young(2118, "limactl", now), young(2366, "com.apple.Virtualization.VirtualMachine", now)];
        t[0].st.args = Some(Arc::from("/opt/homebrew/opt/colima/bin/colima start -f"));
        t[1].st.args = Some(Arc::from("/opt/homebrew/bin/limactl hostagent --pidfile /Users/alice/.colima/_lima/colima/ha.pid --socket /Users/alice/.colima/_lima/colima/ha.sock colima"));
        t[2].path = Arc::from(HELPER);
        t[2].st.args = Some(Arc::from(HELPER));
        for p in t.iter_mut() {
            p.uid = uid;
            p.coalition = Some(1109);
            p.ppid = 1;
        }
        t[2].footprint = helper_mb << 20;
        t
    }

    /// Run the helper growing from `from_mb` to `to_mb` over 35 minutes;
    /// the observations of the last sample.
    fn grow(c: &mut ProcChecks, from_mb: u64, to_mb: u64) -> Vec<Observation> {
        let mut t = colima_table(T0, from_mb);
        let mut last = vec![];
        for k in 0..=7u64 {
            let now = T0 + k * 300_000;
            t[2].footprint = (from_mb + (to_mb - from_mb) * k / 7) << 20;
            let fp = t[2].footprint;
            t[2].st.leak.push(now, fp, 300_000);
            last = run(c, now, &mut t);
        }
        last
    }

    #[test]
    fn vm_under_its_configured_memory_is_no_hog_and_no_leak() {
        let (mut c, d) = vm_home("under", Some("cpu: 4\nmemory: 6\n"));
        let o = grow(&mut c, 2500, 6349); // 6.2 GB, 3.8 GB in 35 min
        assert!(has(&o, "hog").is_none(), "{o:?}");
        assert!(has(&o, "leak").is_none(), "{o:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn vm_above_its_ceiling_is_a_hog_naming_the_configured_size() {
        let (mut c, d) = vm_home("over", Some("memory: 6\n"));
        let o = grow(&mut c, 3500, 7680); // 7.5 GB
        let h = o.iter().find(|x| x.check == "hog").expect("hog");
        assert_eq!(h.title, "com.apple.Virtualization.VirtualMachine holds 7.5 GB of memory; its VM is configured for 6 GB");
        let l = o.iter().find(|x| x.check == "leak").expect("leak above the ceiling");
        assert!(l.title.ends_with("; its VM is configured for 6 GB"), "{}", l.title);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn vm_with_no_readable_config_keeps_the_plain_rule() {
        let (mut c, d) = vm_home("noconf", None);
        let mut t = colima_table(T0, 6349);
        let o = run(&mut c, T0, &mut t);
        let h = o.iter().find(|x| x.check == "hog").expect("hog by the plain 6 GB rule");
        assert_eq!(h.title, "com.apple.Virtualization.VirtualMachine holds 6.2 GB of memory");
        // Unparseable counts as unreadable.
        std::fs::write(d.join(".colima/default/colima.yaml"), "memory: lots\n").unwrap();
        let mut c2 = ProcChecks::default();
        c2.vm.homes = c.vm.homes.clone();
        assert_eq!(has(&run(&mut c2, T0, &mut colima_table(T0, 6349)), "hog"), Some(Level::Warning));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_non_vm_process_is_judged_by_hog_mb_even_with_a_vm_config() {
        let (mut c, d) = vm_home("nonvm", Some("memory: 6\n"));
        let mut t = colima_table(T0, 100);
        t[0].footprint = 6349 << 20; // colima's own Go process is no VM
        t[0].name = Arc::from("big");
        t[0].path = Arc::from("/opt/big/big");
        let o = run(&mut c, T0, &mut t);
        assert_eq!(o.iter().filter(|x| x.check == "hog").map(|x| x.pid).collect::<Vec<_>>(), vec![998]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
