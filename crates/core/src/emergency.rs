//! Emergency: the machine is hung. The only place Celador acts unasked, and
//! only on a confirmed emergency, never on one signal, within fixed limits.
//!
//! Signals, each from a different source:
//! - resource: memory (pressure critical for 30 s) and CPU (1-min load above
//!   4x cores for 60 s);
//! - distress: screen (the console-session menu bar app misses 2 pings),
//!   daemon starved (3 late wakes in a row not caused by Celador itself),
//!   reports (a new WindowServer/loginwindow hang or spin report, or a
//!   JetsamEvent, within the last 2 minutes).
//!
//! Any one signal: suspect (fast sampling, flush, show it, kill nothing).
//! Confirmed: a resource signal plus a distress signal, both still present on
//! a re-check at least 10 s later. Then, in `act` mode, contributor GROUPS
//! (see groups.rs) to the pressured resource are acted on tier by tier, at
//! most 3 groups per step and 10 per incident (tier 4 at most 5), reassessing
//! every 5 s, stopping when the signals clear or when two steps make no
//! progress. Memory pressure: force quit (SIGKILL). CPU only: suspend
//! (SIGSTOP), never force quit, never escalate. The incident closes after 30 s
//! below the recovery levels; a new confirmation within 30 minutes continues
//! it and its limit. In `observe` mode the same decisions are recorded and
//! nothing is signalled.
//!
//! This module decides; the daemon re-checks each target and signals it.

/// Revision of the emergency code: the decision, its signals and their
/// inputs, contributor groups, the kill order and limits, the suspended list.
/// Bump it in the same commit as any change to them. The installed daemon
/// counts the 7 days in `observe` again from the first start of a new
/// revision (SPEC "Build order": an update that changes the emergency code
/// starts the count again).
///
/// 1: card 1 (installed 2026-11-17 23:34, ca5f8cc).
/// 2: card 1d (08e4b50): a crash or hang report dated before the daemon
///    started is history, never new, so it can't feed the reports signal.
pub const EMERGENCY_REV: u64 = 2;

use crate::checks::process::mark_known;
use crate::classify::{self, KnownServices};
use crate::config::{Config, EmergencyMode};
use crate::groups::{self, Group};
use crate::sample::Proc;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Memory,
    Cpu,
}

impl Resource {
    pub fn name(self) -> &'static str {
        match self {
            Resource::Memory => "memory",
            Resource::Cpu => "cpu",
        }
    }
}

/// The screen signal's input: the console-session app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    /// No menu bar app in the console session (or at the login window).
    Unavailable,
    Answering,
    /// Consecutive missed pings.
    Missed(u32),
}

/// Dev-mode injected signals (live test 7).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Injected {
    pub memory: bool,
    pub cpu: bool,
    pub screen: bool,
    pub starved: bool,
    pub reports: bool,
    /// Memory pressure reads as critical (the memory_pressure check opens
    /// its error and names the top groups; the memory signal sees it too).
    pub pressure: bool,
}

impl Injected {
    pub fn any(&self) -> bool {
        self.memory || self.cpu || self.screen || self.starved || self.reports || self.pressure
    }
    pub fn set(&mut self, name: &str, on: bool) -> bool {
        match name {
            "memory" => self.memory = on,
            "cpu" => self.cpu = on,
            "screen" => self.screen = on,
            "starved" => self.starved = on,
            "reports" => self.reports = on,
            "pressure" => self.pressure = on,
            _ => return false,
        }
        true
    }
}

/// What the daemon measured this tick.
#[derive(Clone, Debug)]
pub struct Inputs {
    pub now_ms: u64,
    pub up_ms: u64,
    pub pressure: Option<u8>,
    pub load1: Option<f64>,
    pub ncpu: u32,
    pub mem_total: u64,
    pub mem_available: Option<u64>,
    pub screen: Screen,
    /// Consecutive late wakes (> late_ms) not explained by Celador's own work.
    pub late_streak: u32,
    /// A qualifying report seen within the reports window: its description.
    pub report: Option<String>,
    /// The Mac just woke: every sustained timer restarts, and the screen and
    /// daemon-starved signals aren't counted for the wake grace.
    pub reset: bool,
    /// The account on screen changed: only the screen signal starts again
    /// (its miss count is reset by the daemon) and isn't counted for the
    /// account-switch grace. Memory, CPU and daemon-starved keep running.
    pub account_switched: bool,
}

/// One timer wake for the daemon-starved signal: the new late streak, and
/// whether this wake was late because Celador itself was busy (that is
/// Celador degradation, never a machine signal, and it breaks the streak).
///
/// Only the CPU time Celador's event thread itself used since the deadline
/// (`own_cpu_ms`, its thread CPU clock) excuses lateness. Time the thread
/// spent waiting on the system (blocked in a kernel call, paging its own
/// memory back in, runnable but given no CPU) is the machine's, so a long
/// loop iteration that was mostly waiting still counts toward starved.
pub fn starved_tick(streak: u32, late_ms: u64, own_cpu_ms: u64, cfg: &Config) -> (u32, bool) {
    if late_ms <= cfg.late_ms {
        (0, false)
    } else if late_ms.saturating_sub(own_cpu_ms) > cfg.late_ms {
        (streak + 1, false)
    } else {
        (0, true)
    }
}

/// The event thread's CPU clock at points of its loop (start and end of
/// each iteration), to tell how much of a late wake Celador's own computing
/// explains: `since(deadline, now_cpu)` is the CPU it used since the
/// deadline, rounded up to the latest point at or before the deadline (an
/// upper bound, so lateness is never wrongly blamed on the machine).
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnCpu {
    /// (uptime ms, thread CPU ns), oldest first once full.
    marks: [(u64, u64); 8],
    n: usize,
}

impl OwnCpu {
    pub fn mark(&mut self, up_ms: u64, cpu_ns: u64) {
        if self.n == self.marks.len() {
            self.marks.copy_within(1.., 0);
            self.n -= 1;
        }
        self.marks[self.n] = (up_ms, cpu_ns);
        self.n += 1;
    }

    /// CPU ms the thread used from `since_up` to now (`now_cpu_ns`). With no
    /// point at or before `since_up`, from the oldest point kept.
    pub fn since(&self, since_up: u64, now_cpu_ns: u64) -> u64 {
        let m = &self.marks[..self.n];
        let from = m.iter().rev().find(|&&(up, _)| up <= since_up).or(m.first()).map(|&(_, c)| c).unwrap_or(now_cpu_ns);
        now_cpu_ns.saturating_sub(from) / 1_000_000
    }
}

/// Who may be force quit.
#[derive(Clone, Debug, Default)]
pub struct KillPolicy {
    pub self_pid: i32,
    pub protect: Vec<String>,
    pub dev: bool,
    /// Dev mode: (pid, start time) of processes the test harness started.
    pub registered: HashSet<(i32, u64)>,
}

impl KillPolicy {
    pub fn check(&self, p: &Proc) -> Result<(), String> {
        if let Some(r) = classify::never_kill_reason(p, self.self_pid, &self.protect) {
            return Err(format!("never force quit: {r}"));
        }
        if self.dev && !self.registered.contains(&(p.pid, p.start_us)) {
            return Err("dev mode: not started by the test harness".into());
        }
        Ok(())
    }
}

/// One process of a group the daemon will signal.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub pid: i32,
    pub start_us: u64,
    pub uid: u32,
    pub name: String,
    pub path: String,
    pub cpu_pct: f64,
    pub mem_mb: u64,
    /// Filled in by the daemon: "killed (SIGKILL)", "suspended (SIGSTOP)",
    /// "refused: ...", "already gone", "observe mode: not signalled".
    pub result: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Memory under pressure: SIGKILL.
    Kill,
    /// Only CPU under pressure: SIGSTOP (reversible, never escalated).
    Suspend,
}

impl Op {
    pub fn verb(self) -> &'static str {
        match self {
            Op::Kill => "force quit",
            Op::Suspend => "suspended",
        }
    }
}

/// A decision about one contributor group.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupAct {
    pub key: String,
    pub name: String,
    /// How the group was formed: coalition, responsible, tree, path.
    pub how: String,
    pub tier: u8,
    pub op: Op,
    /// Summed footprint (bytes) and CPU (% of one core, last 60 s).
    pub mem: u64,
    pub cpu: f64,
    /// The group's share of the pressured resource (0..1).
    pub share: f64,
    pub why: String,
    /// Processes that will be signalled (owner and members outside the
    /// never-kill paths).
    pub targets: Vec<Target>,
    /// Members that count but are never signalled ("name (pid)").
    pub helpers: Vec<String>,
    pub owner_path: String,
    pub owner_uid: u32,
    pub owner_start_us: u64,
    pub t_ms: u64,
}

impl GroupAct {
    pub fn describe(&self) -> String {
        let n = self.targets.len() + self.helpers.len();
        let what = if n > 1 { format!("{n} processes, ") } else { String::new() };
        format!("{} ({}{})", self.name, what, crate::util::fmt_bytes(self.mem))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Entered suspect (one or more signals, not confirmed).
    Suspect { reason: String },
    /// A suspicion ended without confirming.
    SuspectCleared { reason: String, lasted_s: u64 },
    /// Distress with no resource under pressure: an error finding, no kills.
    NoResource { reason: String },
    /// Confirmed: an incident starts or continues.
    Confirmed { incident: u64, resource: Resource, reason: String, continued: bool },
    /// Start a best-effort record flush (deadline in the config).
    Flush,
    /// Force quit or suspend these groups (act mode); the daemon re-checks
    /// each process first.
    Act(Vec<GroupAct>),
    /// What `act` would have done (observe mode).
    WouldAct(Vec<GroupAct>),
    /// Confirmed, but no group is above the floor: nothing is stopped.
    /// The 5 largest groups and their sizes.
    NoContributor { resource: Resource, largest: Vec<(String, String)> },
    /// A force-quit group's owner came back; it won't be force quit again
    /// in this incident.
    Respawned { group: String, pid: i32, name: String, path: String },
    /// Stopped killing (no progress, limit reached, nobody left). Incident stays open.
    Stopped { why: String },
    /// Signals stayed below the recovery levels for the recovery time.
    Closed { incident: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Normal,
    Suspect,
    Incident,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Normal => "none",
            Phase::Suspect => "suspected",
            Phase::Incident => "confirmed",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Incident {
    pub id: u64,
    pub started_ms: u64,
    pub resource: Option<Resource>,
    pub reason: String,
    pub unavailable: Vec<String>,
    /// Groups acted on (act mode) and what would have been (observe).
    pub acts: Vec<GroupAct>,
    pub would: Vec<GroupAct>,
    pub respawns: Vec<(i32, String, String)>,
    pub no_contributor: Option<Vec<(String, String)>>,
    pub tier4: u32,
    pub steps: u32,
    pub next_step_up: u64,
    pub last_pressure: Option<u8>,
    pub last_available: Option<u64>,
    pub last_load: Option<f64>,
    pub no_progress: u32,
    pub stopped: Option<String>,
    pub recovery_since_up: u64,
    pub open: bool,
    /// Uptime when the incident closed or stopped (cooldown runs from here).
    pub ended_up: u64,
    pub last_confirmed_up: u64,
    /// Opened while not in `act`: switching to `act` doesn't act on it.
    pub observe_only: bool,
}

impl Incident {
    /// Groups counted toward the limits (one group counts as one).
    pub fn total_groups(&self) -> usize {
        self.acts.len() + self.would.len()
    }
    pub fn all(&self) -> impl Iterator<Item = &GroupAct> {
        self.acts.iter().chain(self.would.iter())
    }
}

#[derive(Clone, Debug)]
pub struct Emergency {
    pub phase: Phase,
    pub mem_since_up: u64,
    pub load_since_up: u64,
    pub grace_until_up: u64,
    /// The screen signal isn't counted until then (account switch).
    pub screen_grace_until_up: u64,
    pub suspect_since_ms: u64,
    pub suspect_reason: String,
    /// When resource + distress were first seen together (0 = not now).
    pub confirm_since_up: u64,
    pub incident: Option<Incident>,
    pub next_id: u64,
    pub injected: Injected,
    pub no_resource_open: bool,
    /// The signals of the last evaluation (for the menu and status).
    pub last_signals: SignalState,
}

impl Default for Emergency {
    fn default() -> Self {
        Emergency {
            phase: Phase::Normal,
            mem_since_up: 0,
            load_since_up: 0,
            grace_until_up: 0,
            screen_grace_until_up: 0,
            suspect_since_ms: 0,
            suspect_reason: String::new(),
            confirm_since_up: 0,
            incident: None,
            next_id: 1,
            injected: Injected::default(),
            no_resource_open: false,
            last_signals: SignalState::default(),
        }
    }
}

/// Signal state for one tick.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignalState {
    pub memory: bool,
    pub cpu: bool,
    pub screen: bool,
    pub starved: bool,
    pub reports: bool,
    pub unavailable: Vec<String>,
    pub text: Vec<String>,
}

impl SignalState {
    pub fn resource(&self) -> Option<Resource> {
        if self.memory {
            Some(Resource::Memory)
        } else if self.cpu {
            Some(Resource::Cpu)
        } else {
            None
        }
    }
    pub fn distress(&self) -> bool {
        self.screen || self.starved || self.reports
    }
    pub fn any(&self) -> bool {
        self.resource().is_some() || self.distress()
    }
}

fn tier_reason(tier: u8, r: Resource) -> String {
    let what = match tier {
        1 => "leftover dev processes or simulator",
        2 => "background build, worker or agent",
        3 => "virtual machine",
        _ => "largest remaining contributor",
    };
    format!("tier {tier}: {what}, contributor to {} pressure", r.name())
}

/// The memory floor per group: whichever is larger of 1 GB and 3% of RAM.
pub fn mem_floor(cfg: &Config, mem_total: u64) -> u64 {
    (cfg.contrib_mem_mb << 20).max((mem_total as f64 * cfg.contrib_mem_ram_pct / 100.0) as u64)
}

fn group_size(g: &Group, r: Resource) -> f64 {
    match r {
        Resource::Memory => (g.mem + g.growth) as f64,
        Resource::Cpu => g.cpu,
    }
}

fn size_text(g: &Group, r: Resource) -> String {
    match r {
        Resource::Memory => crate::util::fmt_bytes(g.mem),
        Resource::Cpu => format!("{:.0}% CPU", g.cpu),
    }
}

impl Emergency {
    /// Measure the signals (sustained timers, grace after wake).
    pub fn signals(&mut self, i: &Inputs, cfg: &Config) -> SignalState {
        let mut s = SignalState::default();
        if i.reset {
            self.mem_since_up = 0;
            self.load_since_up = 0;
            self.confirm_since_up = 0;
            self.grace_until_up = i.up_ms + cfg.wake_grace_s * 1000;
        }
        if i.account_switched {
            self.screen_grace_until_up = i.up_ms + cfg.account_switch_grace_s * 1000;
        }
        let in_grace = i.up_ms < self.grace_until_up;
        let screen_grace = in_grace || i.up_ms < self.screen_grace_until_up;
        match i.pressure {
            Some(4) => {
                if self.mem_since_up == 0 {
                    self.mem_since_up = i.up_ms.max(1);
                }
                if i.up_ms - self.mem_since_up >= cfg.emergency_mem_s * 1000 {
                    s.memory = true;
                    s.text.push(format!("memory pressure critical for {} s", (i.up_ms - self.mem_since_up) / 1000));
                }
            }
            Some(_) => self.mem_since_up = 0,
            None => {
                self.mem_since_up = 0;
                s.unavailable.push("memory pressure".into());
            }
        }
        match i.load1 {
            Some(l) if l > cfg.emergency_load_factor * i.ncpu as f64 => {
                if self.load_since_up == 0 {
                    self.load_since_up = i.up_ms.max(1);
                }
                if i.up_ms - self.load_since_up >= cfg.emergency_load_s * 1000 {
                    s.cpu = true;
                    s.text.push(format!("load {l:.0} on {} cores for {} s", i.ncpu, (i.up_ms - self.load_since_up) / 1000));
                }
            }
            Some(_) => self.load_since_up = 0,
            None => {
                self.load_since_up = 0;
                s.unavailable.push("load".into());
            }
        }
        match i.screen {
            Screen::Unavailable => s.unavailable.push("screen (no menu bar app in the console session)".into()),
            Screen::Missed(n) if n as u64 >= cfg.app_ping_misses && !screen_grace => {
                s.screen = true;
                s.text.push(format!("the menu bar app on screen missed {n} pings"));
            }
            _ => {}
        }
        if i.late_streak as u64 >= cfg.late_count && !in_grace {
            s.starved = true;
            s.text.push(format!("the daemon's timer was more than {} s late {} times in a row", cfg.late_ms / 1000, i.late_streak));
        }
        if let Some(r) = &i.report {
            s.reports = true;
            s.text.push(r.clone());
        }
        // Dev-mode injected signals count as present and sustained.
        let inj = &self.injected;
        for (on, have, text) in [
            (inj.memory, &mut s.memory, "injected memory signal (dev test)"),
            (inj.cpu, &mut s.cpu, "injected CPU signal (dev test)"),
            (inj.screen, &mut s.screen, "injected screen signal (dev test)"),
            (inj.starved, &mut s.starved, "injected daemon-starved signal (dev test)"),
            (inj.reports, &mut s.reports, "injected hang report signal (dev test)"),
        ] {
            if on && !*have {
                *have = true;
                s.text.push(text.into());
            }
        }
        s
    }

    /// Below the recovery levels: pressure at warn or better, load below 3x
    /// cores, pings answered, timer on time, no fresh report.
    fn recovered(&self, i: &Inputs, s: &SignalState, cfg: &Config) -> bool {
        let mem_ok = i.pressure.is_none_or(|p| p != 4) && !self.injected.memory;
        let load_ok = i.load1.is_none_or(|l| l < cfg.recovery_load_factor * i.ncpu as f64) && !self.injected.cpu;
        let screen_ok = !matches!(i.screen, Screen::Missed(n) if n > 0) && !self.injected.screen;
        mem_ok && load_ok && screen_ok && !s.starved && !s.reports
    }

    /// One evaluation. `table` is a fresh process sample (only read when
    /// contributors are needed).
    pub fn evaluate(&mut self, i: &Inputs, table: &mut [Proc], cfg: &Config, known: &KnownServices, policy: &KillPolicy) -> Vec<Action> {
        let mut out = Vec::new();
        let mode = cfg.emergency_mode();
        if mode == EmergencyMode::Off {
            self.phase = Phase::Normal;
            return out;
        }
        let s = self.signals(i, cfg);
        self.last_signals = s.clone();

        // Respawn watch for an open incident: a force-quit group's owner
        // (same path and user) started after the force quit.
        if let Some(inc) = self.incident.as_mut().filter(|x| x.open) {
            for p in table.iter() {
                let back = inc.acts.iter().find(|g| {
                    g.op == Op::Kill && g.owner_path == *p.path && g.owner_uid == p.uid && p.start_us > g.t_ms * 1000 && !g.targets.iter().any(|t| t.pid == p.pid && t.start_us == p.start_us)
                });
                if let Some(g) = back {
                    if !inc.respawns.iter().any(|r| r.0 == p.pid) {
                        let group = g.name.clone();
                        inc.respawns.push((p.pid, p.name.to_string(), p.path.to_string()));
                        out.push(Action::Respawned { group, pid: p.pid, name: p.name.to_string(), path: p.path.to_string() });
                    }
                }
            }
        }

        // Confirmation: resource + distress, still present after the re-check.
        let both = s.resource().is_some() && s.distress();
        if both {
            if self.confirm_since_up == 0 {
                self.confirm_since_up = i.up_ms.max(1);
            }
        } else {
            self.confirm_since_up = 0;
        }
        let confirmed = both && i.up_ms - self.confirm_since_up >= cfg.confirm_recheck_s * 1000;

        // Distress with no resource under pressure: error finding, no kills.
        let no_resource = s.screen && s.starved && s.resource().is_none();
        if no_resource && !self.no_resource_open {
            self.no_resource_open = true;
            out.push(Action::NoResource { reason: s.text.join("; ") });
        } else if !no_resource {
            self.no_resource_open = false;
        }

        if confirmed {
            let reason = s.text.join("; ");
            let resource = s.resource().unwrap_or(Resource::Cpu);
            let cooldown = cfg.emergency_cooldown_s * 1000;
            let continue_it = self.incident.as_ref().is_some_and(|inc| inc.open || i.up_ms.saturating_sub(inc.ended_up) < cooldown);
            if !continue_it {
                let id = self.next_id;
                self.next_id += 1;
                self.incident = Some(Incident { id, started_ms: i.now_ms, open: false, ..Default::default() });
            }
            let inc = self.incident.as_mut().unwrap();
            inc.last_confirmed_up = i.up_ms;
            if !inc.open {
                inc.open = true;
                inc.resource = Some(resource);
                inc.reason = reason.clone();
                inc.unavailable = s.unavailable.clone();
                inc.no_progress = 0;
                if inc.stopped.as_deref() != Some("limit") {
                    inc.stopped = None;
                }
                inc.next_step_up = 0;
                inc.observe_only = mode != EmergencyMode::Act;
                self.phase = Phase::Incident;
                out.push(Action::Confirmed { incident: inc.id, resource, reason, continued: continue_it });
                out.push(Action::Flush);
            }
            inc.recovery_since_up = 0;
            if inc.stopped.is_none() && i.up_ms >= inc.next_step_up {
                // Progress since the previous step?
                if inc.steps > 0 {
                    let improved = match inc.resource.unwrap_or(resource) {
                        Resource::Memory => {
                            let p_better = matches!((inc.last_pressure, i.pressure), (Some(a), Some(b)) if b < a);
                            let avail_better = matches!((inc.last_available, i.mem_available), (Some(a), Some(b)) if b >= a + (1 << 30));
                            p_better || avail_better
                        }
                        Resource::Cpu => matches!((inc.last_load, i.load1), (Some(a), Some(b)) if b <= a * 0.9),
                    };
                    inc.no_progress = if improved { 0 } else { inc.no_progress + 1 };
                }
                if inc.no_progress as u64 >= cfg.emergency_no_progress_steps {
                    inc.stopped = Some("no progress".into());
                    inc.ended_up = i.up_ms;
                    out.push(Action::Stopped {
                        why: format!("{} steps in a row did not relieve {} pressure; stopped force quitting, the incident stays open", inc.no_progress, resource.name()),
                    });
                } else {
                    let (picks, largest) = Self::step_picks(inc, i, table, cfg, known, policy, resource);
                    inc.last_pressure = i.pressure;
                    inc.last_available = i.mem_available;
                    inc.last_load = i.load1;
                    inc.next_step_up = i.up_ms + cfg.emergency_step_s * 1000;
                    if picks.is_empty() {
                        let limit = inc.total_groups() as u64 >= cfg.emergency_per_incident;
                        if !limit && inc.total_groups() == 0 {
                            inc.stopped = Some("no contributor above the floor".into());
                            inc.ended_up = i.up_ms;
                            inc.no_contributor = Some(largest.clone());
                            out.push(Action::NoContributor { resource, largest });
                        } else {
                            let why = if limit { "limit" } else { "nobody left" };
                            inc.stopped = Some(why.into());
                            inc.ended_up = i.up_ms;
                            out.push(Action::Stopped {
                                why: if limit {
                                    format!("reached the limit of {} groups for this incident", cfg.emergency_per_incident)
                                } else {
                                    "no group left above the floor that may be force quit or suspended".into()
                                },
                            });
                        }
                    } else {
                        inc.steps += 1;
                        inc.tier4 += picks.iter().filter(|k| k.tier == 4).count() as u32;
                        if mode == EmergencyMode::Act && !inc.observe_only {
                            inc.acts.extend(picks.iter().cloned());
                            out.push(Action::Act(picks));
                        } else {
                            inc.would.extend(picks.iter().cloned());
                            out.push(Action::WouldAct(picks));
                        }
                    }
                }
            }
            return out;
        }

        // Not confirmed now.
        let recovered = self.recovered(i, &s, cfg);
        if let Some(inc) = self.incident.as_mut().filter(|x| x.open) {
            if recovered {
                if inc.recovery_since_up == 0 {
                    inc.recovery_since_up = i.up_ms.max(1);
                }
                if i.up_ms - inc.recovery_since_up >= cfg.recovery_s * 1000 {
                    inc.open = false;
                    inc.ended_up = i.up_ms;
                    self.phase = if s.any() { Phase::Suspect } else { Phase::Normal };
                    out.push(Action::Closed { incident: inc.id });
                }
            } else {
                inc.recovery_since_up = 0;
            }
            return out;
        }

        // Suspect or normal.
        if s.any() {
            let reason = s.text.join("; ");
            if self.phase != Phase::Suspect {
                self.phase = Phase::Suspect;
                self.suspect_since_ms = i.now_ms;
                out.push(Action::Suspect { reason: reason.clone() });
                out.push(Action::Flush);
            }
            self.suspect_reason = reason;
        } else if self.phase == Phase::Suspect {
            self.phase = Phase::Normal;
            out.push(Action::SuspectCleared {
                reason: std::mem::take(&mut self.suspect_reason),
                lasted_s: i.now_ms.saturating_sub(self.suspect_since_ms) / 1000,
            });
        } else {
            self.phase = Phase::Normal;
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn step_picks(inc: &Incident, i: &Inputs, table: &mut [Proc], cfg: &Config, known: &KnownServices, policy: &KillPolicy, r: Resource) -> (Vec<GroupAct>, Vec<(String, String)>) {
        let used = inc.total_groups() as u64;
        let left = cfg.emergency_per_incident.saturating_sub(used).min(cfg.emergency_per_step) as usize;
        let groups = groups::build(table, cfg, policy, i.now_ms);
        let floor = match r {
            Resource::Memory => mem_floor(cfg, i.mem_total) as f64,
            Resource::Cpu => cfg.contrib_cpu_pct,
        };
        let mut largest: Vec<&Group> = groups.iter().collect();
        largest.sort_by(|a, b| group_size(b, r).partial_cmp(&group_size(a, r)).unwrap_or(std::cmp::Ordering::Equal));
        let largest: Vec<(String, String)> = largest.iter().take(cfg.emergency_list_largest as usize).map(|g| (g.name.clone(), size_text(g, r))).collect();
        if left == 0 {
            return (vec![], largest);
        }
        let done = |g: &Group, table: &[Proc]| {
            inc.all().any(|a| a.key == g.key || g.members.iter().any(|&m| a.targets.iter().any(|t| t.pid == table[m].pid && t.start_us == table[m].start_us)))
                || inc.respawns.iter().any(|x| g.members.iter().any(|&m| table[m].pid == x.0))
        };
        // Candidates: actionable groups above the floor, with their tier.
        let mut cands: Vec<(usize, u8, f64)> = Vec::new();
        for (gi, g) in groups.iter().enumerate() {
            if !g.actionable() || done(g, table) || group_size(g, r) < floor {
                continue;
            }
            let o = g.owner;
            let needs_known = table[o].ppid == 1 && classify::is_dev_tool(&table[o], cfg);
            let k = if needs_known { mark_known(&mut table[o], known) } else { false };
            let mut tier = classify::kill_tier(&table[o], cfg, "", k).unwrap_or(4);
            if tier == 4 && g.members.iter().any(|&m| classify::is_simulator(&table[m], cfg)) {
                tier = 1;
            }
            if tier == 4 && g.members.iter().any(|&m| classify::is_vm(&table[m], cfg)) {
                tier = 3;
            }
            cands.push((gi, tier, group_size(g, r)));
        }
        let Some(tier) = cands.iter().map(|c| c.1).min() else { return (vec![], largest) };
        let mut picks: Vec<(usize, u8, f64)> = cands.into_iter().filter(|c| c.1 == tier).collect();
        picks.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        let mut n = left;
        if tier == 4 {
            n = n.min(cfg.emergency_tier4_max.saturating_sub(inc.tier4 as u64) as usize);
            if n == 0 {
                return (vec![], largest);
            }
        }
        picks.truncate(n);
        let total_cpu = (i.ncpu.max(1) as f64) * 100.0;
        let op = if r == Resource::Memory { Op::Kill } else { Op::Suspend };
        let acts = picks
            .into_iter()
            .map(|(gi, tier, _)| {
                let g = &groups[gi];
                let o = &table[g.owner];
                let targets = g
                    .signal
                    .iter()
                    .map(|&m| {
                        let p = &table[m];
                        Target {
                            pid: p.pid,
                            start_us: p.start_us,
                            uid: p.uid,
                            name: p.name.to_string(),
                            path: p.path.to_string(),
                            cpu_pct: p.cpu_60s(i.now_ms).unwrap_or(p.cpu_pct),
                            mem_mb: p.footprint >> 20,
                            result: String::new(),
                        }
                    })
                    .collect();
                let helpers = g.members.iter().filter(|m| !g.signal.contains(m)).map(|&m| format!("{} ({})", crate::util::program_name(&table[m].name, &table[m].path), table[m].pid)).collect();
                GroupAct {
                    key: g.key.clone(),
                    name: g.name.clone(),
                    how: g.how.to_string(),
                    tier,
                    op,
                    mem: g.mem,
                    cpu: g.cpu,
                    share: match r {
                        Resource::Memory => g.mem as f64 / i.mem_total.max(1) as f64,
                        Resource::Cpu => g.cpu / total_cpu,
                    },
                    why: tier_reason(tier, r),
                    targets,
                    helpers,
                    owner_path: o.path.to_string(),
                    owner_uid: o.uid,
                    owner_start_us: o.start_us,
                    t_ms: i.now_ms,
                }
            })
            .collect();
        (acts, largest)
    }

    pub fn active(&self) -> bool {
        self.phase != Phase::Normal
    }

    /// "Emergency at 16:21: memory pressure critical for 45 s and ...; force
    /// quit colima (2 processes, 1.7 GB), Simulator (14 processes, 2.4 GB)."
    pub fn summary(&self) -> String {
        let Some(inc) = &self.incident else { return String::new() };
        let when = crate::util::fmt_hm(inc.started_ms);
        let list = |v: &[GroupAct], op: Op| v.iter().filter(|g| g.op == op).map(|g| g.describe()).collect::<Vec<_>>().join(", ");
        let mut s = format!("Emergency at {when}: {}", inc.reason);
        for op in [Op::Kill, Op::Suspend] {
            let l = list(&inc.acts, op);
            if !l.is_empty() {
                s.push_str(&format!("; {} {l}", op.verb()));
            }
            let w = list(&inc.would, op);
            if !w.is_empty() {
                s.push_str(&format!("; observe mode: would have {} {w}", op.verb()));
            }
        }
        if let Some(l) = &inc.no_contributor {
            let r = inc.resource.map(|r| r.name()).unwrap_or("cpu");
            s.push_str(&format!(
                "; {r} pressure confirmed, no contributor above the floor (largest: {})",
                l.iter().map(|(n, z)| format!("{n} {z}")).collect::<Vec<_>>().join(", ")
            ));
        } else if inc.acts.is_empty() && inc.would.is_empty() {
            s.push_str("; nothing was force quit or suspended");
        }
        if let Some(st) = &inc.stopped {
            s.push_str(&format!(" (stopped: {st})"));
        }
        if !inc.unavailable.is_empty() {
            s.push_str(&format!(". Unavailable signals: {}", inc.unavailable.join(", ")));
        }
        s.push('.');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const GB: u64 = 1 << 30;
    const T: u64 = 1_800_000_000_000;

    fn cfg() -> Config {
        let mut c = Config::default();
        c.emergency_mode = "act".into();
        c
    }

    fn inp(up_s: u64) -> Inputs {
        Inputs {
            now_ms: T + up_s * 1000,
            up_ms: 1_000_000 + up_s * 1000,
            pressure: Some(1),
            load1: Some(5.0),
            ncpu: 18,
            mem_total: 64 * GB,
            mem_available: Some(20 * GB),
            screen: Screen::Answering,
            late_streak: 0,
            report: None,
            reset: false,
            account_switched: false,
        }
    }

    /// A process with 60+ s of CPU history at `cpu` % and `mem_gb` footprint.
    fn proc_(pid: i32, name: &str, ppid: i32, cpu: f64, mem_gb: f64) -> Proc {
        let mut p = Proc::fake(pid, name);
        p.ppid = ppid;
        p.sid = 1;
        p.cpu_pct = cpu;
        p.footprint = (mem_gb * GB as f64) as u64;
        p.cpu_ns = 1_000_000_000_000;
        let a = (T / 1000) as u32 - 120;
        p.st.cpu_a = (a, p.cpu_ns - (cpu / 100.0 * 120.0 * 1e9) as u64);
        p.st.cpu_b = (a + 90, p.cpu_ns);
        p
    }

    /// Advance each process's CPU time to `now_ms` at its `cpu_pct` rate.
    fn tick(t: &mut [Proc], now_ms: u64) {
        for p in t.iter_mut() {
            let dt = (now_ms / 1000) as f64 - p.st.cpu_a.0 as f64;
            p.cpu_ns = p.st.cpu_a.1 + (p.cpu_pct / 100.0 * dt * 1e9) as u64;
        }
    }

    fn table() -> Vec<Proc> {
        vec![
            proc_(10, "node", 1, 150.0, 2.5),             // tier 1 (orphan dev tool)
            proc_(11, "xcodebuild", 900, 400.0, 2.0),     // tier 2
            proc_(12, "python3", 900, 120.0, 3.0),        // tier 2
            proc_(13, "swift-frontend", 900, 110.0, 2.2), // tier 2
            proc_(14, "cargo", 900, 105.0, 2.1),          // tier 2 (4th: next step)
            proc_(15, "colima", 900, 200.0, 8.0),         // tier 3
            proc_(16, "Slack", 900, 101.0, 2.5),          // tier 4
            proc_(17, "Mail", 900, 130.0, 1.0),           // tier 4 (under the memory floor)
            proc_(18, "tiny", 900, 5.0, 0.1),             // not a contributor
            {
                let mut ws = proc_(19, "WindowServer", 1, 300.0, 4.0);
                ws.uid = 88;
                ws.path = Arc::from("/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer");
                ws
            },
            proc_(20, "keepme", 900, 500.0, 9.0), // protected
        ]
    }

    fn policy() -> KillPolicy {
        KillPolicy { self_pid: 99, protect: vec!["keepme".into()], dev: false, registered: HashSet::new() }
    }

    fn acts(a: &[Action]) -> Vec<&GroupAct> {
        a.iter()
            .flat_map(|x| match x {
                Action::Act(k) | Action::WouldAct(k) => k.iter().collect::<Vec<_>>(),
                _ => vec![],
            })
            .collect()
    }

    /// Owner pids of the groups acted on, in order.
    fn picked(a: &[Action]) -> Vec<i32> {
        acts(a).iter().map(|g| g.targets[0].pid).collect()
    }

    fn any_kill(a: &[Action]) -> bool {
        a.iter().any(|x| matches!(x, Action::Act(v) if v.iter().any(|g| g.op == Op::Kill)))
    }

    fn any_act(a: &[Action]) -> bool {
        a.iter().any(|x| matches!(x, Action::Act(_)))
    }

    fn confirmed(a: &[Action]) -> bool {
        a.iter().any(|x| matches!(x, Action::Confirmed { .. }))
    }

    /// Ticks every 2 s from `from` to `to` (seconds).
    fn run_p(e: &mut Emergency, from: u64, to: u64, f: &dyn Fn(&mut Inputs), t: &mut [Proc], c: &Config, pol: &KillPolicy) -> Vec<Action> {
        let mut all = Vec::new();
        let k = KnownServices::default();
        let mut s = from;
        while s <= to {
            let mut i = inp(s);
            f(&mut i);
            tick(t, i.now_ms);
            all.extend(e.evaluate(&i, t, c, &k, pol));
            s += 2;
        }
        all
    }

    fn run(e: &mut Emergency, from: u64, to: u64, f: &dyn Fn(&mut Inputs), t: &mut [Proc], c: &Config) -> Vec<Action> {
        run_p(e, from, to, f, t, c, &policy())
    }

    fn hot(i: &mut Inputs) {
        i.pressure = Some(4);
        i.screen = Screen::Missed(2);
    }

    fn cpu_hot(i: &mut Inputs) {
        i.load1 = Some(80.0);
        i.screen = Screen::Missed(2);
    }

    #[test]
    fn each_signal_alone_is_suspect_and_acts_on_nothing() {
        let c = cfg();
        let cases: Vec<(&str, Box<dyn Fn(&mut Inputs)>)> = vec![
            ("memory", Box::new(|i: &mut Inputs| i.pressure = Some(4))),
            ("cpu", Box::new(|i: &mut Inputs| i.load1 = Some(80.0))),
            ("screen", Box::new(|i: &mut Inputs| i.screen = Screen::Missed(3))),
            ("starved", Box::new(|i: &mut Inputs| i.late_streak = 4)),
            ("reports", Box::new(|i: &mut Inputs| i.report = Some("WindowServer hang report".into()))),
        ];
        for (name, f) in cases {
            let mut e = Emergency::default();
            let mut t = table();
            let a = run(&mut e, 0, 300, &*f, &mut t, &c);
            assert!(!any_act(&a), "{name} alone acted: {a:?}");
            assert!(a.iter().any(|x| matches!(x, Action::Suspect { .. })), "{name} alone should be suspect");
            assert!(!confirmed(&a), "{name}");
        }
    }

    #[test]
    fn suspicion_that_clears_is_recorded() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 10, &|i| i.late_streak = 4, &mut t, &c);
        let a = run(&mut e, 12, 12, &|_| {}, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::SuspectCleared { .. })));
    }

    #[test]
    fn heavy_build_with_app_answering_acts_on_nothing() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 600, &|i| {
            i.load1 = Some(90.0); // 5x cores
            i.pressure = Some(2);
        }, &mut t, &c);
        assert!(!any_act(&a) && !confirmed(&a));
    }

    #[test]
    fn memory_and_cpu_pressure_while_the_machine_responds_acts_on_nothing() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 600, &|i| {
            i.load1 = Some(90.0);
            i.pressure = Some(4);
        }, &mut t, &c);
        assert!(!any_act(&a), "{a:?}");
    }

    #[test]
    fn missed_ping_only_and_missed_ping_plus_late_timer_act_on_nothing() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 200, &|i| i.screen = Screen::Missed(5), &mut t, &c);
        assert!(!any_act(&a));
        let mut e = Emergency::default();
        let a = run(&mut e, 0, 200, &|i| {
            i.screen = Screen::Missed(5);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(!any_act(&a));
        assert_eq!(a.iter().filter(|x| matches!(x, Action::NoResource { .. })).count(), 1, "one 'screen not responding, no resource under pressure' error");
    }

    #[test]
    fn memory_plus_screen_confirms_after_the_recheck_and_force_quits_memory_groups() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 38, &hot, &mut t, &c);
        assert!(!confirmed(&a), "not before the re-check");
        let a = run(&mut e, 40, 40, &hot, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Confirmed { resource: Resource::Memory, .. })), "{a:?}");
        assert!(a.iter().any(|x| matches!(x, Action::Flush)));
        assert!(any_kill(&a), "memory pressure force quits");
        assert_eq!(picked(&a), vec![10], "tier 1 first");
        let a = run(&mut e, 42, 46, &|i| {
            hot(i);
            i.mem_available = Some(22 * GB);
        }, &mut t, &c);
        assert_eq!(picked(&a), vec![12, 13, 14], "top memory groups (3 GB, 2.2, 2.1), not xcodebuild, the top CPU user");
    }

    #[test]
    fn a_signal_that_clears_before_the_recheck_does_not_confirm() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 34, &hot, &mut t, &c);
        let a = run(&mut e, 36, 120, &|i| i.pressure = Some(4), &mut t, &c);
        assert!(!confirmed(&a));
    }

    #[test]
    fn screen_unavailable_needs_starved_or_reports() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 120, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Unavailable;
        }, &mut t, &c);
        assert!(!confirmed(&a), "memory alone with no app on screen stays suspect");
        let a = run(&mut e, 122, 140, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Unavailable;
            i.late_streak = 3;
        }, &mut t, &c);
        assert!(confirmed(&a), "memory + daemon starved confirms");
        let inc = e.incident.as_ref().unwrap();
        assert!(inc.unavailable.iter().any(|u| u.starts_with("screen")));
        assert!(e.summary().contains("Unavailable signals: screen"));
    }

    #[test]
    fn cpu_only_suspends_by_tier_and_never_force_quits() {
        let mut c = cfg();
        c.emergency_no_progress_steps = 100; // progress is tested separately
        let mut e = Emergency::default();
        let mut t = table();
        let k = KnownServices::default();
        let mut steps: Vec<Vec<i32>> = Vec::new();
        for s in (0..400).step_by(2) {
            let mut i = inp(s);
            cpu_hot(&mut i);
            tick(&mut t, i.now_ms);
            let a = e.evaluate(&i, &mut t, &c, &k, &policy());
            assert!(!any_kill(&a), "a CPU-only emergency never force quits");
            let ks = picked(&a);
            if !ks.is_empty() {
                assert!(acts(&a).iter().all(|g| g.op == Op::Suspend));
                steps.push(ks);
            }
        }
        assert_eq!(steps[0], vec![10], "tier 1");
        assert_eq!(steps[1], vec![11, 12, 13], "tier 2, at most 3 per step, by CPU over 60 s");
        assert_eq!(steps[2], vec![14], "rest of tier 2");
        assert_eq!(steps[3], vec![15], "tier 3");
        assert_eq!(steps[4], vec![17, 16], "tier 4 by CPU; `tiny` is under the floor");
        let all: Vec<i32> = steps.concat();
        assert!(!all.contains(&18) && !all.contains(&19) && !all.contains(&20), "floor, never-kill, protect");
    }

    #[test]
    fn memory_plus_cpu_force_quits() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 70, &|i| {
            hot(i);
            i.load1 = Some(80.0);
        }, &mut t, &c);
        assert!(any_kill(&a));
        assert!(acts(&a).iter().all(|g| g.op == Op::Kill));
    }

    #[test]
    fn a_suspended_group_is_never_escalated_to_a_force_quit() {
        let mut c = cfg();
        c.emergency_no_progress_steps = 100;
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 70, &cpu_hot, &mut t, &c);
        let suspended = picked(&a);
        assert!(suspended.contains(&10));
        // Memory pressure joins: nothing already suspended is force quit.
        let a = run(&mut e, 72, 200, &|i| {
            cpu_hot(i);
            i.pressure = Some(4);
        }, &mut t, &c);
        for g in acts(&a) {
            if g.op == Op::Kill {
                assert!(!suspended.contains(&g.targets[0].pid), "suspended {} was escalated", g.name);
            }
        }
    }

    #[test]
    fn suspending_without_progress_stops_the_response() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 200, &cpu_hot, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Stopped { .. })), "{a:?}");
        assert_eq!(e.incident.as_ref().unwrap().stopped.as_deref(), Some("no progress"));
    }

    #[test]
    fn per_incident_limit_of_ten_groups_tier4_at_most_five_one_group_counts_as_one() {
        let mut c = cfg();
        c.emergency_no_progress_steps = 100;
        let mut e = Emergency::default();
        let mut t: Vec<Proc> = (0..30).map(|k| proc_(100 + k, &format!("app{k}"), 900, 150.0 + k as f64, 1.0)).collect();
        let k = KnownServices::default();
        let mut total = 0;
        let mut tier4 = 0;
        for s in (0..600).step_by(2) {
            let mut i = inp(s);
            cpu_hot(&mut i);
            tick(&mut t, i.now_ms);
            for x in e.evaluate(&i, &mut t, &c, &k, &policy()) {
                if let Action::Act(v) = x {
                    assert!(v.len() <= 3, "at most 3 groups per step");
                    total += v.len();
                    tier4 += v.iter().filter(|k| k.tier == 4).count();
                }
            }
        }
        assert_eq!(tier4, 5, "tier 4 at most 5");
        assert_eq!(total, 5);
        // Groups of several processes each: the incident limit of 10 counts groups.
        let mut e = Emergency::default();
        let mut t: Vec<Proc> = Vec::new();
        for g in 0..8 {
            let owner = 1000 + g * 10;
            t.push(proc_(owner, "node", 1, 150.0, 1.0)); // tier 1 orphan
            t.push(proc_(owner + 1, "node-kid", owner, 10.0, 0.1));
        }
        t.extend((0..8).map(|k| proc_(300 + k, &format!("cargo{k}"), 900, 150.0, 1.0)));
        t.sort_by_key(|p| p.pid);
        let mut groups = 0;
        let mut procs = 0;
        for s in (0..600).step_by(2) {
            let mut i = inp(s);
            cpu_hot(&mut i);
            tick(&mut t, i.now_ms);
            for x in e.evaluate(&i, &mut t, &c, &k, &policy()) {
                if let Action::Act(v) = x {
                    groups += v.len();
                    procs += v.iter().map(|g| g.targets.len()).sum::<usize>();
                }
            }
        }
        assert_eq!(groups, 10, "10 groups per incident across all tiers");
        assert!(procs > groups, "every process of a group is acted on and recorded");
        assert_eq!(e.incident.as_ref().unwrap().stopped.as_deref(), Some("limit"));
    }

    #[test]
    fn small_members_summing_above_the_floor_are_one_group_and_the_helper_is_never_signalled() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = vec![proc_(500, "limactl", 1, 5.0, 0.1)];
        t[0].coalition = Some(42);
        let mut vm = proc_(501, "com.apple.Virtualization.VirtualMachine", 1, 300.0, 2.0);
        vm.path = Arc::from("/System/Library/Frameworks/Virtualization.framework/XPCServices/com.apple.Virtualization.VirtualMachine");
        vm.coalition = Some(42);
        t.push(vm);
        for k in 0..6 {
            let mut x = proc_(600 + k, "sim", 1, 1.0, 0.4); // each under the floor
            x.coalition = Some(43);
            x.ppid = if k == 0 { 1 } else { 600 };
            t.push(x);
        }
        let a = run(&mut e, 0, 50, &hot, &mut t, &c);
        let g = acts(&a);
        assert_eq!(g.len(), 2, "{g:?}");
        let colima = g.iter().find(|g| g.name == "limactl").unwrap();
        assert_eq!(colima.targets.iter().map(|t| t.pid).collect::<Vec<_>>(), vec![500]);
        assert!(colima.helpers[0].contains("501"), "the VM helper counts but isn't signalled");
        assert!(colima.mem > 2 * GB, "the helper's memory counts toward the owner's group");
        let sims = g.iter().find(|g| g.name == "sim").unwrap();
        assert_eq!(sims.targets.len(), 6, "one group, six processes");
    }

    #[test]
    fn memory_floor_is_the_larger_of_one_gb_and_three_percent() {
        let c = cfg();
        assert_eq!(mem_floor(&c, 16 * GB), GB);
        assert!(mem_floor(&c, 64 * GB) > (19 * GB) / 10);
    }

    #[test]
    fn no_group_above_the_floor_stops_nothing_and_lists_the_largest() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t: Vec<Proc> = (0..8).map(|k| proc_(100 + k, &format!("small{k}"), 900, 10.0, 0.2 + k as f64 * 0.1)).collect();
        let a = run(&mut e, 0, 50, &hot, &mut t, &c);
        assert!(!any_act(&a));
        let nc = a.iter().find_map(|x| match x {
            Action::NoContributor { largest, .. } => Some(largest.clone()),
            _ => None,
        });
        let l = nc.expect("no-contributor finding");
        assert_eq!(l.len(), 5);
        assert_eq!(l[0].0, "small7");
        assert!(e.summary().contains("no contributor above the floor"));
    }

    #[test]
    fn stops_when_clear_closes_after_recovery_margin_and_cooldown_continues() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 40, &hot, &mut t, &c);
        assert_eq!(picked(&a), vec![10]);
        let a = run(&mut e, 42, 70, &|i| i.pressure = Some(2), &mut t, &c);
        assert!(!any_act(&a));
        assert!(!a.iter().any(|x| matches!(x, Action::Closed { .. })), "{a:?}");
        let a = run(&mut e, 72, 74, &|i| i.pressure = Some(2), &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Closed { .. })));
        let id = e.incident.as_ref().unwrap().id;
        let a = run(&mut e, 200, 260, &hot, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Confirmed { continued: true, .. })));
        assert_eq!(e.incident.as_ref().unwrap().id, id);
        assert!(!picked(&a).contains(&10), "not acted on twice");
        run(&mut e, 262, 300, &|_| {}, &mut t, &c);
        let a = run(&mut e, 2400, 2460, &hot, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Confirmed { continued: false, .. })));
        assert_ne!(e.incident.as_ref().unwrap().id, id);
    }

    #[test]
    fn no_progress_stops_and_keeps_the_incident_open() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 120, &|i| {
            hot(i);
            i.mem_available = Some(GB / 2);
        }, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Stopped { .. })), "{a:?}");
        let inc = e.incident.as_ref().unwrap();
        assert!(inc.open);
        assert_eq!(inc.stopped.as_deref(), Some("no progress"));
        assert_eq!(inc.steps, 2);
    }

    #[test]
    fn a_respawning_owner_is_not_force_quit_twice() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 40, &hot, &mut t, &c);
        assert_eq!(picked(&a), vec![10]);
        t.retain(|p| p.pid != 10);
        let mut back = proc_(50, "node", 1, 150.0, 2.5);
        back.start_us = (T + 41_000) * 1000;
        t.push(back);
        t.sort_by_key(|p| p.pid);
        let a = run(&mut e, 42, 60, &|i| {
            hot(i);
            i.mem_available = Some(25 * GB);
        }, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Respawned { pid: 50, .. })));
        assert!(!picked(&a).contains(&50));
    }

    #[test]
    fn sleep_wake_and_console_switch_reset_timers_and_apply_grace() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 28, &|i| i.pressure = Some(4), &mut t, &c);
        let a = run(&mut e, 30, 30, &|i| {
            i.pressure = Some(4);
            i.reset = true;
        }, &mut t, &c);
        assert!(!confirmed(&a));
        let a = run(&mut e, 32, 80, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Missed(4);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(!confirmed(&a), "grace period after wake");
        let a = run(&mut e, 92, 120, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Missed(4);
        }, &mut t, &c);
        assert!(confirmed(&a), "after the grace");
    }

    #[test]
    fn an_account_switch_resets_only_the_screen_signal_for_15_s() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        // Memory critical and the daemon starved: the switch doesn't reset
        // memory or pause daemon-starved, so it confirms.
        run(&mut e, 0, 20, &|i| i.pressure = Some(4), &mut t, &c);
        let a = run(&mut e, 22, 22, &|i| {
            i.pressure = Some(4);
            i.account_switched = true;
        }, &mut t, &c);
        assert!(!confirmed(&a));
        assert!(e.mem_since_up != 0, "the memory timer keeps running across an account switch");
        let a = run(&mut e, 24, 50, &|i| {
            i.pressure = Some(4);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(confirmed(&a), "daemon-starved still counts right after an account switch");

        // The screen signal alone is held for 15 s after a switch.
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 40, &|i| i.pressure = Some(4), &mut t, &c);
        run(&mut e, 42, 42, &|i| {
            i.pressure = Some(4);
            i.account_switched = true;
        }, &mut t, &c);
        let a = run(&mut e, 44, 54, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Missed(3);
        }, &mut t, &c);
        assert!(!confirmed(&a), "screen not counted within 15 s of the switch");
        assert!(!e.last_signals.screen);
        let a = run(&mut e, 58, 80, &|i| {
            i.pressure = Some(4);
            i.screen = Screen::Missed(3);
        }, &mut t, &c);
        assert!(confirmed(&a), "screen counts again after the 15 s");
    }

    #[test]
    fn wake_resets_every_timer_an_account_switch_only_the_screen_signal() {
        let c = cfg();
        // Wake: the memory timer starts again and daemon-starved waits 60 s.
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 20, &|i| i.pressure = Some(4), &mut t, &c);
        let before = e.mem_since_up;
        run(&mut e, 22, 22, &|i| {
            i.pressure = Some(4);
            i.reset = true;
        }, &mut t, &c);
        assert!(e.mem_since_up > before, "wake restarts the memory timer");
        let a = run(&mut e, 24, 80, &|i| {
            i.pressure = Some(4);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(!confirmed(&a), "daemon-starved isn't counted for 60 s after wake");
        let a = run(&mut e, 84, 110, &|i| {
            i.pressure = Some(4);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(confirmed(&a), "after the wake grace");

        // Account switch at the same moment: the memory timer keeps its
        // start, and daemon-starved counts at once.
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 20, &|i| i.pressure = Some(4), &mut t, &c);
        let before = e.mem_since_up;
        run(&mut e, 22, 22, &|i| {
            i.pressure = Some(4);
            i.account_switched = true;
        }, &mut t, &c);
        assert_eq!(e.mem_since_up, before, "an account switch doesn't restart the memory timer");
        let a = run(&mut e, 24, 50, &|i| {
            i.pressure = Some(4);
            i.late_streak = 5;
        }, &mut t, &c);
        assert!(confirmed(&a), "daemon-starved still counts right after the switch");

        // CPU too: the load timer runs across a switch.
        let mut e = Emergency::default();
        let mut t = table();
        run(&mut e, 0, 40, &|i| i.load1 = Some(80.0), &mut t, &c);
        let before = e.load_since_up;
        run(&mut e, 42, 42, &|i| {
            i.load1 = Some(80.0);
            i.account_switched = true;
        }, &mut t, &c);
        assert_eq!(e.load_since_up, before, "an account switch doesn't restart the CPU timer");
        let a = run(&mut e, 44, 80, &|i| {
            i.load1 = Some(80.0);
            i.late_streak = 4;
        }, &mut t, &c);
        assert!(a.iter().any(|x| matches!(x, Action::Confirmed { resource: Resource::Cpu, .. })), "CPU 60 s reached across the switch, with daemon-starved");
    }

    #[test]
    fn three_account_switches_in_five_minutes_change_no_signal() {
        let c = cfg();
        // Nov 17: eight changes of the account on screen in about four
        // minutes. Nothing else wrong: no signal, no suspicion.
        let mut e = Emergency::default();
        let mut t = table();
        let mut a = Vec::new();
        for (k, at) in [0u64, 2, 140, 142, 152, 154, 232, 240].into_iter().enumerate() {
            a.extend(run(&mut e, at, at, &|i| i.account_switched = true, &mut t, &c));
            assert!(e.last_signals.text.is_empty(), "switch {k} raised a signal: {:?}", e.last_signals.text);
        }
        a.extend(run(&mut e, 242, 300, &|_| {}, &mut t, &c));
        assert!(a.is_empty(), "account switching alone opens nothing: {a:?}");
        // ... and is recorded: every change, plus repeated switching (info).
        let mut w = crate::record::AccountWatch::default();
        let lines: Vec<String> = [0u64, 2, 140].iter().flat_map(|s| w.switched(T + s * 1000, "bob", "alice", c.account_switch_count, c.account_switch_window_s)).collect();
        assert_eq!(lines.iter().filter(|l| l.starts_with("Account on screen changed")).count(), 3);
        assert!(lines.iter().any(|l| l.starts_with("Repeated account switching: 3 changes")));

        // With memory under pressure the switches don't hold back
        // confirmation by daemon-starved.
        let mut e = Emergency::default();
        let mut t = table();
        let mut confirmed_any = false;
        for s in (0..=120).step_by(2) {
            let a = run(&mut e, s, s, &|i| {
                i.pressure = Some(4);
                i.late_streak = if s >= 40 { 4 } else { 0 };
                i.account_switched = s % 10 == 0;
            }, &mut t, &c);
            confirmed_any |= confirmed(&a);
        }
        assert!(confirmed_any, "memory + daemon-starved confirm while the account keeps changing");
        assert!(!e.last_signals.screen);
    }

    #[test]
    fn jetsam_reports_in_the_table_low_swap_counts_per_process_limit_does_not() {
        use crate::checks::reports::{distress, jetsam_kills, Kind};
        let c = cfg();
        let body = |r: &'static str| r.split_once('\n').unwrap().1;
        let nov15 = jetsam_kills(body(include_str!("checks/fixtures/jetsam/JetsamEvent-2026-11-15-174309.ips")), false);
        let nov12 = jetsam_kills(body(include_str!("checks/fixtures/jetsam/JetsamEvent-2026-11-12-113725.ips")), false);
        let low_swap = distress(Kind::Jetsam, "memory", "JetsamEvent-2026-11-15-174309.ips", Some(&nov15), &c);
        let ppl = distress(Kind::Jetsam, "memory", "JetsamEvent-2026-11-12-113725.ips", Some(&nov12), &c);
        assert!(low_swap.is_some() && ppl.is_none());
        // Memory + the Nov 15-shaped report confirms.
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 60, &|i| {
            i.pressure = Some(4);
            i.report = low_swap.clone();
        }, &mut t, &c);
        assert!(confirmed(&a), "memory + a low-swap JetsamEvent confirms");
        // Memory + the Nov 12-shaped report: no reports signal, stays suspect.
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 60, &|i| {
            i.pressure = Some(4);
            i.report = ppl.clone();
        }, &mut t, &c);
        assert!(!confirmed(&a) && !any_act(&a));
        assert!(!e.last_signals.reports);
    }

    #[test]
    fn observe_mode_records_the_same_decisions_and_signals_nothing() {
        let mut c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let act = run(&mut e, 0, 60, &hot, &mut t, &c);
        c.emergency_mode = "observe".into();
        let mut e2 = Emergency::default();
        let mut t2 = table();
        let obs = run(&mut e2, 0, 60, &hot, &mut t2, &c);
        assert!(!any_act(&obs));
        assert_eq!(picked(&act), picked(&obs), "same decisions");
        assert!(e2.summary().contains("observe mode: would have force quit"));
        c.emergency_mode = "off".into();
        let mut e3 = Emergency::default();
        assert!(run(&mut e3, 0, 60, &hot, &mut t2, &c).is_empty());
    }

    #[test]
    fn switching_to_observe_stops_acting_at_once() {
        let mut c = cfg();
        c.emergency_no_progress_steps = 100;
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 40, &hot, &mut t, &c);
        assert!(any_act(&a));
        c.emergency_mode = "observe".into();
        let a = run(&mut e, 42, 80, &|i| {
            hot(i);
            i.mem_available = Some(25 * GB);
        }, &mut t, &c);
        assert!(!any_act(&a), "observe from the next decision");
    }

    #[test]
    fn celador_blocking_itself_is_degradation_not_an_emergency() {
        let c = cfg();
        // Three late wakes all explained by Celador's own CPU time (5 s
        // late, 4.5 s of it computing: 0.5 s left unexplained).
        let mut streak = 0;
        let mut degraded = 0;
        for _ in 0..5 {
            let (s, d) = starved_tick(streak, 5000, 4500, &c);
            streak = s;
            degraded += d as u32;
        }
        assert_eq!((streak, degraded), (0, 5));
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 80, &|i| {
            i.pressure = Some(4);
            i.late_streak = streak;
        }, &mut t, &c);
        assert!(!confirmed(&a), "memory pressure plus self-caused lateness is not an emergency");
        // Not self-caused: the streak builds and counts.
        let mut streak = 0;
        for _ in 0..3 {
            streak = starved_tick(streak, 5000, 0, &c).0;
        }
        assert_eq!(streak, 3);
        // On time breaks the streak and is no degradation.
        assert_eq!(starved_tick(2, 3000, 0, &c), (0, false));
    }

    #[test]
    fn a_long_iteration_spent_waiting_on_the_system_counts_toward_starved() {
        // 2026-11-20 12:25-13:04: one loop iteration ran 67.5 s, and the
        // timer that should have fired 2 s into it was 65.5 s late. The
        // iteration's wall time used to excuse the lateness as Celador's
        // own ("timer late because Celador was busy"), cancelling the only
        // distress signal. Its event thread used ~0.9 s of CPU in that
        // time: the rest was waiting on the system.
        let c = cfg();
        let mut own = OwnCpu::default();
        let cpu0 = 7_000_000_000u64; // the thread's CPU clock, ns
        let mut streak = 0;
        let mut up = 1_000_000u64;
        for _ in 0..3 {
            // Iteration starts; the sys deadline is 2 s in; the iteration
            // ends 67.5 s later having used 900 ms of CPU; the late timer is
            // handled at the start of the next one.
            let start_cpu = cpu0 + streak as u64 * 900_000_000;
            own.mark(up, start_cpu);
            let deadline = up + 2_000;
            let end = up + 67_539;
            own.mark(end, start_cpu + 900_000_000);
            let late = end - deadline;
            let cpu_ms = own.since(deadline, start_cpu + 900_000_000);
            assert_eq!(cpu_ms, 900, "CPU since the start of the iteration the deadline fell in");
            let (s, self_late) = starved_tick(streak, late, cpu_ms, &c);
            assert!(!self_late, "late {late} ms with {cpu_ms} ms own CPU is not Celador's doing");
            streak = s;
            up = end + 10;
        }
        assert_eq!(streak, 3, "three such wakes make the daemon-starved signal");
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 80, &|i| {
            i.pressure = Some(4);
            i.late_streak = streak;
        }, &mut t, &c);
        assert!(confirmed(&a), "memory pressure plus daemon starved confirms (two-source rule unchanged)");

        // The same long iteration spent computing is Celador's own.
        let mut own = OwnCpu::default();
        own.mark(10_000, 0);
        own.mark(77_539, 67_000_000_000);
        let cpu_ms = own.since(12_000, 67_000_000_000);
        assert_eq!(starved_tick(0, 65_539, cpu_ms, &c), (0, true));
        // A deadline passed while idle in the wait: the CPU since the last
        // point before it, which is ~none.
        let mut own = OwnCpu::default();
        own.mark(0, 5_000_000);
        own.mark(100, 9_000_000);
        assert_eq!(own.since(5_000, 9_000_000), 0);
        // Deadline older than every point kept: from the oldest (upper bound).
        let mut own = OwnCpu::default();
        own.mark(100, 5_000_000);
        own.mark(200, 9_000_000);
        assert_eq!(own.since(50, 12_000_000), 7);
        let mut own = OwnCpu::default();
        for i in 0..20u64 {
            own.mark(1_000 + i * 100, i * 1_000_000);
        }
        assert_eq!(own.since(10, 19_000_000), 7, "from the oldest of the 8 kept points");
    }

    #[test]
    fn switching_to_act_does_not_act_on_an_incident_already_open() {
        let mut c = cfg();
        c.emergency_no_progress_steps = 100;
        c.emergency_mode = "observe".into();
        let mut e = Emergency::default();
        let mut t = table();
        let a = run(&mut e, 0, 40, &hot, &mut t, &c);
        assert!(!any_act(&a) && a.iter().any(|x| matches!(x, Action::WouldAct(_))));
        c.emergency_mode = "act".into();
        let a = run(&mut e, 42, 80, &hot, &mut t, &c);
        assert!(!any_act(&a), "the incident opened in observe stays observed");
    }

    #[test]
    fn dev_mode_only_registered_and_reused_pid_refused() {
        let c = cfg();
        let mut e = Emergency::default();
        let mut t = table();
        let mut p = policy();
        p.dev = true;
        p.registered.insert((12, t[2].start_us));
        let a = run_p(&mut e, 0, 80, &hot, &mut t, &c, &p);
        assert_eq!(picked(&a), vec![12]);
        let mut q = t[3].clone();
        q.start_us += 1;
        p.registered.insert((13, t[3].start_us + 2));
        assert!(p.check(&q).is_err(), "pid reuse: a different start time is not registered");
    }
}
