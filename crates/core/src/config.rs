//! Configuration: numbers, names and lists only. Defaults are compiled in;
//! `config.json` in the data dir overrides any of them.

use crate::json::{self, J};

macro_rules! config {
    ($( $(#[doc = $doc:literal])* $name:ident : $ty:ident = $def:expr ;)*) => {
        #[derive(Clone, Debug)]
        pub struct Config {
            /// Set by `celadord run --dev`; never read from the file.
            pub dev: bool,
            $( $(#[doc = $doc])* pub $name: config!(@ty $ty), )*
        }
        impl Default for Config {
            fn default() -> Self {
                Config { dev: false, $( $name: config!(@def $ty, $def), )* }
            }
        }
        impl Config {
            /// Apply overrides from a JSON object. Any unknown key or badly
            /// typed value is an error and nothing is applied.
            pub fn apply_json(&mut self, v: &J) -> Result<(), String> {
                let J::Object(m) = v else { return Err("config.json must be a JSON object".into()) };
                let mut next = self.clone();
                for (k, val) in m {
                    let key = k.replace('.', "_");
                    let ok = match key.as_str() {
                        $( stringify!($name) => config!(@set next.$name, $ty, val), )*
                        _ => return Err(format!("unknown key `{k}`")),
                    };
                    if !ok {
                        return Err(format!("bad value for `{k}`: {}", json::to_string(val)));
                    }
                }
                next.validate()?;
                *self = next;
                Ok(())
            }
            pub fn to_json(&self) -> J {
                json::obj(vec![ $( (stringify!($name), config!(@json $ty, &self.$name)), )* ])
            }
            pub fn keys() -> &'static [&'static str] {
                &[ $( stringify!($name), )* ]
            }
        }
    };
    (@ty f64) => { f64 };
    (@ty u64) => { u64 };
    (@ty bool) => { bool };
    (@ty string) => { String };
    (@ty strings) => { Vec<String> };
    (@ty uids) => { Vec<u32> };
    (@def f64, $e:expr) => { $e as f64 };
    (@def u64, $e:expr) => { $e as u64 };
    (@def bool, $e:expr) => { $e };
    (@def string, $e:expr) => { String::from($e) };
    (@def strings, $e:expr) => { $e.iter().map(|s: &&str| s.to_string()).collect() };
    (@def uids, $e:expr) => { $e.to_vec() };
    (@set $f:expr, f64, $v:expr) => { match json::as_f64($v) { Some(x) if x.is_finite() && x >= 0.0 => { $f = x; true } _ => false } };
    (@set $f:expr, u64, $v:expr) => { match json::as_f64($v) { Some(x) if x >= 0.0 && x.fract() == 0.0 => { $f = x as u64; true } _ => false } };
    (@set $f:expr, bool, $v:expr) => { if let J::Boolean(x) = $v { $f = *x; true } else { false } };
    (@set $f:expr, string, $v:expr) => { if let J::String(x) = $v { $f = x.clone(); true } else { false } };
    (@set $f:expr, strings, $v:expr) => { match $v { J::Array(a) if a.iter().all(|x| json::as_str(x).is_some()) => { $f = a.iter().filter_map(|x| json::as_str(x).map(String::from)).collect(); true } _ => false } };
    (@set $f:expr, uids, $v:expr) => { match $v { J::Array(a) if a.iter().all(|x| json::as_f64(x).is_some_and(|n| n >= 0.0 && n.fract() == 0.0)) => { $f = a.iter().filter_map(|x| json::as_f64(x).map(|n| n as u32)).collect(); true } _ => false } };
    (@json f64, $f:expr) => { json::n(*$f) };
    (@json u64, $f:expr) => { json::u(*$f) };
    (@json bool, $f:expr) => { json::b(*$f) };
    (@json string, $f:expr) => { json::s($f) };
    (@json strings, $f:expr) => { json::strs($f) };
    (@json uids, $f:expr) => { json::arr($f.iter().map(|x| json::u(*x as u64)).collect()) };
}

config! {
    /// Users allowed to send commands over the socket. The defaults are the
    /// first two accounts macOS creates; install.sh writes the configured
    /// accounts into a new config.json.
    allowed_uids: uids = [501u32, 502u32];
    /// Accounts whose DiagnosticReports and logs are watched.
    watched_uids: uids = [501u32, 502u32];

    sys_interval_s: u64 = 5;
    proc_interval_s: u64 = 15;
    alert_interval_s: u64 = 2;
    flush_interval_s: u64 = 15;
    ring_hours: u64 = 72;
    events_max_bytes: u64 = 5_000_000;

    // Error level
    /// macOS allocates swap on demand; Celador never uses a swap percentage.
    /// Swap growth: used swap up by this many GB within `swap_growth_s`...
    swap_growth_gb: f64 = 4.0;
    swap_growth_s: u64 = 1800;
    /// ...or swap-outs averaging this many pages/s over `swapout_s`,
    /// either one only while memory pressure is at warn or worse.
    swapout_pages_per_s: f64 = 2000.0;
    swapout_s: u64 = 300;
    /// The boot volume (statfs of "/").
    disk_path: string = "/";
    disk_error_pct: f64 = 10.0;
    disk_warn_pct: f64 = 15.0;
    /// Hysteresis: free disk reported low (warning or error) stays reported
    /// until it is this many points above the level that opened it, so a
    /// volume hovering at 15.0% opens one finding, not one an hour.
    disk_clear_points: f64 = 2.0;
    pressure_warn_s: u64 = 300;
    /// Thermal pressure serious or critical opens a finding only after it
    /// has lasted this long.
    thermal_open_s: u64 = 120;
    /// A thermal finding stays open until the pressure has been below
    /// serious for this long.
    thermal_close_s: u64 = 300;
    gateway_enabled: bool = true;
    /// The gateway's own HTTP endpoint (its API server). 127.0.0.1:9119 is
    /// the dashboard, a different process.
    gateway_port: u64 = 8642;
    gateway_path: string = "/health";
    /// The gateway's own heartbeat record, relative to each account's home:
    /// `{"pid", "updated_at", ...}` rewritten from the gateway's event loop
    /// every 30 s (Hermes `gateway/shutdown_watchdog.py`), so a frozen loop
    /// lets it age. (gateway_state.json is re-stamped by a separate thread.)
    gateway_heartbeat_file: string = "~/.hermes/state/gateway.heartbeat";
    /// The account whose gateway serves `gateway_port` (the HTTP probe
    /// counts toward that account's gateway only).
    gateway_http_uid: u64 = 501;
    /// Failing when the heartbeat is older than this while the process lives.
    gateway_heartbeat_max_s: u64 = 90;
    /// Kanban workers lost within one minute (from the gateway's log): info.
    workers_lost_min: u64 = 2;
    gateway_interval_s: u64 = 60;
    gateway_timeout_ms: u64 = 2000;
    gateway_failures: u64 = 2;

    // Warning level
    /// High load is a warning only: heavy builds here legitimately do this.
    load_warn_factor: f64 = 2.0;
    load_warn_s: u64 = 120;
    runaway_cpu_pct: f64 = 80.0;
    runaway_s: u64 = 600;
    /// Hysteresis: once a runaway is reported, it stays until the process
    /// drops under this share of one core (it opens above `runaway_cpu_pct`).
    runaway_cpu_clear_pct: f64 = 60.0;
    hog_mb: u64 = 6144;
    /// A VM's process is judged against its VM's configured guest memory
    /// plus this margin (colima/Lima `memory:`, Docker Desktop's setting).
    vm_margin_mb: u64 = 1024;
    leak_mb_per_hour: f64 = 1024.0;
    leak_s: u64 = 1800;
    leak_min_mb: u64 = 256;
    crash_loop_reports: u64 = 3;
    crash_loop_window_s: u64 = 900;
    restart_loop_count: u64 = 5;
    restart_loop_window_s: u64 = 600;
    launchd_fail_s: u64 = 120;
    launchd_stable_s: u64 = 600;
    /// An Apple job (com.apple.*, from /System) relaunching after a SIGHUP
    /// is launchd reloading it, so its loop is info. These labels stay a
    /// warning.
    launchd_important_labels: strings = ["com.apple.WindowServer", "com.apple.loginwindow", "com.apple.mDNSResponder",
        "com.apple.configd", "com.apple.opendirectoryd", "com.apple.securityd", "com.apple.coreservicesd",
        "com.apple.logd", "com.apple.notifyd", "com.apple.powerd", "com.apple.syslogd", "com.apple.kernelmanagerd"];
    leftover_age_s: u64 = 14400;
    /// Leftover resource floor: over this much memory, or over this share of
    /// one core averaged over the last hour.
    leftover_min_mb: u64 = 250;
    leftover_cpu_pct: f64 = 2.0;
    /// Substrings of the Hermes gateway's command line (its tree is never
    /// a leftover).
    gateway_match: strings = ["hermes_cli.main gateway", "hermes gateway"];
    dev_tools: strings = ["node", "python", "python3", "Python", "ruby", "xcodebuild", "swift-frontend",
        "swift-build", "ffmpeg", "claude", "codex", "cargo", "rustc", "esbuild", "vite", "tsc",
        "launchd_sim", "simctl", "hermes"];
    /// A non-service user process passing this age: info only (24 h).
    long_running_info_s: u64 = 86400;
    /// Low Power Mode on battery with the 1-minute load above the core
    /// count for this long: info.
    low_power_load_s: u64 = 300;
    /// ...the load counts as above the core count past this factor (1.0 =
    /// the core count itself).
    low_power_load_factor: f64 = 1.0;
    /// How often the power source and Low Power Mode are read (recorded
    /// only when either changes).
    power_poll_s: u64 = 30;
    /// Idle holder (info suggestion): a group above the memory floor that
    /// used under this share of one core for `idle_holder_s`.
    idle_holder_cpu_pct: f64 = 1.0;
    idle_holder_s: u64 = 86400;
    io_mb_per_s: f64 = 100.0;
    io_s: u64 = 300;
    wakeups_per_s: f64 = 1000.0;
    wakeups_s: u64 = 300;
    /// Log spike (fixed rate until the profile exists): more than this many
    /// matching lines a minute, every minute for `log_spike_s`.
    log_spike_per_min: u64 = 30;
    log_spike_s: u64 = 300;
    /// Relative to each configured account's home (from the account record).
    log_globs: strings = ["~/.hermes/logs/*.log"];
    log_patterns: strings = ["ERROR", "FATAL", "Traceback", "panic", "Exception", "Killed"];
    /// The system log fault stream (`log stream --predicate 'messageType ==
    /// fault'`). Off by default: measured at 4.4% of one core on this Mac
    /// (2026-11-17, 10 minutes), over the 0.5% budget.
    log_stream: bool = false;

    // Machine profile (card 1b): what is normal for this Mac
    /// Programs kept in the profile (and in today's accumulator).
    profile_cap: u64 = 512;
    /// Days of digests the profile is recomputed from.
    profile_days: u64 = 28;
    /// A program is abnormal above its high end (95th percentile) times this,
    /// and by at least the floor for the metric, for `profile_sustain_s`.
    profile_factor: f64 = 3.0;
    profile_cpu_floor_pct: f64 = 50.0;
    profile_mem_floor_mb: u64 = 1024;
    profile_io_floor_mb_s: f64 = 20.0;
    profile_sustain_s: u64 = 600;
    /// Threads and open files growing far past their own normal.
    growth_factor: f64 = 3.0;
    thread_growth_floor: u64 = 200;
    fd_growth_floor: u64 = 500;
    growth_s: u64 = 600;
    /// A day whose 95th percentile is above this times the median of the
    /// program's daily 95th percentiles is left out for that metric.
    profile_outlier_factor: f64 = 3.0;
    /// Under this many hours of samples a program is provisional (fixed
    /// thresholds only).
    profile_provisional_h: f64 = 24.0;
    /// Today's accumulator is saved this often (it survives a restart).
    profile_save_s: u64 = 900;
    /// A verdict holds while the program stays within its level times this.
    verdict_factor: f64 = 2.0;
    /// Chronic: a warning or error open on at least this many days and this
    /// share of the kept days; a warning again past `chronic_worse_factor`
    /// times its usual level. A program crashing this many times a day
    /// (median) is chronic too.
    chronic_min_days: u64 = 3;
    chronic_frac: f64 = 0.6;
    chronic_worse_factor: f64 = 2.0;
    chronic_crashes_per_day: f64 = 3.0;
    /// Log error spike once a source has a profile (a day of minutes
    /// followed): more than this times its usual rate, and above the floor,
    /// every minute for `log_spike_s`.
    log_profile_factor: f64 = 10.0;
    log_profile_floor_per_min: f64 = 10.0;
    log_profile_min_minutes: u64 = 1440;
    /// A program never seen before, running this long with real use: info.
    new_program_age_s: u64 = 3600;
    new_program_cpu_pct: f64 = 2.0;
    new_program_mb: u64 = 250;
    /// A startup item or launchd job that wasn't there yesterday: a warning
    /// for this long after it appears.
    new_item_ttl_s: u64 = 86400;

    // Info level and finding lifetimes
    /// Quiet period: a finding of `quiet_checks` that closed by itself less
    /// than this long ago and is observed again continues (same id, first
    /// seen kept, an "again" count) instead of opening a new one.
    quiet_period_s: u64 = 1800;
    /// The checks the quiet period applies to.
    quiet_checks: strings = ["thermal", "runaway_cpu", "unusual_cpu", "launchd_loop", "restart_loop"];
    crash_info_ttl_s: u64 = 3600;
    report_error_ttl_s: u64 = 86400;
    emergency_ttl_s: u64 = 86400;

    // Emergency (every number is a starting value, not a measurement)
    /// "off", "observe" (detect and record, never force quit or suspend) or
    /// "act". Empty: "act" in dev mode (registered test processes only),
    /// else "observe". Written `emergency.mode` in the spec; both spellings
    /// are accepted (dots become underscores).
    emergency_mode: string = "";
    app_ping_s: u64 = 10;
    app_ping_misses: u64 = 2;
    /// The menu bar app's LaunchAgent label. `celador start` (or opening the
    /// app) after a Quit starts it again in every configured account that is
    /// logged in (`launchctl kickstart gui/<uid>/<label>`). Must start with
    /// `ai.elier.celador`; in dev mode with `dev_label_prefix`, and only the
    /// daemon's own account.
    tray_label: string = "ai.elier.celador-tray";
    late_ms: u64 = 3000;
    late_count: u64 = 3;
    emergency_mem_s: u64 = 30;
    emergency_load_factor: f64 = 4.0;
    emergency_load_s: u64 = 60;
    reports_signal_s: u64 = 120;
    confirm_recheck_s: u64 = 10;
    wake_grace_s: u64 = 60;
    /// After a change of the account on screen, the screen signal isn't
    /// counted for this long (nothing else is reset).
    account_switch_grace_s: u64 = 15;
    /// Repeated account switching (info, not a signal): this many changes
    /// within `account_switch_window_s`.
    account_switch_count: u64 = 3;
    account_switch_window_s: u64 = 300;
    contrib_mem_mb: u64 = 1024;
    contrib_mem_ram_pct: f64 = 3.0;
    /// CPU contributor floor: percent of one core, averaged over 60 s.
    contrib_cpu_pct: f64 = 100.0;
    emergency_per_step: u64 = 3;
    emergency_per_incident: u64 = 10;
    emergency_tier4_max: u64 = 5;
    /// Largest groups listed when none clears the floor.
    emergency_list_largest: u64 = 5;
    emergency_step_s: u64 = 5;
    emergency_no_progress_steps: u64 = 2;
    recovery_s: u64 = 30;
    recovery_load_factor: f64 = 3.0;
    emergency_cooldown_s: u64 = 1800;
    flush_deadline_ms: u64 = 2000;
    simulator_names: strings = ["launchd_sim", "Simulator", "SimulatorTrampoline", "CoreSimulatorService", "simdiskimaged"];
    tier2_names: strings = ["xcodebuild", "swift-frontend", "swift-build", "claude", "codex", "node",
        "python", "python3", "Python", "cargo", "rustc", "hermes"];
    tier3_names: strings = ["colima", "limactl", "qemu-system-aarch64", "qemu-system-x86_64", "vfkit",
        "com.apple.Virtualization.VirtualMachine", "com.docker.virtualization", "com.docker.hyperkit"];
    /// Names or full paths that are never force quit or suspended (empty by
    /// default). A protected program still counts toward its group's size.
    protect: strings = [] as [&str; 0];
    /// Folders added to the built-in never-kill folders (/System, /usr/libexec,
    /// /usr/sbin, /sbin). Empty by default; the live tests use it.
    never_kill_paths: strings = [] as [&str; 0];

    // Robustness and Celador's own health
    max_clients: u64 = 32;
    client_outbuf_bytes: u64 = 1_048_576;
    max_line_bytes: u64 = 65_536;
    log_read_per_file: u64 = 1_048_576;
    log_read_total: u64 = 4_194_304;
    log_max_behind: u64 = 16_777_216;
    io_queue: u64 = 256;
    degraded_sample_ms: u64 = 50;
    /// Wall-clock budget of one process-table pass, ms (0: none). On a
    /// starved Mac the pass stops there; processes not reached keep their
    /// last reading and are read first next pass (rotation by pid), so the
    /// loop keeps its cadence and the emergency signals stay on time.
    proc_budget_ms: u64 = 1000;
    degraded_self_late_ms: u64 = 3000;

    /// Ignore rules: "check|program|user|label[|condition]", `*` matches
    /// anything. Conditions: uptime_lt_min:N, while_running:NAME, duration_lt_min:N.
    ignores: strings = ["*|kernel_task|*|*", "runaway_cpu|WindowServer|*|*|duration_lt_min:30",
        "*|mds|*|*|uptime_lt_min:45", "*|mds_stores|*|*|uptime_lt_min:45", "*|mdworker*|*|*|uptime_lt_min:45",
        "*|corespotlightd|*|*|uptime_lt_min:45", "*|backupd|*|*|while_running:backupd",
        "*|backupd-helper|*|*|while_running:backupd"];

    /// JetsamEvent kill reasons (`processes[].reason`) that mean the system
    /// ran short of memory: a report with at least one is the error and the
    /// emergency's reports signal. Any other reason (on this Mac:
    /// per-process-limit, idle-exit) is info. per-process-limit and
    /// idle-exit may not be listed.
    jetsam_memory_reasons: strings = ["low-swap", "vm-pageshortage", "vm-thrashing", "fc-thrashing", "vnode-limit", "zone-map-exhaustion", "vm-compressor-space-shortage"];
    /// Empty = /Library/Logs/DiagnosticReports plus each watched user's.
    report_dirs: strings = [] as [&str; 0];
    /// Empty = the standard launchd folders (and each watched user's).
    launchd_dirs: strings = [] as [&str; 0];
    /// Dev mode: only launchd labels with this prefix may be disabled.
    dev_label_prefix: string = "ai.elier.celador.test.";
    /// catalog.json: what Celador knows about the software on this Mac.
    /// Empty = /usr/local/share/celador/catalog.json (dev mode: catalog.json
    /// in the data folder).
    catalog_file: string = "";
    /// The sysadmin judgement (tiers) runs this often, and soon after
    /// catalog.json or a verdict changes.
    tier_interval_s: u64 = 300;
    /// A helper or updater of an app whose last-opened date is known and
    /// more than this many days ago is iffy.
    unused_days: u64 = 90;
    /// Each account's `claude` for Ask, Fix and Review with Claude, as
    /// "account:/absolute/path". An account not listed uses the first of
    /// ~/.local/bin/claude, /opt/homebrew/bin/claude, /usr/local/bin/claude
    /// that it or root owns and that answers `claude --version`.
    claude_paths: strings = [] as [&str; 0];
    /// Review with Claude gives up after this many seconds.
    review_timeout_s: u64 = 900;
    /// Ask Claude (`celador ask`) gives up after this many seconds; Fix
    /// with Claude after twice that.
    ask_timeout_s: u64 = 600;
    /// The housekeeping pass (suggestions) runs this often, while the
    /// machine is quiet, and at once at the first start and on every
    /// checkup.
    housekeeping_interval_s: u64 = 86400;
    /// Quiet: the 1-minute load below this share of the cores and no warning
    /// or error from a live resource check open (the 2 s sampling rule). A
    /// pass waits for quiet at most `housekeeping_max_wait_s`.
    housekeeping_quiet_load: f64 = 0.5;
    housekeeping_max_wait_s: u64 = 21600;
    /// One pass reads for at most this long (sizes are then lower bounds).
    housekeeping_timeout_s: u64 = 120;
    /// Apps whose last-opened date is known and more than this many days
    /// ago are suggested (a missing date is unknown, never unused).
    unused_app_days: u64 = 180;
    /// Leftovers of removed apps are shown from this size up.
    removed_app_min_mb: u64 = 50;
    /// Where apps are installed. Empty = /Applications (and its folders) and
    /// each watched account's ~/Applications.
    housekeeping_app_dirs: strings = [] as [&str; 0];
    /// Whose ~/Library is looked at for leftovers. Empty = each watched
    /// account's ~/Library.
    housekeeping_libraries: strings = [] as [&str; 0];
    /// Search the disk with Spotlight (mdfind) before calling a leftover
    /// confirmed. Off: every leftover is uncertain.
    housekeeping_spotlight: bool = true;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmergencyMode {
    Off,
    Observe,
    Act,
}

impl Config {
    pub fn emergency_mode(&self) -> EmergencyMode {
        match self.emergency_mode.as_str() {
            "off" => EmergencyMode::Off,
            "observe" => EmergencyMode::Observe,
            "act" => EmergencyMode::Act,
            _ if self.dev => EmergencyMode::Act,
            _ => EmergencyMode::Observe,
        }
    }

    pub fn emergency_mode_name(&self) -> &'static str {
        match self.emergency_mode() {
            EmergencyMode::Off => "off",
            EmergencyMode::Observe => "observe",
            EmergencyMode::Act => "act",
        }
    }

    /// Values that parse but make no sense.
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.emergency_mode.as_str(), "" | "off" | "observe" | "act") {
            return Err(format!("emergency_mode must be off, observe or act, not `{}`", self.emergency_mode));
        }
        for (k, v) in [("sys_interval_s", self.sys_interval_s), ("proc_interval_s", self.proc_interval_s), ("alert_interval_s", self.alert_interval_s), ("ring_hours", self.ring_hours), ("app_ping_s", self.app_ping_s)] {
            if v == 0 {
                return Err(format!("{k} must be above 0"));
            }
        }
        if self.allowed_uids.is_empty() {
            return Err("allowed_uids must not be empty".into());
        }
        // The incident report's thresholds (SPEC "Third revision").
        for (k, v) in [
            ("gateway_interval_s", self.gateway_interval_s),
            ("gateway_timeout_ms", self.gateway_timeout_ms),
            ("gateway_failures", self.gateway_failures),
            ("gateway_heartbeat_max_s", self.gateway_heartbeat_max_s),
            ("workers_lost_min", self.workers_lost_min),
            ("account_switch_count", self.account_switch_count),
            ("account_switch_window_s", self.account_switch_window_s),
            ("low_power_load_s", self.low_power_load_s),
            ("power_poll_s", self.power_poll_s),
            ("idle_holder_s", self.idle_holder_s),
        ] {
            if v == 0 {
                return Err(format!("{k} must be above 0"));
            }
        }
        if self.runaway_cpu_clear_pct > self.runaway_cpu_pct {
            return Err("runaway_cpu_clear_pct must not be above runaway_cpu_pct".into());
        }
        for (k, v) in [("low_power_load_factor", self.low_power_load_factor), ("idle_holder_cpu_pct", self.idle_holder_cpu_pct)] {
            if v <= 0.0 {
                return Err(format!("{k} must be above 0"));
            }
        }
        for (k, v) in [("profile_days", self.profile_days), ("profile_sustain_s", self.profile_sustain_s), ("growth_s", self.growth_s), ("profile_save_s", self.profile_save_s), ("chronic_min_days", self.chronic_min_days)] {
            if v == 0 {
                return Err(format!("{k} must be above 0"));
            }
        }
        for (k, v) in [("housekeeping_interval_s", self.housekeeping_interval_s), ("housekeeping_timeout_s", self.housekeeping_timeout_s), ("unused_app_days", self.unused_app_days), ("ask_timeout_s", self.ask_timeout_s)] {
            if v == 0 {
                return Err(format!("{k} must be above 0"));
            }
        }
        if !(self.housekeeping_quiet_load > 0.0) {
            return Err("housekeeping_quiet_load must be above 0".into());
        }
        if !(16..=4096).contains(&self.profile_cap) {
            return Err(format!("profile_cap must be 16 to 4096, not {}", self.profile_cap));
        }
        if self.profile_days > 90 {
            return Err(format!("profile_days must be 1 to 90, not {}", self.profile_days));
        }
        for (k, v) in [
            ("profile_factor", self.profile_factor),
            ("growth_factor", self.growth_factor),
            ("profile_outlier_factor", self.profile_outlier_factor),
            ("verdict_factor", self.verdict_factor),
            ("chronic_worse_factor", self.chronic_worse_factor),
            ("log_profile_factor", self.log_profile_factor),
        ] {
            if v < 1.0 {
                return Err(format!("{k} must be 1 or more, not {v}"));
            }
        }
        if !(self.chronic_frac > 0.0 && self.chronic_frac <= 1.0) {
            return Err(format!("chronic_frac must be above 0 and at most 1, not {}", self.chronic_frac));
        }
        if self.gateway_timeout_ms >= self.gateway_interval_s * 1000 {
            return Err(format!("gateway_timeout_ms ({}) must be shorter than gateway_interval_s ({} s)", self.gateway_timeout_ms, self.gateway_interval_s));
        }
        if self.gateway_port == 0 || self.gateway_port > 65_535 {
            return Err(format!("gateway_port must be 1 to 65535, not {}", self.gateway_port));
        }
        if self.gateway_http_uid > u32::MAX as u64 {
            return Err("gateway_http_uid is not a user id".into());
        }
        if !self.gateway_path.starts_with('/') || self.gateway_path.len() > 256 || self.gateway_path.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("gateway_path must be a URL path starting with / with no spaces, not `{}`", self.gateway_path));
        }
        if self.gateway_heartbeat_file.trim().is_empty() {
            return Err("gateway_heartbeat_file must not be empty".into());
        }
        if self.tier_interval_s < 30 && !self.dev {
            return Err(format!("tier_interval_s must be 30 or more, not {}", self.tier_interval_s));
        }
        if self.tier_interval_s < 2 {
            return Err(format!("tier_interval_s must be 2 or more, not {}", self.tier_interval_s));
        }
        if self.unused_days == 0 {
            return Err("unused_days must be above 0".into());
        }
        if !self.tray_label.starts_with("ai.elier.celador") || !self.tray_label.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
            return Err(format!("tray_label must be an ai.elier.celador… launchd label, not `{}`", self.tray_label));
        }
        if !self.catalog_file.is_empty() && !self.catalog_file.starts_with('/') {
            return Err(format!("catalog_file must be an absolute path, not `{}`", self.catalog_file));
        }
        for c in &self.claude_paths {
            match c.split_once(':') {
                Some((a, p)) if !a.is_empty() && p.starts_with('/') => {}
                _ => return Err(format!("claude_paths entries look like account:/absolute/path, not `{c}`")),
            }
        }
        if !(10..=7200).contains(&self.review_timeout_s) {
            return Err(format!("review_timeout_s must be 10 to 7200, not {}", self.review_timeout_s));
        }
        if self.jetsam_memory_reasons.is_empty() || self.jetsam_memory_reasons.iter().any(|r| r.trim().is_empty()) {
            return Err("jetsam_memory_reasons must list at least one reason, none empty".into());
        }
        if let Some(r) = self.jetsam_memory_reasons.iter().find(|r| matches!(r.as_str(), "per-process-limit" | "idle-exit")) {
            return Err(format!("jetsam_memory_reasons may not list `{r}`: it is not system memory pressure"));
        }
        Ok(())
    }

    /// Read `path` over the defaults. A missing file is the defaults; an
    /// unreadable or invalid file is an error (the caller keeps its last
    /// good config).
    pub fn read(path: &str, dev: bool) -> Result<Config, String> {
        let mut c = Config { dev, ..Config::default() };
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let v = json::parse(&text).map_err(|e| format!("not valid JSON ({e})"))?;
                c.apply_json(&v)?;
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(c),
            Err(e) => Err(format!("cannot read it: {e}")),
        }
    }

    /// Load at start: on a bad file, the defaults and the reason.
    pub fn load(path: &str) -> (Config, Vec<String>) {
        match Config::read(path, false) {
            Ok(c) => (c, vec![]),
            Err(e) => (Config::default(), vec![format!("config.json not applied: {e}")]),
        }
    }

    /// Keys whose values differ.
    pub fn changed_keys(&self, other: &Config) -> Vec<String> {
        let (a, b) = (self.to_json(), other.to_json());
        Config::keys().iter().filter(|k| json::get(&a, k) != json::get(&b, k)).map(|k| k.to_string()).collect()
    }

    /// Parse a command-line value for `key` (`celadord set-config`). Numbers,
    /// true/false, JSON arrays for lists, anything else as a string.
    pub fn value_from_text(key: &str, text: &str) -> Result<(String, J), String> {
        let key = key.replace('.', "_");
        if !Config::keys().contains(&key.as_str()) {
            return Err(format!("unknown key `{key}` (see `celadord print-config`)"));
        }
        let cur = json::get(&Config::default().to_json(), &key).cloned().unwrap_or(J::Null);
        let v = match cur {
            J::String(_) => J::String(text.to_string()),
            _ => json::parse(text).map_err(|e| format!("bad value `{text}` for `{key}`: {e}"))?,
        };
        let mut probe = Config::default();
        probe.apply_json(&json::obj(vec![(key.as_str(), v.clone())]))?;
        Ok((key, v))
    }

    /// The overrides in a config file (only what differs from the defaults).
    pub fn overrides(&self) -> J {
        let d = Config::default().to_json();
        let me = self.to_json();
        let mut pairs = Vec::new();
        for k in Config::keys() {
            if json::get(&me, k) != json::get(&d, k) {
                pairs.push((*k, json::get(&me, k).cloned().unwrap_or(J::Null)));
            }
        }
        json::obj(pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_overrides() {
        let mut c = Config::default();
        assert_eq!(c.runaway_cpu_pct, 80.0);
        assert_eq!(c.allowed_uids, vec![501, 502]);
        let bad = json::parse(r#"{"runaway_s": 20, "bogus": 1}"#).unwrap();
        assert!(c.apply_json(&bad).unwrap_err().contains("bogus"), "an unknown key is refused");
        assert_eq!(c.runaway_s, 600, "and nothing is applied");
        let bad = json::parse(r#"{"runaway_s": "soon"}"#).unwrap();
        assert!(c.apply_json(&bad).is_err(), "a bad value is refused");
        let v = json::parse(r#"{"runaway_s": 20, "protect": ["x"], "allowed_uids":[501], "emergency.mode": "act"}"#).unwrap();
        c.apply_json(&v).unwrap();
        assert_eq!(c.runaway_s, 20);
        assert_eq!(c.emergency_mode, "act", "the spec's dotted spelling works");
        assert_eq!(c.protect, vec!["x".to_string()]);
        assert_eq!(c.allowed_uids, vec![501]);
        let back = c.to_json();
        assert_eq!(json::get_u64(&back, "runaway_s"), Some(20));
    }

    #[test]
    fn tray_label_must_be_a_celador_label() {
        let mut c = Config::default();
        assert!(c.validate().is_ok());
        assert_eq!(c.tray_label, "ai.elier.celador-tray");
        c.tray_label = "ai.elier.celador.test.tray".into();
        assert!(c.validate().is_ok());
        for bad in ["com.apple.Finder", "ai.elier.celador-tray/../x", "ai.elier.celador tray", ""] {
            c.tray_label = bad.into();
            assert!(c.validate().is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn emergency_mode_defaults() {
        let mut c = Config::default();
        assert_eq!(c.emergency_mode(), EmergencyMode::Observe, "installed default is observe");
        c.dev = true;
        assert_eq!(c.emergency_mode(), EmergencyMode::Act, "dev default is act (registered processes only)");
        c.emergency_mode = "observe".into();
        assert_eq!(c.emergency_mode(), EmergencyMode::Observe);
        c.emergency_mode = "off".into();
        assert_eq!(c.emergency_mode(), EmergencyMode::Off);
    }

    #[test]
    fn set_config_values_and_changed_keys() {
        assert_eq!(Config::value_from_text("emergency.mode", "act").unwrap(), ("emergency_mode".into(), J::String("act".into())));
        assert!(Config::value_from_text("emergency.mode", "kill-everything").is_err());
        assert!(Config::value_from_text("nope", "1").is_err());
        assert_eq!(Config::value_from_text("runaway_s", "30").unwrap().1, json::u(30));
        assert!(Config::value_from_text("runaway_s", "-3").is_err());
        let a = Config::default();
        let mut b = a.clone();
        b.runaway_s = 1;
        assert_eq!(a.changed_keys(&b), vec!["runaway_s".to_string()]);
        assert_eq!(json::to_string(&b.overrides()), r#"{"runaway_s":1}"#);
    }

    #[test]
    fn a_bad_file_is_an_error_and_a_missing_one_is_the_defaults() {
        let d = std::env::temp_dir().join(format!("celador-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("config.json");
        let ps = p.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&p);
        assert!(Config::read(&ps, false).is_ok());
        std::fs::write(&p, "{not json").unwrap();
        assert!(Config::read(&ps, false).unwrap_err().contains("not valid JSON"));
        std::fs::write(&p, r#"{"runaway_s": 5}"#).unwrap();
        assert_eq!(Config::read(&ps, true).unwrap().runaway_s, 5);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_incident_report_thresholds_are_defaults_and_validated() {
        let c = Config::default();
        assert_eq!((c.gateway_timeout_ms, c.gateway_heartbeat_max_s, c.gateway_failures, c.gateway_interval_s), (2000, 90, 2, 60));
        assert_eq!((c.account_switch_grace_s, c.wake_grace_s, c.account_switch_count, c.account_switch_window_s), (15, 60, 3, 300));
        assert_eq!((c.low_power_load_s, c.low_power_load_factor), (300, 1.0));
        assert_eq!((c.idle_holder_cpu_pct, c.idle_holder_s), (1.0, 86_400));
        assert_eq!(c.gateway_heartbeat_file, "~/.hermes/state/gateway.heartbeat");
        assert!(c.jetsam_memory_reasons.contains(&"low-swap".to_string()));
        assert!(c.validate().is_ok());
        for bad in [
            r#"{"gateway_timeout_ms": 0}"#,
            r#"{"gateway_timeout_ms": 60000}"#,
            r#"{"gateway_failures": 0}"#,
            r#"{"gateway_heartbeat_max_s": 0}"#,
            r#"{"gateway_port": 70000}"#,
            r#"{"gateway_path": "health"}"#,
            r#"{"gateway_path": "/health HTTP/1.1\r\nX: y"}"#,
            r#"{"gateway_heartbeat_file": ""}"#,
            r#"{"workers_lost_min": 0}"#,
            r#"{"account_switch_count": 0}"#,
            r#"{"account_switch_window_s": 0}"#,
            r#"{"low_power_load_factor": 0}"#,
            r#"{"low_power_load_s": 0}"#,
            r#"{"idle_holder_cpu_pct": 0}"#,
            r#"{"idle_holder_s": 0}"#,
            r#"{"power_poll_s": 0}"#,
            r#"{"jetsam_memory_reasons": []}"#,
            r#"{"jetsam_memory_reasons": ["low-swap", "per-process-limit"]}"#,
            r#"{"jetsam_memory_reasons": ["idle-exit"]}"#,
            r#"{"account_switch_grace_s": -1}"#,
        ] {
            let mut c = Config::default();
            assert!(c.apply_json(&json::parse(bad).unwrap()).is_err(), "{bad} should be refused");
            assert_eq!(c.gateway_timeout_ms, 2000, "{bad}: nothing applied");
        }
        let mut c = Config::default();
        c.apply_json(&json::parse(r#"{"account_switch_grace_s": 20, "gateway_timeout_ms": 1500, "jetsam_memory_reasons": ["low-swap"], "low_power_load_factor": 1.5}"#).unwrap()).unwrap();
        assert_eq!((c.account_switch_grace_s, c.gateway_timeout_ms, c.low_power_load_factor), (20, 1500, 1.5));
        assert!(Config::value_from_text("gateway_failures", "0").is_err(), "set-config checks the same");
    }

    #[test]
    fn no_swap_percentages_in_the_config() {
        for k in Config::keys() {
            assert!(!(k.contains("swap") && k.contains("pct")), "{k}");
        }
    }
}
