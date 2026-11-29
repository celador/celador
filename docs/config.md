# Celador config reference

Generated from `crates/core/src/config.rs` by `scripts/gen_config_doc.py`. Every key, its
default and what it means. `config.json` in the data folder (root:admin 640 when installed)
overrides any of them; an unknown key or a bad value applies nothing and Celador shows
"config.json not applied". Change it with `sudo /usr/local/libexec/celadord set-config KEY VALUE`;
the daemon picks the change up within a few seconds, no restart. Dotted names work too
(`emergency.mode` is `emergency_mode`).

| key | type | default | meaning |
|---|---|---|---|
| `allowed_uids` | uids | `[501, 502]` | Users allowed to send commands over the socket. The defaults are the first two accounts macOS creates; install.sh writes the configured accounts into a new config.json. |
| `watched_uids` | uids | `[501, 502]` | Accounts whose DiagnosticReports and logs are watched. |
| `sys_interval_s` | u64 | `5` | System sample interval (load, memory pressure, swap, disk, thermal). |
| `proc_interval_s` | u64 | `15` | Process-table sample interval. |
| `alert_interval_s` | u64 | `2` | Both sample intervals while a warning or error from a live resource check (system, process, profile metrics, gateway, log spike) is open or an emergency is suspected. Tier, startup-item, new-item, crash and other report findings don't speed sampling up. |
| `flush_interval_s` | u64 | `15` | ring.bin is flushed to disk this often (a hard power-off loses at most this much). |
| `ring_hours` | u64 | `72` | Hours of samples kept in ring.bin. |
| `events_max_bytes` | u64 | `5000000` | events.log is rotated to events.log.1 at this size. |
| `swap_growth_gb` | f64 | `4.0` | macOS allocates swap on demand; Celador never uses a swap percentage. Swap growth: used swap up by this many GB within `swap_growth_s`... |
| `swap_growth_s` | u64 | `1800` | Window for `swap_growth_gb`. |
| `swapout_pages_per_s` | f64 | `2000.0` | ...or swap-outs averaging this many pages/s over `swapout_s`, either one only while memory pressure is at warn or worse. |
| `swapout_s` | u64 | `300` | Window for `swapout_pages_per_s`. |
| `disk_path` | string | `"/"` | The boot volume (statfs of "/"). |
| `disk_error_pct` | f64 | `10.0` | Free disk on the boot volume below this: error. |
| `disk_warn_pct` | f64 | `15.0` | Free disk below this: warning (and swap growth while below it is an error). |
| `disk_clear_points` | f64 | `2.0` | Hysteresis: free disk reported low (warning or error) stays reported until it is this many points above the level that opened it, so a volume hovering at 15.0% opens one finding, not one an hour. |
| `pressure_warn_s` | u64 | `300` | Memory pressure at warn for this long: warning. |
| `thermal_open_s` | u64 | `120` | Thermal pressure serious or critical opens a finding only after it has lasted this long. |
| `thermal_close_s` | u64 | `300` | A thermal finding stays open until the pressure has been below serious for this long. |
| `gateway_enabled` | bool | `true` | Run the Hermes gateway check. |
| `gateway_port` | u64 | `8642` | The gateway's own HTTP endpoint (its API server). 127.0.0.1:9119 is the dashboard, a different process. |
| `gateway_path` | string | `"/health"` | Path of the gateway's HTTP status request. |
| `gateway_heartbeat_file` | string | `"~/.hermes/state/gateway.heartbeat"` | The gateway's own heartbeat record, relative to each account's home: `{"pid", "updated_at", ...}` rewritten from the gateway's event loop every 30 s (Hermes `gateway/shutdown_watchdog.py`), so a frozen loop lets it age. (gateway_state.json is re-stamped by a separate thread.) |
| `gateway_http_uid` | u64 | `501` | The account whose gateway serves `gateway_port` (the HTTP probe counts toward that account's gateway only). |
| `gateway_heartbeat_max_s` | u64 | `90` | Failing when the heartbeat is older than this while the process lives. |
| `workers_lost_min` | u64 | `2` | Kanban workers lost within one minute (from the gateway's log): info. |
| `gateway_interval_s` | u64 | `60` | Gateway check interval. |
| `gateway_timeout_ms` | u64 | `2000` | No HTTP response within this: the check fails. |
| `gateway_failures` | u64 | `2` | Failures in a row before the error opens. |
| `load_warn_factor` | f64 | `2.0` | High load is a warning only: heavy builds here legitimately do this. |
| `load_warn_s` | u64 | `120` | High load for this long: info, or a warning with memory pressure. |
| `runaway_cpu_pct` | f64 | `80.0` | Runaway CPU: one process above this share of one core... |
| `runaway_s` | u64 | `600` | ...for this long. |
| `runaway_cpu_clear_pct` | f64 | `60.0` | Hysteresis: once a runaway is reported, it stays until the process drops under this share of one core (it opens above `runaway_cpu_pct`). |
| `hog_mb` | u64 | `6144` | Memory hog: one process above this footprint. |
| `vm_margin_mb` | u64 | `1024` | A VM's process is judged against its VM's configured guest memory plus this margin (colima/Lima `memory:`, Docker Desktop's setting). |
| `leak_mb_per_hour` | f64 | `1024.0` | Leak: steady growth faster than this... |
| `leak_s` | u64 | `1800` | ...over this long. |
| `leak_min_mb` | u64 | `256` | Processes smaller than this are not judged for leaks. |
| `crash_loop_reports` | u64 | `3` | Crash loop: this many crash reports for the same program... |
| `crash_loop_window_s` | u64 | `900` | ...within this window. |
| `restart_loop_count` | u64 | `5` | Restart loop: the same program path started by launchd this many times... |
| `restart_loop_window_s` | u64 | `600` | ...within this window. |
| `launchd_fail_s` | u64 | `120` | A launchd job failing and relaunching for this long: crash-loop warning. |
| `launchd_stable_s` | u64 | `600` | A failing job that has run with the same pid this long is left alone. Also the window in which launchd must have started a failing job at least twice (its run counter, or two new pids) for a loop. |
| `launchd_important_labels` | strings | `["com.apple.WindowServer", "com.apple.loginwindow", "com.apple.mDNSResponder", "com.apple.configd", "com.apple.opendirectoryd", "com.apple.securityd", "com.apple.coreservicesd", "com.apple.logd", "com.apple.notifyd", "com.apple.powerd", "com.apple.syslogd", "com.apple.kernelmanagerd"]` | An Apple job (com.apple.*, from /System) relaunching after a SIGHUP is launchd reloading it, so its loop is info. These labels stay a warning. |
| `leftover_age_s` | u64 | `14400` | Leftover dev processes: tool processes older than this that nothing owns. |
| `leftover_min_mb` | u64 | `250` | Leftover resource floor: over this much memory, or over this share of one core averaged over the last hour. |
| `leftover_cpu_pct` | f64 | `2.0` | Leftover resource floor: CPU averaged over the last hour (or `leftover_min_mb` memory). |
| `gateway_match` | strings | `["hermes_cli.main gateway", "hermes gateway"]` | Substrings of the Hermes gateway's command line (its tree is never a leftover). |
| `dev_tools` | strings | `["node", "python", "python3", "Python", "ruby", "xcodebuild", "swift-frontend", "swift-build", "ffmpeg", "claude", "codex", "cargo", "rustc", "esbuild", "vite", "tsc", "launchd_sim", "simctl", "hermes"]` | Programs judged as dev tools (leftover rule, kill tier 1 when orphaned). |
| `long_running_info_s` | u64 | `86400` | A non-service user process passing this age: info only (24 h). |
| `low_power_load_s` | u64 | `300` | Low Power Mode on battery with the 1-minute load above the core count for this long: info. |
| `low_power_load_factor` | f64 | `1.0` | ...the load counts as above the core count past this factor (1.0 = the core count itself). |
| `power_poll_s` | u64 | `30` | How often the power source and Low Power Mode are read (recorded only when either changes). |
| `idle_holder_cpu_pct` | f64 | `1.0` | Idle holder (info suggestion): a group above the memory floor that used under this share of one core for `idle_holder_s`. |
| `idle_holder_s` | u64 | `86400` | Window for `idle_holder_cpu_pct`. |
| `io_mb_per_s` | f64 | `100.0` | Disk I/O above this... |
| `io_s` | u64 | `300` | ...for this long: warning. |
| `wakeups_per_s` | f64 | `1000.0` | Wakeups per second above this... |
| `wakeups_s` | u64 | `300` | ...for this long: warning. |
| `log_spike_per_min` | u64 | `30` | Log spike (fixed rate until the profile exists): more than this many matching lines a minute, every minute for `log_spike_s`. |
| `log_spike_s` | u64 | `300` | Window for `log_spike_per_min` (every minute in it must be over the rate). |
| `log_globs` | strings | `["~/.hermes/logs/*.log"]` | Relative to each configured account's home (from the account record). |
| `log_patterns` | strings | `["ERROR", "FATAL", "Traceback", "panic", "Exception", "Killed"]` | Log lines matching any of these count as errors. |
| `log_stream` | bool | `false` | The system log fault stream (`log stream --predicate 'messageType == fault'`). Off by default: measured at 4.4% of one core on this Mac (2026-11-17, 10 minutes), over the 0.5% budget. |
| `profile_cap` | u64 | `512` | Programs kept in the profile (and in today's accumulator). |
| `profile_days` | u64 | `28` | Days of digests the profile is recomputed from. |
| `profile_factor` | f64 | `3.0` | A program is abnormal above its high end (95th percentile) times this, and by at least the floor for the metric, for `profile_sustain_s`. |
| `profile_cpu_floor_pct` | f64 | `50.0` |  |
| `profile_mem_floor_mb` | u64 | `1024` |  |
| `profile_io_floor_mb_s` | f64 | `20.0` |  |
| `profile_sustain_s` | u64 | `600` |  |
| `growth_factor` | f64 | `3.0` | Threads and open files growing far past their own normal. |
| `thread_growth_floor` | u64 | `200` |  |
| `fd_growth_floor` | u64 | `500` |  |
| `growth_s` | u64 | `600` |  |
| `profile_outlier_factor` | f64 | `3.0` | A day whose 95th percentile is above this times the median of the program's daily 95th percentiles is left out for that metric. |
| `profile_provisional_h` | f64 | `24.0` | Under this many hours of samples a program is provisional (fixed thresholds only). |
| `profile_save_s` | u64 | `900` | Today's accumulator is saved this often (it survives a restart). |
| `verdict_factor` | f64 | `2.0` | A verdict holds while the program stays within its level times this. |
| `chronic_min_days` | u64 | `3` | Chronic: a warning or error open on at least this many days and this share of the kept days; a warning again past `chronic_worse_factor` times its usual level. A program crashing this many times a day (median) is chronic too. |
| `chronic_frac` | f64 | `0.6` |  |
| `chronic_worse_factor` | f64 | `2.0` |  |
| `chronic_crashes_per_day` | f64 | `3.0` |  |
| `log_profile_factor` | f64 | `10.0` | Log error spike once a source has a profile (a day of minutes followed): more than this times its usual rate, and above the floor, every minute for `log_spike_s`. |
| `log_profile_floor_per_min` | f64 | `10.0` |  |
| `log_profile_min_minutes` | u64 | `1440` |  |
| `new_program_age_s` | u64 | `3600` | A program never seen before, running this long with real use: info. |
| `new_program_cpu_pct` | f64 | `2.0` |  |
| `new_program_mb` | u64 | `250` |  |
| `new_item_ttl_s` | u64 | `86400` | A startup item or launchd job that wasn't there yesterday: a warning for this long after it appears. |
| `quiet_period_s` | u64 | `1800` | Quiet period: a finding of `quiet_checks` that closed by itself less than this long ago and is observed again continues (same id, first seen kept, an "again" count) instead of opening a new one. |
| `quiet_checks` | strings | `["thermal", "runaway_cpu", "unusual_cpu", "launchd_loop", "restart_loop"]` | The checks the quiet period applies to. |
| `crash_info_ttl_s` | u64 | `3600` | How long a single-crash info finding stays open. |
| `report_error_ttl_s` | u64 | `86400` | How long a report-based error (panic, hang, Jetsam, unclean end) stays open. |
| `emergency_ttl_s` | u64 | `86400` | How long an emergency error finding stays open after the incident. |
| `emergency_mode` | string | `""` | "off", "observe" (detect and record, never force quit or suspend) or "act". Empty: "act" in dev mode (registered test processes only), else "observe". Written `emergency.mode` in the spec; both spellings are accepted (dots become underscores). |
| `app_ping_s` | u64 | `10` | Ping interval to the menu bar app (the screen signal). |
| `app_ping_misses` | u64 | `2` | Missed pings in a row that make the screen signal. |
| `tray_label` | string | `"ai.elier.celador-tray"` | The menu bar app's LaunchAgent label. `celador start` (or opening the app) after a Quit starts it again in every configured account that is logged in (`launchctl kickstart gui/<uid>/<label>`). Must start with `ai.elier.celador`; in dev mode with `dev_label_prefix`, and only the daemon's own account. |
| `late_ms` | u64 | `3000` | Daemon starved: a timer wake later than this... |
| `late_count` | u64 | `3` | ...this many times in a row, not caused by Celador itself. |
| `emergency_mem_s` | u64 | `30` | Memory signal: pressure critical for this long. |
| `emergency_load_factor` | f64 | `4.0` | CPU signal: 1-minute load above this times the core count... |
| `emergency_load_s` | u64 | `60` | ...for this long. |
| `reports_signal_s` | u64 | `120` | A qualifying report counts as the reports signal for this long. |
| `confirm_recheck_s` | u64 | `10` | Resource + distress must still hold on a re-check this much later. |
| `wake_grace_s` | u64 | `60` | After wake: every timer restarts, screen and daemon-starved aren't counted for this long. |
| `account_switch_grace_s` | u64 | `15` | After a change of the account on screen, the screen signal isn't counted for this long (nothing else is reset). |
| `account_switch_count` | u64 | `3` | Repeated account switching (info, not a signal): this many changes within `account_switch_window_s`. |
| `account_switch_window_s` | u64 | `300` | Window for `account_switch_count`. |
| `contrib_mem_mb` | u64 | `1024` | Memory contributor floor per group: the larger of this... |
| `contrib_mem_ram_pct` | f64 | `3.0` | ...and this share of RAM. |
| `contrib_cpu_pct` | f64 | `100.0` | CPU contributor floor: percent of one core, averaged over 60 s. |
| `emergency_per_step` | u64 | `3` | Groups force quit or suspended per step. |
| `emergency_per_incident` | u64 | `10` | Groups per incident, across all tiers. |
| `emergency_tier4_max` | u64 | `5` | Tier 4 (largest remaining) groups per incident. |
| `emergency_list_largest` | u64 | `5` | Largest groups listed when none clears the floor. |
| `emergency_step_s` | u64 | `5` | Wait between steps before reassessing. |
| `emergency_no_progress_steps` | u64 | `2` | Steps in a row without improvement before the response stops. |
| `recovery_s` | u64 | `30` | An incident closes after this long below the recovery levels. |
| `recovery_load_factor` | f64 | `3.0` | Recovery level for load: below this times the core count. |
| `emergency_cooldown_s` | u64 | `1800` | A confirmation within this long after an incident continues it (and its limits). |
| `flush_deadline_ms` | u64 | `2000` | The record flush started on confirmation; the response never waits past it. |
| `simulator_names` | strings | `["launchd_sim", "Simulator", "SimulatorTrampoline", "CoreSimulatorService", "simdiskimaged"]` | Simulator processes (kill tier 1). |
| `tier2_names` | strings | `["xcodebuild", "swift-frontend", "swift-build", "claude", "codex", "node", "python", "python3", "Python", "cargo", "rustc", "hermes"]` | Background builds, workers and agents (kill tier 2). |
| `tier3_names` | strings | `["colima", "limactl", "qemu-system-aarch64", "qemu-system-x86_64", "vfkit", "com.apple.Virtualization.VirtualMachine", "com.docker.virtualization", "com.docker.hyperkit"]` | Virtual machines (kill tier 3). |
| `protect` | strings | `[] as [&str; 0]` | Names or full paths that are never force quit or suspended (empty by default). A protected program still counts toward its group's size. |
| `never_kill_paths` | strings | `[] as [&str; 0]` | Folders added to the built-in never-kill folders (/System, /usr/libexec, /usr/sbin, /sbin). Empty by default; the live tests use it. |
| `max_clients` | u64 | `32` | Socket clients at once. |
| `client_outbuf_bytes` | u64 | `1048576` | Per-client outbound buffer; a client that fills it is dropped. |
| `max_line_bytes` | u64 | `65536` | Longest request line; longer closes the connection. |
| `log_read_per_file` | u64 | `1048576` | Bytes read per log file per poll. |
| `log_read_total` | u64 | `4194304` | Bytes read over all log files per poll. |
| `log_max_behind` | u64 | `16777216` | A log further behind than this is skipped to its end (counted as a log storm). |
| `io_queue` | u64 | `256` | I/O thread queue length; when full, work is dropped and counted. |
| `degraded_sample_ms` | u64 | `50` | A process sample slower than this (p95) marks Celador degraded. |
| `proc_budget_ms` | u64 | `1000` | Wall-clock budget of one process-table pass, ms (0: none). On a starved Mac the pass stops there; processes not reached keep their last reading and are read first next pass (rotation by pid), so the loop keeps its cadence and the emergency signals stay on time. |
| `degraded_self_late_ms` | u64 | `3000` | Self-caused timer lateness above this marks Celador degraded. |
| `ignores` | strings | `["*|kernel_task|*|*", "runaway_cpu|WindowServer|*|*|duration_lt_min:30", "*|mds|*|*|uptime_lt_min:45", "*|mds_stores|*|*|uptime_lt_min:45", "*|mdworker*|*|*|uptime_lt_min:45", "*|corespotlightd|*|*|uptime_lt_min:45", "*|backupd|*|*|while_running:backupd", "*|backupd-helper|*|*|while_running:backupd"]` | Ignore rules: "check/program/user/label[/condition]", `*` matches anything. Conditions: uptime_lt_min:N, while_running:NAME, duration_lt_min:N. |
| `jetsam_memory_reasons` | strings | `["low-swap", "vm-pageshortage", "vm-thrashing", "fc-thrashing", "vnode-limit", "zone-map-exhaustion", "vm-compressor-space-shortage"]` | JetsamEvent kill reasons (`processes[].reason`) that mean the system ran short of memory: a report with at least one is the error and the emergency's reports signal. Any other reason (on this Mac: per-process-limit, idle-exit) is info. per-process-limit and idle-exit may not be listed. |
| `report_dirs` | strings | `[] as [&str; 0]` | Empty = /Library/Logs/DiagnosticReports plus each watched user's. |
| `launchd_dirs` | strings | `[] as [&str; 0]` | Empty = the standard launchd folders (and each watched user's). |
| `dev_label_prefix` | string | `"ai.elier.celador.test."` | Dev mode: only launchd labels with this prefix may be disabled. |
| `catalog_file` | string | `""` | catalog.json: what Celador knows about the software on this Mac. Empty = /usr/local/share/celador/catalog.json (dev mode: catalog.json in the data folder). |
| `tier_interval_s` | u64 | `300` | The sysadmin judgement (tiers) runs this often, and soon after catalog.json or a verdict changes. |
| `unused_days` | u64 | `90` | A helper or updater of an app whose last-opened date is known and more than this many days ago is iffy. |
| `claude_paths` | strings | `[] as [&str; 0]` | Each account's `claude` for Ask, Fix and Review with Claude, as "account:/absolute/path". An account not listed uses the first of ~/.local/bin/claude, /opt/homebrew/bin/claude, /usr/local/bin/claude that it or root owns and that answers `claude --version`. |
| `review_timeout_s` | u64 | `900` | Review with Claude gives up after this many seconds. |
| `ask_timeout_s` | u64 | `600` | Ask Claude (`celador ask`) gives up after this many seconds; Fix with Claude after twice that. |
| `housekeeping_interval_s` | u64 | `86400` | The housekeeping pass (suggestions) runs this often, while the machine is quiet, and at once at the first start and on every checkup. |
| `housekeeping_quiet_load` | f64 | `0.5` | Quiet: the 1-minute load below this share of the cores and no warning or error from a live resource check open (the 2 s sampling rule). A pass waits for quiet at most `housekeeping_max_wait_s`. |
| `housekeeping_max_wait_s` | u64 | `21600` |  |
| `housekeeping_timeout_s` | u64 | `120` | One pass reads for at most this long (sizes are then lower bounds). |
| `unused_app_days` | u64 | `180` | Apps whose last-opened date is known and more than this many days ago are suggested (a missing date is unknown, never unused). |
| `removed_app_min_mb` | u64 | `50` | Leftovers of removed apps are shown from this size up. |
| `housekeeping_app_dirs` | strings | `[] as [&str; 0]` | Where apps are installed. Empty = /Applications (and its folders) and each watched account's ~/Applications. |
| `housekeeping_libraries` | strings | `[] as [&str; 0]` | Whose ~/Library is looked at for leftovers. Empty = each watched account's ~/Library. |
| `housekeeping_spotlight` | bool | `true` | Search the disk with Spotlight (mdfind) before calling a leftover confirmed. Off: every leftover is uncertain. |
