#!/usr/bin/env python3
"""Write docs/config.md from the config! block in crates/core/src/config.rs:
every key, its default and what it means. Run after changing the config."""
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(REPO, "crates/core/src/config.rs")).read()
block = src[src.index("config! {") + len("config! {"):]
block = block[: block.index("\n}\n")]
rows, doc, section = [], [], ""
pending = ""
for raw in block.splitlines():
    line = raw.strip()
    if not line:
        continue
    if line.startswith("///"):
        doc.append(line[3:].strip())
        continue
    if line.startswith("//"):
        section = line[2:].strip()
        continue
    pending += " " + line
    if not pending.rstrip().endswith(";"):
        continue
    m = re.match(r"\s*(\w+)\s*:\s*(\w+)\s*=\s*(.*);\s*$", pending, re.S)
    pending = ""
    if not m:
        doc = []
        continue
    name, ty, default = m.group(1), m.group(2), re.sub(r"\s+", " ", m.group(3)).strip()
    default = re.sub(r"(\d+)u32", r"\1", default).replace("_", "") if ty in ("u64", "uids") else default
    rows.append((section, name, ty, default, " ".join(doc)))
    doc = []

# Keys without a doc comment in config.rs.
MEANING = {
    "sys_interval_s": "System sample interval (load, memory pressure, swap, disk, thermal).",
    "proc_interval_s": "Process-table sample interval.",
    "alert_interval_s": "Both sample intervals while a warning or error from a live resource check (system, process, profile metrics, gateway, log spike) is open or an emergency is suspected. Tier, startup-item, new-item, crash and other report findings don't speed sampling up.",
    "flush_interval_s": "ring.bin is flushed to disk this often (a hard power-off loses at most this much).",
    "ring_hours": "Hours of samples kept in ring.bin.",
    "events_max_bytes": "events.log is rotated to events.log.1 at this size.",
    "swap_growth_s": "Window for `swap_growth_gb`.",
    "swapout_s": "Window for `swapout_pages_per_s`.",
    "disk_error_pct": "Free disk on the boot volume below this: error.",
    "disk_warn_pct": "Free disk below this: warning (and swap growth while below it is an error).",
    "pressure_warn_s": "Memory pressure at warn for this long: warning.",
    "gateway_enabled": "Run the Hermes gateway check.",
    "gateway_path": "Path of the gateway's HTTP status request.",
    "gateway_interval_s": "Gateway check interval.",
    "gateway_timeout_ms": "No HTTP response within this: the check fails.",
    "gateway_failures": "Failures in a row before the error opens.",
    "load_warn_s": "High load for this long: info, or a warning with memory pressure.",
    "runaway_cpu_pct": "Runaway CPU: one process above this share of one core...",
    "runaway_s": "...for this long.",
    "hog_mb": "Memory hog: one process above this footprint.",
    "vm_margin_mb": "A virtual machine's process (Virtualization helper, qemu, vfkit) at or under its VM's configured guest memory (colima/Lima `memory:`, Docker Desktop's setting) plus this is neither a hog nor a leak. With no readable configuration the plain `hog_mb` rule applies.",
    "leak_mb_per_hour": "Leak: steady growth faster than this...",
    "leak_s": "...over this long.",
    "leak_min_mb": "Processes smaller than this are not judged for leaks.",
    "crash_loop_reports": "Crash loop: this many crash reports for the same program...",
    "crash_loop_window_s": "...within this window.",
    "restart_loop_count": "Restart loop: the same program path started by launchd this many times...",
    "restart_loop_window_s": "...within this window.",
    "launchd_fail_s": "A launchd job failing and relaunching for this long: crash-loop warning.",
    "launchd_stable_s": "A failing job that has run with the same pid this long is left alone. Also the window in which launchd must have started a failing job at least twice (its run counter, or two new pids) for a loop.",
    "leftover_age_s": "Leftover dev processes: tool processes older than this that nothing owns.",
    "leftover_cpu_pct": "Leftover resource floor: CPU averaged over the last hour (or `leftover_min_mb` memory).",
    "dev_tools": "Programs judged as dev tools (leftover rule, kill tier 1 when orphaned).",
    "idle_holder_s": "Window for `idle_holder_cpu_pct`.",
    "io_mb_per_s": "Disk I/O above this...",
    "io_s": "...for this long: warning.",
    "wakeups_per_s": "Wakeups per second above this...",
    "wakeups_s": "...for this long: warning.",
    "log_spike_s": "Window for `log_spike_per_min` (every minute in it must be over the rate).",
    "log_patterns": "Log lines matching any of these count as errors.",
    "log_stream": "Run the system log fault stream (`/usr/bin/log stream`, faults only).",
    "crash_info_ttl_s": "How long a single-crash info finding stays open.",
    "report_error_ttl_s": "How long a report-based error (panic, hang, Jetsam, unclean end) stays open.",
    "emergency_ttl_s": "How long an emergency error finding stays open after the incident.",
    "app_ping_s": "Ping interval to the menu bar app (the screen signal).",
    "app_ping_misses": "Missed pings in a row that make the screen signal.",
    "late_ms": "Daemon starved: a timer wake later than this...",
    "late_count": "...this many times in a row, not caused by Celador itself.",
    "emergency_mem_s": "Memory signal: pressure critical for this long.",
    "emergency_load_factor": "CPU signal: 1-minute load above this times the core count...",
    "emergency_load_s": "...for this long.",
    "reports_signal_s": "A qualifying report counts as the reports signal for this long.",
    "confirm_recheck_s": "Resource + distress must still hold on a re-check this much later.",
    "wake_grace_s": "After wake: every timer restarts, screen and daemon-starved aren't counted for this long.",
    "account_switch_window_s": "Window for `account_switch_count`.",
    "contrib_mem_mb": "Memory contributor floor per group: the larger of this...",
    "contrib_mem_ram_pct": "...and this share of RAM.",
    "emergency_per_step": "Groups force quit or suspended per step.",
    "emergency_per_incident": "Groups per incident, across all tiers.",
    "emergency_tier4_max": "Tier 4 (largest remaining) groups per incident.",
    "emergency_step_s": "Wait between steps before reassessing.",
    "emergency_no_progress_steps": "Steps in a row without improvement before the response stops.",
    "recovery_s": "An incident closes after this long below the recovery levels.",
    "recovery_load_factor": "Recovery level for load: below this times the core count.",
    "emergency_cooldown_s": "A confirmation within this long after an incident continues it (and its limits).",
    "flush_deadline_ms": "The record flush started on confirmation; the response never waits past it.",
    "simulator_names": "Simulator processes (kill tier 1).",
    "tier2_names": "Background builds, workers and agents (kill tier 2).",
    "tier3_names": "Virtual machines (kill tier 3).",
    "max_clients": "Socket clients at once.",
    "client_outbuf_bytes": "Per-client outbound buffer; a client that fills it is dropped.",
    "max_line_bytes": "Longest request line; longer closes the connection.",
    "log_read_per_file": "Bytes read per log file per poll.",
    "log_read_total": "Bytes read over all log files per poll.",
    "log_max_behind": "A log further behind than this is skipped to its end (counted as a log storm).",
    "io_queue": "I/O thread queue length; when full, work is dropped and counted.",
    "degraded_sample_ms": "A process sample slower than this (p95) marks Celador degraded.",
    "degraded_self_late_ms": "Self-caused timer lateness above this marks Celador degraded.",
}

out = [
    "# Celador config reference",
    "",
    "Generated from `crates/core/src/config.rs` by `scripts/gen_config_doc.py`. Every key, its",
    "default and what it means. `config.json` in the data folder (root:admin 640 when installed)",
    "overrides any of them; an unknown key or a bad value applies nothing and Celador shows",
    "\"config.json not applied\". Change it with `sudo /usr/local/libexec/celadord set-config KEY VALUE`;",
    "the daemon picks the change up within a few seconds, no restart. Dotted names work too",
    "(`emergency.mode` is `emergency_mode`).",
    "",
    "| key | type | default | meaning |",
    "|---|---|---|---|",
]
for section, name, ty, default, d in rows:
    d = d or MEANING.get(name, "")
    out.append(f"| `{name}` | {ty} | `{default}` | {d.replace('|', '/')} |")
open(os.path.join(REPO, "docs/config.md"), "w").write("\n".join(out) + "\n")
print(f"docs/config.md: {len(rows)} keys")
# The same table in the README, between its markers.
readme = os.path.join(REPO, "README.md")
r = open(readme).read()
b, e = "<!-- config:begin -->", "<!-- config:end -->"
if b in r and e in r:
    table = "\n".join(l for l in out if l.startswith("|"))
    r = r[: r.index(b) + len(b)] + "\n" + table + "\n" + r[r.index(e):]
    open(readme, "w").write(r)
    print(f"README.md: {len(rows)} keys")
