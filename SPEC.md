# Celador spec (v1)

This is the design document Celador was built from. It was written for one specific Mac (an M-series MacBook Pro with 18 cores, 64 GB and two admin accounts, running a heavy developer and AI-agent workload) after a hang nobody could explain, and it was revised three times: after a design audit, after a second audit, and after the incident report ([docs/incident-2026-11-17.md](docs/incident-2026-11-17.md)). The reasons behind each choice are kept, because they are most of the point. Examples that say "this Mac" refer to that machine; the design applies to any single-owner Mac. "The owner" is the person who installs Celador and administers the Mac; the accounts Celador serves are set at install time. Measured numbers are in the README, not here.

## What it is

Celador is a Mac's always-on doctor. `hermes doctor` and `claude doctor` run a checklist once, when asked. Celador runs its checklist all the time, as root, across every user account, and keeps a list of what it finds.

Celador and Claude split the work:

- Celador observes, collects evidence, detects what is unusual, keeps the record, and runs a bounded emergency response when the machine is confirmed hung. It is deterministic: the same evidence gives the same finding.
- Claude Code is the judgment layer. When the owner asks, Claude evaluates flagged items, decides what is normal and safe on this Mac, diagnoses, proposes fixes or performs the fix the owner asked for, verifies the result, and saves a verdict that Celador's later checks use.
- The owner overrides Claude.

What Celador does:

- One catalog of checks. Each check gives ok, unknown (the data couldn't be read), or a finding at one of four levels: debug, info, warning, error.
- A menu bar icon shows a red mark only when the machine itself is in trouble (an error) and a yellow mark for a warning. On a healthy day it is plain. Clicking it opens a panel that names what is wrong, shows the resource it is about over the last hour and who uses it, and lists the strange things that should be fixed, each with its fix.
- It sorts everything running into four tiers the way a sysadmin would: typical, probably okay, iffy, WTF.
- It learns a profile of what is normal for this Mac, and flags what is abnormal against it.
- A daily housekeeping pass adds suggestions: startup items to remove, apps nobody has opened in months, leftovers of removed apps.
- When the machine is confirmed hung (for example, the owner can't switch users) and a resource is under pressure, Celador stops the largest groups of processes contributing to that pressure, within fixed limits. It force quits them when memory is under pressure, and suspends them when only CPU is.
- Claude Code evaluates a finding when the owner asks, and its saved verdicts feed later checks.
- `celador doctor` prints the full checkup on demand.

Scope: one Mac with one owner. The owner may have more than one account on it (for example a personal account and a second admin account); the accounts Celador serves are chosen at install time, every one of them is an administrator, and they all belong to the same person. Either account may see and act on the processes and startup items of the other; Celador does not isolate them from each other. A Mac shared by several people who shouldn't see each other's processes is out of scope. Monitoring, the record, the checks and the emergency response run locally and send nothing anywhere. When the owner asks Claude to evaluate or fix something, the evidence for that item goes to Claude (Anthropic) the way any Claude Code session does; nothing else leaves the machine.

## Why (the incident, 2026-11-17)

Around 16:20 the Mac this was designed for became unusable for the work in progress. Its user switched accounts several times, logged out of the main account at 16:26 and restarted the Mac at 16:30. The records on disk were read afterwards; the full report, with sources, is [docs/incident-2026-11-17.md](docs/incident-2026-11-17.md). What it found:

- The screen kept working. WindowServer logged throughout, three user switches (16:22:36, 16:25:00, 16:25:11) each completed in 2 to 4 s, and the logout took 2.6 s. No hang or spin report was written for WindowServer or loginwindow.
- The AI agent gateway (Hermes Agent) and its agents wedged. All three running agent workers were lost at 16:21:17. The gateway wrote its last heartbeat at 16:21:42 (it writes one every 30 s) and its last log line at 16:21:46, then stayed alive and silent until launchd removed it at the logout, 16:26:32. The agent's desktop app couldn't reach it at 16:24.
- The Mac was on battery in Low Power Mode from 15:52, running three agent workers, simulator test cycles, a 14-hour `xcodebuild` test run, a Time Machine backup and a Spotlight scan.
- About 600 new processes a second were started at 16:18 (36,200 in that minute), most of them in the gateway's process group, measured from how far PIDs advanced. Bursts nearly as high on AC power earlier the same day caused no hang.
- No memory pressure was recorded that day: no JetsamEvent report, and launchd logged only idle-exit Jetsam kills between 15:45 and 16:30. Free disk was 237 GB. Load, memory pressure and swap were never sampled, so none of this is proven.
- Of the earlier JetsamEvent reports, only Nov 15 was a real memory-pressure event: 23 processes were killed for low swap, with 11 simulators booted at once holding 140 GB of footprint on top of a local LLM server and Docker Desktop's VM. The Nov 12 reports are per-process-limit kills of tiny daemons (0.01 to 0.04 GB), not system memory pressure. The LLM server held 18.7 GB, idle, on every one of those days.
- 500 of the 524 crash reports in ~/Library/Logs/DiagnosticReports come from inside iOS simulators (a simulator runtime bug, and simulator daemons killed at device shutdown), not from the Mac's own daemons.
- The shutdown-stall report covers the 27 s restart at 16:30, not the hang.
- The 5-minute load average was still 26 eight minutes after boot.
- A launchd job (a cloudflared tunnel) had last exit status 1.
- Usual heavy loads on this Mac: iOS simulators, the colima VM and other Lima VMs, Docker Desktop's VM, Xcode builds, background agent workers, a local LLM server, Claude/Codex CLIs, SwiftUI apps under development.

The cause of the hang is not known. The report's most likely picture, held with moderate confidence, is the agent stack wedging under heavy CPU demand and process churn on a CPU-throttled machine. Why the gateway stopped, and what was on screen between 16:18 and 16:22, were not recorded. Celador's record exists so that next time they are.

## Architecture

Three pieces, all Rust, in one cargo workspace.

| Piece | Runs as | Where | Job |
|---|---|---|---|
| `celadord` | root, LaunchDaemon `ai.elier.celador` | /usr/local/libexec/celadord | All monitoring, the record, the checks, the emergency response, and the fixed set of fix actions |
| `celador` | whoever runs it | /usr/local/bin/celador | CLI. Asks the daemon over the socket. Does nothing privileged itself. Starts Claude as the invoking user for `celador ask` |
| `Celador.app` | the logged-in user, LaunchAgent `ai.elier.celador-tray` in /Library/LaunchAgents | /Applications/Celador.app | Menu bar icon, its panel and menus. Displays daemon state, sends commands, launches Claude when asked, runs approved Tidy handoffs for its own account |

- The daemon's launchd job has `RunAtLoad`, `KeepAlive` with `SuccessfulExit=false`, socket activation (see "Pause and Quit"), and `ProcessType=Interactive`. Interactive is a hint that keeps launchd from throttling it. It is not a guarantee that the daemon gets scheduled during a hang; Celador measures its own lateness and reports when it is itself starved (see "Celador's own health").
- The menu bar app starts at login in every configured account, through the LaunchAgent with `RunAtLoad`, `KeepAlive` with `SuccessfulExit=false`, and a `--login` argument. launchd restarts it after a crash, but not after a clean exit. If it dies, monitoring keeps going meanwhile.
- Socket: /var/run/celador.sock, owned root:admin, mode 660. One JSON object per line, with a maximum line length. The daemon pushes changes, so the app never polls.
- Data: /Library/Application Support/Celador/, owned root:admin, mode 750. Every configured account is in the admin group, so every app and CLI can read state such as the off flag. Only the daemon writes there, except config.json, which only the owner writes, with sudo.
- Config: /Library/Application Support/Celador/config.json (see "Config").

### Rules for a root daemon

Root is what lets Celador see and stop anything. These rules keep that from becoming a hole:

- The daemon binary and its launchd plist are owned by root and live in root-owned folders. Nothing the daemon executes is in a user-writable path. Helper commands (housekeeping) are fixed absolute paths with fixed argument shapes and a timeout.
- Socket commands are a fixed list: force quit a pid, resume or force quit a group Celador suspended, disable or re-enable a startup item, ignore, snooze, approve or dismiss a suggestion, save or revoke a verdict, recheck a finding, run checkup, pause, resume, quit, start. No socket command changes the config. The daemon never runs a command string it was handed, and never writes or loads a launchd job it was handed.
- The daemon checks the caller's user id (peer credentials) on every connection. Only the configured accounts may send commands (`allowed_uids`, for example 501 and 502). The list is in the config. Every action records which account asked for it.
- The configured accounts are all administrators of this one Mac, by design. Either may force quit the other's processes and disable or re-enable the other's startup items through Celador. This is not isolation and the spec doesn't pretend it is.
- Actions only touch targets Celador itself inventoried:
  - Force quit: a pid that is in the daemon's current process table, named by pid, start time and program path. Immediately before signalling, the daemon reads the process again and refuses if the start time, path or user changed. macOS has no handle that pins a process, so a pid can in principle be reused between that check and the signal; the re-check narrows that window to a few microseconds. Celador does not claim it is atomic.
  - Disable a startup item: only a job in the inventory whose plist lives in an allowed place: /Library/LaunchAgents, /Library/LaunchDaemons, or a configured account's ~/Library/LaunchAgents. Never anything under /System, and never a domain other than the one the job belongs to (`system` or `gui/<uid>`). Login and background items that have no plist Celador may move get a reversible `launchctl disable` in their own domain instead.
  - At action time the daemon opens the plist without following symlinks, refuses anything that isn't a regular file, and checks that its device, inode, size, modification time and content hash still match the inventory, that its owner is root or the owning account, and that no folder on its path is writable by another user. Any mismatch refuses the action with a plain reason and rescans.
  - Disabling moves the plist byte for byte into `disabled/<domain>/<label>.plist` with a record of its original path, owner, group, mode, flags and hash. Re-enable puts back only a plist Celador disabled, only if its hash still matches, to its original path and domain, with its original owner, group and mode. If something now exists at the original path, re-enable refuses and shows both; it never overwrites.
- The config holds numbers, names and lists only. Only root can write it (see "Config").
- Claude is never started by the daemon and never runs as root. The menu bar app or the CLI starts it as the logged-in user.
- Root does not get past every macOS privacy protection. System Integrity Protection and privacy permissions (TCC) can still refuse some reads, for example inside other apps' containers. Anything refused or unavailable is shown as "not readable" with the reason, never as empty or healthy. If the owner grants Full Disk Access to celadord, more becomes readable; Celador works without it.

### Pause and Quit

Celador is never forced to run.

- Pause: for 1 hour, until tomorrow, or until resumed. While paused the daemon takes no samples, runs no checks, opens no findings, sends no pings and does not run the emergency response; an emergency in progress stops, and anything Celador suspended is resumed (see "Suspended processes"). Open findings stay, marked "paused since …". The icon shows a paused mark. A timed pause ends by itself; Resume ends it at once. The pause survives a daemon restart.
- Quit: the menu bar app exits in every account and the daemon exits, after resuming anything it suspended. Both stay stopped, across restarts of the Mac, until Celador is opened again. Opening Celador.app, or running `celador start`, brings both back with no password.
- How:
  - Quit writes a saved "off" flag in the data folder, tells every connected app to exit, and exits 0. launchd doesn't restart either one after a clean exit.
  - The daemon's job is socket-activated, so a new connection starts it. At start it reads the off flag. If off, it answers the one connection that woke it: `start` clears the flag and it runs; anything else gets "Celador is off" and the daemon exits 0 again. At boot (`RunAtLoad`) it also reads the flag and exits 0 if off.
  - At login, launchd starts the app with `--login`. The app reads the off flag from the data folder before connecting; if Celador is off, it exits 0 without touching the socket, so it doesn't wake the daemon. Opened by the user (no `--login`), the app sends `start`.
  - If socket activation turns out not to work for a root LaunchDaemon here, the fallback is a daemon that stays loaded but fully idle while off (no samples, no checks, no pings, no emergency; it only answers `start` and status). Socket activation does work for a root LaunchDaemon, so the fallback wasn't needed.

### Config

- Path: /Library/Application Support/Celador/config.json. Owned by root, group admin, mode 640: every configured account can read it, only root can write it.
- Every setting has a compiled-in default, listed in [docs/config.md](docs/config.md) and printed by `celadord print-config`. The file holds only the values the owner changed: numbers, names and lists.
- The owner changes it with sudo: by editing the file, or with `sudo /usr/local/libexec/celadord set-config <key> <value>`, which checks the key and value against the defaults and writes the file in one step.
- Nothing else changes it. No socket command changes it, no automated agent changes it on the installed daemon, and Claude never does; a fix that needs a config change is written out as the exact command for the owner. Ignores, snoozes, pause, verdicts and the suspended list are Celador's state, kept in their own files and changed over the socket. They are not config.
- The daemon picks up a change by itself, within a few seconds, without a restart: it watches the file, reads it on the I/O thread and checks it. A valid change applies at once and is recorded in events.log with the keys that changed. An unreadable or invalid file, an unknown key or a bad value applies nothing: the daemon keeps the last good config, shows "config.json not applied: (why)" with Celador's own health, and records it.
- A change to `emergency.mode` applies from the next decision. Switching to `off` or `observe` stops any action at once. Switching to `act` doesn't act on an incident that was already open.
- In dev mode the config is config.json in the dev data folder, owned by the user running the dev daemon.
- The switch of the emergency response from `observe` to `act` is therefore the owner's sudo command, made after the gates in "Tests and verification".

### Installing

Installing and every update need the owner's password once: `sudo scripts/install.sh` from a checkout. Everything is built and tested unprivileged (`celadord run --dev --data-dir <tmp>`); only the install itself needs root, and the build never runs as root. The daemon is installed as early as possible, in `observe`, so the record and the postmortem, which are what answer "why did it hang", run on the real machine while the rest is still being built. Running the same command later installs whatever has been built since (see "Build order").

The accounts Celador serves are chosen at install time: by default the admin who ran `sudo`, or an explicit list (`--users "501:alice,502:bob"`).

The install script:

- Checks that every configured user id exists, has the configured name, and is in the admin group, and stops with a plain reason if not.
- Sets the socket and data folder ownership and modes, then checks that every configured account can connect and that an unlisted user can't (the daemon's caller check refuses them).
- Installs with the emergency response in `observe` mode (see "Emergency"). Only the owner switches it to `act`, with a sudo change to config.json (see "Config"), after the gates in "Tests and verification" pass.
- Creates config.json if it is missing, and never overwrites it on an update.
- Copies the `tidy` binary to /usr/local/bin/tidy when it is available, so every account has it.
- Runs again cleanly as an update.

## Hard constraints: light, fast, safe

- Rust stable, installed with rustup.
- Release profile: `opt-level=3`, `lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`.
- Daemon and CLI crates: `libc` and `mach2`, plus at most one tiny JSON crate. No sysinfo, tokio, async runtimes or clap.
- Menu bar crates: `objc2`, `objc2-foundation`, `objc2-app-kit` (an NSStatusItem, its panel built from plain AppKit views, and NSMenus). No tauri, winit, tao, tray-icon, webviews or SwiftUI.
- Every crate is justified in the README.
- `unsafe` only inside small FFI wrapper modules, each with a safety comment.
- Threads. The daemon has one event thread and two small worker threads, all plain std threads:
  - The event thread runs a kqueue loop (timers, file-change events, the socket, the pipe from the log stream), the sampling, the checks and the emergency decision and kills. It never waits on a disk write, a subprocess or a slow client.
  - The I/O thread does every file read and write: ring flushes, the events log, report headers, following log files, postmortems, digests.
  - The helper thread runs subprocesses (the housekeeping pass), each with a timeout.
  - They talk through fixed-size queues. When a queue is full, the event thread drops or defers the work and counts it; it never blocks. Disk I/O on macOS can't be made truly non-blocking, which is why it lives off the event thread.
- Bounded work per loop iteration: a capped number of events handled per wake, a capped number of bytes read per log file and in total per iteration, and a cap on how far behind a log may fall before Celador skips to its end and records how many bytes it skipped.
- One pass over the process table has a wall-clock budget (`proc_budget_ms`, 1 s; a normal pass takes well under 100 ms). When the budget runs out the pass stops: a process it didn't reach keeps its last reading (its rates later span its own two reads), a new one waits for its turn, and the next pass starts after the last pid read, so every process is reached in rotation. The system sample (memory pressure, load, swap), timer lateness and the screen ping run on their own timers and are never held up behind a process pass. Each pass records where its time went: per kind of read (process table, a new process's identity, rusage, threads, open files), the slowest single read, the event thread's own CPU time and the daemon's own page-ins, and how many processes it read, carried or deferred; a slow tick's health line names them. (Why: on 2026-11-20 under memory pressure, one pass ran 22-67 s and stalled the loop.) A single kernel call that blocks can't be cut short; the budget bounds how many are made after it.
- Network and socket work is non-blocking with timeouts: the gateway check's status request is non-blocking and gives up after 2 s without an HTTP response; each client has a finite outbound buffer and a maximum inbound line length; a client that stops reading is dropped when its buffer fills (it reconnects and gets a full snapshot); the number of clients is capped.
- No busy loops. Buffers are preallocated, so a warmed-up sample allocates nothing (a target, checked by the budget measurement).
- The steady state starts no subprocesses. Everything is read through kernel APIs: `proc_listallpids`, `proc_pidinfo`, `proc_pid_rusage` (CPU, memory footprint, disk I/O, wakeups), `proc_pidpath`, `sysctl` (load, memory pressure level, swap usage, boot time and boot session id), `host_statistics64` (including swap-in and swap-out counts), `statfs` on the boot volume only. Kernel calls are fast but not guaranteed to be; each sample's duration is measured and slow samples count as Celador degradation. Two exceptions to "no subprocesses": the system log stream (see "Logs") and the once-a-day housekeeping pass.
- Sampling: system stats every 5 s, the process table every 15 s, both every 2 s while a warning or error from a live resource check is open (system, process, profile metrics, gateway, log spike) or an emergency is suspected. Findings that faster sampling can't change (tier, startup-item, new-item, crash and other report findings) don't speed it up. (Why: on the first real install, three WTF startup-item warnings for launchd jobs whose program was gone held the daemon at 2 s all day, 0.58% of a core instead of ~0.1%.)
- Timer lateness is measured on a clock that stops during sleep, so waking the Mac never looks like a stall.
- Unavailable is not zero. Any value Celador couldn't read (refused by the kernel or a privacy protection, not supported on this OS, not yet sampled) is stored and shown as unknown. A check whose inputs are unknown reports unknown with the reason, never ok.
- Budgets. These are targets, not measurements; the measurements are recorded in the README. If a measurement misses one, report the real number and the cause; don't hide it or quietly change the target.
  - CPU is the process's user plus system CPU time divided by wall time, as a percent of one core (100% = one core fully busy). The wall time is the span between that process's own two reads (a monotonic clock read at its rusage call), so a slow sample doesn't inflate processes read late in it; disk I/O and wakeup rates use the same span. CPU is capped at the core count x 100% as a last guard, with a debug note when the cap applies. Memory is the physical footprint (`ri_phys_footprint`), average and peak; resident size is reported alongside. Sample latency is reported as p50, p95, p99 and max per sample type, with the process count at the time.
  - Child and helper costs are reported separately and as a total with the daemon: the log stream continuously, each housekeeping pass per run (CPU seconds, wall time, peak memory).
  - Each measurement states the workload: process count, followed log files, connected clients, sampling mode.
  - daemon, normal scenario, 30 minutes: under 0.1% of one core average, under 4 MB footprint, p95 under 5 ms per sample
  - log stream child: under 0.5% of one core average (see "Logs")
  - menu bar app: 0% CPU while idle, under 30 MB footprint (roughly the floor for any AppKit app)
  - Scenarios, each with bounded, safe fixtures: normal (idle use); warning (a test live-check warning open, so 2 s sampling); log storm (a fixture writer appending to a fake log in a temp folder at a fixed high rate, with a size cap, for 5 minutes); slow client (a test client that connects and never reads). The daemon's CPU, memory and latency stay bounded in all four, and the slow client is dropped.

## Check catalog

Every finding has a level, a fingerprint for dedup (check + program + user + launchd label, so the same program in two accounts gives two findings), open and close times, evidence, and the fix actions that apply. Thresholds are in the config with the defaults below; they are starting values, to be tuned from the record. Checks cover every user's processes.

Findings don't flap. A scalar threshold has hysteresis: free disk opens below its level and clears only 2 points above it, and a reported runaway holds until the process drops under 60% of a core. A thermal, runaway CPU, unusual CPU, launchd loop or restart loop finding that closed by itself less than 30 minutes ago and is seen again continues: the same id, its first-seen time kept, and an "again" count, instead of a new finding. One the owner or an action closed (force quit, ignore, This is normal) starts fresh. (Why: on 2026-11-20 thermal pressure serious opened ten findings in a day, free disk hovering at 15.0% opened three in 30 minutes, and Spotlight's and Photos' analysis daemons reopened a runaway every 10 to 20 minutes.)

One finding per process. A profile check and a fixed check that say the same thing about the same process (program, user, pid) open one finding: unusual CPU covers runaway CPU, and unusual memory covers memory hog and leak. The profile one is kept, because it only fires when the profile has a normal for the program and so says more; the fixed one's numbers go in its detail ("also runaway_cpu: … using 182% CPU for 10m"). A finding already open for one of them stays the finding, and a higher level always wins. Closing follows the survivor: while it is open and only the other check still fires for that process, it stays open, and it closes once neither does. A hog that is also a leak stays two findings. (Why: on 2026-11-20 PerfPowerServices opened "188% CPU for 10m, far past its own normal" and "182% CPU for 10m" two seconds apart, three times in a day.)

A finding's level says how much the machine needs the owner now. It is not a program's tier (see "Sysadmin judgement"). Only the Error list below turns the icon red, and every item on it is about the state of the machine. Warnings turn it yellow. Info and debug leave it plain.

Swap on macOS is allocated on demand: the system creates and removes swap files on the boot volume, so the "total" swap is not a limit, and a percentage of it means nothing. Celador never uses swap as a percentage. It watches three separate things: memory pressure (the kernel's own level), swap growth and swap activity (bytes used over time, swap-out rate), and free disk headroom (what swap needs to grow).

### Error: the machine is unusable or about to be

These are the only errors.

- Hung: a confirmed emergency. See "Emergency" below for the signals and the response.
- Screen not responding with no resource under pressure (see "Suspect and confirmed").
- Memory pressure critical, or a new JetsamEvent report that records at least one kill for a system memory reason (see "Reports" under "Emergency"). A JetsamEvent report with only per-process-limit or idle-exit kills is info.
- A new hang, spin or panic report, especially for WindowServer or loginwindow. A shutdownStall report alone is info: macOS writes one whenever processes are still exiting about 2 s into a shutdown. The postmortem decides whether that shutdown failed (see "Postmortem"). (Why: an ordinary shutdown that finished in under 40 s, with launchd's SIGTERM and a utmpx shutdown record, opened two errors, "Shutdown stalled" and "The Mac went down unexpectedly", on an early build. The 11-17 stall report was the same kind: a normal 27 s restart, docs/incident-2026-11-17.md Q3.)
- Free disk on the boot volume below 10% (it stays an error until above 12%), or swap growing (see the warning below) while free disk is below 15%.
- Thermal pressure critical for 2 minutes (read from the `com.apple.system.thermalpressurelevel` notify key, which works unprivileged).
- An AI agent gateway alive but not responding (optional; the shipped check targets Hermes Agent's gateway, and `gateway_enabled` turns it off). A plain TCP connect is not enough: a wedged process's listening socket still accepts connections. The gateway counts as failing when either (a) its status request gets no HTTP response within 2 s, or (b) its own heartbeat record is older than 3x its interval (30 s, so 90 s) while the gateway process is alive. Checked every 60 s, non-blocking, for each account's gateway. Failing twice in a row opens the error "Hermes gateway alive but not responding since HH:MM". Which endpoint and which heartbeat record actually reflect the gateway was found read-only and is in the README (the dashboard's port is a different process from the gateway). It is never acted on automatically: it is not an emergency signal, and nothing is force quit or suspended for it.
- On startup, a postmortem with evidence of failure (see "Postmortem" under "Logs").

### Warning: will hurt soon, or is wasting resources

- Runaway CPU: one process above 80% of a core for 10 minutes.
- High load with memory pressure: load above 2x core count for 2 minutes while memory pressure is at warn or worse. High load on its own is info: heavy builds here legitimately do this.
- Memory hog: one process above 6 GB. Leak: growth above 1 GB/hour for 30 minutes. A virtual machine's process (the Virtualization helper, qemu, vfkit) is judged against the guest memory its VM is configured with (colima/Lima `memory:`, Docker Desktop's setting) plus 1 GB: under that it is neither a hog nor a leak, because a guest fills its allotment with page cache. Above it the usual rules apply; with no readable configuration, the plain 6 GB rule does. (Why: on the real install the colima VM opened both warnings by reaching its 6 GiB allotment, with memory pressure normal.) A local model server, as the catalog names one (`model_server`: Ollama's `ollama` and `llama-server`, `mlx_lm.server`), is neither a hog nor a leak while memory pressure is normal: a loaded model holds its memory by design. Under warn or critical pressure, or with pressure unknown, the usual rules apply and the title says it is a local model server ("llama-server, the Ollama local model server, holds 36.0 GB of memory with memory pressure warn"); it stays a contributor group in an emergency and an idle holder as before. (Why: Ollama's llama-server opened a hog four times in 31 minutes, ~36 GB per model load, with memory pressure normal.)
- Swap growth: swap used up by more than 4 GB in 30 minutes, or swap-outs averaging more than 2,000 pages/s over 5 minutes, either while memory pressure is at warn or worse.
- Who: the load, memory pressure and swap growth findings (at any level) name the top 3 contributor groups for the resource under pressure (see "Contributor groups"): memory pressure and swap growth by memory, load by CPU. The title ends with their names ("…; top: llama-server x2, colima, mago x5"); the detail lists them with account names and sizes ("Top memory: llama-server x2 (bob) 46.6 GB, colima (bob) 16.4 GB, mago x5 (bob) 17.0 GB"). Groups of the same name and account are shown as one, "xN" counting the program's own processes. Any group counts, above the floor or not: this names who, it picks nothing to act on. (Why: on 2026-11-20 the near-hang's warnings said only "Load 990 on 18 cores for 14m with memory pressure warn", "Memory pressure at warn for 5m" and "Swap grew 4.0 GB in 30m"; the holders, two llama-servers, the colima VM and five mago processes, were found by hand afterwards.)
- Crash loop, any of:
  - the same program has 3 crash reports in 15 minutes
  - the same program path restarts 5 times in 10 minutes
  - a launchd job keeps exiting non-zero and relaunching (the finding names the label). An Apple job (a `com.apple.` label from /System) relaunching after a SIGHUP is being told to reload, and is info, unless it is on the important list (`launchd_important_labels`: WindowServer, loginwindow, mDNSResponder and other core daemons). (Why: `com.apple.mDNSResponderHelper.reloaded` exits on signal 1 at network changes and opened a warning four times in a day.)
- Leftover dev processes: tool processes older than 4 hours that nothing owns any more. A parent that has quit is not enough: processes started by launchd, by tmux, screen or nohup, or under a live agent gateway have no parent on purpose. A process counts only when all of these hold:
  - its parent has quit
  - it belongs to no launchd job
  - its session has no live terminal or multiplexer (Terminal, iTerm, tmux, screen), and it doesn't ignore the hangup signal (the mark nohup leaves)
  - it is not in a live agent gateway's tree (same session, launchd coalition or responsible process as the running gateway)
  - it uses resources: over 250 MB of memory, or over 2% of one core averaged over the last hour
  Each of these tests was verified on macOS. Default tool list: node, python, ruby, xcodebuild, swift-frontend, simulator devices, ffmpeg, agent workers, claude, codex, cargo, esbuild, vite, tsc.
- Disk I/O above 100 MB/s for 5 minutes, or more than 1000 wakeups per second.
- Memory pressure at "warn" for 5 minutes, free disk below 15% (clears above 17%), thermal pressure serious for 2 minutes. Thermal findings close after 5 minutes below serious.
- One process's thread or open-file count growing far past its own normal, from the machine profile.
- Log error spike: a process or log file producing errors at more than 10x its usual rate, from the machine profile. Until a program or file has a profile, a fixed rate applies instead: more than 30 matching lines a minute for 5 minutes (see "Logs").
- Celador degraded (see "Celador's own health"). Shown apart from the machine's findings.

### Info: worth recording, or a suggestion

- A single app crash, a process passing 6 hours, a finding closing, the gateway recovering, a clean reboot, Celador restarting.
- Every running agent worker lost within the same minute (from the gateway's log), with the time and how many.
- A JetsamEvent report with only per-process-limit or idle-exit kills.
- Low Power Mode on battery while the 1-minute load stays above the core count for 5 minutes.
- Repeated account switching: 3 or more changes of the account on screen within 5 minutes (see "Signals" under "Emergency").
- Idle holder: a contributor group above the memory floor (see "Contributor groups") that used under 1% of one core for 24 hours, as a suggestion: "holds X GB and has been idle since …", with Disable startup item when it is a launchd job. Info only; it never opens a warning (see "Noise target").
- Long-running: any user-owned non-app process older than 24 hours that isn't a known service or part of a catalog group (see "The catalog"). The known-service list is built from the launchd folders. Like every finding title, it names a file named only by its version (Claude Code's `versions/2.1.328`) after its folder (`claude`).
- High load on its own (see the warning above).
- An Apple launchd job relaunching after a SIGHUP (see "Crash loop" above).
- Iffy items (see "Sysadmin judgement"), each with its fix action.
- A suspected emergency that didn't confirm (see "Emergency").
- Every housekeeping suggestion (see "Housekeeping suggestions").

### Debug: record only

Every sample, log error counts, near-misses. Shown only when the level filter is set to debug.

### Noise target

On a healthy day, with the owner's usual workload running (on the Mac this was designed for: iOS simulators, the colima VM, Xcode builds, agent workers, a local LLM server, Claude and Codex CLIs, tmux and shell sessions), the icon is plain: no warning or error is open. A warning on such a day is either a real problem or a rule to fix. The noise gate in "Tests and verification" checks this on the installed daemon.

### Celador's own health

Celador watches itself and reports trouble with itself separately from trouble with the machine. A degraded Celador is a warning about Celador, not evidence that the machine is in distress.

- It tracks: event-loop lateness not explained by sleep, sample duration, its own busy time (wall time per loop iteration, with the event thread's own CPU time and page-ins in it), I/O and helper queue depth and age, dropped or deferred work, skipped log bytes, dropped clients, helper timeouts, failed writes, reads refused by permissions, a config.json that wasn't applied, and a menu bar app whose main thread answers late.
- `celador status` and the menu show "Celador: degraded (why)" when any of these pass their limits, and "ok" otherwise.

### Ignores

- The fixed thresholds need no baselines and work from the first minute. Checks that compare a program with its own normal ("far past its own normal", the 10x log error rate) come from the machine profile.
- Default ignores: kernel_task, short WindowServer bursts, Spotlight indexing in the first 45 minutes after boot, Time Machine while a backup runs.
- The owner adds ignores from the menu or with `celador ignore`. An ignore is the owner's decision and covers exactly its fingerprint.

## Machine profile: what is normal for this Mac

Celador learns one consistent profile of this machine and judges everything against it. Fixed thresholds alone can't tell that 4 GB is normal for the colima VM and strange for a menu bar helper.

### What the profile holds

- Per program (identified by path, signing identity and user), from the last 28 days:
  - typical and high-end CPU, memory, threads, open files and disk I/O (50th and 95th percentile), and how many copies usually run
  - how long it usually runs, and whether it is usually running at all
  - restarts, crash reports and log errors per day
- For the whole machine, by part of day (night, morning, afternoon, evening): load, memory pressure, swap used and swap-out rate, process count, and the free-disk trend.
- What normally exists: the known programs, launchd jobs, startup items and long-running services.
- Chronic conditions: things that are usual here but still unhealthy, for example a system service that crashes 15 times every day.

### Where the numbers come from

- The profile is built from all processes, not from the record. On every process-table sample the daemon folds every process into a small in-memory accumulator per program, user and metric for the current day. The sample record (ring.bin) keeps only the top processes and exists for forensics and postmortems; the profile never reads from it.
- Each sample is weighted by the time it stands for (its sampling interval), so the faster 2 s sampling while a finding is open doesn't count extra.
- Each accumulator holds the weighted time, mean, maximum and a fixed-size histogram with log-spaced bins about 10% apart. Once a day these are saved as that day's digest.
- Typical and high end are read from the pooled, time-weighted histogram of the kept days. They are estimates, accurate to about one bin, not exact quantiles. Celador doesn't compute a median of daily medians and call it a percentile; that is a different number.
- One bad day doesn't move it: a day whose own 95th percentile for a program and metric is more than 3x the median of that program's daily 95th percentiles is left out for that program and metric, and the report lists it.
- Unknown values are left out, not counted as zero. A program whose memory couldn't be read has unknown memory, and the report says so.

### How it stays consistent

- It changes slowly: it is recomputed once a day from the last 28 digests.
- A problem never becomes "normal" by lasting a long time. While a finding is open, the samples it is about are kept out of the profile for that program and that metric only (a memory leak finding on `node` keeps `node`'s memory out, not its CPU, and not any other program). A machine-level finding keeps that machine metric out. Nothing else is left out.
- The left-out samples are not thrown away. They go into a separate "under finding" accumulator per program and metric, kept as evidence of unhealthy behaviour and used for the Chronic list and for Claude's evaluations.
- Provisional data: a program with less than 24 hours of weighted samples is provisional. It gets the fixed thresholds only, not "far past its own normal". The day-1 seeds from macOS history (below) are labelled with where they came from and are not mixed into the percentiles.
- Cap: profile.bin holds at most 512 programs. When it is full, the program with the least weighted presence over the 28 days that has no open finding, no verdict and no chronic entry is dropped, and the report counts drops. Verdicts live in catalog.local.json and are never dropped this way.
- It is saved on disk with a version and date, and survives updates.
- It can be read: `celador profile` prints it, and the menu opens it as a report.

### Who decides what is normal: precedence

From strongest to weakest:

1. Emergency safety rules: the never-kill list, the dev-mode restriction and the kill limits. Nothing overrides them.
2. The owner: their verdicts ("This is normal", "Not normal"), ignores, snoozes, pause, and config thresholds. The owner overrides Claude.
3. Claude's saved verdicts, within their scope (see "Claude Code: the judgment layer").
4. The catalog's knowledge and the tier signals.
5. Learned profile thresholds.
6. Fixed default thresholds.

Verdicts (the owner's or Claude's) are about a program in a context. They decide how that program is judged, its tier and whether its behaviour is abnormal for it. They never close or hide a machine-level observation: memory pressure, swap growth, free disk, thermal pressure, Jetsam, hang reports and emergency signals are always reported, and only the owner's explicit ignore, snooze or config change for that machine check affects them. A program judged normal for its workload can still be a contributor in a confirmed emergency; "normal for this workload" doesn't mean the machine can't get into real trouble while it runs.

### How it is used

- Abnormal means: well outside this program's own normal (above its high end by a set factor), by an amount that matters (an absolute floor, so 1 MB to 3 MB is not news), for a sustained time. That opens a warning.
- New things are findings: a startup item or launchd job that wasn't there yesterday (warning), and a program never seen before that runs over an hour with real CPU or memory use (info), unless it is part of a catalog group (see "The catalog").
- A chronic condition is shown once, under "Chronic" in the menu, and doesn't re-alert each day. It becomes a warning again if it gets clearly worse.
- An unconditional ignore rule that covers a chronic entry's fingerprint takes it off the Chronic list (`celador ignore`, `celador act c… ignore`, the menu's "Ignore"). Rules with a condition (uptime, a running program, a duration) describe a moment and don't apply to the list.
- A crash report whose termination is launchd's SIGTERM timeout (namespace `LIBXPC`, indicator `XPC_EXIT_REASON_SIGTERM_TIMEOUT`) is launchd stopping a service at a session change, not a crash: it is recorded at debug and counted by neither the crash checks nor the chronic history. Seeds read by an older build are re-read once at start.
- "This is normal" on a finding closes it and saves a verdict scoped to that program, metric and the level it was at. The verdict holds while the program stays within that level by the configured factor (default 2x) and keeps its identity; past that, it is judged again. "Not normal" on a profile entry makes it a finding again.
- The fixed limits in the check catalog stay as hard limits. If free disk sits below 10% every day, that is still an error.
- No waiting period. On day 1 the profile is provisional, seeded from the first hour of samples and from history macOS already holds: crash and memory-kill reports on disk, launchd job states, app last-used dates (where macOS has one), and how long each process has been running. The fixed thresholds and the first checkup (below) work from the first minute. Judging a program against its own normal starts once that program has 24 hours of samples, and gets sharper up to 28 days. The profile report says how many days of data it is based on.

## Sysadmin judgement: typical, probably okay, iffy, WTF

Celador judges this Mac the way a system administrator would. An admin doesn't need a week of data to know that WindowServer belongs and that a login item pointing at a deleted app doesn't. Everything running, and everything set to start, gets one of four tiers, with a plain sentence saying what it is and why it got that tier.

| Tier | Meaning | Shown as | Examples (from the Mac this was designed on) |
|---|---|---|---|
| Typical | Belongs on any Mac of this kind | inventory only (debug) | WindowServer, Spotlight, launchd's own services |
| Probably okay | Known software, properly signed, belonging to an app that is installed and used | inventory only (debug) | 1Password, Spotify, the Figma agent, the Hermes gateway, cloudflared |
| Iffy | Legitimate but questionable here | info: listed in the menu and the inventory with its fix action, no mark on the icon | Ollama started at every login and listening on every network interface; a remote-support agent's loader running at every login; updaters for apps nobody opens |
| WTF | Should not exist in this state | warning | a Grammarly agent pointing into Grammarly Desktop.app, which is no longer in /Applications; a dnsmasq daemon pointing at a program that isn't there |

The tier says whether a thing belongs here. It is not the level of the finding. A login item pointing at a deleted app is wrong, but it isn't hanging the Mac, so it is a warning. Only the machine's own state (the Error list in the check catalog) turns the icon red.

### What the tier is based on

Signals a sysadmin reads, each cheap to get and cached per program file:

- Who signed it: Apple, an identified developer, ad-hoc, or nobody. Read from the kernel for running processes (`csops`), so no helper process is needed.
- Where it lives: system folders, /Applications, Homebrew, the home folder, a temp folder, the Trash, Downloads.
- Who runs it, and how it starts: a launchd job (which label, which folder), a login item, or the child of an app.
- Whether the app it belongs to is installed, and when it was last opened. When macOS has no last-opened date, it is unknown, not "never".
- Whether its name matches its place: a process named like a system service but living outside the system folders.
- Whether it listens on the network, and on which interfaces.
- Whether its program file still exists.
- Root from a place an ordinary user can write to.
- Its behaviour against the machine profile.

### The catalog

- A data file shipped with Celador, catalog.json, read at start and when it changes. Adding knowledge never needs a rebuild.
- Each entry matches by signer, bundle id, path pattern or launchd label, and gives a plain description and a default tier. An entry may name a local model server (`model_server`, matched by path or an interpreter's command), which the hog and leak rules treat as above.
- It covers Apple's services by rule (Apple-signed and in a system folder is Typical), the common third-party software, and common developer services (Hermes Agent, colima, Lima, Docker Desktop, cloudflared, Ollama, mlx-lm). The owner's own services go in the catalog too; adding an entry needs no rebuild.
- An entry may name a group, matched by path: its processes are one thing to the owner. The iOS Simulator is one: its runtime's own daemons, the apps running in its devices (CoreSimulator/Devices, XCTestDevices), CoreSimulator and Xcode's device services are "iOS Simulator (Xcode)", typical for a developer Mac. A group's processes get no new-program or long-running info of their own; the idle-holder rule judges the group as one, so it gives at most one line.
- Anything the catalog doesn't know is tiered from the signals alone, and marked "unknown to Celador".
- A local file, catalog.local.json in the data folder, holds this machine's own verdicts. They beat the catalog and the signals, in the precedence order above:
  - the owner's "This is normal" and "Not normal"
  - Claude's verdicts, saved when the owner asks: "Review with Claude" on the inventory sends the unknown and iffy items in one run, and each answer is saved as a scoped verdict. A program is asked about again only when its verdict becomes invalid or the owner asks.
- The daemon is the only writer of catalog.local.json. The app and the CLI hand it verdicts over the socket; it checks their shape before saving.

### The inventory

- `celador inventory [--tier iffy] [--md]` and "Inventory" in the menu: everything running and everything set to start, grouped by tier, each with what it is, why it got its tier, its memory, how it starts, and any verdict on it (who gave it, and whether it is still valid).
- WTF items are warnings and iffy items are info findings, each with its fix actions. Iffy items show in the menu under "Worth a look" without marking the icon.
- The tier, the profile and the fixed thresholds work together: the tier says whether a thing should be here at all, the profile says whether it is behaving like itself, and the thresholds are the hard limits.

## First checkup: cleanup on day 1

Celador does not wait to be useful. At install, and whenever `celador doctor` or "Run checkup now" is used, it takes a full inventory of what is running and what is set to start, and judges it with rules that need no history. Day 1 is expected to produce a cleanup list.

Everything it finds is tiered as described above. What it looks for, on top of the check catalog:

- Startup items and launchd jobs whose program no longer exists. On the Mac this was designed on: `com.grammarly.ProjectLlama.Shepherd` in ~/Library/LaunchAgents points into /Applications/Grammarly Desktop.app, which is gone (two more Grammarly agents sit next to it), and `homebrew.mxcl.dnsmasq` in /Library/LaunchDaemons points at /usr/local/opt/dnsmasq, which isn't there.
- launchd jobs that keep failing. For example, a cloudflared tunnel job that is running, but whose last exit was an error.
- Background programs that belong to an app that has been removed, that run from the Trash, Downloads or a temp folder, or whose file was deleted after they started.
- Background helpers and updaters of apps whose last-opened date is known and more than 90 days ago.
- Everything that starts at every login and stays running, listed with what it belongs to and how much memory it holds, so the owner can decide (for example a remote-support agent's loader, or Ollama).
- More than one copy of the same server running.
- Services listening on every network interface rather than only this Mac (info level).
- The housekeeping suggestions, run right away instead of waiting for the daily pass.

Each item is a finding or a suggestion with its fix action, like any other. Nothing is removed without the owner's approval.

## Emergency: the machine is hung

"Hung" means the owner can't use the machine, for example can't switch users. This is the only place Celador acts without being asked. It acts only on a confirmed emergency, never on one signal, and only within fixed limits. On 2026-11-17 the record shows the agent stack wedging while the screen kept working (see "Why"); that is caught by the agent gateway check in the Error list, which is a finding, not an emergency, and nothing is force quit for it.

### Modes

`emergency.mode` in the config: `off`, `observe` (detect, record and show, never force quit or suspend), or `act` (also force quit or suspend). Dev mode is `act` against registered test processes only. In `observe`, a confirmed emergency still opens its error finding, which lists the groups `act` would have force quit or suspended. The installed daemon starts in `observe`. Only the owner switches it to `act`, with a sudo change to config.json (see "Config"), once the gates in "Tests and verification" pass. A paused or quit Celador runs no emergency response in any mode.

### Signals

Each signal comes from a different source, so two of them agreeing means something:

- Memory: the kernel's memory pressure level critical for 30 s.
- CPU: the 1-minute load above 4x core count for 60 s.
- Screen: the menu bar app in the console session (the account on screen, read from the owner of /dev/console) misses two pings in a row, 10 s each. To answer a ping, the app must first get an answer from WindowServer: a small read-only query that only WindowServer can answer, made off the main thread, at most one at a time, with an 8 s timeout. If the query doesn't return in time the app doesn't answer, and it doesn't start another query while one is stuck, so a stuck WindowServer makes the app miss the ping without wedging the app. Candidate mechanism: `CGWindowListCopyWindowInfo` for the app's own status-item window. This is verified by live test 15. Each answer also says how late the app's main thread was; a late main thread with WindowServer answering is Celador degraded, not the screen signal.
  - What a miss says: WindowServer didn't answer this app in time, or the app couldn't run at all (for example, starved of CPU). That is strong evidence the screen is stuck. It does not prove that WindowServer or loginwindow is hung, and it doesn't say why.
- Daemon starved: the daemon's own timer wakes more than 3 s late, three times in a row, on a clock that stops during sleep, and the lateness is not explained by Celador's own busy time. Only the CPU time Celador's event thread itself used since the deadline (its thread CPU clock) counts as its own busy time: a wake counts when lateness minus that CPU time is still more than 3 s. Time the thread spent waiting on the system (blocked in a kernel call, paging its own memory back in, runnable but given no CPU) is the machine's, however long the loop iteration was. Lateness Celador's own computing explains is Celador degradation, not a machine signal. (Why: on 2026-11-20 a 67 s iteration, nearly all of it waiting, was taken as Celador's own and cancelled the only distress signal.)
- Reports: a new hang or spin report for WindowServer or loginwindow, or a new JetsamEvent report that records at least one kill for a system memory reason: low-swap, vm-pageshortage, vm-thrashing, fc-thrashing, vnode-limit, and the other system memory reasons read from real reports (listed in the README and in `jetsam_memory_reasons`). A JetsamEvent report with only per-process-limit or idle-exit kills is not distress; it is recorded as info. Three of the four JetsamEvent reports on the Mac this was designed on were of that kind. A report counts for 2 minutes after it appears.

When a signal can't be measured it is unavailable, never "fine" and never "bad":

- No menu bar app in the console session (quit, crashed, not logged in, the login window on screen): the screen signal is unavailable. Apps in background sessions are pinged and recorded but don't count.
- Sleep and wake reset every sustained timer. The screen and daemon-starved signals are not counted for 60 s after wake.
- A change of the account on screen resets only the screen signal: its miss count starts again, since the app in the console session changes. The screen signal isn't counted for 15 s after the change. The change doesn't reset the memory, CPU or daemon-starved timers, and doesn't pause the daemon-starved signal. On 2026-11-17 the user changed the account on screen eight times in about four minutes to get out of the trouble; a full reset with a 60 s grace would have blinded most of that window.
- Every account switch is recorded. 3 or more within 5 minutes is recorded as an info event, "repeated account switching", and listed in the postmortem's evidence. It is not a signal.

### Suspect and confirmed

- Suspect: any one signal. Celador samples every 2 s, starts a best-effort flush of the record, logs the suspicion and shows it in the menu ("Possible hang: …"), naming the top 3 contributor groups for the pressured resource (the resource signal's; else memory at warn or worse; else CPU when the load is above its warning level; else memory). The confirmed-emergency event and finding name them too, and `celador status` (`emergency.top` in `--json`) shows them while a hang is suspected or confirmed. It kills and suspends nothing. The icon gets a yellow mark only when a distress signal (screen, daemon starved, reports) is among the signals; a resource signal alone marks nothing by itself (the resource's own check, such as memory pressure critical, still applies). A suspicion that clears is recorded at info level.
- Confirmed: a resource signal (memory or CPU, a resource Celador can relieve) and a distress signal from a different source (screen, daemon starved, or reports) at once, both still present on a re-check at least 10 s later.
- Never enough to kill anything: a missed screen ping, high load, daemon timer lateness, or any single signal on its own; and memory plus CPU pressure while the machine still responds (a big build can do that). A missed screen ping plus a late timer with no memory or CPU pressure stays suspect: an error finding is opened ("Screen not responding, no resource under pressure"), and nothing is killed, because killing processes wouldn't relieve anything.
- When the screen signal is unavailable (for example, the login window is on screen), confirmation needs the daemon-starved or reports signal instead. The finding says which signals were unavailable.

### Contributor groups

A contributor is a group of processes that belong together, not a single process. Much of the load on this Mac sits in groups whose members are each small, or in helpers Celador never signals. On 2026-11-17 at 18:10 the colima VM's memory (1.6 GB resident) was held by Apple's Virtualization helper under /System (`com.apple.Virtualization.VirtualMachine`, owned by the user), while `limactl` held about 100 MB. VMs here get larger than that: on Nov 15 Docker Desktop's VM (the same Virtualization helper) held 8 GB, and on Nov 17 two Lima VMs ran at once. Safari's pages run in WebContent helpers under /System. A simulator, a set of agent workers or a few Claude CLIs are many processes, each under the floor.

- How a group is formed, in order of preference:
  1. the launchd coalition the process belongs to (the set of processes macOS accounts together, for example an app and its helpers)
  2. else its responsible process (the process macOS holds responsible for it)
  3. else the process tree under an app or a launchd job
  4. else the same program path and user
  Which of these works on macOS, and for which processes, was verified and is written in the README. The finding says how each group was formed.
- A group's owner is the app, launchd job or program at its top. The group's name and kill-order tier come from its owner.
- A group's size is the sum over its members: physical footprint for memory, CPU used over the last 60 s for CPU.
- The floor applies to the group: memory, whichever is larger of 1 GB and 3% of RAM (about 1.9 GB on this 64 GB Mac); CPU, one core averaged over 60 s.
- Memory or CPU held by a helper on the never-kill list (for example under /System) counts toward the group that owns it. The helper itself is never signalled. The group is stopped by acting on its owner and its members outside the never-kill paths: `limactl` for the colima VM, the simulator's `launchd_sim` for a simulator, the app for its helpers. A group with no member outside the never-kill paths is listed but never acted on.
- If no group clears the floor, nothing is force quit or suspended, and the finding says so: "memory pressure confirmed, no contributor above the floor" (or CPU), listing the 5 largest groups and their sizes.

### What it does on a confirmed emergency

1. Starts a flush of the record on the I/O thread, with a 2 s deadline. The response never waits past the deadline. If the flush fails or is late, the action records are kept in memory and written when the disk allows, and the finding says what may be missing.
2. Picks contributor groups (see "Contributor groups") for the resource under pressure, not "the cause". For memory: groups ranked by summed physical footprint and recent growth. For CPU: groups ranked by summed CPU used over the last 60 s. Only groups above the floor count. When both resources are under pressure, memory goes first.
3. Acts on contributor groups in this order, at most 3 groups per step, re-checking each process just before its signal (see "Rules for a root daemon"):
   - When memory is under pressure, it force quits (SIGKILL) the group's owner and its members outside the never-kill paths.
   - When only CPU is under pressure, it suspends (SIGSTOP) them instead, and never force quits them. Suspending is reversible and loses no work. A suspended process frees no memory, which is why memory emergencies still force quit. See "Suspended processes".
   The order:
   1. leftover dev processes and simulators
   2. background builds, workers and agents: xcodebuild, swift-frontend, agent workers, agent gateways (such as Hermes Agent's) and their agents, claude, codex, node, python, cargo
   3. virtual machines (colima)
   4. the largest remaining contributor group, then the next, up to 5
4. After each step waits 5 s and reassesses. It stops acting when the confirming signals clear. A never-kill helper in a suspended group may keep using CPU (the colima VM's CPU is spent in the Virtualization helper); if acting on a group doesn't lower the pressured resource, the no-progress rule below stops the response.
5. Records every process that died or was suspended (program, pid, user, CPU, memory, its group, the group's share of the pressured resource, why) and opens an error finding: "Emergency at 16:21: memory pressure critical for 45 s and the screen not answering; force quit colima (limactl and its VM, 1.7 GB), Simulator (14 processes, 2.4 GB)."

### Limits

- At most 10 groups acted on (force quit or suspended) per incident, across all tiers together. One group counts as one toward this limit and the per-step limit, however many processes it has.
- Recovery needs margin: the incident closes only after the confirming signals stay below lower recovery levels (memory pressure at warn or better, load below 3x cores, pings answered) for 30 s.
- No progress, stop: if two steps in a row don't improve the pressured resource (memory: pressure level unchanged and less than 1 GB more available; CPU: 1-minute load down less than 10%), Celador stops acting, keeps the incident open and says so in the finding.
- Cooldown: for 30 minutes after an incident closes or stops, a new confirmation continues the same incident and its limit of 10. Once the limit is used up, no more automatic force quits or suspends until 30 minutes pass with no confirmed emergency.
- Respawn: if a force-quit group's owner (same path and user, or same launchd label) comes back during the incident, it is not force quit again in that incident; the next contributor group is picked. The finding names the launchd job that restarted it and offers Disable startup item for the owner to click. Respawns count toward the crash-loop check. The case this rule exists for is a local LLM server (`mlx_lm.server`): a `KeepAlive` LaunchAgent holding 18.7 GB, idle, the largest single holder on every Jetsam day. Force quitting it makes launchd restart it and reload its model.

### Suspended processes (CPU-only emergencies)

- The daemon keeps a saved list of every process it suspended (pid, start time, program path, user, group, incident, time) in suspended.json in the data folder. It is written on the I/O thread like the record; if the write is late, the list is kept in memory and written when the disk allows.
- The finding, and the menu under "Suspended by Celador", offer Resume and Force quit for each suspended group. `celador act <id> resume <group>` and `celador act <id> force-quit <group>` do the same.
- Before resuming (SIGCONT) or force quitting, the daemon re-checks each process's start time, path and user, as for any force quit. A process that changed or is gone is dropped from the list and recorded, never signalled.
- Never silent: the finding stays open until each group has been resumed or force quit, or its processes have exited by themselves. After the incident closes, it stays open as a warning ("Celador suspended Xcode build at 16:21: Resume or Force quit").
- No escalation: the emergency response never force quits a group it suspended. A suspended process uses no CPU, so killing it would relieve nothing. If suspending doesn't help, the no-progress rule stops the response.
- Pause and Quit resume everything on the list, after the same re-check, and record it. Celador doesn't keep processes stopped while it isn't watching. The uninstall script runs `celador quit` first (starting the daemon if it isn't running), so uninstalling resumes them too.
- A daemon restart (a crash, `kill -9`, an update, launchd restarting it) leaves them suspended. The new daemon reads the saved list, re-checks each process and reopens the finding with Resume and Force quit.
- After the Mac restarts the processes are gone. The daemon sees a new boot session, clears the list and records that.
- The same limits, never-kill list, protect list, dev-mode restriction and `observe` mode apply as for force quits. In `observe` nothing is suspended; the finding lists what would have been.

### Default parameters

Every number in this section is a configurable starting value, chosen by judgement, not measured. Tune them from the record and from suspected-emergency entries.

| Parameter | Default |
|---|---|
| memory signal | pressure critical for 30 s |
| CPU signal | 1-minute load above 4x cores for 60 s |
| screen signal | 2 missed pings, 10 s each; WindowServer query timeout 8 s |
| daemon-starved signal | 3 wakes in a row more than 3 s late, not explained by the event thread's own CPU time |
| confirmation re-check | 10 s |
| wake grace | 60 s |
| account-switch grace (screen signal only) | 15 s |
| repeated account switching (info, not a signal) | 3 switches within 5 minutes |
| contributor floor, per group | memory: whichever is larger of 1 GB and 3% of RAM (about 1.9 GB here); CPU: one core over 60 s |
| largest groups listed when none clears the floor | 5 |
| per step | 3 groups force quit or suspended, then 5 s and reassess |
| per incident | 10 groups across all tiers; tier 4 at most 5 |
| no progress | 2 steps without improvement |
| recovery | 30 s below recovery levels |
| cooldown | 30 minutes |
| reports signal window | 2 minutes after the report appears |
| persistence deadline | 2 s |

### What it never force quits or suspends

- pid 1, the kernel, WindowServer, loginwindow, and anything under /System, /usr/libexec, /usr/sbin or /sbin
- Celador itself
- anything on the config's protect list (empty by default)

A helper on this list still counts toward the group that owns it (see "Contributor groups"). It is just never signalled.

Nothing of the owner's is precious by default. An agent gateway can itself be a contributor, and an agent can always restart where a killed one left off. Force quitting an app discards its unsaved work. A verdict that a program is normal does not protect it; only the protect list does. `emergency.mode = "off"` turns the response off.

In dev mode (`celadord run --dev`) the emergency response only ever force quits or suspends processes the test harness registered. Real processes are touched only by the installed root daemon.

## Housekeeping suggestions

One pass a day, at low priority, while the machine is quiet, on the helper thread. This pass may run helper commands (`mdls`, `sfltool`, `launchctl`), each with a timeout. It covers every configured account. Each suggestion is an info-level finding, shown under "Suggestions" in the menu with its size, reason, owning account and how sure Celador is. Nothing is removed until the owner approves it.

What counts as evidence:

- A missing last-opened date means unknown, not unused. Nothing is suggested as unused on an unknown date; the report lists such items as "last use unknown".
- Confirmed vs uncertain. A suggestion is confirmed when Celador can tie it to a removed app: its bundle id (from the folder name or the metadata inside it) matches no installed app in /Applications or ~/Applications, no Homebrew package and no running process. A match by name alone is uncertain. Uncertain items are shown as "possibly left over" with Ask Claude and Dismiss, not Approve. A verdict from the owner or Claude that the owning app is gone makes the item confirmed.
- Shared things need ownership evidence. A Group Container, or a helper shared by several apps (for example by team id prefix), is a leftover only when every app that could own it is gone. Otherwise it is uncertain.
- Before any approved action, Celador checks the target again: it still exists, it is the same file or folder (device and inode), it is not a symlink, it is still in the owning account's place, and the owning app still isn't installed. If anything changed, the action is refused and the suggestion is re-evaluated.

The suggestions:

1. Startup items to remove. Sources: launchd agents and daemons in each user's ~/Library/LaunchAgents, /Library/LaunchAgents and /Library/LaunchDaemons, plus login and background items. Suggested when:
   - the program it points to no longer exists
   - it keeps exiting with an error
   - it belongs to an app whose last-opened date is known and more than 90 days ago
   - Approve: the daemon unloads it and moves its plist to Celador's `disabled/` folder, under the rules in "Rules for a root daemon". "Re-enable" puts it back.
2. Apps whose last-opened date (Spotlight's last-used date) is known and more than 180 days ago, with size. Approve: move to the approving account's Trash, after a confirm, once the app is checked again and isn't running.
3. Leftovers of removed apps. Folders under each user's ~/Library (Application Support, Caches, Containers, Group Containers, Preferences, Saved Application State, Logs, HTTPStorages, WebKit) whose owning app is no longer installed, by the evidence rules above. Shown at 50 MB and up. Example: Cursor's caches after Cursor was removed.
   - Approve (confirmed leftovers only): `tidy paths add <path> --mode once --reason <text> --source celador` runs as the account that owns the path, by that account's menu bar app, and Tidy deletes the path on its next pass.
   - Approval goes to the owning account, not to whoever clicked. Approving the other account's leftover from this account's menu, or from the CLI, records the approval in the daemon, which hands it to the owning account's app when that app is connected. If that account isn't logged in, or Celador isn't running there, or its `tidy` call fails, the approval stays pending and the suggestion says why ("approved, waiting for bob"). It is never run by the daemon as root and never written into the wrong account's Tidy list.

### Tidy's outside-paths list

Tidy, a separate disk-cleanup tool, takes a list of outside paths that it reads from a data file on every run, so a new path never needs a rebuild. Celador never deletes anything itself; it hands approved leftovers to Tidy. The contract Celador relies on:

- `tidy paths add <path> [--mode report|clean|once] [--older-than 30d] [--reason <text>] [--source <name>]`
  - `report`: show the path's size in Tidy's reports, delete nothing
  - `clean`: delete it on every pass, optionally only what is older than `--older-than`
  - `once`: delete it on the next pass, then drop the entry
- `tidy paths list [--json]` and `tidy paths remove <path>`
- `tidy paths add` exits non-zero with a plain reason when Tidy's safety rules refuse the path.
- The list is per account, in that account's ~/.config/tidy/.

Celador finds and proposes. Tidy deletes.

## Logs and the record

All file reads and writes here run on the I/O thread with fixed-size queues.

1. Sample record: ring.bin, fixed size, 72 hours of samples (system stats plus the top 15 processes by CPU, memory and disk I/O, with their user). System stats include the power source and Low Power Mode, recorded when either changes, and the new-process rate per sample interval, from how far PIDs advanced since the last sample. macOS hands PIDs out in order and wraps at 99,999; the rate is read without a subprocess (the highest new pid seen per sample), the wrap is handled, and the README describes the method. Every change of the account on screen is recorded too. None of these opens a warning or an error; the only finding from them is the Low Power Mode info in the check catalog. It is for forensics and postmortems; the profile has its own all-process data. Flushed to disk every 15 s, so a hard power-off loses at most about 15 s. Flushes are best effort: a failed or late flush is counted as Celador degradation and never holds up the event thread.
2. Events log: events.log, every finding opening and closing at every level, plus every action Celador took and which account asked for it. Size-capped, rotated by the daemon.
3. Crash and hang reports: the daemon is notified when a file appears in /Library/Logs/DiagnosticReports or each configured account's ~/Library/Logs/DiagnosticReports. It reads only the header line (type, program, time), with a size cap. For a JetsamEvent report it also reads the kill reasons (`processes[].reason`) and the killed processes' names and coalitions, with a size cap, to tell system memory kills from per-process-limit and idle-exit kills. Folders it can't read are reported as not readable.
4. App and service logs: the daemon follows the configured log globs (by default an agent's `~/.hermes/logs/*.log`) in each configured account's home folder (for example /Users/alice, read from the account record, not from the daemon's own home) and the stdout/stderr file of every launchd job, reading only newly written bytes, within the per-iteration byte caps. It notices rotation and truncation by inode and size. It counts lines matching ERROR, FATAL, Traceback, panic, Exception or Killed per file, and keeps the first matching line as evidence. If a file falls too far behind, Celador skips to its end, records how many bytes it skipped, and counts that as a log storm.
5. System log: one long-lived child, `/usr/bin/log stream` filtered to faults only, read through a non-blocking pipe with a per-iteration cap, counted per process. If the child dies it is restarted with backoff; if it can't be kept up with, it is stopped and Celador reports itself degraded. Its cost is measured over 30 minutes; if it averages more than 0.5% of one core, it ships turned off as a config option (it did: see the README).
6. Postmortem: see below.

### Postmortem

At every start the daemon records a session: the boot session id (`kern.bootsessionuuid`), the boot time, a daemon session id and its start time. It keeps the session's state current: running, paused, off, or in an emergency. It records how the session ended when it knows:

- On Celador's own quit or update, it writes a clean-stop record with the reason before exiting.
- On SIGTERM from launchd (shutdown, restart or unload), it writes a clean-stop record marked "stopped by launchd" within a short deadline.

At start it compares with the last session and gathers evidence: the clean-stop record, the system's own shutdown and boot records (utmpx, read with `getutxent`), new panic, shutdownStall, hang and Jetsam reports, the previous shutdown cause where the system logs one (read on the helper thread with a timeout), and whether the last session was in a suspected or confirmed emergency. Then it classifies:

| Case | Evidence | Result |
|---|---|---|
| Daemon restart | same boot session; clean-stop record | info "Celador restarted" |
| Daemon stopped unexpectedly | same boot session; no clean-stop record | warning "Celador restarted after it stopped unexpectedly" (a crash, a kill, or a stop record that didn't get written); the gap is marked in the record |
| Clean OS shutdown | new boot session; clean-stop record from launchd or a system shutdown record after the last sample; no failure evidence | info "Mac restarted", however long it was off |
| Slow shutdown | as a clean OS shutdown, plus a shutdownStall report | postmortem (it names what was still running) and info "Mac restarted (the shutdown was slow)" |
| Unexpected end | new boot session with failure evidence: a panic report, an abnormal shutdown cause, an emergency open at the end, or a shutdownStall report with no clean-stop record and no system shutdown record (the shutdown never finished) | postmortem and error finding |
| Uncertain | new boot session with neither clean-stop evidence nor failure evidence (for example, a forced power-off) | postmortem and warning finding that names the missing evidence |
| Off or paused | the last session was off or paused at its end | nothing beyond a note of the gap |

The time between the last sample and boot is reported but decides nothing: a long clean power-off is clean, and a fast reboot after a panic is still an unexpected end. A missing clean-stop record alone never proves a crash; it makes the end uncertain. A shutdownStall report alone never proves one either: with clean-stop evidence it is a slow shutdown. The 11-17 restart (a stall report, 27 s to boot) would classify as a slow shutdown; the hang before it is the record's and the postmortem's to explain, not the end's classification.

An update can change these rules while an older build's unexpected-end or stall error is still open. At start, restored `unclean_end` and `shutdown_stall` errors are classified again with the current code from the evidence the finding records (the clean-stop record, the system shutdown record, the stall report, the boot session). One the current code calls info closes as `reclassified`, and its close event names the new verdict. The info takes its place: the info event a start would log, or the info stall finding, which ends when the error would have. The postmortem file is not rewritten. A finding whose evidence can't be read back (an older format) keeps its ttl. (Why: 2026-11-19, the owner's slow power-off stayed two errors for a day after the update that calls it info.)

The postmortem, postmortems/<date>.md, covers the 15 minutes before the last sample: load, memory pressure, swap used and swap-out rate, free disk over time, power source and Low Power Mode, the new-process rate, the agent gateway's last heartbeat, account switches (and any "repeated account switching" event), who held the pressured resource last (the newest top-groups list from a possible hang, an emergency or a load, memory or swap finding), top processes, open findings (with their top groups), suspected and confirmed emergencies, crash loops, emergency force quits and suspends, Celador's own health, and the evidence used to classify the end.

## Menu bar app

- Icon: a small eye. Plain when healthy, and when only info or debug items are open. A yellow alert mark for an open warning (a WTF item is a warning) or for a suspected emergency with a distress signal. A red one for an open error, which is always about the machine's state (the Error list in the check catalog). A paused mark while paused. No notification banners.
- A click on the icon opens the panel; a right-click or control-click opens the whole menu (below). The panel is modelled on a system monitor's status panel: it names the cause first and opens the right reading by itself.
- The panel is a non-activating NSPanel under the status item, built from AppKit views (labels, buttons, image views) and one custom-drawn view for the card, the graph, the bars and the tiles. It opens only on the owner's click, never takes the app in front's place (the app stays inactive), and closes on a click elsewhere, on Escape or on a second click on the icon. Top to bottom:
  - Header: a badge in the icon's colour (red for an error, yellow for a warning, none when calm, grey while paused or when the daemon can't be reached) and a headline that names the cause: the worst open finding's title (error beats warning, then newest), which names the top contributor groups for load, memory pressure and swap growth. Calm: "Nothing needs attention". On the right, "All readings" and a settings (sliders) button, each opening a normal NSMenu (below).
  - Small lines when they apply: the last action's result, Celador degraded, a possible hang or an emergency, paused until when, the daemon not reachable.
  - The hero card, tinted by the worst finding's level. For a finding about a resource (load, runaway or unusual CPU, thermal, Low Power Mode load: the processor; memory pressure, hogs, leaks, unusual memory: memory; swap growth: swap; free disk: disk) it shows the resource's name, one plain sentence (who uses it most, from the live groups: "Xcode uses 51% of the processor.", and how long the finding has been open), the current value as a big number, and the last hour from the record as a line graph with "1 hour ago", "Highest N%" (free disk: "Lowest N% free"), "Now" and a 100% guide line. The processor graph is the record's top processes' CPU summed over all cores; memory is used over total. For a finding about no resource (crash loop, gateway, startup item, log spike, last shutdown, a group Celador suspended) it shows the finding itself: its detail, verdict and Claude's notes, with no graph. Calm: the processor.
  - The hero finding's buttons: its fix first when it has one (Force quit <program>… asks to confirm, as in the menu; Resume; Disable startup item; Re-enable). A machine-level finding that names its top contributor groups (memory pressure, swap growth, load) has no fix of its own; its first button is then "Force quit <top group>…": the first group in the live share list for its resource with a process Celador may force quit (never one on the never-kill or protect list, so never WindowServer, kernel_task, launchd or loginwindow; root's and the other watched account's processes are allowed, named with their account). It opens a confirmation menu with one row per process, biggest first ("Force quit llama-server (pid 2200, 26.6 GB, account bob)"; at most 8, then "…and N more"); each row is one `force_quit` of that pid and start time, re-checked by the daemon before SIGKILL, and its result shows in the hero. Then Show (opens the record of the last 30 minutes, a markdown report with the finding and its evidence), Ask Claude (shown unavailable, with the reason on a line under it, when this account has no usable `claude`; "Asking Claude…" while it runs), and More (the finding's whole submenu from the menu: what, how long, how much, verdict, This is normal / Not normal, Ignore, Snooze 1h / 24h, Fix with Claude, Copy details).
  - The other open errors and warnings, one compact row each (at most 4; a count for the rest), with a dot for the level and the finding's fix button; clicking the row opens the finding's submenu. A line counts the suggestions and Worth a look items, which live in "All readings".
  - Each group's share of the hero's resource (the processor, or memory for memory and swap): the contributor groups of every account and root, merged by name and account, each with the app's icon when its program is inside an app bundle (a letter tile otherwise), its name (and its account when it isn't this one), a bar and its share (memory: its size). Groups under 1% are listed by name in two columns under "Under 1% each". Processes whose usage the daemon couldn't read are counted.
  - A row of tiles: CPU (in use now, as a percent of all cores), Memory (used, of total, pressure), Swap (used, trend), Disk (free) and Power (AC or battery, Low Power Mode): only what the daemon reads; anything it couldn't read says "not readable". Clicking a tile makes it the hero; the finding it replaced stays as a row.
- The panel's data comes from the state the daemon pushes, plus the `top` command (the record's last hour and the live groups) fetched when the panel opens and again on a state push at most every 15 s while it stays open. Nothing is fetched, kept or redrawn while it is closed: the app has no timers.
- "All readings" holds the rest of the menu: the status line, the emergency mode when it isn't `act`, a suspected or ongoing emergency, Suspended by Celador, Needs attention (every open error and warning by the level filter, each with its submenu), Suggestions, Worth a look, Chronic, the last emergency, top processes, recent events, Run checkup now, Open record, Last postmortem, This Mac's profile, Inventory with Review with Claude. The settings button holds the emergency mode, the level filter, Pause or Resume, and Quit Celador. The right-click menu is the two together, in this order:
  - one status line: load, memory pressure, swap used and its trend, free disk ("unknown" for anything that couldn't be read)
  - Celador's own health, when degraded, and the emergency mode when it isn't `act`
  - a suspected or ongoing emergency, when there is one
  - Suspended by Celador: each group it suspended, with Resume and Force quit, until the owner picks one
  - Needs attention: open errors and warnings, most severe and newest first, each with title and age
  - per finding: what it is, how long, how much, any verdict on it (Claude's or the owner's), then its actions
    - Force quit (asks to confirm)
    - Disable startup item / Re-enable
    - This is normal (saves the owner's scoped verdict) / Not normal
    - Ignore
    - Snooze 1h / 24h
    - Ask Claude (shown as unavailable, with the reason, when this account has no usable `claude`)
    - Fix with Claude (after an assessment exists)
    - Copy details
  - Suggestions: startup items, unused apps, leftovers. Confirmed ones have Approve and Dismiss; uncertain ones have Ask Claude and Dismiss. Pending approvals say which account they are waiting for.
  - Worth a look: iffy items (info), each with its fix actions. They don't mark the icon.
  - Chronic: usual-but-unhealthy conditions, shown once
  - Last emergency, when there has been one
  - Top 3 processes by CPU and by memory
  - Recent events (last 20, info and above)
  - Run checkup now
  - Open record, last 30 minutes (a markdown report)
  - Last postmortem
  - This Mac's profile (a markdown report, with how many days of data it is based on)
  - Inventory (everything running and set to start, by tier), with Review with Claude
  - Level filter: debug / info / warning / error
  - Pause: 1 hour / until tomorrow / until I resume. Shows Resume while paused.
  - Quit Celador (stops the daemon too; see "Pause and Quit")
- `Celador --snapshot DIR` draws the icon, the menu, the panel and its two header menus offscreen to PNGs (from the daemon, or from a fixture with `--state`), without a status item, a window on screen or focus.
- The ping: the app answers the daemon's ping only after a round trip to WindowServer, made off the main thread with a timeout (see "Signals" under "Emergency").
- The app never activates itself, moves the mouse or types. The panel takes keyboard focus only while the owner has it open (Escape closes it); the app in front stays active.
- Actions that belong to an account (Tidy handoffs, Claude runs) run as the account whose app runs them.

## Claude Code: the judgment layer

Celador flags; Claude judges. Claude decides whether a flagged thing is normal and safe on this Mac, works out what is going on, proposes the fix, carries it out when the owner asks, and checks that it worked. Its verdicts are saved and used by Celador's later checks. The owner overrides Claude.

### When Claude runs

- Only when the owner asks. Nothing is sent to Claude automatically, and Celador never starts Claude on its own.
- "Ask Claude" on a finding or suggestion, or `celador ask <id>`: an assessment.
- "Review with Claude" on the inventory, or `celador review [--tier iffy]`: one run over the unknown and iffy items.
- "Fix with Claude", or `celador ask <id> --fix`: a fix, after an assessment exists.
- Non-emergency fixes never happen without the owner's click. The emergency response is Celador's alone and doesn't wait for Claude.

### Assessment

- Celador writes a bundle to ~/Library/Application Support/Celador/asks/<id>/ in the account that asked: the finding and its evidence, the record for that window, process details, matching log lines, report paths, the program's profile entry, its catalog entry and tier signals, any existing verdicts, and the relevant config.
- It runs `claude -p` headless, as the logged-in user, with that account's own `claude`: the path set for that account in the config if there is one, else the first of these that exists, is executable and is owned by that account or root: `.local/bin/claude` in that account's home, /opt/homebrew/bin/claude, /usr/local/bin/claude.
- When the account has no usable `claude` (none found, or `claude --version` fails within 10 s), Ask Claude, Fix with Claude and Review with Claude show as unavailable in that account's menu, with the reason, and `celador ask` and `celador review` exit non-zero with the same reason. Nothing falls back to the other account's `claude`.
- Claude gets read-only tools: reading files and read-only shell commands (ps, lsof, log show, launchctl print, and `celador` read commands). It writes assessment.md (what is happening, likely cause, whether it is harmful, the recommended fix, its risk, and the exact commands) and verdict.json (below).
- The one-line verdict then shows on the finding, and the verdict is handed to the daemon, which saves it in catalog.local.json.

### Fix

- "Fix with Claude" runs Claude with edit and shell access as the user, scoped to the recommended fix, and saves the transcript next to the assessment. Claude does not run as root. Where the fix needs a privileged step Celador already has (force quit, disable or re-enable a startup item), Claude asks for it through `celador act` as that user, and the daemon applies the same checks as for any other caller. Anything else that needs root, Claude writes out as an exact command for the owner.
- After fixing, Claude verifies: it asks Celador to recheck the finding (`celador act <id> recheck`) and records the result. The finding closes when Celador's own check passes. If Claude reports fixed but the check still fires, the finding stays open with Claude's note.

### Verdicts

A verdict is Claude's (or the owner's) saved judgment about one thing in one context.

- Subject: a program (path, signing team and identifier, or the code hash for unsigned and ad-hoc programs, and the user), a launchd job (label, plist path, plist hash and its program), or a path for a suggestion.
- Scope: which checks and metrics it covers, the context it holds in, and the bounds it was judged at (for example "memory up to 8 GB").
- Context: a list of predicates, all of which must hold, from a closed list the daemon can check from its process table and inventory:
  - `alongside <program>`: that program is running at the same time (for example `alongside /opt/homebrew/bin/limactl` for "while the colima VM runs")
  - `ancestor <program>`: the process has that program among its ancestors (for example Xcode)
  - `launchd <label>`: the process was started by that launchd job
  - `account <name>`: the process runs as that account
  A program is named by its path, plus team and identifier when it is signed. An empty context means the verdict holds wherever its subject runs. Free text such as "while the colima VM runs" appears only in Claude's explanation, and the daemon never reads it. A verdict with a predicate outside this list, or a malformed one, is refused at the daemon's shape check, with the reason.
- A verdict applies only while its context holds. When it doesn't, the item is judged by the rules below it in the precedence order, and the verdict stays valid.
- Value: normal; normal but unhealthy (chronic); not normal; safe to remove; needs owner.
- Evidence: the finding and bundle it came from, the observed values, Claude's short reasoning, the model, who gave it (claude or owner) and when.
- Invalid when what it was about materially changes: a different signing team or identifier, a changed code hash for an unsigned or ad-hoc program, a different path or user, a changed launchd plist, or the program going past the verdict's bounds by the configured factor (default 2x). A signed update from the same team and identifier keeps the verdict and records the new version; the bounds still apply. The owner's "Not normal" or revoke ends it. Invalid verdicts are kept, marked stale, and the item is judged again by the rules below them in the precedence order until someone asks again.
- Precedence: the owner's verdicts beat Claude's; both beat the catalog and the learned and fixed thresholds for the program they cover. No verdict overrides the emergency safety rules or hides a machine-level observation (see "Who decides what is normal: precedence"). A program judged safe for its workload is still watched for the machine's real distress, and can still be a contributor in a confirmed emergency.

## CLI

- `celador doctor`: run every check once and print the checkup, grouped by area with ok / unknown / warning / error marks, like `hermes doctor`. Includes the suggestions.
- `celador status`: current health, open findings, emergency mode and state, any groups Celador suspended, progress toward the gate to `act` (days in `observe` on the installed daemon, and any suspected or confirmed emergency recorded in `observe`), and Celador's own health.
- `celador findings [--level warning]`
- `celador events [--since 24h]`
- `celador top [--since 30m]`: top processes from the record.
- `celador record [--since 30m] [--md]`
- `celador postmortem [--last]`
- `celador ask <id> [--fix]`: Claude's assessment of a finding or suggestion, or with `--fix`, Fix with Claude. Exits non-zero with the reason when this account has no usable `claude`.
- `celador review [--tier <tier>]`: Review with Claude for the unknown and iffy inventory items.
- `celador verdicts [--stale] [--md]`, `celador verdict revoke <id>`: saved verdicts, who gave them, their scope and evidence, and whether they still hold.
- `celador act <id> <action>`: any action the menu offers for that finding or suggestion (force-quit, disable, re-enable, normal, not-normal, ignore, snooze, approve, dismiss, recheck). For a group Celador suspended: `resume <group>` and `force-quit <group>`.
- `celador ignore <fingerprint>`
- `celador inventory [--tier <tier>] [--md]`: everything running and set to start, by tier.
- `celador profile [--md] [program]`: what is normal here, the chronic conditions, and what changed this week.
- `celador pause [1h|tomorrow|until-resumed]`, `celador resume`
- `celador quit`, `celador start`
- No CLI command changes the config. The owner does that with sudo (see "Config").

## Build order

The daemon is installed as early as possible, so the record and the postmortem, which are what answer "why did it hang", run on the real machine while the rest is built. Celador was built in this order, each step ending with its unprivileged tests and the install script's dry-run checks passing, and each extending the install script for what it adds:

1. Daemon core and CLI: sampling, the record, the checks, the postmortem, the emergency response in `observe`, the socket, and scripts/install.sh and scripts/uninstall.sh. This is the first thing installed.
2. The machine profile.
3. Sysadmin judgement: the tiers, catalog.json and verdicts.
4. Housekeeping suggestions, Ask/Fix with Claude, and the Tidy handoff (the install copies `tidy`).
5. The menu bar app and its LaunchAgent.
6. Finishing: the README, the uninstall script, the budgets measured on the installed daemon and app, the final verification and the gate report for `act`.

Installing is the owner's step and never holds up the build: the same one command installs whatever has been built at that moment. After each install or update the installed daemon is checked (the "After each install or update" gate) and, after 30 minutes, against the noise gate. Verification that needs the installed daemon is done against the installed daemon, not inferred from dev runs.

The 7 days in `observe` needed before `act` count from the first install. An update that changes the emergency code starts the count again (the daemon tracks an emergency code revision and restarts the count itself).

## Tests and verification

Each part passes the tests for what it builds before it is done. No test hangs the Mac, and no test signals a process it didn't start. Emergency tests use injected signals and sacrificial processes the harness registered.

### Unit tests (`cargo test`, fixture-driven)

- Every check, using fixture samples, plus dedup (the same program in two accounts gives two findings), level changes, fixed thresholds firing from the first sample with no baselines, unknown inputs (a refused or missing value gives unknown, never ok or zero), the socket command list and caller check (no command changes the config).
- Levels and noise: a WTF item opens a warning, never an error; an iffy item opens info and leaves the icon plain; only the Error list gives red. Leftover dev processes: a process in a launchd job, in a live tmux or screen session, started with nohup, or in the live gateway's tree is not a leftover, and neither is one under the resource floor; an orphan above the floor with none of these is. A process over 24 hours that isn't a known service is info. High load alone is info. A memory pressure finding names the top 3 groups by footprint in order, and a load finding by CPU. A group above the memory floor that used under 1% of one core for 24 hours gives the idle-holder info suggestion (with Disable startup item when it is a launchd job) and never a warning. Low Power Mode on battery with the 1-minute load above the core count for 5 minutes is info.
- Agent gateway: a fixture listener that accepts connections and never answers counts as failing; a heartbeat record older than 90 s while the gateway process is alive counts as failing; one failure opens nothing and two in a row open "Hermes gateway alive but not responding since HH:MM"; nothing is force quit or suspended for it, and it never counts as an emergency signal; every running agent worker lost within the same minute is recorded at info.
- Record: the new-process rate is right across a PID wrap at 99,999; a change of power source or Low Power Mode is recorded once, when it happens; every change of the account on screen is recorded.
- Config: a valid change to config.json applies without a restart and is recorded; an invalid file, an unknown key or a bad value keeps the last good config and shows "not applied"; switching `emergency.mode` to `act` doesn't act on an incident already open; switching to `observe` stops acting at once.
- Flapping: free disk at 14.9, 15.0, 15.1, 16.9 and 17.1% opens one finding and closes it once; a runaway that closes and reopens within 30 minutes keeps one id; thermal pressure serious for under 2 minutes opens nothing; an Apple job's signal-1 relaunch loop is info.
- One finding per process: a process past both the runaway bar and its own normal gives one unusual_cpu observation carrying the runaway number; with no normal the runaway stands alone; an open runaway stays the finding when the profile check fires later; the finding closes only when neither check fires.
- Swap: no check uses a percentage of swap. Swap total growing from 1 GB to 20 GB on its own opens nothing; swap growth and swap-out rate open the warning; low free disk opens the error; missing swap data gives unknown.
- Emergency decisions, as a table of fixture cases:
  - each signal alone (memory, CPU, screen, daemon-starved, reports) gives suspect and no kills
  - a JetsamEvent report with a low-swap kill (a fixture shaped like the Nov 15 report) counts as the reports signal and opens the error; one with only per-process-limit or idle-exit kills (fixtures shaped like the Nov 12 reports) counts as neither and is info
  - a legitimate heavy build (load at 5x cores, pressure at warn, app answering) gives no kills
  - a missed screen ping only gives no kills; a missed ping plus a late timer with no resource pressure gives no kills and the "no resource under pressure" error
  - Celador blocking itself (late ticks explained by its own CPU time) gives Celador degraded, not an emergency; a long iteration spent waiting on the system (late ticks with little own CPU time) counts toward daemon starved
  - sleep and wake reset every timer and apply the 60 s grace; a change of the account on screen resets only the screen signal's miss count and holds it for 15 s, while the memory, CPU and daemon-starved timers keep running and daemon-starved still counts; 3 account switches within 5 minutes record "repeated account switching" at info and change no signal; no app in the console session makes the screen signal unavailable
  - memory plus CPU pressure with the app answering and no other distress gives no kills
  - memory plus screen, re-checked after 10 s, confirms; a signal that clears before the re-check doesn't; with the screen signal unavailable, memory plus daemon-starved confirms
  - contributors: in a memory emergency the top memory groups are picked, not the top CPU group
  - groups: several members each under the floor whose sum is above it are picked as one group; a group under the floor is not; the memory floor is the larger of 1 GB and 3% of RAM
  - memory held by a never-kill helper (a fixture standing in for the Virtualization helper) counts toward its owner's group; the owner and members outside the never-kill paths are signalled, the helper never is; a group with no member outside the never-kill paths is skipped
  - no group above the floor: nothing is stopped, and the "no contributor above the floor" finding lists the 5 largest groups
  - kill order by group, at most 3 groups per step, at most 10 per incident across all tiers, tier 4 at most 5; one group counts as one; every process that died is recorded
  - a CPU-only emergency suspends and never force quits; memory plus CPU force quits; a suspended group is never escalated to a force quit; suspending without progress stops the response
  - the suspended list: saved, reloaded after a restart with the finding reopened; resume and force quit re-check identity and refuse a changed process; pause and quit resume everything; the finding stays open until each group is resumed or force quit
  - stop when clear, recovery margin, no-progress stop, cooldown continuing the same incident and its limit
  - a respawning group owner is not force quit twice in an incident and its launchd job is named
  - never-kill list, protect list, dev-mode restriction; a "normal" verdict doesn't protect
  - a re-check that finds a changed start time, path or user refuses the signal
  - a failed or slow record flush doesn't delay the response past the 2 s deadline, and the action records survive in memory
  - `observe` mode records the same decisions and force quits and suspends nothing
- Root boundary: a plist outside the allowed places, a symlinked plist, a plist whose inode or hash changed, a wrong domain and a re-enable onto an occupied path are all refused; disable and re-enable keep content, owner, group and mode (in a temp folder, with the test's own user); only a plist Celador disabled can be re-enabled. The install script's checks, in a dry-run mode against a temp folder, reject an unknown user id, a user not in admin, and wrong socket or folder modes.
- Robustness: per-iteration caps hold under a burst of events; an oversized line is refused; a client that never reads is dropped with memory staying bounded; a log that falls too far behind is skipped and counted; the gateway check gives up at 2 s without blocking the loop; full queues defer work without blocking.
- Profile: exclusion is per program and per metric; excluded samples land in the "under finding" evidence; time weighting with mixed 2 s and 15 s samples; histogram percentiles within one bin of the exact value on fixtures; an outlier day is left out; the cap drops the right program and never a verdict; provisional programs get fixed thresholds only; unknown values aren't zeros.
- Screen ping (app): a WindowServer query made to hang (a test-only stand-in) makes the app miss the ping while its main thread keeps working, and no second query starts while one is stuck; a late main thread with WindowServer answering shows as Celador degraded, not a missed ping.
- Verdicts and precedence: a verdict with a context predicate outside the closed list is refused at the shape check; each predicate is evaluated correctly on fixtures; a verdict whose context doesn't hold doesn't apply and stays valid. The owner's verdict beats Claude's; a verdict changes the program's judgement but not a machine-level finding; a rebuilt unsigned test binary (new code hash) and a changed plist invalidate a verdict; a same-team signed update keeps it; going 2x past the bounds reopens the finding.
- Postmortem classification, one fixture per case: daemon restart, daemon stopped unexpectedly, clean OS shutdown with a short gap, clean OS shutdown after days off, a fast reboot after a panic, a shutdownStall report with clean-stop evidence (slow shutdown) and without (unexpected end), a forced power-off with no records (uncertain, not crash), and off or paused at the end.
- Housekeeping: a missing last-opened date is unknown, not unused; a bundle-id match is confirmed and a name-only match uncertain; a Group Container with a remaining app isn't a leftover; a target that changed before the action is refused; an approval for the other account is routed to that account's client, stays pending when that client is absent, and is never run as root or written to the wrong account.
- Permissions: a process whose details the kernel refuses, and a folder a privacy protection refuses, show as not readable, without errors or noise.

### Live tests (dev mode, a lowered-threshold test config, cleaned up afterwards)

1. A CPU burner opens a warning, it appears in the menu, and `celador act <id> force-quit` closes it.
2. A throwaway launchd job that exits 1 opens a crash-loop warning. Disable it with `celador act`, re-enable it, then delete it.
3. A memory-growing test helper opens the hog and leak findings.
4. `kill -9` on the daemon: it comes back, no finding is duplicated, and the restart classifies as "daemon stopped unexpectedly".
5. Postmortem: simulated previous sessions for a clean OS shutdown, an unexpected end and an uncertain end each produce the right result. No real reboot.
6. ERROR lines appended to a fake log file raise the log-spike finding.
7. Emergency, with injected signals and sacrificial test processes in each kill tier:
   - a single injected signal of each kind kills nothing
   - two confirming signals: verify contributor choice, the order, the per-step and per-incident limits, and that it stops when the signals clear
   - a protected test process survives
   - a test launchd job in the user's own domain that respawns its sacrificial process is not killed twice
   - with the record's folder made unwritable, the response still acts within the deadline and the kills are recorded once writing works again
   - a test group of several sacrificial processes, each under the floor and together above it, is picked as one group and counts as one force quit; every process that died is recorded
   - a sacrificial helper whose path is on the test config's never-kill list counts toward its owner's group and is never signalled; its owner is
   - with no group above the floor, nothing is stopped and the finding lists the largest groups
   - a CPU-only emergency suspends a sacrificial CPU group and force quits nothing; `celador act <id> resume <group>` resumes it; `force-quit <group>` ends another; `kill -9` on the daemon while a group is suspended reopens the finding after the restart; `celador pause` and `celador quit` resume what is left
   - the same run in `observe` mode force quits and suspends nothing and records the same decisions
   Never test by actually hanging the Mac.
8. Housekeeping and first checkup: a fake removed app's leftover folder, a launchd plist pointing at a missing program, and a test program running from a temp folder all show up, within a minute of the daemon's first start. A fake app with no last-opened date is not suggested as unused.
9. Ask Claude once, on the CPU-burner finding, and confirm the assessment and verdict appear and the verdict is saved. This is the only real Claude run in testing; every other Claude path is tested against a fake `claude` on PATH, including Fix with Claude with its recheck, and Review with Claude. An account with no usable `claude` (a test setup with none on the search list) shows Ask Claude as unavailable with the reason, and `celador ask` exits non-zero.
10. Pause: a CPU burner started while paused opens nothing. After Resume it opens a warning. A 1-minute test pause ends by itself.
11. Quit: the daemon and the app exit and stay down, including across a reload of the launchd job and a `--login` start of the app. `celador start` and opening the app each bring them back. In dev mode, test this with a launchd job in the user's own domain.
12. Profile: from fixture digests, a program far above its own normal opens a warning while a heavy-but-usual one doesn't; a chronic condition shows once; "This is normal" closes a finding and it reopens when the program goes 2x past that level; samples under an open finding don't move that program's metric, and do move others.
13. Tiers: fixture processes land in the right tier (an Apple system service, a signed app's helper, an updater for an unused app, a login item with no program, a system-named process outside the system folders, an unsigned program run from a temp folder). A catalog.local.json verdict overrides the default, a stale verdict doesn't, a verdict with an unknown context predicate is refused, and editing catalog.json changes a tier without a rebuild. A WTF item opens a warning and an iffy item info, and neither turns the icon red.
14. Budgets: the four scenarios in "Hard constraints" (normal, warning, log storm, slow client), measured as defined there.
15. Screen signal: show, without hanging the Mac, that the signal goes missing when WindowServer doesn't answer. A test-only stand-in for the WindowServer query that stops answering makes the app miss the ping while it stays responsive, and a `sample` of the app during a real query shows it waiting on a reply from WindowServer. Never stop, slow or signal WindowServer itself. If this can't be shown safely, that is reported and the owner decides whether the screen signal counts toward confirmation.
16. Config: editing the dev config.json changes a threshold without a restart; an invalid edit keeps the last good config and shows "not applied".

### Gates

- Tests and automated agents never click, type or take focus. Menu actions are exercised through `celador act`. The menu itself is checked with an offscreen render to PNG (a snapshot mode in the app) or `screencapture -x`.
- Observation first. The record, the checks, unknown handling, postmortem classification, Celador's own health and the budgets are proven before anything acts on its own.
- Automatic rescue last. The installed daemon stays in `observe` until all of these hold:
  - the emergency decision table, the false-positive negatives (heavy build, missed screen ping only, Celador degraded, clean shutdown, permission failures, respawning services, the kill limits, a failed flush, no group above the floor) and live tests 7 and 15 pass
  - the installed daemon has run in `observe` on the real machine for at least 7 days (default), counted as in "Build order", with no confirmed emergency during normal use that its record shows was wrong
  - true-positive evidence, one of: a real suspected or confirmed emergency recorded in `observe` whose record shows the decision was right (the signals match what the owner saw, and the groups it would have stopped were the ones holding the pressured resource); or the owner's explicit sign-off to switch without one
- Switching to `act` is the owner's action, never an automated one. The final verification doesn't switch it. It reports the gate results, says which kind of true-positive evidence exists or that none does yet, and gives the owner the one command: `sudo /usr/local/libexec/celadord set-config emergency.mode act`. The README records the switch, its date, and which of the two kinds of evidence it rested on.
- After each install or update: confirm, without sudo, that the daemon is up (`celador status`), that it reports CPU and memory for root processes and for every configured account, and that anything it can't read shows as not readable. Once the app is installed, take a `screencapture -x` of the menu bar, with no clicks.
- Noise. On the installed daemon during normal use, after 30 minutes, report every open warning and its cause (after the first install, and in the final verification). The leftover-dev-process and long-running rules must produce none for known-legitimate processes: launchd jobs, tmux, screen and nohup sessions, an agent gateway and its workers, shells. Any other warning on a healthy day is reported with its cause and either fixed or proposed as a threshold change.
- Commit a README (install, update, uninstall, config reference with every default and what it means, check catalog, measured budgets, emergency mode) and an uninstall script.

## What the final verification reports

Binary sizes; measured CPU (percent of one core) and footprint for the daemon and the app per scenario, with sample latency percentiles and the workload measured; the system log stream's cost and whether it shipped on; housekeeping pass cost; which unit and live tests passed and which couldn't be run; how contributor groups are formed on this OS (which of the four ways works for which processes); the screen signal's verification (live test 15); the emergency mode shipped and the gate results behind it (days in `observe` so far, and which kind of true-positive evidence exists, if any); the findings and suggestions open on the real machine after 30 minutes, with the cause of every open warning; anything shown as not readable; suggested threshold changes.

## Out of scope for v1

More than one Mac per install, a history graph window, alerts to a phone or any other device, fixes without the owner's click other than the emergency response, Claude running without the owner asking.

## Design decisions

The decisions the rest of this document follows from:

1. Rust, with almost no dependencies.
2. Runs as root and sees every user's processes.
3. The menu bar lists things to fix. Housekeeping suggestions are part of it, with Tidy doing the deleting.
4. A hung machine is an emergency: on a confirmed emergency Celador stops the largest contributors to the pressured resource, within limits.
5. Menu bar icon only, in every configured account. It starts at login, and the owner can pause it or quit it.
6. Claude is the judgment layer, run only when the owner asks. Celador observes, collects evidence, flags and runs the bounded emergency response; Claude, when asked, determines what is normal and safe, diagnoses, fixes on request, verifies, and saves verdicts that later checks use. The owner overrides Claude.
7. Nothing of the owner's is protected in an emergency by default, the agent gateway included; protection is an explicit list.
8. Tidy takes an outside-paths list as data, so new paths need no rebuild.
9. Celador can be paused and quit. It is never forced to run.
10. Celador builds one consistent profile of what is normal and abnormal for this machine.
11. No waiting period. Celador flags things and proposes cleanup on day 1.
12. Celador thinks like a sysadmin: every process is typical, probably okay, iffy or WTF.

## How the design changed

The first draft was audited twice before any code was trusted, and then rewritten a third time against the incident report. The changes are the most useful part of the history, because each one is a place where the obvious design was wrong.

### First audit

- Claude became the judgment layer instead of an occasional helper, with verdicts that have a subject, a scope, evidence, invalidation rules and a place in the precedence order.
- The emergency got a suspect/confirmed split, signals from independent sources, and hard limits (per step, per incident, cooldown, no-progress stop).
- The monitor itself got robustness rules: one event thread that never blocks, fixed queues that drop and count, bounded work per wake, non-blocking sockets, and Celador's own health reported apart from the machine's.
- Swap stopped being a percentage (macOS allocates it on demand) and became three separate things: pressure, growth and activity, and disk headroom.
- The root boundary was spelled out: a fixed command list, peer-credential checks, and actions only on targets Celador inventoried, re-checked just before acting.
- The profile got time weighting, per-metric exclusion while a finding is open, outlier days and a cap; the postmortem got an evidence table instead of "no clean stop means crash"; housekeeping got confirmed vs uncertain evidence and per-account routing; budgets got definitions and scenarios.

### Second audit

1. Emergency contributors are groups of processes (launchd coalitions first), not single processes: a VM's memory sits in an Apple helper under /System, a simulator is hundreds of small processes.
2. The screen signal goes through WindowServer, not just "the app answered".
3. The gate to `act` needs true-positive evidence, not only the absence of false positives.
4. A program's tier is not a finding's severity; a healthy day shows a plain icon.
5. The config has one place and one owner, and nothing automated changes it.
6. Contradictions were removed (catalog vs local verdicts, the user in the fingerprint, a closed list of verdict context predicates, Claude's path per account).
7. Install early, so the recorder is running while the rest is built.
8. CPU-only emergencies suspend (SIGSTOP), reversibly, instead of killing: a suspended process frees no memory, but it frees the CPU without losing work.

### Third revision: the incident report

From [docs/incident-2026-11-17.md](docs/incident-2026-11-17.md):

1. The screen kept working; what wedged was the agent gateway and its agents, on battery in Low Power Mode, after a burst of about 600 new processes a second. No memory pressure was recorded that day; only Nov 15 was a memory-pressure event; most crash reports came from simulators. The cause is still not known, and the "Why" section says so.
2. What failed was the agent stack, not the screen, so it is caught by a gateway check that opens a finding and never triggers the emergency response. The definition of hung and the bounded response are unchanged.
3. A wedged gateway still accepts TCP connections, so the check needs an HTTP answer within 2 s or a fresh heartbeat, not a connect.
4. Most JetsamEvent reports are not memory pressure: only reports with system memory kill reasons count as distress.
5. Switching accounts was the user's way out of the trouble, and a 60 s grace after every switch would have blinded Celador for most of the incident. An account change now resets only the screen signal, for 15 s, and repeated switching is recorded as evidence.
6. Power state and process churn weren't recorded anywhere; now the record has the power source, Low Power Mode, the new-process rate and account switches, and the postmortem window includes the gateway's last heartbeat.
7. VMs and a local LLM server hold more memory than the first draft assumed: the contributor rules use real VM sizes, the respawn rule covers a `KeepAlive` server, and an idle holder is an info suggestion.
