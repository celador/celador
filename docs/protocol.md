# Celador socket protocol (v1)

The daemon (`celadord`) and its clients (the `celador` CLI, Celador.app) talk
over one Unix socket. The menu bar app is built against this file. The
code is `crates/core/src/protocol.rs` (the command list and parsing) and
`crates/celadord/src/server.rs` (the handlers).

## Transport

- Socket: `/var/run/celador.sock`, owned `root:admin`, mode `660`. Dev mode:
  `<data-dir>/celador.sock`, mode `600`, owned by the user running the dev daemon.
- Installed, the socket is created by launchd (socket activation, `Sockets` key
  `Listeners` in `ai.elier.celador.plist`): connecting starts the daemon.
- One JSON object per line (UTF-8, `\n`-terminated), both ways.
- Limits (config): a line longer than `max_line_bytes` (64 KB) closes the
  connection; at most `max_clients` (32) clients; each client has an outbound
  buffer of `client_outbuf_bytes` (1 MB). A client that stops reading is
  dropped when its buffer fills. It should reconnect and `subscribe` again to
  get a full state.

## Caller check

On every connection the daemon reads the peer's uid (`LOCAL_PEERCRED`). Only
uids in the config's `allowed_uids` (for example 501 `alice`, 502 `bob`) may talk
to it. Anyone else gets one error line and the connection is closed:

```json
{"id":null,"ok":false,"error":"user 503 may not use Celador"}
```

Every action records which uid asked for it in events.log
(`... (asked by user 501)`).

## Requests and replies

Request: `{"id": <any>, "cmd": "<name>", ...fields}`. The `id` comes back in the
reply. Reply:

```json
{"id":7,"ok":true,"data":{...}}
{"id":7,"ok":false,"error":"plain reason"}
```

Replies may arrive out of order: reads of the record and the logs (`events`,
`top`, `record`, `postmortem`) and startup-item changes (`disable_item`,
`enable_item`, `act disable/re-enable`) are answered when the I/O or helper
thread finishes. Match replies by `id`. Pushes (below) have a `type` and no
`id`.

While Celador is off (after `quit`), a connection wakes the daemon only long
enough to answer: `start` turns it back on; anything else gets

```json
{"id":1,"ok":false,"off":true,"error":"Celador is off. Run `celador start` (or open Celador.app) to turn it back on."}
```

## The command list (fixed)

Nothing else is accepted: unknown commands, extra verbs and command strings are
refused. No command changes the config (`config.json` is root's; the owner changes it
with `sudo /usr/local/libexec/celadord set-config KEY VALUE`).

| cmd | fields | data |
|---|---|---|
| `hello` | `role`: `"app"` or `"cli"` | `version`, `protocol` (1), `dev`, `root`, `commands`, `ping_s`. `role:"app"` also subscribes and makes the client eligible for pings. |
| `subscribe` | | the full state (as `status`); state and events are then pushed |
| `pong` | `seq`, `main_late_ms` (how late the app's main thread was) | no reply |
| `status` | | the state object (below) |
| `findings` | `level` (debug/info/warning/error, default info), `closed` (bool) | array of findings |
| `events` | `since_s` (86400), `level` (info), `limit` (500) | array of events |
| `top` | `since_s` (1800) | `samples`, `by_cpu`, `by_mem` (from ring.bin); `series` and `groups` (below), for the menu bar panel |
| `record` | `since_s` (1800), `format`: `"md"` or `"json"` | `{"markdown"}` or the samples |
| `postmortem` | `last` (bool, default true) | `{"path","markdown"}` or `{"files"}` |
| `checkup` | | `areas` [{`area`, `items` [{`status`: ok/unknown/warning/error, `text`}]}], `suggestions`, `housekeeping` (below), `errors`, `warnings`. Starts a fresh tier pass and housekeeping pass and answers when the pass is done (at most 45 s; then with the last pass and a `note`). |
| `act` | `finding`, `action`, `arg` | depends on the action (below) |
| `force_quit` | `pid`, `start_us` | `result`. The pid must be in the daemon's current process table with that start time; it is re-read (start time, path, user) right before SIGKILL. |
| `resume_group` | `group` (name or key) | `group`, `results` (one line per process) |
| `force_quit_group` | `group` | `group`, `results` |
| `disable_item` | `label` | `result` (after launchctl bootout) |
| `enable_item` | `label` | `result` (after launchctl bootstrap) |
| `ignore` | `fingerprint` (`check\|program\|user\|label[\|condition]`, `*` globs) | `rule`, `closed` |
| `ignores` | | `default`, `user` |
| `snooze` | `finding`, `secs` (3600) | `until_ms` |
| `approve`, `dismiss` | `finding` | as `act <id> approve` / `act <id> dismiss` (below) |
| `handoff_done` | `finding`, `ok` (bool), `output` | `result`. The owning account's Celador reports what its `tidy paths add` said for an approved leftover handed to it. Refused from any other account. |
| `note` | `finding`, `by`: `claude` or `fix`, `text` (≤ 500 chars) | `result`. A note shown on the finding: Claude's one-line assessment, or what Fix with Claude did. Celador's own state only; it changes nothing else. |
| `ask_bundle` | `finding` | everything Celador knows about the finding, for Ask Claude: `finding` (with `suggestion`, `notes`, `verdict`), `machine_level`, `process` (pid, path, args, ancestors, CPU, memory, launchd job), `inventory_item` (with `catalog_entry`, the app's last-opened date), `suggestion`, `verdict_subject` and `verdict_checks` (what a verdict on it is saved under), `verdicts` about it, `system`, `config`. Read only. |
| `save_verdict` | `verdict` (object, below) | `verdict` (id), `summary`. The daemon validates the shape and is the only writer of `catalog.local.json`. |
| `revoke_verdict` | `verdict` (id) | `result` |
| `verdicts` | `stale` (bool) | array of verdicts, each with `summary` and `holds` |
| `inventory` | `tier` (typical, probably_okay, iffy, wtf; default all), `per_tier` (at most this many rows of each tier; default all) | the inventory (below). Answered after a fresh tier pass (it rescans the launchd folders first), so it can take a second. |
| `profile` | `format`: `"md"` or `"json"`, `program` (substring of the path, or the name) | `{"markdown"}` or the profile report (below) |
| `chronic` | | `chronic` (the Chronic list), `open` (open findings shown as chronic), `not_chronic` (fingerprints the owner marked not normal) |
| `recheck` | `finding` | `result`; the checks run at once and the finding closes when its check passes |
| `pause` | `until`: `1h`, `tomorrow`, `until-resumed`, or a duration (`90s`, `30m`) | `paused_until_ms` (null: until resumed), `label` |
| `resume` | | `result`: `resumed` / `not paused` |
| `quit` | | `result: "quitting"`; then a `quit` push to every client, and the daemon exits 0 |
| `start` | | `result`: `started` (it was off) / `already running` |

Dev mode only (`celadord run --dev`): `dev_register` (`pids`: test processes the
emergency response may act on) and `dev_inject` (`signal`: memory, cpu, screen,
starved, reports, pressure or all; `on`: bool). `pressure` makes the memory
pressure read as critical, so the memory_pressure check opens its error (with
its top groups) and the memory signal sees it too; `memory` is the emergency
signal alone.

### `act` actions

`force-quit` (a process finding), `resume <group>` / `force-quit <group>` (a group
Celador suspended; the `suspended` finding's own group when `arg` is empty),
`disable`, `re-enable [label]`, `ignore`, `snooze [1h|24h]`, `recheck`, and
the owner's verdicts:

- `normal` ("This is normal") on a finding about a program or launchd job: saves
  a scoped verdict (the program's path, user and signing identity, or the job's
  label and plist; the check family; the level it was judged at) and closes the
  finding. It opens again past `verdict_factor` (2x) that level, or when the
  identity changes (another signing team or identifier, a changed cdhash of an
  unsigned or ad-hoc program, another path or user, a changed plist). The
  verdict is then stale (kept, no longer applied). Refused for machine-level
  findings (memory pressure, swap, disk, load, emergencies): verdicts never hide
  them.
- `not-normal` on a finding: saved; the finding stays. On a profile entry (`p…`
  id from `profile`) with `arg` = `cpu`, `memory`, `threads`, `open-files` or
  `disk-i/o` (default memory): that program at half its typical value or more is
  a warning. On a chronic entry (`c…`): that condition is a warning again every
  time.

Suggestions (`startup_item`, `unused_app`, `app_leftover`, all info) take
`approve` and `dismiss`:

- `approve` on a startup item: as `disable` (launchctl bootout, the plist moved
  byte for byte with a metadata record to `disabled/`); `re-enable` puts it back.
  The housekeeping pass looks again 5 s later and closes the finding.
- `approve` on an unused app: refused while any process runs from inside it;
  otherwise the app is checked again on the helper thread (same device and inode,
  not a symlink, still in an app folder, same bundle id) and moved to the
  approving account's Trash (dev: `<data>/Trash-<uid>/`). `result` says where.
- `approve` on a leftover (confirmed only; an uncertain one is refused: Ask
  Claude or Dismiss): every path is checked again (device and inode, no symlink,
  still orphaned), then the approval is recorded and handed to the owning
  account's own Celador: in the reply's `handoff` when the approving client is
  that account, else as a `handoff` push to that account's app. With neither,
  it stays pending and the suggestion's `pending` says why ("approved, waiting
  for bob"). It is never run by the daemon, never as root, never given
  to another account. The client runs each `calls` entry as
  `tidy <args...>` (always `paths add <path> --mode once --reason <text>
  --source celador`) and reports with `handoff_done`; the finding closes on
  success, and a failure leaves the approval pending with tidy's reason.
- `dismiss`: closes it; it stays away while it is the same thing (the plist's
  job (label and plist), or the same folders (path, device and inode).

A handoff:

```json
{"finding":"f26","account":"alice","calls":[["paths","add","/Users/alice/Library/Caches/org.x.app","--mode","once","--reason","Celador: left over from org.x.app (no longer installed); approved by alice on 2026-11-18 01:15:12","--source","celador"]]}
```

`normal` and `not-normal` also take an inventory item id (`i` + 8 hex, from
`inventory`) in place of a finding id: the verdict is saved on the item's subject
for the `tier` check, so a typical or probably-okay item with no finding can be
judged too. "This is normal" on an item lowers it to Probably okay at most;
"Not normal" raises it to WTF. Neither is ever a machine-level verdict.

### A verdict (`save_verdict`, `verdicts`)

```json
{"by":"owner|claude","value":"normal|chronic|not-normal|safe-to-remove|needs-owner",
 "subject":{"kind":"program","path":"/opt/x/bin/y","uid":501,"team":"ABCDE12345","ident":"com.x.y","cdhash":""}
   | {"kind":"launchd","label":"com.x.agent","plist":"/Library/LaunchAgents/com.x.agent.plist","plist_hash":"…","program":"…"},
 "scope":{"checks":["hog","unusual_memory"],"context":["alongside /Applications/Xcode.app/Contents/MacOS/Xcode","launchd com.x.agent","account alice"],
          "bound":18700,"bound_text":"18.3 GB","metric":"","finding":"f12"},
 "evidence":{"observed":18700,"reasoning":"…","model":""},"version":"0.1.0"}
```

Replies add `id`, `at_ms`, `stale` (`{"why","at_ms"}` or null), `revoked`. A
context is a closed list of predicates the daemon evaluates; a verdict applies
only while its context holds and stays valid when it doesn't. The owner's verdicts
beat Claude's; both rank below the emergency safety rules and above the
catalog, the learned profile and the fixed thresholds.

### The profile report (`profile`, json)

`days` (kept digests + today), `judged_days` (complete days the checks use),
`dates`, `hours` (machine hours of samples), `today_hours`, `learning_day`
(1-28), `programs` [{`id`, `path`, `name`, `uid`, `hours`, `days_seen`,
`first_date`, `last_date`, `status` (`judged` / `provisional`: under 24 h),
`metrics` {`CPU`, `memory`, `threads`, `open files`, `disk I/O`: {`p50`,
`p95`, `hours`, `max`, `mean`}}, `copies`, `lifetime_s`, `exits`, `presence`,
`long_running`, `unknown_hours`, `restarts_per_day`, `crashes_per_day`,
`under_finding` [{`metric`, `hours`, `max`}]}], `machine` {night, morning,
afternoon, evening: {load, pressure, swap used, swap-outs, processes, disk
free: {…}}}, `disk_trend_pct_per_day`, `chronic` [{`id`, `fingerprint`,
`check`, `program`, `uid`, `title`, `days`, `of_days`, `typical`, `source`,
`machine`}], `chronic_open`, `seeds` (day-1 history from macOS, each item with
its `source`), `items`, `evicted`, `dropped_days`, `computed_ms`. Units: CPU in %
of one core, memory in MB, disk I/O in MB/s. p50/p95 are estimates accurate to
about one histogram bin (±5%); null means unknown, never 0.

## Pushes (daemon to subscribed clients)

```json
{"type":"state", ...the status object...}
{"type":"event","t":1794952565209,"level":"warning","kind":"open","id":"f1","fingerprint":"hog|python3.14|501|","msg":"..."}
{"type":"ping","seq":42,"timeout_s":10}
{"type":"handoff", ...a handoff (above)...}
{"type":"quit"}
```

- `state`: sent whenever something visible changes (a finding opens, changes
  level or closes, a pause, an emergency phase change, a config change).
- `event`: every info-and-above event as it is logged.
- `quit`: Celador was quit; the app exits 0 (launchd doesn't restart it after a
  clean exit).

### The ping (the screen signal)

Every `ping_s` (10 s) the daemon sends `{"type":"ping","seq":N}` to every client
that said `hello` with `role:"app"`, except while paused or off. The app must,
before answering:

1. make one small read-only query that only WindowServer can answer, off the
   main thread, at most one at a time, with an 8 s timeout (candidate:
   `CGWindowListCopyWindowInfo` for its own status-item window); if a query is
   still stuck, it does not start another one and does not answer;
2. answer `{"cmd":"pong","seq":N,"main_late_ms":M}` where `M` is how late its
   main thread ran a timer scheduled for the ping.

A ping not answered by the next one counts as missed. Two missed pings in a row
from the app whose uid owns `/dev/console` is the screen signal. Apps in
background sessions are pinged and recorded but don't count; no app in the
console session makes the screen signal unavailable. `main_late_ms` over 2 s
with pongs arriving marks Celador degraded, not the screen signal.

### The panel's data (`top`)

The menu bar panel asks for `top` with `since_s: 3600` when it opens (and at
most every 15 s while it stays open, never on a timer while closed):

```json
{"samples":240,"by_cpu":[...],"by_mem":[...],
 "series":{"ncpu":18,
   "sys":[{"t":1794950000000,"load":5.2,"mem_used_mb":41000,"mem_total_mb":65536,"swap_used_mb":576,"disk_free_mb":216000,"disk_free_pct":27.6}],
   "cpu":[{"t":1794950000000,"pct":12.4}]},
 "groups":{"cpu":[{"name":"Xcode","uid":501,"account":"alice","n":1,"cpu":912.0,"mem":4294967296,"path":"/Applications/Xcode.app/Contents/MacOS/Xcode",
                   "procs":[{"pid":1200,"start_us":1794940000000000,"name":"Xcode","uid":501,"cpu":912.0,"mem":4294967296}],"procs_n":1}],
           "memory":[...],"processes":939,"not_readable":0}}
```

- `series.sys`: the record's system samples over `since_s`, evenly
  downsampled to at most 120 points; any value not read is null.
- `series.cpu`: per process record, the recorded processes' CPU summed, as a
  percent of all cores (`ncpu`; null when no system record says how many).
  The record keeps the top 15 processes by CPU, memory and disk I/O, so this
  is close to the machine's total when it is busy and a little under it when
  the load is spread thin.
- `groups`: the live contributor groups (SPEC "Contributor groups") of every
  account and root, merged by name and account as in the findings' "top:"
  lists: the top 16 by CPU (`cpu`: percent of one core, summed over the last
  60 s) and by memory (`mem`: summed footprint, bytes). `path` is the first
  group owner's program; the panel shows the app's icon when it is inside a
  bundle. `not_readable` counts processes whose usage the kernel refused
  (another user's, when the daemon isn't root).
- Each group's `procs`: the processes of it that `force_quit` would accept,
  biggest first by that list's resource (`cpu` list: CPU; `memory` list:
  footprint), at most 8, each `{"pid","start_us","name","uid","cpu","mem"}`
  (`cpu`/`mem` null when not readable); `procs_n` is how many there are in
  all. Members on the never-kill or protect list are left out (a group with
  none, such as WindowServer or kernel_task, has an empty list), as are
  processes of accounts Celador doesn't watch other than root; in dev mode
  only processes the test harness registered. The panel's hero offers "Force
  quit <group>…" for a machine-level finding from this list, one
  `force_quit {pid, start_us}` per confirm row; there is no group command
  for it (`force_quit_group` is only for groups Celador suspended).

### The inventory (`inventory`)

```json
{"t_ms":0,"pass_ms":17.4,"total":811,"rows":710,"unknown":0,
 "counts":{"typical":727,"probably_okay":76,"iffy":6,"wtf":2},
 "catalog":{"path":"/usr/local/share/celador/catalog.json","entries":78,"loaded_ms":0,"error":null},
 "notes":["network listeners not readable for 343 processes of other users (needs root; ...)"],
 "items":[{"id":"i4448ce3e","tier":"iffy","base_tier":"iffy","unknown":false,"catalog":"cloudflared",
   "what":"cloudflared, a Cloudflare Tunnel","why":"Known to Celador (cloudflared). Its launchd job's last run ended with exit 1 → iffy.",
   "name":"cloudflared","path":"/opt/homebrew/Cellar/cloudflared/2025.11.1/bin/cloudflared","user":"alice","uid":501,"users":["alice"],"count":1,
   "label":"com.cloudflare.cloudflared.tunnel","plist":"/Users/alice/Library/LaunchAgents/....plist",
   "starts":"launchd job ... (/Users/alice/Library/LaunchAgents, starts at load)","running":true,"mem":22741784,
   "signer":"ad-hoc / unsigned","listens":"127.0.0.1:20241","finding":"f7",
   "actions":["force-quit","disable","not-normal","normal"],
   "verdict":null,"subject":{"kind":"program","path":"...","uid":501,"team":"","ident":"","cdhash":"d6dd..."}}]}
```

- One item per running program (path and user) and per launchd job in the
  scanned folders. A job's process is the job's item (matched by launchd's own
  pid, or a direct child of launchd running the job's program or script);
  children of a job's process are items of their own, started `under` it.
- `rows` is how many items are in `items`: rows that are the same program, job
  and judgement in several accounts are merged (`users`, `count`). Sorted by
  tier (WTF first), then memory.
- `base_tier` is the catalog-and-signals tier; `tier` is after the verdicts.
  `verdict` is `{"id","by","value","holds","why"}` or null; a verdict that no
  longer holds (stale, or its context doesn't hold) is shown but not applied.
- `unknown` is true when no catalog entry matched ("unknown to Celador").
- `finding` is the open tier finding's id (WTF: warning, iffy: info), or absent.
- When the reply would exceed the client buffer, the typical rows are left out
  and a note says so; `celador inventory` then asks for `tier: typical` on its own.
- `per_tier: N` keeps the N biggest rows of each tier (the menu bar app asks
  for 25, what its menu shows: the whole list is ~0.5 MB of JSON on a real
  Mac). `row_counts` has each tier's rows before the cut; `counts` its items.
- `mem` is the footprint in bytes (null when not readable); `listens` is
  `addr:port` list or absent. A process whose listeners couldn't be read
  makes its row's `listens` "not readable", whoever owns it. The notes count
  them: "not readable for N processes of other users (needs root …)" from an
  unprivileged daemon, "couldn't be read for N processes (exited during the
  pass or refused)" for the rest (as root: all of them).

### Tier findings

Check `tier`. A WTF item opens a warning, an iffy item an info finding; typical
and probably okay are inventory only. A tier finding never makes the icon red.
The title is `WTF: <what> — <reason>` or `Worth a look: <what> — <reason>`; the
detail carries the full why. Actions: `force-quit` (a running process), `disable`
(a job whose plist isn't under /System), `not-normal`, `normal`, `ignore`,
`snooze`. Its fingerprint is `tier|<name>|<user>|<label>` (so `ignore` takes the usual
globs); it closes when the item goes away or its tier drops below iffy.

### Process and launchd findings

- `hog` (a program holding more than `hog_mb`): actions `force-quit`,
  `not-normal`, `normal`, `ignore`, `snooze`. An interpreter (python, node,
  ruby, perl, bash, …) is named with what it runs: `python3.14
  (mlx_lm.server) holds 18.7 GB of memory`. The fingerprint stays
  `hog|<name>|<user>|`.
- `launchd_loop` (`launchd job <label> keeps failing (<status>)`): only when
  launchd started the failing job again at least twice within
  `launchd_stable_s` (two new pids, or launchd's run counter from `launchctl
  print` grown by 2). A job that failed once and isn't relaunched (penalty
  box, `spawn failed`) is not a loop. No `launchd_loop` opens for a label an
  open tier finding covers; the tier finding is the one that stays.
- Crash and hang reports: a report is news once, when its file first appears
  after the daemon started. Reports dated before the start are history (the
  profile's seeds count them).

## The state object (`status`, `subscribe`, `state` push)

```json
{
  "version": "0.1.0", "dev": false, "root": true,
  "icon": "plain|yellow|red|paused",
  "health": "ok|info|warning|error",
  "paused": false, "paused_until_ms": null,
  "status_line": "load 5.2 · memory normal · swap 576 KB steady · disk 28% free",
  "system": {"t_ms":0,"load":[5.2,4.5,4.3],"ncpu":18,"pressure":"normal","thermal":"nominal","swap_used":589824,"swap_trend":"steady","disk_free_pct":27.6,"mem_used":0,"mem_total":0,"cpu_pct":12.4,"disk_free":226492416000,"power":"AC power","low_power":false},
  "counts": {"error":0,"warning":1,"info":0},
  "open": [ {finding}, ... ],
  "celador": {"state":"ok|degraded","why":["..."]},
  "emergency": {"mode":"off|observe|act","state":"none|suspected|confirmed","signals":["..."],"unavailable":["..."],"summary":null,"injected":false},
  "suspended": [{"group":"Xcode","key":"coalition:1234","since_ms":0,"processes":[{"pid":1,"name":"xcodebuild","uid":501}]}],
  "act_gate": {"days_in_observe":2.5,"days_needed":7,"observe_since_ms":0,"emergencies_in_observe":0},
  "last_emergency": null,
  "top_cpu": [{"pid":1,"name":"x","uid":501,"cpu_pct":12.5,"mem_mb":300}],
  "top_mem": [...],
  "recent_events": [ {event}, ... ],
  "processes": 939, "restricted": 0, "not_readable": ["..."],
  "inventory": {"t_ms":0,"counts":{"typical":727,"probably_okay":76,"iffy":6,"wtf":2},"unknown":0,"total":811,"catalog_entries":78,"catalog_error":null},
  "profile": {"days":3,"learning_day":4,"hours":71.5,"today_hours":6.2,"programs":512,"provisional":40,"today_programs":780,"chronic":2,"verdicts":1,"computed_ms":0,"seeded":true,"fold_us":120},
  "self": {"pid":1,"cpu_ms":45,"footprint":3880000,"uptime_s":4,"p95_sample_ms":8,"last_tick":{"t_ms":0,"total_us":7100,"slowest_part":"sample","slowest_part_us":6000,"parts_us":{"sample":6000,"prof_fold":300,"record":50,"launchd":0,"checks":600,"findings":150}},"slowest_tick":{"...":"the same, for the slowest tick since start"},"io_queue":0,"io_dropped":0,"clients":1,"log_stream":true,"log_files":51}
}
```

Any value that couldn't be read is `null` (or `"unknown"` in text), never 0.
`system.cpu_pct` is the CPU in use now: every readable process with a
measured rate, summed, as a percent of all cores (null before the second
process sample). `power` is `AC power`, `battery` or `UPS`, null when not
read; `low_power` is null when not read.
`icon` is `red` for an open error, `yellow` for an open warning or a suspected
emergency with a distress signal, `plain` otherwise; `celador_health` (Celador's
own degradation) never colours the icon and is shown apart (`celador`).

### A finding

```json
{"id":"f12","fingerprint":"runaway_cpu|node|501|","check":"runaway_cpu","program":"node","label":"",
 "level":"warning","title":"node using 99% CPU for 10m","detail":"pid 4242 · user 501 · /opt/homebrew/bin/node · started ...",
 "pid":4242,"start_us":1794950000000000,"uid":501,"metric":99.0,"duration_s":600,
 "actions":["force-quit","ignore","snooze"],"opened_ms":0,"seen_ms":0,"closed_ms":0,"close_reason":"",
 "ttl_s":0,"snoozed_until_ms":0,"count":1,"age_s":620,"snoozed":false,"area":"Processes",
 "paused_since_ms": 0}
```

A suggestion also carries `suggestion`: `kind` (startup_item/unused_app/app_leftover),
`sure` (confirmed/uncertain) and `why_sure`, `targets` [{`path`, `size`}],
`size`, `app`, `app_id`, `label`, `plist`, `account`, and, once approved,
`approval` and `pending`. Any finding may carry `notes` [{`by`, `text`,
`t_ms`}] (Claude's one-line assessment, Fix with Claude's result) and `verdict`
{`id`, `by`, `value`, `holds`, `line`} (the newest verdict saved from it).

The checkup's `housekeeping`: `suggestions` (as above), `at_login` (jobs that
start at every login and stay running: `label`, `what`, `user`, `mem`, `tier`,
`plist`), `last_use_unknown` (apps with no last-opened date: never called
unused), `not_readable`, `pass` (`last_ms`, `running`, `wall_ms`, `cpu_ms`,
`helper_cpu_ms`, `footprint_before`/`after`, `apps`, `candidates`,
`entries_walked`, `capped`, `spotlight`), `approvals` (not yet done).

`paused_since_ms` is present only while Celador is paused. `uid` is -1 for
machine-level findings. A `suspended` finding's `label` is the group key and its
actions are `resume` and `force-quit`.
