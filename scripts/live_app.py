#!/usr/bin/env python3
"""Celador.app live tests (card 3), dev mode, no sudo, no clicks.

    scripts/live_app.py states     # healthy / warning / error / paused: snapshots to docs/app/
    scripts/live_app.py t15        # live test 15: the screen signal through WindowServer
    scripts/live_app.py quit       # the app's part of live test 11 (quit, --login while off, open = start)
    scripts/live_app.py budget [M] # the app idle: CPU and footprint over M minutes (default 10)
    scripts/live_app.py hero       # the panel hero's "Force quit <top group>…" under memory pressure
    scripts/live_app.py all        # states, t15, quit
    scripts/live_app.py cleanup

The dev daemon and the dev app both run as launchd jobs in this user's own
GUI domain (gui/<uid>/ai.elier.celador.test.daemon and ...test.tray), like the
installed ones. The app's only GUI is its status item. Every fixture is small
and lives under the scratch folder; everything is unloaded at the end.
The WindowServer is never stopped, slowed or signalled: live test 15 uses a
test-only stand-in for the query (a file the app waits on), and `sample` of
the app's own process during real queries.
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import time

os.environ.setdefault("CELADOR_LIVE_DIR", os.path.expanduser("~/Library/Caches/celador-dev/live-app"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_tests as L  # noqa: E402

REPO = L.REPO
DOCS = os.path.join(REPO, "docs", "app")
APP_LABEL = "ai.elier.celador.test.tray"
APP_PLIST = os.path.join(L.BASE, APP_LABEL + ".plist")
APP_LOG = os.path.join(L.BASE, "app.log")
STATUS = os.path.join(L.BASE, "app-status.json")
STUB = os.path.join(L.BASE, "ws-stub-hang")
REPORTS = os.path.join(L.BASE, "reports")
LOGS = L.LOGS
APP_BIN = os.path.join(L.REL, "celador-app")
log = L.log

# The real machine stays out of the way: thresholds no real process reaches,
# report and log folders that are fixtures, housekeeping on fixture folders.
APP_CONFIG = dict(L.CONFIG)
APP_CONFIG.update({
    "proc_interval_s": 15,
    "sys_interval_s": 5,
    "hog_mb": 1000000,
    "leak_min_mb": 1000000,
    "runaway_s": 86400,
    "report_dirs": [REPORTS],
    "log_globs": [LOGS + "/*.log"],
    "log_spike_per_min": 5,
    "log_spike_s": 60,
    "emergency_mode": "observe",
    # `celador start` after a Quit brings this test app back (dev: own account only).
    "tray_label": APP_LABEL,
})


def app_plist(args):
    L.write_plist(APP_PLIST, {
        "Label": APP_LABEL,
        "ProgramArguments": [APP_BIN, *args],
        "LimitLoadToSessionType": "Aqua",
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 2,
        "StandardErrorPath": APP_LOG,
        "StandardOutPath": APP_LOG,
    })


def app_pid():
    r = L.sh("launchctl", "print", f"{L.DOMAIN}/{APP_LABEL}")
    for l in r.stdout.splitlines():
        l = l.strip()
        if l.startswith("pid = "):
            return int(l.split("=")[1])
    return None


def app_last_exit():
    r = L.sh("launchctl", "print", f"{L.DOMAIN}/{APP_LABEL}")
    for l in r.stdout.splitlines():
        l = l.strip()
        if l.startswith("last exit code = "):
            return l.split("=", 1)[1].strip()
    return None


def start_app(extra=()):
    app_plist(["--dev-dir", L.D, "--test-status", STATUS, "--test-ws-stub", STUB, *extra])
    L.sh("launchctl", "bootout", f"{L.DOMAIN}/{APP_LABEL}")
    time.sleep(0.5)
    L.sh("launchctl", "bootstrap", L.DOMAIN, APP_PLIST, check=True)
    return L.wait_for(app_pid, 10, step=0.3)


def stop_app():
    L.sh("launchctl", "bootout", f"{L.DOMAIN}/{APP_LABEL}")


def app_status():
    try:
        with open(STATUS) as f:
            return json.loads(f.read())
    except Exception:
        return None


def wait_ping(after_seq=0, timeout=25):
    return L.wait_for(lambda: (lambda s: s if s and s["seq"] > after_seq else None)(app_status()), timeout, step=0.5)


def setup():
    L.CONFIG.clear()
    L.CONFIG.update(APP_CONFIG)
    if os.path.exists(L.BASE):
        cleanup(quiet=True)
        shutil.rmtree(L.BASE, ignore_errors=True)
    os.makedirs(REPORTS, exist_ok=True)
    os.makedirs(LOGS, exist_ok=True)
    # Suggestions (fixtures, as in live test 8): a removed app's leftovers
    # (confirmed), a name-only app-data folder (uncertain), an app last
    # opened 400 days ago, and a launchd plist whose program is missing.
    L.setup(fresh=False)
    for fo in ("Caches", "Application Support", "Preferences", "Containers", "Group Containers", "Logs", "Saved Application State", "HTTPStorages", "WebKit"):
        os.makedirs(os.path.join(L.HK_LIB, fo), exist_ok=True)
    L.fillf(os.path.join(L.HK_LIB, "Caches", "org.celadorgone.removed"), 2)
    L.fillf(os.path.join(L.HK_LIB, "Application Support", "org.celadorgone.removed"), 1)
    L.fillf(os.path.join(L.HK_LIB, "Application Support", "Celador Gone Tool", "Local Storage"), 2)
    dusty = L.mkapp(L.HK_APPS, "Dusty Test", "org.celadortest.dusty", mb=2)
    with open(os.path.join(L.D, "dev-app-use.json"), "w") as f:
        json.dump({dusty: int(time.time() * 1000) - 400 * 86400000}, f)
    label = "ai.elier.celador.test.hkghost"
    ghost = os.path.join(L.AGENTS, label + ".plist")
    L.write_plist(ghost, {"Label": label, "ProgramArguments": [os.path.join(L.HK, "Gone.app", "Contents", "MacOS", "Gone")], "RunAtLoad": False})
    L.sh("launchctl", "bootstrap", L.DOMAIN, ghost)
    # Restart so the first housekeeping pass (30 s after start) sees them.
    L.sh("launchctl", "kickstart", "-k", f"{L.DOMAIN}/{L.DAEMON_LABEL}")
    L.wait_for(L.is_up, 20, step=0.3)


def cleanup(quiet=False):
    stop_app()
    for f in (STUB,):
        try:
            os.remove(f)
        except OSError:
            pass
    L.cleanup(quiet=quiet)


def snapshot(prefix):
    os.makedirs(DOCS, exist_ok=True)
    r = L.sh(APP_BIN, "--snapshot", DOCS, "--prefix", prefix, "--dev-dir", L.D, timeout=120)
    out = (r.stdout + r.stderr).strip()
    log(f"$ celador-app --snapshot docs/app --prefix {prefix}: exit {r.returncode}\n{out}")
    return r.returncode == 0


def icon():
    return L.jcli("status")["icon"]


def open_warnings():
    st = L.jcli("status")
    return [(f["id"], f["level"], f["check"], f["title"]) for f in st["open"] if f["level"] in ("warning", "error") and not f.get("snoozed")]


def states():
    log("## Celador.app with the dev daemon: healthy, warning, error and paused, snapshots of each, and the live app's icon")
    oks = {}
    pid = start_app()
    first = wait_ping(0, 25)
    log(f"app pid {pid}; first ping handled: {first}")
    oks["app_answers_pings"] = bool(first and first["connected"] and L.wait_for(lambda: (app_status() or {}).get("pongs", 0) >= 1, 25, step=1))
    # Housekeeping's first pass is 30 s after the daemon's start.
    sugg = L.wait_for(lambda: len(L.suggestions()) >= 3 and L.suggestions(), 60, step=2)
    log("suggestions: " + "; ".join(f"{f['id']} {f['title']}" for f in (sugg or [])))
    oks["suggestions_open"] = bool(sugg)
    # Healthy: no warning or error. The fixtures (the ghost job is a WTF tier
    # item and a new startup item) or the real machine can still open one;
    # each is listed and ignored in this dev data folder only.
    ws = open_warnings()
    for (fid, lvl, check, title) in ws:
        log(f"  {lvl} open in the dev daemon: {fid} {check}: {title} -> ignored in the dev data folder for the healthy snapshot")
        fp = next(f["fingerprint"] for f in L.jcli("status")["open"] if f["id"] == fid)
        log("  " + L.cli("ignore", fp))
    time.sleep(2)
    ic = icon()
    log(f"daemon icon: {ic}")
    s = wait_ping((app_status() or {}).get("seq", 0), 25)
    log(f"live app icon after the next ping: {s and s['icon']}")
    oks["healthy_plain"] = ic == "plain" and bool(s and s["icon"] == "plain")
    oks["healthy_snapshot"] = snapshot("healthy-")
    # Warning: a log error spike on a fixture log (fixed rate: > 5 a minute
    # for 60 s).
    lf = os.path.join(LOGS, "fixture.log")
    t0 = time.time()
    def spike():
        with open(lf, "a") as f:
            for _ in range(3):
                f.write(f"{time.strftime('%H:%M:%S')} ERROR fixture error line for the menu bar test\n")
        return icon() == "yellow"
    got = L.wait_for(spike, 150, step=5)
    log(f"warning after {time.time() - t0:.0f} s: {[w for w in open_warnings()]}")
    s = wait_ping((app_status() or {}).get("seq", 0), 25)
    log(f"live app icon: {s and s['icon']}")
    oks["warning_yellow"] = bool(got) and bool(s and s["icon"] == "yellow")
    oks["warning_snapshot"] = snapshot("warning-")
    # Error: a new hang report for a test program (not WindowServer, so no
    # emergency signal) in the fixture report folder.
    name = f"CeladorTestApp_{time.strftime('%Y-%m-%d-%H%M%S')}_Mac.hang"
    with open(os.path.join(REPORTS, name), "w") as f:
        f.write('{"app_name":"CeladorTestApp","bug_type":"228","name":"CeladorTestApp"}\nfixture hang report for the menu bar test\n')
    got = L.wait_for(lambda: icon() == "red", 30, step=1)
    s = wait_ping((app_status() or {}).get("seq", 0), 25)
    log(f"error: daemon icon {icon()}; live app icon {s and s['icon']}; open: {open_warnings()}")
    oks["error_red"] = bool(got) and bool(s and s["icon"] == "red")
    oks["error_snapshot"] = snapshot("error-")
    # Paused.
    log("$ celador pause 1h: " + L.cli("pause", "1h"))
    time.sleep(1)
    ic = icon()
    # No pings while paused: the app's icon comes from the state push.
    s = L.wait_for(lambda: (lambda x: x if x and x["icon"] == "paused" else None)(app_status()), 15, step=0.5)
    log(f"paused: daemon icon {ic}; live app icon {s and s['icon']}")
    oks["paused_icon"] = ic == "paused" and bool(s)
    oks["paused_snapshot"] = snapshot("paused-")
    log("$ celador resume: " + L.cli("resume"))
    s = wait_ping((app_status() or {}).get("seq", 0), 25)
    log(f"after resume: live app icon {s and s['icon']}")
    oks["resumed"] = bool(s and s["icon"] in ("red", "yellow"))
    log(f"app log tail: {open(APP_LOG).read()[-600:] if os.path.exists(APP_LOG) else ''}")
    L.result("app states", all(oks.values()), json.dumps(oks))


def t15():
    log("## Live test 15: the screen signal goes missing when WindowServer doesn't answer (test-only stand-in), the app stays")
    log("##   responsive and starts no second query; a `sample` of the app during real queries shows the WindowServer wait")
    oks = {}
    if not app_pid():
        start_app()
    s0 = wait_ping(0, 25)
    log(f"before: {s0}")
    log(f"the query: CGWindowListCopyWindowInfo for window {s0 and s0['window']} (this app's status item; AppKit's number was {s0 and s0['appkit_window']}), entries returned: {s0 and s0['last_count']}")
    console = L.sh("stat", "-f", "%u", "/dev/console").stdout.strip()
    log(f"console uid {console}; this app's uid {os.getuid()} (only the console session's app is the screen signal)")
    q0 = s0["queries_started"] if s0 else 0
    # The stand-in: the app's query waits while this file exists.
    open(STUB, "w").close()
    t0 = time.time()
    seen = []
    def suspected():
        s = app_status()
        if s and (not seen or seen[-1]["seq"] != s["seq"]):
            seen.append(s)
        st = L.jcli("status")
        return st if st["emergency"]["state"] in ("suspected", "confirmed") and any("screen" in x for x in st["emergency"]["signals"]) else None
    st = L.wait_for(suspected, 45, step=1)
    log(f"with the stand-in stuck for {time.time() - t0:.0f} s: daemon emergency {st and st['emergency']}")
    oks["screen_signal"] = bool(st)
    # Keep it stuck through two more pings: the main thread keeps handling
    # them, and no second query starts.
    L.wait_for(lambda: len([x for x in seen if x["outcome"].startswith("not answered")]) >= 3 or (suspected() and False), 40, step=1)
    s = app_status()
    log("app, ping by ping, while stuck:")
    for x in seen:
        log(f"  seq {x['seq']}: {x['outcome']} (stuck {x['stuck_ms']} ms), main thread late {x['main_late_ms']} ms, queries started {x['queries_started']}, pongs {x['pongs']}")
    stuck = [x for x in seen if x["outcome"].startswith("not answered")]
    oks["missed_while_responsive"] = len(stuck) >= 2 and all(x["main_late_ms"] < 1000 for x in stuck)
    # Every stuck ping saw the same query count: no second query started.
    oks["no_second_query"] = len({x["queries_started"] for x in stuck}) == 1
    alive = app_pid()
    oks["app_alive"] = bool(alive)
    # Release: the stuck query returns late (no answer for it); the next ping is answered.
    os.remove(STUB)
    t1 = time.time()
    clear = L.wait_for(lambda: (lambda st: st if st["emergency"]["state"] == "none" else None)(L.jcli("status")), 60, step=1)
    s = app_status()
    log(f"released: emergency back to none after {time.time() - t1:.0f} s: {bool(clear)}; app: {s}")
    oks["recovers"] = bool(clear) and bool(s and s["pongs"] > (s0 or {}).get("pongs", 0) and s["late_answers"] >= 1)
    evs = [e for e in L.jcli("events", "--since", "10m") if "hang" in e.get("msg", "").lower() or "screen" in e.get("msg", "").lower()]
    for e in evs[-6:]:
        log(f"  event: {e.get('level')} {e.get('msg')}")
    # sample: real queries, one a second (app_ping_s 1 for this part only).
    cfg = dict(APP_CONFIG, app_ping_s=1)
    with open(os.path.join(L.D, "config.json"), "w") as f:
        json.dump(cfg, f, indent=1)
    time.sleep(4)
    out = os.path.join(L.BASE, "app-sample.txt")
    r = L.sh("sample", str(alive), "20", "1", "-file", out, timeout=60)
    txt = open(out).read() if os.path.exists(out) else r.stderr
    with open(os.path.join(L.D, "config.json"), "w") as f:
        json.dump(APP_CONFIG, f, indent=1)
    lines = txt.splitlines()
    # The query thread's stack while a query is out.
    keep = []
    # The query thread's whole call tree (CGWindowListCopyWindowInfo is
    # SkyLight's SLWindowListCopyWindowInfo, the WindowServer client).
    start = next((i for i, l in enumerate(lines) if "celador-ws-query" in l), None)
    if start is not None:
        end = next((i for i in range(start + 1, len(lines)) if "Thread_" in lines[i]), len(lines))
        keep = lines[start:end]
    log("sample of the app (20 s at 1 ms, one real query a second), the query thread:\n" + "\n".join(keep))
    q = "\n".join(keep)
    # Waiting on WindowServer's reply: a mach_msg inside SkyLight's window
    # description request (not the bootstrap lookup of its port).
    oks["sample_shows_windowserver_wait"] = "WindowListCopyWindowInfo" in q and any(
        "mach_msg2_trap" in keep[j] and any("copy_window_description_list_internal_direct_block_invoke" in keep[k] for k in range(max(0, j - 6), j))
        for j in range(len(keep)))
    shutil.copy2(out, os.path.join(REPO, "docs", "app", "t15-sample.txt")) if os.path.exists(out) else None
    L.result("t15", all(oks.values()), json.dumps(oks))


def quit_test():
    log("## The app's part of live test 11: Quit exits the app and launchd leaves it stopped; a --login start while off")
    log("##   exits 0 without waking the daemon; opening the app (no --login) sends `start` and both come back")
    oks = {}
    if not app_pid():
        start_app()
    wait_ping(0, 25)
    log("$ celador quit: " + L.cli("quit"))
    gone = L.wait_for(lambda: not app_pid() and not L.daemon_pid(), 15, step=0.5)
    time.sleep(4)
    oks["both_down"] = bool(gone) and not app_pid() and not L.daemon_pid()
    log(f"after quit: app pid {app_pid()}, last exit {app_last_exit()}; daemon pid {L.daemon_pid()}")
    oks["app_exit_0_not_restarted"] = app_last_exit() == "0" and not app_pid()
    # --login while off: exits 0 at once, doesn't touch the socket.
    t = time.time()
    r = subprocess.run([APP_BIN, "--login", "--dev-dir", L.D], capture_output=True, text=True, timeout=20)
    time.sleep(2)
    log(f"$ celador-app --login (off): exit {r.returncode} in {time.time() - t:.1f} s; daemon pid after: {L.daemon_pid()}")
    oks["login_while_off"] = r.returncode == 0 and not L.daemon_pid()
    # Opening it: the job's app has no --login; it sends `start`.
    L.sh("launchctl", "kickstart", f"{L.DOMAIN}/{APP_LABEL}")
    up = L.wait_for(lambda: L.daemon_pid() and app_pid() and L.is_up(), 20, step=0.5)
    s = wait_ping(0, 25)
    log(f"after opening the app: daemon pid {L.daemon_pid()}, app pid {app_pid()}, app connected {s and s['connected']}")
    oks["open_sends_start"] = bool(up) and bool(s and s["connected"])
    # `celador start` after a Quit brings both back, no password: the daemon
    # wakes through the socket and kickstarts the app's job.
    log("$ celador quit: " + L.cli("quit"))
    gone = L.wait_for(lambda: not app_pid() and not L.daemon_pid(), 15, step=0.5)
    time.sleep(3)
    oks["second_quit_down"] = bool(gone) and not app_pid() and not L.daemon_pid()
    log("$ celador start: " + L.cli("start"))
    up = L.wait_for(lambda: L.daemon_pid() and app_pid(), 20, step=0.5)
    s = wait_ping(0, 25)
    log(f"after celador start: daemon pid {L.daemon_pid()}, app pid {app_pid()}, app connected {s and s['connected']}")
    ev = [e.get("msg", "") for e in L.events("5m")] if hasattr(L, "events") else []
    log("events: " + "; ".join(m for m in ev if "Celador.app started for user" in m))
    oks["cli_start_brings_both"] = bool(up) and bool(s and s["connected"])
    L.result("app quit/start", all(oks.values()), json.dumps(oks))


HERO = os.path.join(L.BASE, "hero-quit.json")


def hero_report():
    try:
        with open(HERO) as f:
            return json.loads(f.read())
    except Exception:
        return None


def hero():
    """The hero's "Force quit <top group>…" (card 6b): a registered memory
    hog under injected memory pressure is the top group the hero may force
    quit (the daemon lists no real process: dev mode, registered only); the
    app's own code path performs the first confirm row (the existing
    `force_quit` with pid and start time), headless, no status item, no
    click. Only the hog dies; an unregistered copy of the same program
    lives."""
    log("## The panel hero's Force quit <top group>… under injected memory pressure (dev daemon, headless app, no clicks)")
    # Orphans (re-parented to launchd), so both are one group named after
    # their program, whatever started this script.
    def orphan(mb):
        r = L.sh(L.proc_bin("herohog"), "orphan", "hold", str(mb), "900")
        pid = int(r.stdout.strip())
        L.track(pid)
        return pid
    hog, ctl = orphan(1024), orphan(64)
    L.cli("dev", "register", str(hog))
    log(f"memory hog pid {hog} (1 GB, registered); control pid {ctl} (same program and group, not registered)")
    L.inject("pressure")
    f = L.wait_for(lambda: L.open_finding("memory_pressure"), 30, step=1)
    log(f"memory_pressure finding: {f and f['title']}")
    time.sleep(16)  # one process sample (15 s) with the hog in it
    top = L.jcli("top", "--since", "1m")
    mem = (top.get("groups") or {}).get("memory", [])
    log("top memory groups (procs the hero may force quit): " + "; ".join(f"{g['name']} {g['mem'] >> 20} MB procs {[p['pid'] for p in g.get('procs', [])]}" for g in mem))
    try:
        os.remove(HERO)
    except OSError:
        pass
    t0 = int(time.time() * 1000)
    start_app(("--test-hero-quit", HERO))
    rep = L.wait_for(lambda: (lambda r: r if r and r.get("performed") and any("Force quit" in b and ("killed" in b or "Couldn't" in b or "not done" in b) for b in r.get("hero_body", [])) else None)(hero_report()), 60, step=0.5)
    rep = rep or hero_report() or {}
    log("app report: " + json.dumps(rep, indent=1))
    time.sleep(1)
    hog_dead, ctl_alive = not L.alive(hog), L.alive(ctl)
    acts = [e["msg"] for e in L.jcli("events", "--since", "10m", "--level", "info", "--limit", "2000") if e["t"] >= t0 and e["kind"] == "action"]
    log(f"hog dead: {hog_dead}; control alive: {ctl_alive}; actions since the app started: {acts}")
    rows = rep.get("rows", [])
    oks = {
        "finding": bool(f),
        "button": (rep.get("buttons") or [""])[0] == "Force quit herohog…",
        "rows": len(rows) == 1 and rows[0]["force_quit"] and rows[0]["force_quit"].get("pid") == hog,
        "hero_result": any(b.startswith(f"Force quit herohog (pid {hog}): killed") for b in rep.get("hero_body", [])),
        "hog_dead": hog_dead,
        "control_alive": ctl_alive,
        "one_action": len(acts) == 1 and f"pid {hog}" in acts[0],
    }
    stop_app()
    L.inject("pressure", False)
    for pid in (hog, ctl):
        try:
            os.kill(pid, 9)  # our own testproc copies (tracked; cleanup re-checks the path)
        except OSError:
            pass
    L.result("hero force quit", all(oks.values()), json.dumps(oks))


def rusage(pid):
    class RI(ctypes.Structure):
        _fields_ = [("uuid", ctypes.c_uint8 * 16), ("user", ctypes.c_uint64), ("system", ctypes.c_uint64), ("pkg_idle_wkups", ctypes.c_uint64), ("interrupt_wkups", ctypes.c_uint64), ("pageins", ctypes.c_uint64), ("wired", ctypes.c_uint64), ("resident", ctypes.c_uint64), ("footprint", ctypes.c_uint64), ("start", ctypes.c_uint64), ("exit", ctypes.c_uint64)]
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    ri = RI()
    if lib.proc_pid_rusage(pid, 0, ctypes.byref(ri)) != 0:
        return None
    class TB(ctypes.Structure):
        _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]
    tb = TB()
    ctypes.CDLL("/usr/lib/libSystem.dylib").mach_timebase_info(ctypes.byref(tb))
    ns = (ri.user + ri.system) * tb.numer / tb.denom
    return ns, ri.footprint, ri.resident, ri.interrupt_wkups + ri.pkg_idle_wkups


def budget(minutes=10):
    log(f"## Celador.app idle: CPU and footprint over {minutes} minutes (connected to the dev daemon, pinged every 10 s, menu closed)")
    pid = app_pid() or start_app()
    wait_ping(0, 25)
    time.sleep(30)
    a = rusage(pid)
    t0 = time.time()
    fps, rss = [], []
    while time.time() - t0 < minutes * 60:
        time.sleep(15)
        r = rusage(pid)
        fps.append(r[1])
        rss.append(r[2])
    b = rusage(pid)
    secs = time.time() - t0
    cpu = (b[0] - a[0]) / 1e9 / secs * 100
    s = app_status() or {}
    st = L.jcli("status")
    line = (f"Celador.app pid {pid}: CPU {cpu:.4f}% of one core over {secs:.0f} s ({(b[0] - a[0]) / 1e6:.1f} ms CPU); "
            f"footprint avg {sum(fps) / len(fps) / 1048576:.1f} MB, peak {max(fps) / 1048576:.1f} MB; resident avg {sum(rss) / len(rss) / 1048576:.1f} MB; "
            f"wakeups {(b[3] - a[3]) / secs:.2f}/s; pings answered {s.get('pongs')} of {s.get('pings')}, last WindowServer query {s.get('last_query_us')} us, max {s.get('max_query_us')} us; "
            f"daemon open findings {len(st['open'])}, icon {st['icon']}")
    log(line)
    fp = subprocess.run(["footprint", str(pid)], capture_output=True, text=True, timeout=30).stdout
    log("\n".join(fp.splitlines()[:6]))
    L.result("app budget", True, line)


def main():
    args = sys.argv[1:] or ["all"]
    if args == ["cleanup"]:
        cleanup()
        return
    for b in ("celadord", "celador", "celador-testproc", "celador-app"):
        if not os.path.exists(os.path.join(L.REL, b)):
            sys.exit(f"build first: cargo build --release -j 6 ({b} missing)")
    order = ["states", "t15", "quit"] if args == ["all"] else args
    setup()
    try:
        for t in order:
            try:
                if t == "states":
                    states()
                elif t == "t15":
                    t15()
                elif t == "quit":
                    quit_test()
                elif t == "hero":
                    hero()
                elif t == "budget":
                    budget(int(args[args.index("budget") + 1]) if len(args) > args.index("budget") + 1 else 10)
                elif t.isdigit():
                    continue
                else:
                    sys.exit(f"unknown test {t}")
            except Exception as e:
                L.result(t, False, f"harness error: {e!r}")
    finally:
        cleanup()
        with open(os.path.join(L.BASE, "results-app.txt"), "w") as f:
            f.write("\n".join(L.OUT))
        print("\nSUMMARY")
        for k, (ok, note) in L.RESULTS.items():
            print(f"  {'PASS' if ok else 'FAIL'} {k} {note}")
    sys.exit(0 if all(ok for ok, _ in L.RESULTS.values()) else 1)


if __name__ == "__main__":
    main()
