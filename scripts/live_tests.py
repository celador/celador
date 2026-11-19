#!/usr/bin/env python3
"""Celador live tests (SPEC "Live tests"), dev mode, no sudo.

    scripts/live_tests.py all            # every card-1 live test
    scripts/live_tests.py t1 t10 ...     # some of them
    scripts/live_tests.py cleanup        # stop everything a run left

The dev daemon runs as a launchd job in the user's own domain
(gui/<uid>/ai.elier.celador.test.daemon) with socket activation, like the
installed one. Every test process is a copy of celador-testproc started here
and registered with the daemon; nothing else is ever signalled. Everything is
small (<= ~1 GB in total) and is cleaned up at the end, also on failure.
"""
import getpass
import json
import os
import plistlib
import shutil
import signal
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(REPO, "target", "release")
BASE = os.environ.get("CELADOR_LIVE_DIR", os.path.expanduser("~/Library/Caches/celador-dev/live"))
D = os.path.join(BASE, "data")
BIN = os.path.join(BASE, "bin")
AGENTS = os.path.join(BASE, "agents")
LOGS = os.path.join(BASE, "logs")
NK = os.path.join(BASE, "nk")
HK = os.path.join(BASE, "hk")
HK_APPS = os.path.join(HK, "Applications")
HK_LIB = os.path.join(HK, "home", "Library")
FAKEBIN = os.path.join(BASE, "fakebin")
UID = os.getuid()
DOMAIN = f"gui/{UID}"
DAEMON_LABEL = "ai.elier.celador.test.daemon"
PIDFILE = os.path.join(BASE, "pids.txt")
OUT = []

CONFIG = {
    "proc_interval_s": 2,
    "sys_interval_s": 2,
    "runaway_s": 10,
    "runaway_cpu_pct": 80,
    "hog_mb": 150,
    "leak_s": 20,
    "leak_min_mb": 60,
    "leak_mb_per_hour": 600,
    "log_globs": [LOGS + "/*.log"],
    "log_spike_per_min": 5,
    "log_spike_s": 60,
    "launchd_dirs": [AGENTS],
    "launchd_fail_s": 10,
    "launchd_stable_s": 30,
    "gateway_enabled": False,
    "log_stream": False,
    "emergency_mode": "act",
    "emergency_mem_s": 2,
    "emergency_load_s": 2,
    "confirm_recheck_s": 3,
    "emergency_step_s": 3,
    "recovery_s": 4,
    "emergency_cooldown_s": 15,
    "emergency_no_progress_steps": 20,
    "contrib_mem_mb": 50,
    "contrib_mem_ram_pct": 0,
    "contrib_cpu_pct": 50,
    "never_kill_paths": [NK + "/"],
    "protect": ["protectme"],
    # Housekeeping looks only at fixture folders (never the real ~/Library).
    "housekeeping_app_dirs": [HK_APPS],
    "housekeeping_libraries": [HK_LIB],
    "removed_app_min_mb": 1,
}


def log(*a):
    line = " ".join(str(x) for x in a)
    print(line, flush=True)
    OUT.append(line)


def sh(*args, timeout=30, check=False):
    r = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args}: {r.returncode} {r.stderr.strip()}")
    return r


def cli(*args, timeout=30):
    r = sh(os.path.join(REL, "celador"), "--dev-dir", D, *args, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def jcli(*args, timeout=30):
    r = sh(os.path.join(REL, "celador"), "--dev-dir", D, "--json", *args, timeout=timeout)
    try:
        return json.loads(r.stdout)
    except Exception:
        raise RuntimeError(f"celador {' '.join(args)}: {r.stdout.strip()} {r.stderr.strip()}")


def is_up(c=None):
    try:
        return isinstance(jcli("status"), dict)
    except Exception:
        return False


def wait_for(pred, timeout, step=1.0, what=""):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            v = pred()
        except Exception:
            v = None
        if v:
            return v
        time.sleep(step)
    return None


def proc_bin(name, sub=""):
    d = os.path.join(BIN, sub) if sub else BIN
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    if not os.path.exists(p):
        shutil.copy2(os.path.join(REL, "celador-testproc"), p)
    return p


def track(pid):
    with open(PIDFILE, "a") as f:
        f.write(f"{pid}\n")


def start(name, *args, sub="", register=True, path=None):
    exe = path or proc_bin(name, sub)
    p = subprocess.Popen([exe, *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True)
    track(p.pid)
    if register:
        cli("dev", "register", str(p.pid))
    return p


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie child of ours counts as gone
    r = sh("ps", "-o", "stat=", "-p", str(pid))
    return r.returncode == 0 and not r.stdout.strip().startswith("Z")


def reap(*procs):
    for p in procs:
        try:
            p.poll()
        except Exception:
            pass


def kill_tracked():
    if not os.path.exists(PIDFILE):
        return
    for line in open(PIDFILE):
        try:
            pid = int(line)
        except ValueError:
            continue
        # Only our own copies: check the path before signalling.
        r = sh("ps", "-o", "comm=", "-p", str(pid))
        if r.returncode == 0 and r.stdout.strip().startswith(BASE):
            try:
                os.kill(pid, signal.SIGCONT)
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    os.remove(PIDFILE)


def findings(level="info"):
    return jcli("findings", "--level", level) if False else jcli("findings")


def open_finding(check, pred=lambda f: True):
    for f in jcli("findings"):
        if f.get("check") == check and pred(f):
            return f
    return None


def events(since="10m"):
    return jcli("events", "--since", since, "--level", "debug")


def write_plist(path, d):
    with open(path, "wb") as f:
        plistlib.dump(d, f)


def daemon_plist():
    return os.path.join(BASE, DAEMON_LABEL + ".plist")


def daemon_pid():
    r = sh("launchctl", "print", f"{DOMAIN}/{DAEMON_LABEL}")
    for l in r.stdout.splitlines():
        l = l.strip()
        if l.startswith("pid = "):
            return int(l.split("=")[1])
    return None


def setup(fresh=True):
    if fresh and os.path.exists(BASE):
        cleanup(quiet=True)
        shutil.rmtree(BASE, ignore_errors=True)
    for d in (D, BIN, AGENTS, LOGS, NK, HK_APPS, HK_LIB, FAKEBIN):
        os.makedirs(d, exist_ok=True)
    # Spotlight's answer in dev: no app with a fixture id anywhere else.
    with open(os.path.join(D, "dev-spotlight.json"), "w") as f:
        f.write("{}")
    with open(os.path.join(D, "config.json"), "w") as f:
        json.dump(CONFIG, f, indent=1)
    shutil.copy2(os.path.join(REPO, "catalog", "catalog.json"), os.path.join(D, "catalog.json"))
    write_plist(daemon_plist(), {
        "Label": DAEMON_LABEL,
        "ProgramArguments": [os.path.join(REL, "celadord"), "run", "--dev", "--data-dir", D],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 2,
        "Sockets": {"Listeners": {"SockPathName": os.path.join(D, "celador.sock"), "SockPathMode": 0o600}},
        "StandardErrorPath": os.path.join(BASE, "daemon.log"),
        "StandardOutPath": os.path.join(BASE, "daemon.log"),
    })
    sh("launchctl", "bootout", f"{DOMAIN}/{DAEMON_LABEL}")
    time.sleep(0.5)
    sh("launchctl", "bootstrap", DOMAIN, daemon_plist(), check=True)
    ok = wait_for(is_up, 15, step=0.3)
    if not ok:
        raise RuntimeError("the dev daemon did not come up: " + open(os.path.join(BASE, "daemon.log")).read()[-2000:])


def cleanup(quiet=False):
    kill_tracked()
    # Anything else still running from our copies (orphans of a killed run).
    r = sh("pgrep", "-f", BIN + "/")
    for pid in r.stdout.split():
        c = sh("ps", "-o", "comm=", "-p", pid).stdout.strip()
        if c.startswith(BIN + "/") or c.startswith(NK + "/"):
            try:
                os.kill(int(pid), signal.SIGCONT)
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    if os.path.isdir(AGENTS):
        for f in os.listdir(AGENTS):
            if f.endswith(".plist"):
                sh("launchctl", "bootout", f"{DOMAIN}/{f[:-6]}")
    for label in ("ai.elier.celador.test.crashy", "ai.elier.celador.test.respawn", "ai.elier.celador.test.hkghost", DAEMON_LABEL):
        sh("launchctl", "bootout", f"{DOMAIN}/{label}")
    if not quiet:
        log("cleanup: test processes killed, test launchd jobs unloaded")


RESULTS = {}


def result(name, ok, note=""):
    RESULTS[name] = (ok, note)
    log(f"\n==> {name}: {'PASS' if ok else 'FAIL'} {note}\n")


# ---------------------------------------------------------------- tests


def t1():
    log("## Live test 1: CPU burner -> warning -> `celador act <id> force-quit` closes it")
    p = start("burner1", "burn", 120)
    log(f"started burner1 pid {p.pid}")
    f = wait_for(lambda: open_finding("runaway_cpu", lambda f: f.get("pid") == p.pid), 40)
    if not f:
        return result("t1", False, "no runaway_cpu finding in 40 s")
    log(cli("findings"))
    log(f"$ celador act {f['id']} force-quit")
    log(cli("act", f["id"], "force-quit"))
    time.sleep(1)
    reap(p)
    gone = not alive(p.pid)
    still = open_finding("runaway_cpu", lambda x: x.get("id") == f["id"])
    log(f"burner alive: {not gone}; finding still open: {bool(still)}")
    result("t1", gone and not still, f"{f['id']} {f['level']}: {f['title']}")


def t2():
    log("## Live test 2: a launchd job that exits 1 -> crash-loop warning; disable, re-enable, delete")
    label = "ai.elier.celador.test.crashy"
    plist = os.path.join(AGENTS, label + ".plist")
    write_plist(plist, {
        "Label": label,
        "ProgramArguments": [proc_bin("crashy"), "exit", "1"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
    })
    sh("launchctl", "bootstrap", DOMAIN, plist, check=True)
    log(f"bootstrapped {DOMAIN}/{label} from {plist}")
    time.sleep(1)
    f = wait_for(lambda: open_finding("launchd_loop", lambda f: f.get("label") == label), 90, step=2)
    if not f:
        log(cli("findings"))
        sh("launchctl", "bootout", f"{DOMAIN}/{label}")
        return result("t2", False, "no crash-loop finding in 90 s")
    log(cli("findings"))
    before = open(plist, "rb").read()
    st = os.stat(plist)
    log(f"$ celador act {f['id']} disable")
    log(cli("act", f["id"], "disable", timeout=30))
    loaded = sh("launchctl", "print", f"{DOMAIN}/{label}").returncode == 0
    moved = not os.path.exists(plist)
    log(f"after disable: plist at original path: {not moved}; job loaded: {loaded}")
    log(f"$ celador act {f['id']} re-enable")
    log(cli("act", f["id"], "re-enable", timeout=30))
    back = os.path.exists(plist) and open(plist, "rb").read() == before
    st2 = os.stat(plist) if os.path.exists(plist) else None
    same_meta = st2 is not None and (st2.st_uid, st2.st_gid, st2.st_mode) == (st.st_uid, st.st_gid, st.st_mode)
    loaded2 = sh("launchctl", "print", f"{DOMAIN}/{label}").returncode == 0
    log(f"after re-enable: same bytes back: {back}; same owner/group/mode: {same_meta}; job loaded: {loaded2}")
    sh("launchctl", "bootout", f"{DOMAIN}/{label}")
    os.remove(plist)
    log("deleted the test job (bootout + plist removed)")
    result("t2", moved and not loaded and back and same_meta and loaded2, f"{f['id']} {f['level']}: {f['title']}")


def t3():
    log("## Live test 3: a memory-growing helper -> hog and leak findings")
    p = start("grower", "grow", 8, 260, 120)
    log(f"started grower pid {p.pid} (8 MB/s up to 260 MB)")
    hog = wait_for(lambda: open_finding("hog", lambda f: f.get("pid") == p.pid), 60)
    leak = wait_for(lambda: open_finding("leak", lambda f: f.get("pid") == p.pid), 60)
    log(cli("findings"))
    p.kill()
    reap(p)
    result("t3", bool(hog and leak), f"hog: {hog and hog['title']}; leak: {leak and leak['title']}")


def t4():
    log("## Live test 4: kill -9 on the daemon: it comes back, no duplicate findings, classified as stopped unexpectedly")
    p = start("burner4", "burn", 120)
    f = wait_for(lambda: open_finding("runaway_cpu", lambda f: f.get("pid") == p.pid), 40)
    before = {x["fingerprint"]: x["id"] for x in jcli("findings")}
    pid = daemon_pid() or 0
    log(f"open before: {len(before)} findings; daemon pid {pid}; kill -9 {pid}")
    os.kill(pid, signal.SIGKILL)
    newpid = wait_for(lambda: (lambda n: n if n and n != pid else None)(daemon_pid()), 20, step=0.5)
    log(f"daemon back as pid {newpid}")
    wait_for(is_up, 10, step=0.3)
    time.sleep(8)
    after = jcli("findings")
    fps = [x["fingerprint"] for x in after]
    dups = sorted({x for x in fps if fps.count(x) > 1})
    same_ids = all(before.get(x["fingerprint"], x["id"]) == x["id"] for x in after)
    restart = open_finding("celador_restart")
    log(cli("findings"))
    log("duplicates: " + (", ".join(dups) if dups else "none") + f"; same ids kept: {same_ids}")
    p.kill()
    reap(p)
    if f:
        cli("act", f["id"], "snooze", "1h")
    result("t4", bool(newpid) and not dups and same_ids and bool(restart) and "stopped unexpectedly" in restart["title"], restart and restart["title"] or "no restart finding")


def run_fixture(name, prev, evidence):
    d = os.path.join(BASE, "pm-" + name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "config.json"), "w") as f:
        json.dump({"gateway_enabled": False, "log_stream": False, "log_globs": []}, f)
    with open(os.path.join(d, "session.json"), "w") as f:
        json.dump(prev, f)
    with open(os.path.join(d, "dev-evidence.json"), "w") as f:
        json.dump(evidence, f)
    shutil.copy2(os.path.join(REPO, "catalog", "catalog.json"), os.path.join(d, "catalog.json"))
    p = subprocess.Popen([os.path.join(REL, "celadord"), "run", "--dev", "--data-dir", d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    track(p.pid)
    c = lambda *a: sh(os.path.join(REL, "celador"), "--dev-dir", d, *a).stdout.strip()
    wait_for(lambda: c("status").startswith("Celador 0"), 10, step=0.3)
    time.sleep(3)
    fnd = c("findings")
    evs = c("events", "--since", "1h")
    pm = c("postmortem")
    c("quit")
    p.wait(timeout=10)
    return fnd, evs, pm


def t5():
    log("## Live test 5: postmortem from simulated previous sessions (no real reboot)")
    now = int(time.time() * 1000)
    base = {"boot_session": "FIXTURE-OLD-BOOT", "boot_ms": now - 86400000, "daemon_session": "fixture", "started_ms": now - 7200000, "state": "running", "clean_stop": "", "clean_stop_ms": 0, "last_sample_ms": now - 3600000}
    cases = [
        ("clean", base, {"shutdown_record_ms": now - 3599000, "shutdown_cause": 5}, "Mac restarted", lambda fnd, pm: "unclean_end" not in fnd),
        ("unexpected", base, {"failure_reports": ["panic-full-2026-11-17-120000.panic"], "shutdown_cause": -128}, "The Mac went down unexpectedly", lambda fnd, pm: "postmortem" in pm.lower() or "went down" in pm),
        ("slow_shutdown", {**base, "clean_stop": "stopped by launchd", "clean_stop_ms": now - 3599500}, {"stall_reports": ["shutdown_stall_2026-11-19-085612_Mac.shutdownStall"], "shutdown_record_ms": now - 3599000}, "the shutdown was slow", lambda fnd, pm: "went down" not in fnd),
        ("uncertain", base, {}, "ended without evidence either way", lambda fnd, pm: "no system shutdown record" in fnd + pm),
    ]
    ok_all = True
    for name, prev, ev, want, extra in cases:
        fnd, evs, pm = run_fixture(name, prev, ev)
        got = want in fnd or want in evs
        ok = got and extra(fnd, pm)
        ok_all &= ok
        log(f"### {name}: {'ok' if ok else 'WRONG'} (want: {want})")
        log("findings:\n" + fnd)
        log("events (classification):\n" + "\n".join(l for l in evs.splitlines() if "restarted" in l or "went down" in l or "evidence" in l or "Celador started" in l))
        log("postmortem:\n" + "\n".join(pm.splitlines()[:14]))
    result("t5", ok_all)


def t6():
    log("## Live test 6: ERROR lines appended to a fake log file -> log-spike finding")
    lf = os.path.join(LOGS, "fake-agent.log")
    open(lf, "a").close()
    time.sleep(2)  # the daemon follows new log files within a minute
    t0 = time.time()
    n = 0
    f = None
    while time.time() - t0 < 260:
        with open(lf, "a") as fh:
            for i in range(3):
                fh.write(f"2026-11-17 ERROR fake failure {n}\n")
                n += 1
        f = open_finding("log_spike")
        if f:
            break
        time.sleep(5)
    log(f"appended {n} ERROR lines over {int(time.time() - t0)} s")
    log(cli("findings"))
    result("t6", bool(f), f and f["title"] or "no log_spike finding")


def emergency_events(since_ms):
    out = []
    for e in jcli("events", "--since", "30m", "--level", "info", "--limit", "2000"):
        if e["t"] >= since_ms and e["kind"] in ("emergency", "action"):
            out.append(e)
    return out


def stat(pid):
    return sh("ps", "-o", "stat=", "-p", str(pid)).stdout.strip()


def inject(sig, on=True):
    cli("dev", "inject", sig, "on" if on else "off")


def t7a():
    """each signal alone kills nothing"""
    ok = True
    victim = start("t7lone", "hold", 64, 600)
    for sig in ("memory", "cpu", "screen", "starved", "reports"):
        t = int(time.time() * 1000)
        inject(sig)
        time.sleep(8)
        st = jcli("status")
        evs = emergency_events(t)
        acted = [e["msg"] for e in evs if "force quit" in e["msg"].lower() or "suspended" in e["msg"].lower()]
        log(f"{sig} alone: emergency state {st['emergency']['state']}; actions: {acted or 'none'}; victim alive: {alive(victim.pid)}")
        ok &= st["emergency"]["state"] == "suspected" and not acted and alive(victim.pid)
        inject(sig, False)
        time.sleep(3)
    victim.kill()
    reap(victim)
    result("t7a single signal", ok)

def t7b():
    """two confirming signals: contributors, order, limits, stop when clear"""
    ok = True
    procs = {}
    procs["sim"] = start("Simulator", "hold", 64, 600)
    orphan = subprocess.run([proc_bin("node", "orph"), "orphan", "hold", "64", "600"], capture_output=True, text=True)
    opid = int(orphan.stdout.strip())
    track(opid)
    cli("dev", "register", str(opid))
    for i in "abcd":
        procs["py" + i] = start("python3", "hold", 64, 600, sub="t2" + i)
    procs["colima"] = start("colima", "hold", 64, 600)
    for i in range(6):
        procs[f"app{i}"] = start(f"testapp{i}", "hold", 64 + 2 * i, 600)
    procs["protect"] = start("protectme", "hold", 128, 600)
    procs["small"] = start("tiny", "hold", 8, 600)
    time.sleep(6)
    t = int(time.time() * 1000)
    inject("memory")
    inject("screen")
    t_inj = time.time()
    wait_for(lambda: any("limit of" in e["msg"] for e in emergency_events(t)), 90, step=2)
    time.sleep(4)
    inject("all", False)
    time.sleep(10)
    evs = emergency_events(t)
    for e in evs:
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    dead = {k: not alive(p.pid) for k, p in procs.items()}
    dead["orphan-node"] = not alive(opid)
    log("died: " + ", ".join(k for k, v in dead.items() if v))
    log("survived: " + ", ".join(k for k, v in dead.items() if not v))
    st = jcli("status")
    log(f"emergency state after the signals cleared: {st['emergency']['state']}")
    n_dead = sum(dead.values())
    tier_ok = dead["sim"] and dead["orphan-node"] and all(dead["py" + i] for i in "abcd") and dead["colima"]
    t4_dead = sum(dead[f"app{i}"] for i in range(6))
    okb = tier_ok and n_dead == 10 and t4_dead == 3 and not dead["protect"] and not dead["small"] and st["emergency"]["state"] in ("none", "normal")
    result("t7b order, limits, protect, stop when clear", okb, f"{n_dead} groups force quit, {t4_dead} in tier 4; protected survived: {not dead['protect']}")
    for p in procs.values():
        p.kill()
    reap(*procs.values())
    try:
        os.kill(opid, signal.SIGKILL)
    except OSError:
        pass
    time.sleep(16)  # cooldown

def t7c():
    """respawn: a launchd job that respawns its process is not killed twice"""
    ok = True
    label = "ai.elier.celador.test.respawn"
    plist = os.path.join(AGENTS, label + ".plist")
    write_plist(plist, {"Label": label, "ProgramArguments": [proc_bin("respawner"), "hold", "80", "600"], "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 1})
    sh("launchctl", "bootstrap", DOMAIN, plist, check=True)
    first = wait_for(lambda: (lambda r: int(r.stdout.split()[0]) if r.returncode == 0 and r.stdout.strip() else None)(sh("pgrep", "-f", proc_bin("respawner"))), 10)
    cli("dev", "register", str(first))
    time.sleep(5)
    t = int(time.time() * 1000)
    inject("memory")
    inject("screen")
    second = wait_for(lambda: (lambda r: int(r.stdout.split()[0]) if r.returncode == 0 and r.stdout.strip() and int(r.stdout.split()[0]) != first else None)(sh("pgrep", "-f", proc_bin("respawner"))), 40, step=0.5)
    if second:
        cli("dev", "register", str(second))
    time.sleep(14)
    inject("all", False)
    third = sh("pgrep", "-f", proc_bin("respawner")).stdout.split()
    evs = emergency_events(t)
    for e in evs:
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    kills = [e for e in evs if e["msg"].startswith("force quit respawner (pid")]
    named = any("respawn" in e["msg"].lower() and label in e["msg"] for e in evs)
    okc = bool(second) and second and str(second) in third and len(kills) == 1 and named
    result("t7c respawn not killed twice, job named", okc, f"first pid {first}, respawned as {second}, still running: {third}")
    sh("launchctl", "bootout", f"{DOMAIN}/{label}")
    os.remove(plist)
    time.sleep(16)

def t7d():
    """record unwritable: still acts within the deadline; recorded later"""
    ok = True
    v = start("recvictim", "hold", 96, 600)
    time.sleep(4)
    t = int(time.time() * 1000)
    inject("record")
    inject("memory")
    inject("screen")
    t0 = time.time()
    died = wait_for(lambda: not alive(v.pid) or (reap(v) or False), 40, step=0.2)
    t_kill = time.time() - t0
    st = jcli("status")
    log(f"killed {t_kill:.1f} s after the signals (confirm re-check {CONFIG['confirm_recheck_s']} s); events waiting in memory: {st['self'].get('events_waiting')}; Celador: {st['celador']}")
    inject("record", False)
    inject("all", False)
    time.sleep(6)
    recorded = [e for e in emergency_events(t) if "recvictim" in e["msg"]]
    for e in recorded:
        log(f"  recorded: {e['msg']}")
    okd = bool(died) and t_kill < CONFIG["confirm_recheck_s"] + 2 * CONFIG["sys_interval_s"] + 2 + 1 and len(recorded) >= 1
    result("t7d unwritable record", okd, f"acted in {t_kill:.1f} s, {len(recorded)} records once writing worked")
    reap(v)
    time.sleep(16)

def t7e():
    """a group of several members, each under the floor, together above it;"""
    ok = True
    #    a never-kill helper counts toward the owner and is never signalled
    nkexe = os.path.join(NK, "vmhelper")
    shutil.copy2(os.path.join(REL, "celador-testproc"), nkexe)
    fam = subprocess.Popen([proc_bin("familyowner"), "spawn", proc_bin("member"), "3", "hold", "30", "600"], stdout=subprocess.PIPE, text=True, start_new_session=True)
    track(fam.pid)
    kids = [int(fam.stdout.readline()) for _ in range(3)]  # type: ignore
    for k in kids:
        track(k)
    own2 = subprocess.Popen([proc_bin("vmowner"), "spawn", nkexe, "1", "hold", "120", "600"], stdout=subprocess.PIPE, text=True, start_new_session=True)
    track(own2.pid)
    helper = int(own2.stdout.readline())  # type: ignore
    track(helper)
    cli("dev", "register", str(fam.pid), *map(str, kids), str(own2.pid), str(helper))
    time.sleep(6)
    t = int(time.time() * 1000)
    inject("memory")
    inject("screen")
    wait_for(lambda: not alive(fam.pid) and not alive(own2.pid), 30, step=1)
    time.sleep(3)
    inject("all", False)
    evs = emergency_events(t)
    for e in evs:
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    reap(fam, own2)
    fam_dead = not alive(fam.pid) and all(not alive(k) for k in kids)
    helper_alive = alive(helper)
    owner_dead = not alive(own2.pid)
    group_lines = [e for e in evs if e["msg"].startswith("force quit familyowner (pid")]
    every_member = all(str(k) in " ".join(e["msg"] for e in evs) for k in kids)
    oke = fam_dead and len(group_lines) == 1 and every_member and helper_alive and owner_dead
    result("t7e group of small members; never-kill helper", oke, f"family (3x30 MB + owner) force quit as one group: {fam_dead}, every member recorded: {every_member}; helper alive: {helper_alive}; its owner force quit: {owner_dead}")
    try:
        os.kill(helper, signal.SIGKILL)
    except OSError:
        pass
    time.sleep(16)

def t7f():
    """no group above the floor"""
    ok = True
    smalls = [start(f"small{i}", "hold", 10, 600) for i in range(3)]
    time.sleep(5)
    t = int(time.time() * 1000)
    inject("memory")
    inject("screen")
    ev = wait_for(lambda: [e for e in emergency_events(t) if "no contributor above the floor" in e["msg"]], 30)
    f = open_finding("emergency")
    inject("all", False)
    for e in emergency_events(t):
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    log(cli("findings"))
    okf = bool(ev) and bool(f) and all(alive(s.pid) for s in smalls) and "small" in ev[0]["msg"]
    result("t7f no group above the floor", okf, f and f["title"] or "no finding")
    for s in smalls:
        s.kill()
    reap(*smalls)
    time.sleep(16)

def t7g():
    """CPU-only: suspend, resume, force quit a group; restart keeps; pause and quit resume"""
    ok = True
    b1 = start("cpuhog1", "burn", 600)
    b2 = start("cpuhog2", "burn", 600)
    b3 = start("cpuhog3", "burn", 600)
    time.sleep(8)
    t = int(time.time() * 1000)
    inject("cpu")
    inject("screen")
    wait_for(lambda: len(jcli("status")["suspended"]) >= 3, 30)
    inject("all", False)
    st = jcli("status")
    log("suspended: " + ", ".join(f"{g['group']} ({','.join(str(p['pid']) for p in g['processes'])})" for g in st["suspended"]))
    log(f"ps states: cpuhog1 {stat(b1.pid)}, cpuhog2 {stat(b2.pid)}, cpuhog3 {stat(b3.pid)}")
    sf = open_finding("suspended")
    log(cli("status"))
    killed_any = any(not alive(p.pid) for p in (b1, b2, b3))
    okg1 = len(st["suspended"]) == 3 and not killed_any and all(stat(p.pid).startswith("T") for p in (b1, b2, b3))
    fid = sf["id"] if sf else "f0"
    log(f"$ celador act {fid} resume cpuhog1")
    log(cli("act", fid, "resume", "cpuhog1"))
    log(f"$ celador act {fid} force-quit cpuhog2")
    log(cli("act", fid, "force-quit", "cpuhog2"))
    time.sleep(1)
    reap(b2)
    okg2 = not stat(b1.pid).startswith("T") and not alive(b2.pid)
    log(f"after: cpuhog1 {stat(b1.pid) or 'gone'}, cpuhog2 {'gone' if not alive(b2.pid) else stat(b2.pid)}, cpuhog3 {stat(b3.pid)}")
    b1.kill()
    pid = daemon_pid() or 0
    os.kill(pid, signal.SIGKILL)
    wait_for(lambda: (lambda n: n and n != pid)(daemon_pid()), 20, step=0.5)
    wait_for(is_up, 10, step=0.3)
    time.sleep(3)
    sf2 = open_finding("suspended")
    log(f"after kill -9 of the daemon: suspended finding open: {bool(sf2)} {sf2 and sf2['title']}; cpuhog3 {stat(b3.pid)}")
    okg3 = bool(sf2) and stat(b3.pid).startswith("T")
    log("$ celador pause 1h")
    log(cli("pause", "1h"))
    time.sleep(1)
    okg4 = not stat(b3.pid).startswith("T")
    log(f"after pause: cpuhog3 {stat(b3.pid)}; suspended list: {jcli('status')['suspended']}")
    cli("resume")
    b3.kill()
    reap(b1, b3)
    result("t7g CPU-only suspends; resume; force-quit; restart keeps; pause resumes", okg1 and okg2 and okg3 and okg4, f"suspend {okg1}, act resume/force-quit {okg2}, restart {okg3}, pause {okg4}")
    time.sleep(16)

def t7g2():
    """quit resumes what is left"""
    ok = True
    b4 = start("cpuhog4", "burn", 600)
    time.sleep(6)
    inject("cpu")
    inject("screen")
    t = int(time.time() * 1000)
    wait_for(lambda: len(jcli("status")["suspended"]) >= 1, 30)
    inject("all", False)
    for e in emergency_events(t):
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    log(f"suspended before quit: cpuhog4 {stat(b4.pid)}")
    was_stopped = stat(b4.pid).startswith("T")
    log("$ celador quit")
    log(cli("quit"))
    time.sleep(1)
    log(f"after quit: cpuhog4 {stat(b4.pid)}")
    okq = was_stopped and not stat(b4.pid).startswith("T")
    b4.kill()
    reap(b4)
    log("$ celador start")
    log(cli("start"))
    wait_for(is_up, 10, step=0.3)
    result("t7g2 quit resumes", okq)
    time.sleep(16)

def t7h():
    """observe mode: the same decisions, nothing stopped"""
    ok = True
    with open(os.path.join(D, "config.json"), "w") as f:
        json.dump(dict(CONFIG, emergency_mode="observe"), f, indent=1)
    wait_for(lambda: jcli("status")["emergency"]["mode"] == "observe", 15)
    o1 = start("obsvictim", "hold", 96, 600)
    o2 = start("obscpu", "burn", 600)
    time.sleep(6)
    t = int(time.time() * 1000)
    inject("memory")
    inject("screen")
    time.sleep(12)
    inject("all", False)
    time.sleep(16)  # recovery and cooldown: the CPU run is a new incident
    inject("cpu")
    inject("screen")
    time.sleep(12)
    inject("all", False)
    evs = emergency_events(t)
    for e in evs:
        log(f"  +{(e['t'] - t) / 1000:5.1f}s {e['level']:7} {e['msg']}")
    would = [e for e in evs if "would" in e["msg"].lower()]
    okh = alive(o1.pid) and alive(o2.pid) and not stat(o2.pid).startswith("T") and len(would) >= 2
    result("t7h observe mode", okh, f"{len(would)} would-act records; both processes running and not stopped")
    o1.kill()
    o2.kill()
    reap(o1, o2)
    with open(os.path.join(D, "config.json"), "w") as f:
        json.dump(CONFIG, f, indent=1)


def t7():
    log("## Live test 7: emergency with injected signals and sacrificial processes")
    ok = True
    for k in os.environ.get("T7", "abcdefgh"):
        for name in ("t7" + k, "t7" + k + "2"):
            if name in globals():
                globals()[name]()


def t10():
    log("## Live test 10: pause")
    log("$ celador pause")
    log(cli("pause"))
    p = start("pauseburn", "burn", 200)
    time.sleep(25)
    f = open_finding("runaway_cpu", lambda f: f.get("pid") == p.pid)
    log(f"after 25 s paused with a burner: finding: {bool(f)}")
    log(cli("status"))
    log("$ celador resume")
    log(cli("resume"))
    f2 = wait_for(lambda: open_finding("runaway_cpu", lambda f: f.get("pid") == p.pid), 40)
    log(f"after resume: {f2 and f2['title']}")
    p.kill()
    reap(p)
    log("$ celador pause 1m")
    log(cli("pause", "1m"))
    paused = jcli("status")["paused"]
    ended = wait_for(lambda: not jcli("status")["paused"], 80, step=2)
    log(f"paused right after: {paused}; ended by itself within 80 s: {bool(ended)}")
    evs = [e["msg"] for e in events("5m") if "aused" in e["msg"] or "esumed" in e["msg"]]
    log("\n".join(evs[-5:]))
    result("t10", not f and bool(f2) and paused and bool(ended))


def t11():
    log("## Live test 11: quit (dev: a launchd job in the user's own domain, socket activation)")
    log("$ celador quit")
    log(cli("quit"))
    time.sleep(2)
    down1 = daemon_pid() is None
    log(f"daemon running after quit: {not down1}")
    log("reload of the launchd job (bootout + bootstrap)")
    sh("launchctl", "bootout", f"{DOMAIN}/{DAEMON_LABEL}")
    time.sleep(1)
    sh("launchctl", "bootstrap", DOMAIN, daemon_plist())
    time.sleep(4)
    down2 = daemon_pid() is None
    log(f"daemon running after the reload: {not down2}")
    log("$ celador status (wakes it through the socket; it answers that it is off and exits)")
    log(cli("status"))
    time.sleep(2)
    down3 = daemon_pid() is None
    log(f"daemon running after that: {not down3}")
    log("$ celador start")
    log(cli("start"))
    up = wait_for(lambda: is_up() and daemon_pid(), 10)
    log(cli("status").splitlines()[0] if up else "not back")
    log(open(os.path.join(BASE, "daemon.log")).read().strip().splitlines()[-6:].__str__())
    result("t11", down1 and down2 and down3 and bool(up))


T12_CONFIG = {
    # Only the profile judges here: the fixed limits are out of reach.
    "hog_mb": 6144,
    "leak_min_mb": 4000,
    "runaway_s": 3600,
    "profile_mem_floor_mb": 100,
    "profile_sustain_s": 4,
    "verdict_factor": 2.0,
    "contrib_mem_mb": 4000,
}


def prog(name, q):
    v = jcli("profile", q)
    for p in v.get("programs", []):
        if p["name"] == name:
            return p
    return None


def t12():
    log("## Live test 12: the machine profile from fixture digests")
    names = ("quietmem", "heavymem", "chronicmem")
    paths = {n: proc_bin(n) for n in names}
    spec = {
        "days": 5,
        "programs": [
            {"path": paths["quietmem"], "uid": UID, "cpu": 0.5, "mem_mb": 20, "hours": 24},
            {"path": paths["heavymem"], "uid": UID, "cpu": 0.5, "mem_mb": 300, "hours": 24},
            {"path": paths["chronicmem"], "uid": UID, "cpu": 0.5, "mem_mb": 20, "hours": 24},
        ],
        "findings": [
            {"check": "unusual_memory", "path": paths["chronicmem"], "uid": UID, "level": 2, "open_s": 60000, "metric": 300, "title": "chronicmem using 300 MB memory", "days": 5},
        ],
    }
    sp = os.path.join(BASE, "t12-spec.json")
    with open(sp, "w") as f:
        json.dump(spec, f)
    r = sh(os.path.join(REL, "celadord"), "fixture-days", D, sp, check=True)
    log(f"fixture digests: {len(r.stdout.split())} days")
    cfgp = os.path.join(D, "config.json")
    saved = open(cfgp).read()
    c = json.loads(saved)
    c.update(T12_CONFIG)
    with open(cfgp, "w") as f:
        json.dump(c, f, indent=1)
    procs = []
    try:
        # Restart so the profile is recomputed from the fixture digests.
        sh("launchctl", "kickstart", "-k", f"{DOMAIN}/{DAEMON_LABEL}")
        wait_for(is_up, 15, step=0.3)
        q = wait_for(lambda: prog("quietmem", "quietmem"), 15, step=0.5)
        ok_prof = bool(q) and q["status"] == "judged" and abs(q["metrics"]["memory"]["p95"] / 20 - 1) < 0.06
        log(f"profile: quietmem {q and q['status']}, memory typical/high {q and q['metrics']['memory']['p50']:.1f}/{q and q['metrics']['memory']['p95']:.1f} MB over {q and q['hours']:.0f} h")
        quiet = start("quietmem", "hold", 300, 300)
        heavy = start("heavymem", "hold", 300, 300)
        chron = start("chronicmem", "hold", 300, 300)
        procs += [quiet, heavy, chron]
        log(f"holding 300 MB each: quietmem {quiet.pid} (usual 20 MB), heavymem {heavy.pid} (usual 300 MB), chronicmem {chron.pid} (usual 20 MB, chronic)")
        f = wait_for(lambda: open_finding("unusual_memory", lambda f: f.get("pid") == quiet.pid and f["level"] == "warning"), 40)
        time.sleep(8)
        fs = jcli("findings")
        heavy_w = [x for x in fs if x.get("pid") == heavy.pid and x["level"] in ("warning", "error")]
        chron_f = [x for x in fs if x.get("pid") == chron.pid and x["check"] == "unusual_memory"]
        ch = jcli("chronic")
        ch_open = [x for x in ch.get("open", []) if x.get("pid") == chron.pid]
        ch_list = [x for x in ch.get("chronic", []) if x["program"] == "chronicmem"]
        log(cli("findings"))
        log(f"far above its own normal: {f and f['title']}")
        log(f"heavy-but-usual warnings: {len(heavy_w)}")
        log(f"chronic: {len(ch_list)} Chronic entry, {len(ch_open)} open now at {[x['level'] for x in chron_f]} (lowered from {[x.get('chronic') for x in chron_f]})")
        ok_chronic = len(ch_list) == 1 and len(ch_open) == 1 and all(x["level"] == "info" for x in chron_f)
        # Under an open finding: quietmem's memory doesn't move, its CPU and heavymem's memory do.
        q2 = prog("quietmem", "quietmem")
        h2 = prog("heavymem", "heavymem")
        uf = {u["metric"]: u["hours"] for u in q2.get("under_finding", [])}
        ok_excl = uf.get("memory", 0) > 0 and abs(q2["metrics"]["memory"]["p95"] / 20 - 1) < 0.06 and q2["metrics"]["CPU"]["hours"] > 120 and h2["metrics"]["memory"]["hours"] > 120 and not h2.get("under_finding")
        log(f"quietmem under finding: {uf}; memory hours {q2['metrics']['memory']['hours']:.4f}, CPU hours {q2['metrics']['CPU']['hours']:.4f}; heavymem memory hours {h2['metrics']['memory']['hours']:.4f}")
        heavy.kill()
        chron.kill()
        reap(heavy, chron)
        ok_normal = ok_reopen = False
        if f:
            log(f"$ celador act {f['id']} normal")
            log(cli("act", f["id"], "normal"))
            time.sleep(8)
            back = open_finding("unusual_memory", lambda x: x.get("pid") == quiet.pid and x["level"] == "warning")
            log(cli("verdicts"))
            ok_normal = not back
            quiet.kill()
            reap(quiet)
            q450 = start("quietmem", "hold", 450, 300)
            procs.append(q450)
            time.sleep(10)
            b450 = open_finding("unusual_memory", lambda x: x.get("pid") == q450.pid and x["level"] == "warning")
            log(f"new quietmem at 450 MB (1.5x the 300 MB it was marked normal at): finding {'reopened' if b450 else 'stays closed'}")
            q450.kill()
            reap(q450)
            q650 = start("quietmem", "hold", 650, 300)
            procs.append(q650)
            b650 = wait_for(lambda: open_finding("unusual_memory", lambda x: x.get("pid") == q650.pid and x["level"] == "warning"), 30)
            log(f"quietmem at 650 MB (past 2x): {b650 and b650['title']}")
            log(cli("verdicts"))
            ok_reopen = not b450 and bool(b650)
        notes = f"profile {ok_prof}; far-above warns {bool(f)}; heavy-usual quiet {not heavy_w}; chronic once {ok_chronic}; normal closes {ok_normal}; reopens past 2x {ok_reopen}; under-finding exclusion {ok_excl}"
        result("t12", ok_prof and bool(f) and not heavy_w and ok_chronic and ok_normal and ok_reopen and ok_excl, notes)
    finally:
        for p in procs:
            try:
                p.kill()
            except Exception:
                pass
        reap(*procs)
        with open(cfgp, "w") as f:
            f.write(saved)


# ---------------------------------------------------------------- t13

T13 = os.path.join(BASE, "t13")
T13_TMP = f"/private/tmp/celador-t13-{UID}"


def sock_req(cmd, **fields):
    """One request straight over the dev socket (save_verdict has no CLI)."""
    import socket
    s = socket.socket(socket.AF_UNIX)
    s.connect(os.path.join(D, "celador.sock"))
    s.settimeout(30)
    s.sendall((json.dumps(dict(id=1, cmd=cmd, **fields)) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    for line in buf.split(b"\n"):
        if line.strip():
            v = json.loads(line)
            if "type" not in v:
                return v
    return {}


def inv(**kw):
    v = jcli("inventory", timeout=60)
    items = v.get("items", [])
    return v, items


def find_item(items, pred):
    for it in items:
        if pred(it):
            return it
    return None


def t13():
    log("## Live test 13: tiers. Fixture processes land in the right tier; verdicts on top (a stale one doesn't apply, an unknown context")
    log("##   predicate is refused); editing catalog.json changes a tier without a rebuild; WTF opens a warning, iffy info, never red;")
    log("##   Review with Claude against a fake `claude`, and an account with no usable `claude`")
    shutil.rmtree(T13, ignore_errors=True)
    shutil.rmtree(T13_TMP, ignore_errors=True)
    os.makedirs(T13, exist_ok=True)
    os.makedirs(T13_TMP, exist_ok=True)
    src = os.path.join(REL, "celador-testproc")
    procs = []
    cat_path = os.path.join(D, "catalog.json")
    cfgp = os.path.join(D, "config.json")
    cat0 = open(cat_path).read()
    ghost = os.path.join(AGENTS, "ai.elier.celador.test.ghost.plist")
    oks = {}
    try:
        # 1. Fixtures. An updater inside an app last opened 200 days ago
        # (dev-app-use.json stands in for Spotlight's date).
        app = os.path.join(T13, "Old App.app")
        upd_dir = os.path.join(app, "Contents", "Library", "LoginItems", "Old Updater.app", "Contents", "MacOS")
        os.makedirs(upd_dir, exist_ok=True)
        os.makedirs(os.path.join(app, "Contents", "MacOS"), exist_ok=True)
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleIdentifier": "com.example.celadortest.oldapp", "CFBundleName": "Old App"}, f)
        upd = os.path.join(upd_dir, "Old Updater")
        shutil.copy2(src, upd)
        with open(os.path.join(D, "dev-app-use.json"), "w") as f:
            json.dump({app: int((time.time() - 200 * 86400) * 1000)}, f)
        # A system-named program outside the system folders.
        os.makedirs(os.path.join(T13, "bin"), exist_ok=True)
        masq = os.path.join(T13, "bin", "trustd")
        shutil.copy2(src, masq)
        # An unsigned (ad-hoc) program run from a temp folder.
        tool = os.path.join(T13_TMP, "tool")
        shutil.copy2(src, tool)
        # A login item whose program isn't there (a plist only; never loaded).
        write_plist(ghost, {"Label": "ai.elier.celador.test.ghost", "ProgramArguments": [os.path.join(T13, "Gone.app", "Contents", "MacOS", "Gone")], "RunAtLoad": True})
        for exe in (upd, masq, tool):
            p = subprocess.Popen([exe, "sleep", "900"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            track(p.pid)
            cli("dev", "register", str(p.pid))
            procs.append(p)
        time.sleep(1)
        # An inventory request rescans the launchd folders first.
        time.sleep(2)
        v, items = inv()
        tpath = os.path.realpath(tool)
        def by_path(pth):
            return find_item(items, lambda i: i.get("path") == pth)
        ws = find_item(items, lambda i: i.get("name") == "WindowServer")
        helper = find_item(items, lambda i: ".app/Contents/Frameworks/" in i.get("path", "") and i.get("signer", "").startswith("team "))
        it_upd, it_masq, it_tool = by_path(upd), by_path(masq), by_path(tpath)
        it_ghost = find_item(items, lambda i: i.get("label") == "ai.elier.celador.test.ghost")
        def show(name, it):
            if it:
                log(f"  {name}: {it['tier']} — {it['what']} — {it['why']}")
            else:
                log(f"  {name}: not in the inventory")
        log(f"inventory: {v.get('total')} items {v.get('counts')}, unknown to Celador {v.get('unknown')}, pass {v.get('pass_ms')} ms")
        for n, it in (("Apple system service", ws), ("signed app's helper", helper), ("updater of an app last opened 200 days ago", it_upd), ("login item with no program", it_ghost), ("system-named program outside the system folders", it_masq), ("unsigned program from a temp folder", it_tool)):
            show(n, it)
        oks["fixtures"] = bool(ws and ws["tier"] == "typical" and (helper is None or helper["tier"] in ("probably_okay", "typical")) and it_upd and it_upd["tier"] == "iffy"
                               and it_ghost and it_ghost["tier"] == "wtf" and it_masq and it_masq["tier"] == "wtf" and it_tool and it_tool["tier"] == "iffy")
        if helper is None:
            log("  (no team-signed app helper running right now; that fixture was skipped)")

        # 2. Levels: WTF opens a warning, iffy info; neither is red.
        fs = jcli("findings")
        tier_f = [f for f in fs if f.get("check") == "tier"]
        f_masq = find_item(tier_f, lambda f: f.get("pid") == procs[1].pid)
        f_tool = find_item(tier_f, lambda f: f.get("pid") == procs[2].pid)
        f_ghost = find_item(tier_f, lambda f: f.get("label") == "ai.elier.celador.test.ghost")
        f_upd = find_item(tier_f, lambda f: f.get("pid") == procs[0].pid)
        st = jcli("status")
        reds = [f for f in fs if f.get("level") == "error"]
        log(f"  findings: masquerade {f_masq and f_masq['level']}, ghost {f_ghost and f_ghost['level']}, tool {f_tool and f_tool['level']}, updater {f_upd and f_upd['level']}; icon {st.get('icon')}; errors open: {[f['check'] for f in reds]}")
        oks["levels"] = bool(f_masq and f_masq["level"] == "warning" and f_ghost and f_ghost["level"] == "warning" and f_tool and f_tool["level"] == "info"
                             and not any(f.get("check") == "tier" for f in reds) and (st.get("icon") != "red" or reds))

        # 3. Verdicts: Claude's overrides the default; the owner's beats Claude's;
        # a stale one doesn't apply; an unknown context predicate is refused.
        r = sock_req("save_verdict", verdict={"by": "claude", "value": "normal", "subject": it_tool["subject"], "scope": {"checks": ["tier"], "context": ["account " + getpass.getuser()]}, "evidence": {"reasoning": "live test 13: the harness's own tool"}})
        log(f"  save Claude's 'normal' on the temp tool: {r.get('data') or r.get('error')}")
        bad_subj = dict(it_masq["subject"], cdhash="00" * 20)
        r2 = sock_req("save_verdict", verdict={"by": "claude", "value": "normal", "subject": bad_subj, "scope": {"checks": ["tier"]}, "evidence": {"reasoning": "a verdict for another build of it"}})
        r3 = sock_req("save_verdict", verdict={"by": "claude", "value": "normal", "subject": it_tool["subject"], "scope": {"checks": ["tier"], "context": ["while colima runs"]}})
        r4 = sock_req("save_verdict", verdict={"by": "owner", "value": "normal", "subject": it_tool["subject"], "scope": {"checks": ["tier"]}})
        log(f"  save a verdict for another build of trustd (wrong code hash): {r2.get('data') or r2.get('error')}")
        log(f"  save a verdict with context 'while colima runs': {r3.get('error')}")
        r4b = sock_req("save_verdict", verdict={"by": "john", "value": "normal", "subject": it_tool["subject"], "scope": {"checks": ["tier"]}})
        log(f"  save_verdict claiming by: owner over the socket: {r4.get('error')}; the older spelling by: john: {r4b.get('error')}")
        v, items = inv()
        it_tool2, it_masq2 = by_path(tpath), by_path(masq)
        show("temp tool after Claude's verdict", it_tool2)
        show("trustd with a stale verdict", it_masq2)
        oks["verdict_overrides"] = bool(r.get("ok") and it_tool2 and it_tool2["tier"] == "probably_okay" and (it_tool2.get("verdict") or {}).get("by") == "claude")
        oks["stale_doesnt"] = bool(r2.get("ok") and it_masq2 and it_masq2["tier"] == "wtf" and (it_masq2.get("verdict") or {}).get("holds") is False)
        oks["bad_predicate_refused"] = bool(not r3.get("ok") and "not one of" in (r3.get("error") or ""))
        oks["owner_only_by_action"] = bool(not r4.get("ok") and not r4b.get("ok"))
        stale = jcli("verdicts", "--stale")
        log(f"  celador verdicts --stale: {[x.get('summary') for x in stale]}")
        # The owner's Not normal on the inventory item beats Claude's normal.
        out = cli("act", it_tool2["id"], "not-normal")
        log(f"  $ celador act {it_tool2['id']} not-normal: {out}")
        v, items = inv()
        it_tool3 = by_path(tpath)
        show("temp tool after the owner's Not normal", it_tool3)
        oks["owner_beats_claude"] = bool(it_tool3 and it_tool3["tier"] == "wtf" and (it_tool3.get("verdict") or {}).get("by") == "owner")
        # The owner's This is normal on the updater's finding closes it.
        if f_upd:
            out = cli("act", f_upd["id"], "normal")
            log(f"  $ celador act {f_upd['id']} normal: {out}")
        v, items = inv()
        it_upd2 = by_path(upd)
        show("updater after the owner's This is normal", it_upd2)
        still = [f for f in jcli("findings") if f.get("id") == (f_upd or {}).get("id")]
        oks["this_is_normal"] = bool(f_upd and not still and it_upd2 and it_upd2["tier"] == "probably_okay")

        # 4. Editing catalog.json changes a tier without a rebuild.
        c = json.loads(cat0)
        c["entries"].insert(0, {"id": "t13-bin", "what": "the live test's own test programs", "tier": "typical", "match": {"path": T13 + "/bin/*"}})
        with open(cat_path, "w") as f:
            json.dump(c, f, indent=1)
        applied = wait_for(lambda: any("catalog.json applied" in e["msg"] for e in events("2m")), 25)
        v, items = inv()
        it_masq3 = by_path(masq)
        show("trustd after the catalog edit", it_masq3)
        oks["catalog_edit"] = bool(applied and it_masq3 and it_masq3["tier"] == "typical" and it_masq3.get("catalog") == "t13-bin")
        with open(cat_path, "w") as f:
            f.write('{"entries": [{"id": "x"}]}')
        bad = wait_for(lambda: "catalog.json not applied" in " ".join(jcli("status")["celador"]["why"]), 25)
        v, items = inv()
        log(f"  after an invalid catalog edit: {jcli('status')['celador']['why']}; entries in use {v['catalog']['entries']}")
        oks["bad_catalog_keeps_last_good"] = bool(bad and v["catalog"]["entries"] == len(c["entries"]))
        with open(cat_path, "w") as f:
            f.write(cat0)
        wait_for(lambda: "catalog.json not applied" not in " ".join(jcli("status")["celador"]["why"]), 25)

        # 5. Review with Claude against a fake `claude`.
        fake = os.path.join(T13, "fake-claude")
        with open(fake, "w") as f:
            f.write("""#!/usr/bin/env python3
import json, os, sys
if "--version" in sys.argv:
    print("9.9.9 (fake Claude Code for Celador's live test 13)"); sys.exit(0)
assert "-p" in sys.argv and "--allowedTools" in sys.argv, sys.argv
tools = sys.argv[sys.argv.index("--allowedTools") + 1]
assert "Write" not in tools.split() and "Bash(rm" not in tools, tools
items = json.load(open("items.json"))
ans = []
for it in items:
    p = it.get("path", "")
    if "/celador-t13" in p or "/t13/" in p:
        ans.append({"item": it["id"], "value": "normal", "what": "a test program", "reasoning": "started by Celador's live test 13", "context": []})
ans.append({"item": ans[0]["item"] if ans else "x", "value": "normal", "reasoning": "bad context", "context": ["while colima runs"]})
open("fake-saw.txt", "w").write(" ".join(sys.argv[1:3]))
print("Here is my review:\\n```json\\n" + json.dumps({"model": "fake-model", "answers": ans}) + "\\n```")
""")
        os.chmod(fake, 0o755)
        with open(cfgp, "w") as f:
            json.dump(dict(CONFIG, claude_paths=[f"{getpass.getuser()}:{fake}"]), f, indent=1)
        time.sleep(4)
        rr = sh(os.path.join(REL, "celador"), "--dev-dir", D, "review", "--again", timeout=120)
        log("  $ celador review --again (fake claude):\n" + (rr.stdout + rr.stderr).strip())
        claude_v = [x for x in jcli("verdicts") if x.get("by") == "claude" and "live test 13" in json.dumps(x)]
        oks["review_fake_claude"] = rr.returncode == 0 and "saved" in rr.stdout and "refused" in rr.stdout and len(claude_v) >= 1
        with open(cfgp, "w") as f:
            json.dump(dict(CONFIG, claude_paths=[f"{getpass.getuser()}:/nonexistent/claude"]), f, indent=1)
        time.sleep(4)
        rn = sh(os.path.join(REL, "celador"), "--dev-dir", D, "review", timeout=60)
        log(f"  $ celador review (no usable claude): exit {rn.returncode}: {(rn.stdout + rn.stderr).strip()}")
        oks["no_usable_claude"] = rn.returncode != 0 and "unavailable" in rn.stderr
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
            except OSError:
                pass
            reap(p)
        with open(cat_path, "w") as f:
            f.write(cat0)
        with open(cfgp, "w") as f:
            json.dump(CONFIG, f, indent=1)
        for x in (ghost, os.path.join(D, "dev-app-use.json")):
            try:
                os.remove(x)
            except OSError:
                pass
        shutil.rmtree(T13_TMP, ignore_errors=True)
    log("  checks: " + ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in oks.items()))
    result("t13", bool(oks) and all(oks.values()), ", ".join(k for k, v in oks.items() if not v) or "all checks passed")


# ---------------------------------------------------------------- card 2

T8_TMP = f"/private/tmp/celador-t8-{UID}"


def mkapp(d, name, ident, mb=1):
    app = os.path.join(d, name + ".app")
    os.makedirs(os.path.join(app, "Contents", "MacOS"), exist_ok=True)
    with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleIdentifier": ident, "CFBundleName": name, "CFBundleExecutable": name}, f)
    with open(os.path.join(app, "Contents", "MacOS", name), "wb") as f:
        f.write(b"\0" * (mb << 20))
    return app


def fillf(path, mb):
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "data.bin"), "wb") as f:
        f.write(b"\0" * (mb << 20))


def suggestions():
    return [f for f in jcli("findings") if f.get("check") in ("startup_item", "unused_app", "app_leftover")]


def sugg(pred):
    for f in suggestions():
        if pred(f):
            return f
    return None


def fake_tidy():
    """A fake `tidy` on PATH: records its arguments, says what the real one says."""
    p = os.path.join(FAKEBIN, "tidy")
    with open(p, "w") as f:
        f.write(f"""#!/bin/sh
echo "$@" >> {BASE}/tidy-calls.txt
[ "$1 $2" = "paths list" ] && echo "[]" && exit 0
[ "$1 $2" = "paths add" ] && echo "added $3 (once)" && exit 0
exit 2
""")
    os.chmod(p, 0o755)
    return p


def t8():
    log("## Live test 8: housekeeping and the first checkup. Fixture leftovers, a launchd plist whose program is missing and a program")
    log("##   from a temp folder all show up within a minute of the daemon's start; an app with no last-opened date is not called unused;")
    log("##   approve and dismiss for each kind (the startup item is a throwaway job of this harness; the unused app goes to a dev Trash;")
    log("##   the leftover goes to a fake `tidy` run by this CLI as this user)")
    oks = {}
    label = "ai.elier.celador.test.hkghost"
    ghost = os.path.join(AGENTS, label + ".plist")
    shutil.rmtree(T8_TMP, ignore_errors=True)
    os.makedirs(T8_TMP, exist_ok=True)
    procs = []
    try:
        # Fixtures: three apps (one opened 400 days ago, one yesterday, one with no date).
        mkapp(HK_APPS, "Kept Test", "org.celadortest.kept")
        dusty = mkapp(HK_APPS, "Dusty Test", "org.celadortest.dusty", mb=2)
        mkapp(HK_APPS, "NoDate Test", "org.celadortest.nodate")
        now_ms = int(time.time() * 1000)
        with open(os.path.join(D, "dev-app-use.json"), "w") as f:
            json.dump({dusty: now_ms - 400 * 86400000, os.path.join(HK_APPS, "Kept Test.app"): now_ms - 86400000}, f)
        for fo in ("Caches", "Application Support", "Preferences", "Containers", "Group Containers", "Logs", "Saved Application State", "HTTPStorages", "WebKit"):
            os.makedirs(os.path.join(HK_LIB, fo), exist_ok=True)
        # A removed app's leftovers (bundle id, nothing has it): confirmed.
        fillf(os.path.join(HK_LIB, "Caches", "org.celadorgone.removed"), 2)
        fillf(os.path.join(HK_LIB, "Application Support", "org.celadorgone.removed"), 1)
        # A name only, laid out like app data: uncertain.
        fillf(os.path.join(HK_LIB, "Application Support", "Celador Gone Tool", "Local Storage"), 2)
        # The kept app's cache: in use, never suggested.
        fillf(os.path.join(HK_LIB, "Caches", "org.celadortest.kept"), 2)
        # A launchd job whose program is missing (loaded, never started).
        write_plist(ghost, {"Label": label, "ProgramArguments": [os.path.join(HK, "Gone.app", "Contents", "MacOS", "Gone")], "RunAtLoad": False})
        sh("launchctl", "bootstrap", DOMAIN, ghost, check=True)
        # A program running from a temp folder.
        tool = os.path.join(T8_TMP, "tool")
        shutil.copy2(os.path.join(REL, "celador-testproc"), tool)
        p = subprocess.Popen([tool, "sleep", "900"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        procs.append(p)
        track(p.pid)
        # The daemon's start: a restart, like the first start (the pass runs at every start).
        t0 = time.time()
        sh("launchctl", "kickstart", "-k", f"{DOMAIN}/{DAEMON_LABEL}")
        wait_for(is_up, 20, step=0.3)
        cli("dev", "register", str(p.pid))

        def all_there():
            ss = suggestions()
            tf = [f for f in jcli("findings") if f.get("check") == "tier"]
            st = next((f for f in ss if f.get("check") == "startup_item" and label in f.get("title", "")), None)
            lo = next((f for f in ss if f.get("check") == "app_leftover" and "org.celadorgone.removed" in f.get("title", "")), None)
            un = next((f for f in ss if f.get("check") == "unused_app" and "Dusty Test" in f.get("title", "")), None)
            tt = next((f for f in tf if f.get("pid") == p.pid), None)
            return (st, lo, un, tt) if st and lo and un and tt else None
        got = wait_for(all_there, 60, step=2)
        took = time.time() - t0
        log(cli("suggestions"))
        if not got:
            log(cli("findings"))
            return result("t8", False, f"not everything showed up within 60 s: {[f['title'] for f in suggestions()]}")
        st, lo, un, tt = got
        log(f"  within {took:.0f} s of the start: {st['id']} {st['title']}; {lo['id']} {lo['title']}; {un['id']} {un['title']}; {tt['id']} {tt['level']} {tt['title']}")
        oks["within_a_minute"] = took <= 60
        oks["levels_info"] = all(x["level"] == "info" for x in (st, lo, un)) and tt["level"] == "info"
        titles = " ".join(f["title"] for f in suggestions())
        oks["no_date_not_unused"] = "NoDate Test" not in titles and "Kept Test" not in titles and "org.celadortest.kept" not in titles
        unc = sugg(lambda f: "Celador Gone Tool" in f.get("title", ""))
        oks["uncertain_no_approve"] = bool(unc and "approve" not in unc.get("actions", []) and (unc.get("suggestion") or {}).get("sure") == "uncertain")
        r = sh(os.path.join(REL, "celador"), "--dev-dir", D, "act", unc["id"], "approve") if unc else None
        oks["uncertain_approve_refused"] = bool(r and r.returncode != 0 and "uncertain" in r.stderr)
        log(f"  $ celador act {unc and unc['id']} approve (uncertain): exit {r and r.returncode}: {r and r.stderr.strip()}")
        # The checkup lists them too (doctor = a fresh pass).
        doc = cli("doctor", timeout=90)
        oks["checkup_lists_them"] = "Suggestions (" in doc and label in doc and "org.celadorgone.removed" in doc and "Dusty Test" in doc and "NoDate Test" in doc.split("Last use unknown")[-1]
        # Approve the startup item: unloaded, plist moved; re-enable puts it back.
        before = open(ghost, "rb").read()
        out = cli("act", st["id"], "approve", timeout=30)
        log(f"  $ celador act {st['id']} approve: {out}")
        loaded = sh("launchctl", "print", f"{DOMAIN}/{label}").returncode == 0
        moved = not os.path.exists(ghost)
        closed = wait_for(lambda: not sugg(lambda f: f["id"] == st["id"]), 30, step=2)
        oks["startup_disabled"] = moved and not loaded and bool(closed)
        out = cli("act", st["id"], "re-enable", timeout=30)
        log(f"  $ celador act {st['id']} re-enable: {out}")
        back = os.path.exists(ghost) and open(ghost, "rb").read() == before
        loaded2 = sh("launchctl", "print", f"{DOMAIN}/{label}").returncode == 0
        oks["startup_reenabled"] = back and loaded2
        log(f"  after approve: plist moved {moved}, loaded {loaded}, finding closed {bool(closed)}; after re-enable: same bytes back {back}, loaded {loaded2}")
        # Approve the unused app: to the (dev) Trash, after a re-check.
        out = cli("act", un["id"], "approve", timeout=30)
        log(f"  $ celador act {un['id']} approve: {out}")
        trash = os.path.join(D, f"Trash-{UID}")
        oks["unused_to_trash"] = not os.path.exists(dusty) and os.path.isdir(trash) and any(x.startswith("Dusty Test") for x in os.listdir(trash))
        # Approve the leftover: this CLI runs (fake) tidy as this user and reports back.
        tidy = fake_tidy()
        env = dict(os.environ, PATH=FAKEBIN + ":" + os.environ.get("PATH", ""))
        r = subprocess.run([os.path.join(REL, "celador"), "--dev-dir", D, "act", lo["id"], "approve"], capture_output=True, text=True, timeout=60, env=env)
        log(f"  $ celador act {lo['id']} approve (fake tidy {tidy}): exit {r.returncode}:\n{(r.stdout + r.stderr).strip()}")
        calls = open(os.path.join(BASE, "tidy-calls.txt")).read() if os.path.exists(os.path.join(BASE, "tidy-calls.txt")) else ""
        log("  tidy was called with:\n" + calls.strip())
        want = [os.path.join(HK_LIB, "Caches", "org.celadorgone.removed"), os.path.join(HK_LIB, "Application Support", "org.celadorgone.removed")]
        oks["leftover_to_tidy"] = r.returncode == 0 and all(f"paths add {w} --mode once --reason" in calls for w in want) and calls.count("--source celador") == 2
        oks["leftover_closed"] = bool(wait_for(lambda: not sugg(lambda f: f["id"] == lo["id"]), 10, step=1))
        oks["nothing_deleted"] = all(os.path.exists(w) for w in want)
        # Dismiss the uncertain one: closed, and it stays away on the next pass.
        out = cli("act", unc["id"], "dismiss")
        log(f"  $ celador act {unc['id']} dismiss: {out}")
        cli("doctor", timeout=90)
        oks["dismiss_stays"] = not sugg(lambda f: "Celador Gone Tool" in f.get("title", ""))
        # Every pass stays small: wall, CPU.
        ev = [e for e in events("5m") if "Housekeeping pass" in e.get("msg", "")]
        log("  " + (ev[-1]["msg"] if ev else "no pass event"))
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
            except OSError:
                pass
            reap(p)
        sh("launchctl", "bootout", f"{DOMAIN}/{label}")
        for x in (ghost, os.path.join(D, "dev-app-use.json")):
            try:
                os.remove(x)
            except OSError:
                pass
        shutil.rmtree(T8_TMP, ignore_errors=True)
        shutil.rmtree(HK, ignore_errors=True)
        os.makedirs(HK_APPS, exist_ok=True)
        os.makedirs(HK_LIB, exist_ok=True)
    log("  checks: " + ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in oks.items()))
    result("t8", bool(oks) and all(oks.values()), ", ".join(k for k, v in oks.items() if not v) or "all checks passed")


FAKE_CLAUDE = r"""#!/usr/bin/env python3
import getpass, json, os, subprocess, sys
if "--version" in sys.argv:
    print("9.9.9 (fake Claude Code for Celador's live test 9)"); sys.exit(0)
assert "-p" in sys.argv and "--allowedTools" in sys.argv, sys.argv
prompt = sys.argv[sys.argv.index("-p") + 1]
tools = sys.argv[sys.argv.index("--allowedTools") + 1].split()
f = json.load(open("finding.json"))
b = json.load(open("bundle.json"))
fix = "carry out its recommended fix" in prompt
open("fake-saw.txt", "a").write(json.dumps({"tools": tools, "fix": fix}) + "\n")
if fix:
    assert "Edit" in tools and "Bash" in tools
    cmd = prompt.split("ask Celador for it with ")[1].split(" act ")[0]
    subprocess.run(cmd.split() + ["act", f["id"], "force-quit"], check=True)
    print("I quit the test burner through Celador.\n```json\n" + json.dumps({"summary": "force quit the test burner through celador act", "fixed": True, "root_commands": []}) + "\n```")
    sys.exit(0)
assert "Write" not in tools and "Edit" not in tools and "Bash" not in tools, tools
assert b.get("process") and b["process"]["pid"] == f["pid"], b.get("process")
print("## What is happening\nA test burner of Celador's live test 9 uses a whole core.\n## Recommended fix\n`celador act %s force-quit`\n" % f["id"])
print("```json\n" + json.dumps({"summary": "a live-test CPU burner; harmless, quit it", "verdict": {"value": "not-normal", "context": ["account " + getpass.getuser()], "reasoning": "started by the live test harness", "bound": None}, "model": "fake-model"}) + "\n```")
"""


def t9():
    log("## Live test 9: Ask Claude and Fix with Claude against a fake `claude` (bundle, read-only tools, assessment.md, verdict saved,")
    log("##   the one-line verdict on the finding; the fix goes through celador act and closes only on Celador's own recheck); an account")
    log("##   with no usable `claude`; then, with CELADOR_REAL_CLAUDE=1 only, the one real Claude run on a CPU-burner finding")
    oks = {}
    cfgp = os.path.join(D, "config.json")
    user = getpass.getuser()
    fake = os.path.join(FAKEBIN, "claude")
    with open(fake, "w") as f:
        f.write(FAKE_CLAUDE)
    os.chmod(fake, 0o755)
    procs = []
    try:
        with open(cfgp, "w") as f:
            json.dump(dict(CONFIG, claude_paths=[f"{user}:{fake}"]), f, indent=1)
        time.sleep(4)
        p = start("burner9", "burn", 300)
        procs.append(p)
        fnd = wait_for(lambda: open_finding("runaway_cpu", lambda f: f.get("pid") == p.pid), 40)
        if not fnd:
            return result("t9", False, "no runaway finding for the burner")
        fid = fnd["id"]
        r = sh(os.path.join(REL, "celador"), "--dev-dir", D, "ask", fid, timeout=120)
        log(f"  $ celador ask {fid} (fake claude): exit {r.returncode}\n{(r.stdout + r.stderr).strip()}")
        adir = os.path.join(D, "asks", user, fid)
        has = lambda n: os.path.exists(os.path.join(adir, n))
        oks["bundle"] = all(has(n) for n in ("README.md", "finding.json", "bundle.json", "record.md", "events.json"))
        oks["assessment"] = has("assessment.md") and "What is happening" in open(os.path.join(adir, "assessment.md")).read()
        vj = json.load(open(os.path.join(adir, "verdict.json"))) if has("verdict.json") else {}
        oks["verdict_json"] = vj.get("value") == "not-normal" and vj.get("subject", {}).get("kind") == "program"
        saw = [json.loads(l) for l in open(os.path.join(adir, "fake-saw.txt"))] if has("fake-saw.txt") else []
        oks["read_only_tools"] = bool(saw) and not any(t in saw[0]["tools"] for t in ("Write", "Edit", "Bash"))
        fj = next((f for f in jcli("findings") if f["id"] == fid), {})
        notes = fj.get("notes") or []
        oks["one_line_on_finding"] = any(n.get("by") == "claude" and "live-test CPU burner" in n.get("text", "") for n in notes)
        oks["verdict_saved"] = any(v.get("by") == "claude" and v.get("value") == "not-normal" and "live test" in json.dumps(v) for v in jcli("verdicts"))
        # Fix with Claude: the fake asks Celador to force quit, then Celador rechecks.
        r = sh(os.path.join(REL, "celador"), "--dev-dir", D, "ask", fid, "--fix", timeout=150)
        log(f"  $ celador ask {fid} --fix (fake claude): exit {r.returncode}\n{(r.stdout + r.stderr).strip()}")
        oks["fix_closes_on_recheck"] = r.returncode == 0 and "check passes" in r.stdout and not alive(p.pid)
        reap(p)
        # No usable claude for this account.
        with open(cfgp, "w") as f:
            json.dump(dict(CONFIG, claude_paths=[f"{user}:/nonexistent/claude"]), f, indent=1)
        time.sleep(4)
        rn = sh(os.path.join(REL, "celador"), "--dev-dir", D, "ask", fid, timeout=60)
        log(f"  $ celador ask {fid} (no usable claude): exit {rn.returncode}: {(rn.stdout + rn.stderr).strip()}")
        oks["no_usable_claude"] = rn.returncode != 0 and "unavailable" in rn.stderr
        # The one real Claude run.
        if os.environ.get("CELADOR_REAL_CLAUDE", "0") == "1":
            with open(cfgp, "w") as f:
                json.dump(CONFIG, f, indent=1)
            time.sleep(4)
            p2 = start("burner9r", "burn", 900)
            procs.append(p2)
            f2 = wait_for(lambda: open_finding("runaway_cpu", lambda f: f.get("pid") == p2.pid), 40)
            if not f2:
                oks["real_claude"] = False
            else:
                t0 = time.time()
                rr = sh(os.path.join(REL, "celador"), "--dev-dir", D, "ask", f2["id"], timeout=900)
                log(f"  $ celador ask {f2['id']} (the real claude, {time.time() - t0:.0f} s): exit {rr.returncode}\n{(rr.stdout + rr.stderr).strip()}")
                adir2 = os.path.join(D, "asks", user, f2["id"])
                am = os.path.join(adir2, "assessment.md")
                if os.path.exists(am):
                    log("  ---- assessment.md ----\n" + open(am).read().strip() + "\n  ----")
                fj2 = next((f for f in jcli("findings") if f["id"] == f2["id"]), {})
                note = next((n["text"] for n in (fj2.get("notes") or []) if n.get("by") == "claude"), "")
                log(f"  on the finding: {note!r}; verdict: {(fj2.get('verdict') or {}).get('line')}")
                oks["real_claude"] = rr.returncode == 0 and os.path.exists(am) and bool(note) and ("saved as" in rr.stdout or "refused" in rr.stdout)
        else:
            log("  the real Claude run was skipped (it runs only with CELADOR_REAL_CLAUDE=1)")
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
            except OSError:
                pass
            reap(p)
        with open(cfgp, "w") as f:
            json.dump(CONFIG, f, indent=1)
    log("  checks: " + ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in oks.items()))
    result("t9", bool(oks) and all(oks.values()), ", ".join(k for k, v in oks.items() if not v) or "all checks passed")


def t16():
    log("## Live test 16: config.json changes apply without a restart; an invalid edit keeps the last good config")
    pid = daemon_pid()
    cfgp = os.path.join(D, "config.json")
    with open(cfgp, "w") as f:
        json.dump(dict(CONFIG, runaway_s=12), f, indent=1)
    ok1 = wait_for(lambda: any("runaway_s" in e["msg"] for e in events("2m")), 20)
    log("after a valid edit (runaway_s 10 -> 12): " + "; ".join(e["msg"] for e in events("2m") if "config" in e["msg"].lower())[-300:])
    with open(cfgp, "w") as f:
        f.write('{"runaway_s": "soon", "bogus_key": 1}')
    ok2 = wait_for(lambda: "config.json not applied" in " ".join(jcli("status")["celador"]["why"]), 20)
    st = jcli("status")
    log(f"after an invalid edit: Celador: {st['celador']}")
    same = daemon_pid() == pid
    with open(cfgp, "w") as f:
        json.dump(CONFIG, f, indent=1)
    ok3 = wait_for(lambda: "config.json not applied" not in " ".join(jcli("status")["celador"]["why"]), 20)
    log(f"daemon pid unchanged throughout: {same}; fixed file applied again: {bool(ok3)}")
    result("t16", bool(ok1) and bool(ok2) and same and bool(ok3))


def t_robust():
    log("## Robustness: an oversized line is refused; a client that never reads is dropped, memory stays bounded")
    import socket
    sp = os.path.join(D, "celador.sock")
    s1 = socket.socket(socket.AF_UNIX)
    s1.connect(sp)
    try:
        s1.sendall(b'{"id":1,"cmd":"status","pad":"' + b"x" * 70000 + b'"}\n')
    except (BrokenPipeError, ConnectionResetError):
        pass  # the daemon answered and closed before the rest of the line
    s1.settimeout(5)
    got = b""
    try:
        while True:
            c = s1.recv(65536)
            if not c:
                break
            got += c
    except Exception:
        pass
    log(f"oversized line: answer {got[:120]!r}, then closed")
    ok1 = b"longer than" in got
    fp0 = jcli("status")["self"]["footprint"]
    s2 = socket.socket(socket.AF_UNIX)
    s2.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s2.connect(sp)
    s2.sendall(b'{"id":1,"cmd":"hello","role":"cli"}\n{"id":2,"cmd":"subscribe"}\n')
    dropped_while_sending = False
    for i in range(400):
        try:
            s2.sendall(b'{"id":%d,"cmd":"status"}\n' % (i + 3))
        except (BrokenPipeError, ConnectionResetError):
            # Dropped already: the state grew (tier findings), so the
            # client's buffer fills sooner than 400 requests.
            dropped_while_sending = True
            break
    time.sleep(3)
    st = jcli("status")
    why = st["celador"]["why"]
    fp1 = st["self"]["footprint"]
    s2.close()
    s1.close()
    log(f"non-reading client: clients now {st['self']['clients']}; Celador: {why}; footprint {fp0 >> 10} KB -> {fp1 >> 10} KB; dropped while still sending: {dropped_while_sending}")
    ok2 = any("slow client dropped" in w for w in why) and fp1 - fp0 < 4 << 20
    result("t_robust", ok1 and ok2)


def budget(minutes=10):
    log(f"## Daemon budget: CPU and memory over {minutes} minutes, idle machine workload as it is")
    pid = daemon_pid()
    st0 = jcli("status")
    cpu0 = st0["self"]["cpu_ms"]
    samples = []
    t0 = time.time()
    while time.time() - t0 < minutes * 60:
        time.sleep(30)
        st = jcli("status")
        samples.append((st["self"]["footprint"], st["self"]["p95_sample_ms"], st["self"]["max_sample_us"]))
    st1 = jcli("status")
    cpu1 = st1["self"]["cpu_ms"]
    secs = time.time() - t0
    fps = [s[0] for s in samples]
    log(f"daemon pid {pid}: CPU {(cpu1 - cpu0) / 10 / secs:.3f}% of one core over {secs:.0f} s; footprint min {min(fps) >> 10} KB, max {max(fps) >> 10} KB; p95 sample {samples[-1][1]} ms; max sample {samples[-1][2]} us; processes {st1['processes']}")
    result("budget", True)


def main():
    args = sys.argv[1:] or ["all"]
    if args == ["cleanup"]:
        cleanup()
        return
    for b in ("celadord", "celador", "celador-testproc"):
        if not os.path.exists(os.path.join(REL, b)):
            sys.exit(f"build first: cargo build --release -j 6 ({b} missing)")
    tests = {"t1": t1, "t2": t2, "t3": t3, "t4": t4, "t5": t5, "t6": t6, "t7": t7, "t8": t8, "t9": t9, "t10": t10, "t11": t11, "t12": t12, "t13": t13, "t16": t16, "t_robust": t_robust, "budget": budget}
    order = ["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t12", "t13", "t16", "t_robust", "t11"] if args == ["all"] else args
    setup()
    try:
        for t in order:
            try:
                tests[t]()
            except Exception as e:
                result(t, False, f"harness error: {e!r}")
    finally:
        cleanup()
        with open(os.path.join(BASE, "results.txt"), "w") as f:
            f.write("\n".join(OUT))
        print("\nSUMMARY")
        for k, (ok, note) in RESULTS.items():
            print(f"  {'PASS' if ok else 'FAIL'} {k} {note}")
    sys.exit(0 if all(ok for ok, _ in RESULTS.values()) else 1)


if __name__ == "__main__":
    main()
