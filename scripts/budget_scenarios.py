#!/usr/bin/env python3
"""The budget scenarios (SPEC "Budgets", live test 14), dev mode, no sudo.

    scripts/budget_scenarios.py SCENARIO [minutes] [--out DIR]
    scripts/budget_scenarios.py installed [minutes] [--out DIR]   # the installed daemon, read-only

Scenarios, each with its own dev daemon in its own scratch folder, run on the
machine's real workload with bounded fixtures:

  normal      idle use: default config, `hog_mb` raised past the MLX server
              (18.7 GB) so no live resource warning is open. The Mac's real
              WTF tier warnings (dnsmasq, Grammarly) stay open and must not
              speed sampling up (SPEC "Sampling"): checked, 5 s / 15 s
  warning     normal + a live-check test warning: `disk_warn_pct` 100, so the
              system check `disk` (free disk below 100%) warns from the first
              sample and both samples run every 2 s (SPEC "Budgets")
  logstream   normal + the system log fault stream child (`log_stream`)
  logstorm    normal + a fixture writer appending ERROR lines to a fake log in
              the scratch folder at 2,500 lines/s (~200 KB/s), capped at 64 MB,
              for the whole window (the daemon follows only that file)
  slowclient  normal + a test client that subscribes, sends requests and never
              reads; when it is dropped it reconnects and does it again

The daemon's own cost is read from outside (proc_pid_rusage on its pid, every
5 s), so measuring costs the daemon nothing; `celador status` is asked only at
the start and the end (sample latency, workload). CPU is user+system time over
wall time, as a percent of one core. Memory is ri_phys_footprint (average of
the 5 s readings, peak = the kernel's lifetime maximum), resident alongside.
`installed` reads the installed root daemon through `celador --json status`
every 60 s instead (an unprivileged reader can't rusage a root process).
Everything started here is stopped at the end, also on failure."""
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(REPO, "target", "release")
SCRATCH = os.path.expanduser("~/Library/Caches/celador-dev")
WARMUP_S = int(os.environ.get("CELADOR_BUDGET_WARMUP_S", "60"))
STORM_CAP = 64 << 20


class RI(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [(n, ctypes.c_uint64) for n in (
        "user", "system", "pkg_idle_wkups", "interrupt_wkups", "pageins", "wired", "resident", "footprint", "start", "exit",
        "c_user", "c_system", "c_pkg", "c_int", "c_pageins", "c_elapsed",
        "dread", "dwrite",
        "q0", "q1", "q2", "q3", "q4", "q5", "q6", "billed", "serviced",
        "logical_writes", "lifetime_max_footprint", "instructions", "cycles", "billed_energy", "serviced_energy", "interval_max_footprint", "runnable")]


_lib = ctypes.CDLL("/usr/lib/libproc.dylib")


class _TB(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


_tb = _TB()
ctypes.CDLL("/usr/lib/libSystem.dylib").mach_timebase_info(ctypes.byref(_tb))


def rusage(pid):
    ri = RI()
    if _lib.proc_pid_rusage(pid, 4, ctypes.byref(ri)) != 0:
        return None
    return {
        "cpu_ns": (ri.user + ri.system) * _tb.numer / _tb.denom,
        "footprint": ri.footprint,
        "peak": ri.lifetime_max_footprint,
        "resident": ri.resident,
        "wakeups": ri.pkg_idle_wkups + ri.interrupt_wkups,
        "disk": ri.dread + ri.dwrite,
    }


def cli(d, *args, timeout=60):
    base = [os.path.join(REL, "celador")] + (["--dev-dir", d] if d else [])
    r = subprocess.run(base + ["--json"] + list(args), capture_output=True, text=True, timeout=timeout)
    return json.loads(r.stdout) if r.stdout.strip().startswith("{") else {"error": r.stdout + r.stderr}


def children(pid):
    r = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True)
    return [int(x) for x in r.stdout.split()]


def mb(x):
    return round(x / 2**20, 2)


def storm_writer(path, stop, stats):
    """2,500 lines/s in 10 ms batches of 25, until stop or the size cap."""
    line = "2026-11-18 03:00:00 ERROR fixture storm line %08d padding-padding-padding\n"
    n = 0
    size = 0
    with open(path, "a") as f:
        t_next = time.time()
        while not stop.is_set() and size < STORM_CAP:
            batch = "".join(line % (n + i) for i in range(25))
            f.write(batch)
            f.flush()
            n += 25
            size += len(batch)
            t_next += 0.01
            dt = t_next - time.time()
            if dt > 0:
                time.sleep(dt)
    stats["lines"] = n
    stats["bytes"] = size


def slow_client(sock, stop, stats):
    """Subscribe, ask for status 200 times a second, never read. Reconnect when dropped."""
    stats.update(connects=0, drops=0)
    while not stop.is_set():
        s = socket.socket(socket.AF_UNIX)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        try:
            s.connect(sock)
        except OSError:
            time.sleep(1)
            continue
        stats["connects"] += 1
        try:
            s.sendall(b'{"id":1,"cmd":"hello","role":"cli"}\n{"id":2,"cmd":"subscribe"}\n')
            i = 3
            while not stop.is_set():
                s.sendall(b'{"id":%d,"cmd":"status"}\n' % i)
                i += 1
                time.sleep(0.005)
        except OSError:
            stats["drops"] += 1
            time.sleep(1)
        finally:
            s.close()


def run_dev(scenario, minutes, out):
    d = os.path.join(SCRATCH, f"celador-budget-{scenario}")
    subprocess.run(["rm", "-rf", d])
    os.makedirs(d)
    cfg = {"hog_mb": 30000}
    if scenario == "warning":
        cfg["disk_warn_pct"] = 100
    elif scenario == "logstream":
        cfg["log_stream"] = True
    elif scenario == "logstorm":
        os.makedirs(os.path.join(d, "logs"))
        cfg["log_globs"] = [os.path.join(d, "logs", "*.log")]
    with open(os.path.join(d, "config.json"), "w") as f:
        json.dump(cfg, f)
    subprocess.run(["cp", os.path.join(REPO, "catalog", "catalog.json"), os.path.join(d, "catalog.json")])
    p = subprocess.Popen([os.path.join(REL, "celadord"), "run", "--dev", "--data-dir", d], stdout=subprocess.DEVNULL,
                         stderr=open(os.path.join(d, "daemon.log"), "w"), start_new_session=True)
    stop = threading.Event()
    extra = {}
    threads = []
    try:
        for _ in range(100):
            if "self" in cli(d, "status"):
                break
            time.sleep(0.2)
        if scenario == "logstorm":
            open(os.path.join(d, "logs", "storm.log"), "a").close()
        time.sleep(WARMUP_S)
        s0 = cli(d, "status")
        if scenario == "logstorm":
            t = threading.Thread(target=storm_writer, args=(os.path.join(d, "logs", "storm.log"), stop, extra), daemon=True)
            t.start()
            threads.append(t)
        if scenario == "slowclient":
            t = threading.Thread(target=slow_client, args=(os.path.join(d, "celador.sock"), stop, extra), daemon=True)
            t.start()
            threads.append(t)
        kids0 = {c: rusage(c) for c in children(p.pid)}
        a = rusage(p.pid)
        t0 = time.time()
        fps, rss = [], []
        while time.time() - t0 < minutes * 60:
            time.sleep(5)
            r = rusage(p.pid)
            if r is None:
                raise RuntimeError("the daemon exited during the measurement: " + open(os.path.join(d, "daemon.log")).read()[-1500:])
            fps.append(r["footprint"])
            rss.append(r["resident"])
        b = rusage(p.pid)
        wall = time.time() - t0
        kids = {}
        for c in children(p.pid):
            r1 = rusage(c)
            r0 = kids0.get(c)
            cmd = subprocess.run(["ps", "-o", "command=", "-p", str(c)], capture_output=True, text=True).stdout.strip()
            if r1:
                kids[c] = {"command": cmd[:80], "cpu_pct_of_one_core": round(((r1["cpu_ns"] - (r0["cpu_ns"] if r0 else 0)) / 1e9) / wall * 100, 4),
                           "footprint_mb": mb(r1["footprint"]), "covers_whole_window": r0 is not None}
        stop.set()
        for t in threads:
            t.join(timeout=10)
        s1 = cli(d, "status")
        me = s1.get("self", {})
        cpu = (b["cpu_ns"] - a["cpu_ns"]) / 1e9
        sys_n = me.get("latency", {}).get("system", {}).get("samples", 0) - s0.get("self", {}).get("latency", {}).get("system", {}).get("samples", 0)
        res = {
            "scenario": scenario,
            "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(t0)),
            "minutes": round(wall / 60, 1),
            "config": cfg,
            "daemon_cpu_pct_of_one_core": round(cpu / wall * 100, 4),
            "daemon_cpu_s": round(cpu, 2),
            "footprint_avg_mb": mb(sum(fps) / len(fps)),
            "footprint_peak_mb": mb(b["peak"]),
            "footprint_window_max_mb": mb(max(fps)),
            "resident_avg_mb": mb(sum(rss) / len(rss)),
            "wakeups_per_s": round((b["wakeups"] - a["wakeups"]) / wall, 2),
            "latency": me.get("latency"),
            "system_samples_per_min": round(sys_n / (wall / 60), 1),
            "children": kids,
            "children_cpu_pct_total": round(sum(k["cpu_pct_of_one_core"] for k in kids.values()), 4),
            "fixture": extra,
            "workload": {
                "processes": s1.get("processes"),
                "not_measurable": s1.get("restricted"),
                "log_files": me.get("log_files"),
                "clients_at_end": me.get("clients"),
                "log_stream": me.get("log_stream"),
                "open_warnings": s1.get("counts", {}).get("warning"),
                "open_errors": s1.get("counts", {}).get("error"),
                "load_at_end": s1.get("system", {}).get("load"),
            },
            "open_warnings_and_errors": [f"{f['level']} {f['title']}" for f in s1.get("open", []) if f.get("level") in ("warning", "error")],
            "celador": s1.get("celador"),
            "io_dropped": me.get("io_dropped"),
            "sample_allocs_last": me.get("sample_allocs"),
            "heap_mb": mb(me.get("heap_bytes", 0)),
        }
        res["total_with_children_cpu_pct"] = round(res["daemon_cpu_pct_of_one_core"] + res["children_cpu_pct_total"], 4)
        # SPEC "Sampling": 2 s only with a live resource warning open (the
        # warning scenario's disk test warning); tier and other inventory or
        # report warnings leave it at 5 s / 15 s. Checked on the daemon's own
        # mode and on the system samples it actually took.
        sm = me.get("sampling", {})
        warn = [f for f in s1.get("open", []) if f.get("level") in ("warning", "error") and not f.get("snoozed")]
        # The log storm's own lines may open a log_spike (a live check) part
        # way through: then 2 s is right, and the window's rate is mixed.
        spike = any(f.get("check") == "log_spike" for f in warn)
        want_fast = scenario == "warning" or (scenario == "logstorm" and spike)
        want_rate = None if scenario == "logstorm" else 30.0 if want_fast else 12.0
        res["sampling"] = {
            "daemon_says": sm,
            "expected": "2 s / 2 s" if want_fast else "5 s / 15 s",
            "system_samples_per_min": res["system_samples_per_min"],
            "warnings_open_by_check": sorted({f.get("check") for f in warn}),
            "tier_warnings_open": sum(1 for f in warn if f.get("check") == "tier"),
            "ok": sm.get("fast") == want_fast and (want_rate is None or abs(res["system_samples_per_min"] - want_rate) <= 1.5)
                  and (scenario != "warning" or any(f.get("check") == "disk" for f in warn)),
        }
        if scenario == "normal":
            # The housekeeping pass, measured on its own: one checkup.
            pk0 = rusage(p.pid)["peak"]
            hk_t = time.time()
            ck = cli(d, "doctor", timeout=120)
            hk_wall = time.time() - hk_t
            pk1 = rusage(p.pid)["peak"]
            ps = ck.get("housekeeping", {}).get("pass", {})
            res["housekeeping_pass"] = {"wall_ms": ps.get("wall_ms"), "cpu_ms": ps.get("cpu_ms"), "helper_cpu_ms": ps.get("helper_cpu_ms"),
                                        "footprint_before_mb": mb(ps.get("footprint_before", 0)), "footprint_after_mb": mb(ps.get("footprint_after", 0)),
                                        "lifetime_peak_before_mb": mb(pk0), "lifetime_peak_after_mb": mb(pk1),
                                        "entries_walked": ps.get("entries_walked"), "candidates": ps.get("candidates"), "apps": ps.get("apps"),
                                        "checkup_wall_s": round(hk_wall, 2)}
        print(json.dumps(res, indent=1))
        with open(os.path.join(out, f"budget-{scenario}.json"), "w") as f:
            json.dump(res, f, indent=1)
        if not res["sampling"]["ok"]:
            print(f"FAIL sampling: expected {res['sampling']['expected']}, got {sm} and {res['system_samples_per_min']} system samples a minute", file=sys.stderr)
            sys.exit(1)
    finally:
        stop.set()
        cli(d, "quit")
        try:
            p.wait(timeout=10)
        except Exception:
            os.killpg(p.pid, signal.SIGKILL)
        if scenario == "logstorm":
            subprocess.run(["rm", "-f", os.path.join(d, "logs", "storm.log")])


def app_pid():
    """This account's installed Celador.app (readable: same user)."""
    r = subprocess.run(["pgrep", "-u", str(os.getuid()), "-f", "/Applications/Celador.app/Contents/MacOS/Celador"], capture_output=True, text=True)
    pids = [int(x) for x in r.stdout.split()]
    return pids[0] if pids else None


def run_installed(minutes, out):
    """The installed root daemon, read through the socket every 60 s, and
    this account's installed Celador.app, read with rusage every 5 s."""
    global REL
    REL = "/usr/local/bin"
    s0 = cli(None, "status")
    apid = app_pid()
    a0 = rusage(apid) if apid else None
    t0 = time.time()
    fps, afps, arss = [], [], []
    last_status = 0.0
    while time.time() - t0 < minutes * 60:
        time.sleep(5)
        if apid:
            r = rusage(apid)
            if r:
                afps.append(r["footprint"])
                arss.append(r["resident"])
        if time.time() - last_status >= 60:
            last_status = time.time()
            s = cli(None, "status")
            fps.append(s["self"]["footprint"])
    s1 = cli(None, "status")
    a1 = rusage(apid) if apid else None
    wall = time.time() - t0
    cpu = (s1["self"]["cpu_ms"] - s0["self"]["cpu_ms"]) / 1000
    ls = (s1["self"]["log_stream_cpu_ms"] - s0["self"]["log_stream_cpu_ms"]) / 1000
    res = {
        "scenario": "installed",
        "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(t0)),
        "minutes": round(wall / 60, 1),
        "daemon_cpu_pct_of_one_core": round(cpu / wall * 100, 4),
        "footprint_avg_mb": mb(sum(fps) / len(fps)),
        "footprint_peak_mb": mb(s1["self"].get("footprint_peak", max(fps))),
        "footprint_window_max_mb": mb(max(fps)),
        "log_stream_cpu_pct_of_one_core": round(ls / wall * 100, 4),
        "latency": s1["self"].get("latency"),
        "workload": {"processes": s1["processes"], "not_measurable": s1["restricted"], "log_files": s1["self"]["log_files"],
                     "clients": s1["self"]["clients"], "log_stream": s1["self"]["log_stream"],
                     "open_warnings": s1["counts"]["warning"], "open_errors": s1["counts"]["error"]},
        "open_warnings_and_errors": [f"{f['level']} {f['title']}" for f in s1["open"] if f["level"] in ("warning", "error")],
        "celador": s1["celador"],
        "note": "status asked every 60 s, which the daemon's CPU includes",
    }
    if a0 and a1:
        res["app"] = {"pid": apid, "cpu_pct_of_one_core": round((a1["cpu_ns"] - a0["cpu_ns"]) / 1e9 / wall * 100, 4),
                      "footprint_avg_mb": mb(sum(afps) / len(afps)), "footprint_peak_mb": mb(a1["peak"]),
                      "resident_avg_mb": mb(sum(arss) / len(arss)), "wakeups_per_s": round((a1["wakeups"] - a0["wakeups"]) / wall, 2)}
    else:
        res["app"] = f"no Celador.app of user {os.getuid()} running (pid {apid})"
    print(json.dumps(res, indent=1))
    with open(os.path.join(out, "budget-installed.json"), "w") as f:
        json.dump(res, f, indent=1)


def main():
    args = sys.argv[1:]
    out = os.path.join(SCRATCH, "celador-budget-out")
    if "--out" in args:
        i = args.index("--out")
        out = args[i + 1]
        del args[i:i + 2]
    os.makedirs(out, exist_ok=True)
    if not args:
        sys.exit(__doc__)
    scenario = args[0]
    minutes = float(args[1]) if len(args) > 1 else 30.0
    if scenario == "installed":
        run_installed(minutes, out)
    elif scenario in ("normal", "warning", "logstream", "logstorm", "slowclient"):
        run_dev(scenario, minutes, out)
    else:
        sys.exit(f"unknown scenario {scenario}")


if __name__ == "__main__":
    main()
