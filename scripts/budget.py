#!/usr/bin/env python3
"""Measure the dev daemon's own cost (SPEC "Budgets", card 1 part): CPU as
user+system time over wall time (% of one core), physical footprint average
and peak, resident size, sample latency, the log stream child's CPU.

    scripts/budget.py [minutes]     # default 10, after a 60 s warm-up

Runs `celadord run --dev` with the default config in a scratch folder (no
test thresholds), on the machine's real workload, and stops it afterwards."""
import json
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(REPO, "target", "release")
D = os.environ.get("CELADOR_BUDGET_DIR", os.path.expanduser("~/Library/Caches/celador-dev/budget"))
EXTRA = json.loads(os.environ.get("CELADOR_BUDGET_CONFIG", "{}"))
minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 10.0


def status():
    r = subprocess.run([os.path.join(REL, "celador"), "--dev-dir", D, "--json", "status"], capture_output=True, text=True, timeout=30)
    return json.loads(r.stdout)


def ps(pid):
    r = subprocess.run(["ps", "-o", "rss=,time=", "-p", str(pid)], capture_output=True, text=True)
    return r.stdout.split()


subprocess.run(["rm", "-rf", D])
os.makedirs(D)
if EXTRA:
    with open(os.path.join(D, "config.json"), "w") as f:
        json.dump(EXTRA, f)
# The shipped catalog, as installed (dev mode reads the data folder's copy).
if os.path.exists(os.path.join(REPO, "catalog", "catalog.json")):
    subprocess.run(["cp", os.path.join(REPO, "catalog", "catalog.json"), os.path.join(D, "catalog.json")])
p = subprocess.Popen([os.path.join(REL, "celadord"), "run", "--dev", "--data-dir", D], stdout=subprocess.DEVNULL, stderr=open(os.path.join(D, "daemon.log"), "w"), start_new_session=True)
try:
    for _ in range(50):
        try:
            status()
            break
        except Exception:
            time.sleep(0.2)
    time.sleep(60)
    s0 = status()
    t0 = time.time()
    fps, rss, p95s = [], [], []
    while time.time() - t0 < minutes * 60:
        time.sleep(15)
        s = status()
        fps.append(s["self"]["footprint"])
        p95s.append(s["self"]["p95_sample_ms"])
        r = ps(p.pid)
        if r:
            rss.append(int(r[0]) * 1024)
    s1 = status()
    wall = time.time() - t0
    cpu = (s1["self"]["cpu_ms"] - s0["self"]["cpu_ms"]) / 1000.0
    ls = (s1["self"]["log_stream_cpu_ms"] - s0["self"]["log_stream_cpu_ms"]) / 1000.0
    out = {
        "minutes": round(wall / 60, 1),
        "config": EXTRA,
        "daemon_cpu_pct_of_one_core": round(cpu / wall * 100, 4),
        "footprint_avg_mb": round(sum(fps) / len(fps) / 2**20, 2),
        "footprint_peak_mb": round(max(fps) / 2**20, 2),
        "rss_avg_mb": round(sum(rss) / max(len(rss), 1) / 2**20, 2),
        "p95_sample_ms_latest": p95s[-1],
        "p95_sample_ms_max": max(p95s),
        "max_sample_us": s1["self"]["max_sample_us"],
        "sys_sample_us_last": s1["self"]["sys_sample_us"],
        "sample_allocs": s1["self"]["sample_allocs"],
        "log_stream_running": s1["self"]["log_stream"],
        "log_stream_cpu_pct_of_one_core": round(ls / wall * 100, 4),
        "total_cpu_pct": round((cpu + ls) / wall * 100, 4),
        "workload": {
            "processes": s1["processes"],
            "not_measurable": s1["restricted"],
            "log_files": s1["self"]["log_files"],
            "clients": s1["self"]["clients"],
            # SPEC "Sampling": 2 s only while a live resource warning is open
            # or an emergency is suspected (the daemon's own mode at the end).
            "sampling_at_end": s1["self"].get("sampling"),
            "open_warnings": s1["counts"]["warning"],
            "open_errors": s1["counts"]["error"],
        },
        "open": [f"{f['level']} {f['title']}" for f in s1["open"]],
        "celador": s1["celador"],
    }
    print(json.dumps(out, indent=1))
    with open(os.path.join(D, "budget.json"), "w") as f:
        json.dump(out, f, indent=1)
finally:
    subprocess.run([os.path.join(REL, "celador"), "--dev-dir", D, "quit"], capture_output=True)
    try:
        p.wait(timeout=10)
    except Exception:
        p.kill()
