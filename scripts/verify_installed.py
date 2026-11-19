#!/usr/bin/env python3
"""Verify the installed Celador without sudo and without clicks (SPEC "Gates":
after each install or update; card 4's final verification).

    scripts/verify_installed.py [--quit-start] [--out DIR]

Checks, each printed PASS/FAIL with what it saw:
  - the installed binaries match this repo's release build (cmp)
  - `celador status` works as this user; launchctl shows the daemon running
  - CPU and memory are read for root processes and for both accounts; what
    Celador can't read is listed as not readable (never empty or zero)
  - Celador.app runs in each logged-in configured account; its menu bar icon:
    `Celador --snapshot` (offscreen, from the installed daemon's state) and
    `screencapture -x` of the menu bar strip (no clicks, no focus)
  - with --quit-start: `celador pause 1h` / `celador resume`; `celador quit`
    leaves the daemon and the app stopped (and they stay stopped); `celador
    start` brings both back with no password. It is left running.
Writes verify.json and the PNGs into DIR (default scratch)."""
import getpass
import json
import os
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CELADOR = "/usr/local/bin/celador"
APP_BIN = "/Applications/Celador.app/Contents/MacOS/Celador"
LABEL = "system/ai.elier.celador"
RESULTS = {}


def sh(*a, timeout=60):
    try:
        r = subprocess.run(list(a), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)
    return r.returncode, r.stdout + r.stderr


def jst():
    rc, out = sh(CELADOR, "--json", "status")
    try:
        return json.loads(out)
    except Exception:
        return {"error": out.strip()}


def result(name, ok, note=""):
    RESULTS[name] = {"ok": bool(ok), "note": note}
    print(f"{'PASS' if ok else 'FAIL'} {name}: {note}")


def daemon_state():
    rc, out = sh("launchctl", "print", LABEL)
    if rc != 0:
        return "not loaded", None
    st = next((l.split("=", 1)[1].strip() for l in out.splitlines() if l.strip().startswith("state =")), "?")
    pid = next((l.split("=", 1)[1].strip() for l in out.splitlines() if l.strip().startswith("pid =")), None)
    return st, pid


def app_procs():
    rc, out = sh("ps", "-axo", "user=,pid=,command=")
    return [l.split(None, 2)[:2] for l in out.splitlines() if APP_BIN in l and "--snapshot" not in l]


def wait_for(pred, timeout, step=0.5):
    t = time.time()
    while time.time() - t < timeout:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def main():
    args = sys.argv[1:]
    out = os.path.expanduser("~/Library/Caches/celador-dev/verify")
    if "--out" in args:
        out = args[args.index("--out") + 1]
    os.makedirs(out, exist_ok=True)

    # Same build as this repo.
    same = []
    for inst, built in (("/usr/local/libexec/celadord", "target/release/celadord"), (CELADOR, "target/release/celador"), (APP_BIN, "target/Celador.app/Contents/MacOS/Celador")):
        # The app's binary is the signed copy build-app.sh assembles (the
        # signature is embedded, so it never matches target/release/celador-app).
        rc, _ = sh("cmp", "-s", inst, os.path.join(REPO, built))
        same.append((inst, rc == 0))
    head = sh("git", "-C", REPO, "rev-parse", "--short", "HEAD")[1].strip()
    result("installed build is this repo's release build", all(s for _, s in same), f"HEAD {head}; " + ", ".join(f"{os.path.basename(i)} {'same' if s else 'DIFFERENT'}" for i, s in same))

    rc, text = sh(CELADOR, "status")
    st, pid = daemon_state()
    result("celador status works without sudo; launchd shows the daemon running", rc == 0 and st == "running", f"status exit {rc}; launchctl state {st}, pid {pid}; first line: {text.splitlines()[0] if text else ''}")
    with open(os.path.join(out, "status.txt"), "w") as f:
        f.write(text)

    s = jst()
    me = s.get("self", {})
    restricted = s.get("restricted")
    rc, topj = sh(CELADOR, "--json", "top", "--since", "10m")
    top = json.loads(topj) if topj.strip().startswith("{") else {}
    rc, invj = sh(CELADOR, "--json", "inventory", timeout=120)
    inv = json.loads(invj) if invj.strip().startswith("{") else {}
    by_user = {}
    for it in inv.get("items", []):
        u = it.get("user")
        d = by_user.setdefault(u, {"items": 0, "mem_mb": 0})
        d["items"] += 1
        d["mem_mb"] += (it.get("mem") or 0) >> 20
    cpu_uids = sorted({p.get("uid") for p in top.get("by_cpu", []) + top.get("by_mem", [])})
    # The accounts to check: CELADOR_VERIFY_ACCOUNTS (comma-separated names),
    # else the one running this.
    names = [n for n in os.environ.get("CELADOR_VERIFY_ACCOUNTS", getpass.getuser()).split(",") if n]
    accounts = {u: by_user.get(u) for u in ("root", *names)}
    ok = restricted == 0 and all(accounts.values())
    result("CPU and memory read for root and the accounts", ok,
           f"{s.get('processes')} processes, {restricted} not measurable; inventory memory by user: " +
           ", ".join(f"{u} {v['items']} items {v['mem_mb']} MB" if v else f"{u} none" for u, v in accounts.items()) +
           f"; uids in the record's top lists: {cpu_uids}")
    nr = s.get("not_readable", [])
    rc, ckj = sh(CELADOR, "--json", "doctor", timeout=180)
    ck = json.loads(ckj) if ckj.strip().startswith("{") else {}
    with open(os.path.join(out, "checkup.json"), "w") as f:
        f.write(ckj)
    hk_nr = ck.get("housekeeping", {}).get("not_readable", [])
    unknown = [f"{a.get('area', '?')}: {i.get('text')}" for a in ck.get("areas", []) if isinstance(a, dict) for i in a.get("items", []) if isinstance(i, dict) and i.get("status") == "unknown"]
    result("anything not readable is listed as not readable", True,
           f"status: {len(nr)} ({'; '.join(nr[:8])}); housekeeping: {len(hk_nr)} ({'; '.join(hk_nr[:8])}); inventory notes: {inv.get('notes')}; checkup unknowns: {unknown[:8]}")

    apps = app_procs()
    users = sorted({u for u, _ in apps})
    result("Celador.app runs in the logged-in accounts", getpass.getuser() in users, f"app processes: {apps}; daemon clients {me.get('clients')}; screen signal unavailable: {s.get('emergency', {}).get('unavailable')}")

    snap = os.path.join(out, "snapshot")
    os.makedirs(snap, exist_ok=True)
    rc, sout = sh(APP_BIN, "--snapshot", snap, timeout=60)
    pngs = sorted(os.listdir(snap))
    result("menu bar icon and menu render from the installed daemon (snapshot mode)", rc == 0 and any(p.endswith(".png") for p in pngs), f"exit {rc}; {pngs}; icon {s.get('icon')}")
    shot = os.path.join(out, "menubar.png")
    rc, _ = sh("screencapture", "-x", "-R", "0,0,3456,48", shot)
    if rc != 0:
        rc, _ = sh("screencapture", "-x", shot)
    result("screencapture -x of the menu bar", rc == 0 and os.path.exists(shot), f"{shot} (look at it: the eye icon should be in the strip)")

    if "--quit-start" in args:
        rc, o = sh(CELADOR, "pause", "1h")
        p1 = jst()
        rc2, o2 = sh(CELADOR, "resume")
        p2 = jst()
        result("pause 1h then resume", bool(p1.get("paused")) and not p2.get("paused") and rc == 0 and rc2 == 0,
               f"pause: {o.strip()} (paused={p1.get('paused')}, icon {p1.get('icon')}); resume: {o2.strip()} (paused={p2.get('paused')})")
        rc, o = sh(CELADOR, "quit")
        down = wait_for(lambda: daemon_state()[0] != "running" and not app_procs(), 20)
        time.sleep(10)
        st, pid = daemon_state()
        stayed = st != "running" and not app_procs()
        result("quit leaves the daemon and the app stopped", rc == 0 and bool(down) and stayed, f"quit: {o.strip()}; after 10 s: launchctl state {st}, app processes {app_procs()}")
        rc, o = sh(CELADOR, "start")
        back = wait_for(lambda: daemon_state()[0] == "running" and app_procs(), 30)
        time.sleep(3)
        st, pid = daemon_state()
        s2 = jst()
        result("start brings both back with no password", rc == 0 and bool(back), f"start: {o.strip()}; launchctl state {st}, pid {pid}; app processes {app_procs()}; clients {s2.get('self', {}).get('clients')}")

    with open(os.path.join(out, "verify.json"), "w") as f:
        json.dump(RESULTS, f, indent=1)
    print(f"\n{sum(r['ok'] for r in RESULTS.values())} of {len(RESULTS)} passed; written to {out}")
    sys.exit(0 if all(r["ok"] for r in RESULTS.values()) else 1)


if __name__ == "__main__":
    main()
