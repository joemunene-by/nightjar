#!/bin/bash
# Checks kill, quarantine and restore end to end on Linux with a throwaway server, the real collector and
# decoys made here. Run as root after building both release binaries.
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")/.."
W=$(mktemp -d)
S=$(mktemp -d /dev/shm/nj-respond.XXXXXX)
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16) NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 16)
URL=http://127.0.0.1:${PORT:-8749}
AGENT=
./target/release/nightjar-server --listen "${URL#http://}" --db "$W/nj.db" --rules rules --console /nonexistent >"$W/server.log" 2>&1 &
SERVER=$!
trap 'kill $AGENT $SERVER 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$W" "$S"' EXIT
./crates/agent-linux/target/release/nightjar-agent-linux run --isolate-dry-run --server "$URL" --spool "$W/spool" >"$W/agent.log" 2>&1 &
AGENT=$!
python3 - "$URL" "$W" "$S" <<'PY' || { echo "--- agent log"; tail -20 "$W/agent.log"; exit 1; }
import hashlib, json, os, shutil, subprocess, sys, time, urllib.request

url, work, shm = sys.argv[1:]
failed = 0


def api(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, data=json.dumps(body).encode() if body else None)
    req.add_header("Authorization", "Bearer " + os.environ["NIGHTJAR_ADMIN_TOKEN"])
    req.add_header("Content-Type", "application/json")
    return json.load(urllib.request.urlopen(req))


def until(what, fn, limit=30):
    end = time.time() + limit
    while time.time() < end:
        try:
            got = fn()
        except OSError:
            got = None
        if got:
            return got
        time.sleep(0.1)
    sys.exit(f"timed out waiting for {what}")


def act(body):
    global last
    t = time.time()
    i = last = api("POST", f"/api/v1/hosts/{host}/actions", body)["id"]
    row = until("an action result", lambda: next((a for a in api("GET", f"/api/v1/hosts/{host}/actions") if a["id"] == i and a["ok"] is not None), None))
    return row["ok"], row["result"], time.time() - t


def check(name, passed, detail):
    global failed
    failed += not passed
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}", flush=True)


host = until("the agent", lambda: api("GET", "/api/v1/hosts"))[0]["name"]
until("the probes", lambda: "collecting" in open(f"{work}/agent.log").read())

decoy = f"{work}/nj-decoy"
shutil.copy(shutil.which("bash"), decoy)
child = subprocess.Popen([decoy, "-c", "read _"], stdin=subprocess.PIPE)
events = lambda kind: api("GET", f"/api/v1/hosts/{host}/events?kind={kind}&limit=500")
key = until("the decoy's exec event", lambda: next((e["target"]["key"] for e in events("exec") if e.get("target", {}).get("path") == decoy), None))
ok, msg, took = act({"action": "kill_process", "key": key})
check("kill the decoy", ok and child.wait(5) == -9, f"{msg} ({took:.1f} s)")
status = until("the decoy's exit event", lambda: next(([e["status"]] for e in events("exit") if e["actor"]["key"] == key), None))[0]
check("its exit is recorded", status == 137, f"status {status}")

for place in (work, shm):
    f = f"{place}/payload"
    data = os.urandom(64)
    open(f, "wb").write(data)
    os.chmod(f, 0o4755)
    digest = hashlib.sha256(data).hexdigest()
    held = f"/var/lib/nightjar/quarantine/{digest}"
    ok, msg, took = act({"action": "quarantine_file", "path": f})
    good = ok and not os.path.exists(f) and open(held, "rb").read() == data and os.stat(held).st_mode & 0o7777 == 0
    check(f"quarantine from {place}", good, f"{msg} ({took:.1f} s)")
    restore = {"action": "restore_file", "quarantine": last}
    open(f, "wb").write(b"planted")
    ok, msg, _ = act(restore)
    check(f"restore to {place} refuses to overwrite", not ok and open(f, "rb").read() == b"planted", msg)
    os.remove(f)
    ok, msg, took = act(restore)
    mode = os.stat(f).st_mode & 0o7777 if os.path.exists(f) else None
    good = ok and open(f, "rb").read() == data and mode == 0o4755 and not os.path.exists(held)
    check(f"restore to {place}", good, f"{msg} ({took:.1f} s)")
    for left in (f, held, held + ".json"):
        if os.path.exists(left):
            os.remove(left)

for path in ("/usr/bin/env", "/etc/passwd", "/etc/mtab"):
    before = os.lstat(path)
    ok, msg, _ = act({"action": "quarantine_file", "path": path})
    check(f"refuse {path}", not ok and os.lstat(path).st_ino == before.st_ino, msg)
ok, msg, _ = act({"action": "isolate_host"})
check("isolate dry run loads nothing", not ok and "dry run" in msg, msg)
sys.exit(1 if failed else 0)
PY
echo "all response checks passed"
