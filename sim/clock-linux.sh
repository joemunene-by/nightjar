#!/bin/bash
# Moves the system clock 10 minutes ahead for about two seconds and checks that event times follow
# it both ways. Run as root in a disposable VM after building both release binaries.
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")/.."
W=$(mktemp -d)
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16) NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 16)
URL=http://127.0.0.1:${PORT:-8749}
AGENT=
./target/release/nightjar-server --listen "${URL#http://}" --db "$W/nj.db" --rules rules --console /nonexistent >"$W/server.log" 2>&1 &
SERVER=$!
trap 'kill $AGENT $SERVER 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$W"' EXIT
./crates/agent-linux/target/release/nightjar-agent-linux run --host clock --server "$URL" --spool "$W/spool" >"$W/agent.log" 2>&1 &
AGENT=$!
python3 - "$URL" "$W" <<'PY' || { echo "--- agent log"; tail -20 "$W/agent.log"; echo "--- server log"; tail -20 "$W/server.log"; exit 1; }
import json, os, subprocess, sys, time, urllib.request
from datetime import datetime

url, work = sys.argv[1:]
STEP = 600


def until(what, fn, limit=30):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        try:
            got = fn()
            last = "nothing yet"
        except OSError as e:
            got, last = None, e
        if got:
            return got
        time.sleep(0.1)
    sys.exit(f"timed out waiting for {what} ({last})")


def run(name):
    marker = f"nj-clock-{name}-{os.getpid()}"
    wall = time.time()
    subprocess.run(["bash", "-c", ":", marker], check=True)
    # The server pulls back times that are ahead of its own clock, so the event has to arrive
    # before the clock moves again.
    return name, until(f"the event from '{name}'", lambda: event_time(marker)) - wall


def event_time(marker):
    req = urllib.request.Request(url + "/api/v1/hosts/clock/events?kind=exec&limit=1000")
    req.add_header("Authorization", "Bearer " + os.environ["NIGHTJAR_ADMIN_TOKEN"])
    for e in json.load(urllib.request.urlopen(req)):
        if marker in e["args"]:
            return datetime.strptime(e["time"][:26].rstrip("Z") + "+0000", "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


until("the collector", lambda: "collecting" in open(f"{work}/agent.log").read())
runs = [run("before")]
offset = time.time() - time.monotonic()
try:
    time.clock_settime(time.CLOCK_REALTIME, time.monotonic() + offset + STEP)
    runs.append(run("ahead"))
finally:
    time.clock_settime(time.CLOCK_REALTIME, time.monotonic() + offset)
runs.append(run("restored"))
failed = 0
for name, off in runs:
    good = abs(off) < 1
    failed += not good
    print(f"{'PASS' if good else 'FAIL'}  clock {name}: event time is off by {off:.3f} s", flush=True)
sys.exit(1 if failed else 0)
PY
echo "all clock checks passed"
