#!/bin/bash
# Starts short-lived commands on a busy machine and checks that every one is recorded with its
# arguments. Run as root in a disposable VM after building the release agent.
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")/.."
W=$(mktemp -d)
AGENT=
trap 'kill $AGENT 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$W"' EXIT
printf '#!/bin/sh -e\n:\n' >"$W/script.sh"
chmod +x "$W/script.sh"
./crates/agent-linux/target/release/nightjar-agent-linux run --host args --out "$W/events.jsonl" 2>"$W/agent.log" &
AGENT=$!
for _ in $(seq 100); do grep -q collecting "$W/agent.log" && break; sleep 0.1; done
grep -q collecting "$W/agent.log" || { cat "$W/agent.log"; exit 1; }
python3 - "$W" <<'PY'
import subprocess, sys
work = sys.argv[1]
long = "x" * 3000
for i in range(100):
    load = subprocess.Popen(["bash", "-c", "for i in $(seq 60); do (sed -n 1p /etc/passwd; /bin/true) >/dev/null & done; wait"])
    subprocess.run(["bash", "-c", ":", f"nj-arg-{i}", "", "last"], check=True)
    subprocess.run([f"{work}/script.sh", f"nj-script-{i}"], check=True)
    if i % 10 == 0:
        subprocess.run(["/bin/true", long, f"nj-long-{i}"], check=True)
    load.wait()
PY
sleep 1
kill -TERM "$AGENT"
wait "$AGENT" || true
python3 - "$W" <<'PY' || { tail -5 "$W/agent.log"; exit 1; }
import json, sys
work = sys.argv[1]
seen = [e["args"] for e in map(json.loads, open(f"{work}/events.jsonl")) if e.get("kind") == "exec"]
want = [["bash", "-c", ":", f"nj-arg-{i}", "", "last"] for i in range(100)]
want += [[f"{work}/script.sh", f"nj-script-{i}"] for i in range(100)]
want += [["/bin/true", "x" * 3000, f"nj-long-{i}"] for i in range(0, 100, 10)]
lost = [w for w in want if w not in seen]
for w in lost[:5]:
    print("not recorded as run:", [a[:40] for a in w])
print(f"{'FAIL' if lost else 'PASS'}  {len(want) - len(lost)} of {len(want)} commands recorded with their arguments, {len(seen)} commands in all")
sys.exit(1 if lost else 0)
PY
echo "all argument checks passed"
