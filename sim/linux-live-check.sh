#!/bin/bash
# Starts a throwaway server and the real collector, runs sim/linux.sh and checks every technique
# was caught. Run as root in a disposable VM after building both release binaries.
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
./crates/agent-linux/target/release/nightjar-agent-linux run --host sim --server "$URL" --spool "$W/spool" >"$W/agent.log" 2>&1 &
AGENT=$!
until_ok() { for _ in $(seq 150); do "$@" && return; sleep 0.2; done; echo "timed out: $*"; tail -20 "$W/agent.log"; exit 1; }
ingested() { curl -s -H "Authorization: Bearer $NIGHTJAR_ADMIN_TOKEN" "$URL/api/v1/hosts/sim/events?kind=exec&limit=50" | grep -q "$1"; }

until_ok grep -q collecting "$W/agent.log"
bash sim/linux.sh
# Events arrive in order, so once this marker is stored everything the simulation did is too.
END=nj-end-$RANDOM$RANDOM
bash -c : "$END"
until_ok ingested "$END"
python3 sim/check.py sim/linux.sh "$URL" "$NIGHTJAR_ADMIN_TOKEN" || { echo "--- agent log"; tail -20 "$W/agent.log"; exit 1; }
