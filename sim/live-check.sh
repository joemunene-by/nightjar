#!/bin/bash
# Starts a throwaway server and agent, runs the simulation, and checks every technique was caught.
# Needs sudo for the agent (Endpoint Security) and Full Disk Access for the terminal.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q
W=$(mktemp -d)
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16) NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 16)
PORT=${PORT:-8749}
./target/debug/nightjar-server --listen 127.0.0.1:$PORT --db "$W/nj.db" --rules rules >"$W/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; sudo pkill -INT -f "nightjar-agent run --server http://127.0.0.1:$PORT" 2>/dev/null || true' EXIT
sleep 1
sudo -E RUST_LOG=info ./target/debug/nightjar-agent run --server "http://127.0.0.1:$PORT" --spool "$W/spool" >"$W/agent.log" 2>&1 &
events() { curl -s -H "Authorization: Bearer $NIGHTJAR_ADMIN_TOKEN" "http://127.0.0.1:$PORT/api/v1/hosts" | python3 -c 'import json,sys; print(sum(h["events"] for h in json.load(sys.stdin)))' 2>/dev/null || echo 0; }
for _ in $(seq 60); do [ "$(events)" -gt 0 ] && break; sleep 0.5; done
echo "agent streaming ($(events) events so far)"
./sim/macos.sh
sleep 8
python3 sim/check.py sim/macos.sh "http://127.0.0.1:$PORT" "$NIGHTJAR_ADMIN_TOKEN" || { echo "--- agent log"; tail -5 "$W/agent.log"; exit 1; }
