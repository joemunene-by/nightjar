#!/bin/bash
# Checks host isolation with the real pf, the real installer and the real boot job. It cuts the
# machine off for several seconds at a time, so it runs only on a throwaway GitHub runner.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only for a disposable CI runner"; exit 1; }
cd "$(dirname "$0")/.."
JOB=io.github.joemunene-by.nightjar.isolation
TEST=$(cargo test -p nightjar-agent --no-run --message-format=json |
    python3 -c 'import json,sys; print(next(m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m.get("profile",{}).get("test") and m["target"]["name"]=="nightjar-agent"))')
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16)
sudo --preserve-env=NIGHTJAR_AGENT_TOKEN packaging/macos/install.sh --server https://api.github.com --no-load >/dev/null
sudo launchctl bootstrap system "/Library/LaunchDaemons/$JOB.plist"
status=0
sudo --preserve-env=GITHUB_ACTIONS "$TEST" --ignored --exact --nocapture isolate::tests::live_isolation_on_a_disposable_mac || status=$?
echo "--- boot job log"
sudo cat /var/log/nightjar/agent.log
sudo packaging/macos/uninstall.sh
for f in "/Library/LaunchDaemons/$JOB.plist" /var/db/nightjar "/Library/Application Support/Nightjar"; do
    [ ! -e "$f" ] || { echo "FAIL  uninstall left $f"; status=1; }
done
! launchctl print "system/$JOB" >/dev/null 2>&1 || { echo "FAIL  uninstall left the boot job loaded"; status=1; }
[ $status -eq 0 ] && echo "all macOS isolation checks passed"
exit $status
