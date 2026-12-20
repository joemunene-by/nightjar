#!/bin/bash
# Harmless re-enactments of Linux attack techniques for the Nightjar eBPF agent. Run as root in a
# disposable VM only. Every file it creates is removed again, the one network connection goes to a
# closed loopback port, and the kernel module it loads is unloaded straight away.
set -u
if [ "$EUID" -ne 0 ]; then echo "run as root inside the test VM"; exit 1; fi
W=/var/lib/nj-sim
MOD=${NJ_SIM_MODULE:-dummy}
rm -rf "$W" /home/nj-sim; mkdir -p "$W"
step() { printf '%-36s %s\n' "$1" "$2"; }

step curl-or-wget-piped-to-shell "curl reads a local script and pipes it to sh"
printf 'echo stage one ran\n' > "$W/install.sh"
bash -c "curl -s file://$W/install.sh | sh" >/dev/null

step shell-fed-by-download "curl feeds a bare sh, with no pipe in any command line"
# The padding is larger than a pipe holds, so curl cannot finish before sh has started reading.
{ echo 'echo stage one ran'; printf '#%.0s' {1..200000}; echo; } > "$W/prompt.sh"
curl -s "file://$W/prompt.sh" | sh >/dev/null

step shell-outbound-tcp-connection "bash opens /dev/tcp to a closed loopback port"
printf 'exec 3<>/dev/tcp/127.0.0.1/9\n' | bash 2>/dev/null

step cron-file-written "drops a comment-only file in /etc/cron.d, then removes it"
printf '# nightjar simulation, no schedule\n' > /etc/cron.d/nj-sim
rm -f /etc/cron.d/nj-sim

step systemd-unit-written "writes a unit that is never loaded or enabled"
printf '[Unit]\nDescription=nightjar simulation\n[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/nj-sim.service
rm -f /etc/systemd/system/nj-sim.service

step ld-so-preload-modified "creates an empty /etc/ld.so.preload, then removes it"
if [ -e /etc/ld.so.preload ]; then
    echo "  skipped: /etc/ld.so.preload already exists and is left alone"
else
    : > /etc/ld.so.preload
    rm -f /etc/ld.so.preload
fi

step kernel-module-loaded "loads and unloads the $MOD module"
if grep -q "^$MOD " /proc/modules; then
    echo "  skipped: $MOD is already loaded"
else
    modprobe "$MOD" && modprobe -r "$MOD"
fi

step ptrace-attach-to-other-process "python attaches to its own sleeping child, then detaches"
python3 - <<'PY'
import ctypes, os, subprocess, time
libc = ctypes.CDLL(None, use_errno=True)
child = subprocess.Popen(["sleep", "5"])
time.sleep(0.2)
if libc.ptrace(16, child.pid, None, None) == 0:
    os.waitpid(child.pid, 0)
    libc.ptrace(17, child.pid, None, None)
child.kill()
child.wait()
PY

step exec-from-shared-memory-or-memfd "copies true into /dev/shm and runs it"
cp /usr/bin/true /dev/shm/nj-sim-payload && /dev/shm/nj-sim-payload
rm -f /dev/shm/nj-sim-payload

step shell-history-file-deleted "deletes a history file in a throwaway home folder"
mkdir -p /home/nj-sim/.ssh
printf 'ls\n' > /home/nj-sim/.bash_history
rm -f /home/nj-sim/.bash_history

step setuid-bit-set "sets the setuid bit on a scratch copy of true"
cp /usr/bin/true "$W/suid-true"
chmod u+s "$W/suid-true"

step ssh-authorized-keys-changed-linux "writes a comment-only authorized_keys in the throwaway home"
printf '# nightjar simulation, no key\n' > /home/nj-sim/.ssh/authorized_keys
rm -rf /home/nj-sim

step container-escape-attempt "nsenter into the namespaces of PID 1 to run true"
nsenter --target 1 --mount --uts -- true

step edr-agent-tampering-linux "starts a decoy named nightjar-agent-linux and terminates it"
# A copy of bash, because sleep can be part of a single coreutils binary that refuses other names.
cp /usr/bin/bash "$W/nightjar-agent-linux"; mkfifo "$W/hold"
"$W/nightjar-agent-linux" -c 'read -r -t 30 _ <>"$0"' "$W/hold" & D=$!
sleep 0.5; kill -TERM "$D"; wait "$D" 2>/dev/null

step sudoers-modified "writes a comment-only file in /etc/sudoers.d (rule shared with macOS)"
printf '# nightjar simulation\n' > /etc/sudoers.d/nj-sim
rm -f /etc/sudoers.d/nj-sim

step decoded-payload-to-interpreter "decodes 'echo nightjar' and runs it (rule shared with macOS)"
sh -c 'echo ZWNobyBuaWdodGphcgo= | base64 -d | sh' >/dev/null

step reverse-shell-command-line "short-circuited by true, never connects (rule shared with macOS)"
bash -c 'true || bash -i >& /dev/tcp/127.0.0.1/9 0>&1'

rm -rf "$W"
echo done
