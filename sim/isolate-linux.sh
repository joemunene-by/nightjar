#!/bin/bash
# Checks host isolation end to end without touching this machine's own network: the agent runs in
# a private network namespace, with the server, an "attacker" and a container in others. Run as
# root after building both release binaries.
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")/.."
SAVED=/var/lib/nightjar/isolation.nft
UNIT=nightjar-isolation.service
[ ! -e $SAVED ] || { echo "$SAVED exists: this machine is isolated for real"; exit 1; }
[ ! -e /etc/systemd/system/$UNIT ] || { echo "$UNIT is installed here; use a disposable machine"; exit 1; }
W=$(mktemp -d)
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 16) NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 16)
H=nj-host-$$ O=nj-out-$$ B=nj-box-$$
cleanup() {
    kill $(jobs -p) 2>/dev/null || true
    wait 2>/dev/null || true
    for n in $H $O $B; do ip netns del "$n" 2>/dev/null || true; done
    systemctl stop $UNIT 2>/dev/null || true
    rm -rf "$W" $SAVED /run/systemd/system/$UNIT /run/systemd/system/$UNIT.d
    systemctl daemon-reload
}
trap cleanup EXIT
for n in $H $O $B; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add eth0 netns $H type veth peer name eth0 netns $O
ip link add box0 netns $H type veth peer name eth0 netns $B
ip -n $H addr add 10.77.0.10/24 dev eth0; ip -n $H addr add fd77::10/64 dev eth0 nodad
for i in 1 2 3; do ip -n $O addr add 10.77.0.$i/24 dev eth0; done
ip -n $O addr add fd77::2/64 dev eth0 nodad
ip -n $H addr add 10.78.0.1/24 dev box0; ip -n $B addr add 10.78.0.2/24 dev eth0
for l in "$H eth0" "$O eth0" "$H box0" "$B eth0"; do ip -n ${l% *} link set ${l#* } up; done
ip -n $B route add default via 10.78.0.1; ip -n $O route add 10.78.0.0/24 via 10.77.0.10
# nsenter, not `ip netns exec`, which would hide the tracing files the collector needs.
in_ns() { nsenter --net="/run/netns/$1" "${@:2}"; }
in_ns $H sysctl -qw net.ipv4.ip_forward=1
in_ns $H nft 'table inet other { chain keep { type filter hook input priority 0; policy accept; tcp dport 4444 drop; }; }'

URL=http://10.77.0.1:8749
in_ns $O ./target/release/nightjar-server --listen 10.77.0.1:8749 --db "$W/nj.db" --rules rules --console /nonexistent >"$W/server.log" 2>&1 &
AGENT=./crates/agent-linux/target/release/nightjar-agent-linux
# The real boot unit, moved into the private namespace so it cannot isolate this machine.
mkdir -p /run/systemd/system/$UNIT.d
cp packaging/linux/$UNIT /run/systemd/system/
printf '[Service]\nNetworkNamespacePath=/run/netns/%s\nExecStart=\nExecStart=%s restore-isolation\n' $H "$(realpath $AGENT)" >/run/systemd/system/$UNIT.d/test.conf
systemctl daemon-reload
# Reaches the server only through a relay on another address, which isolation has to notice.
in_ns $H env http_proxy=http://10.77.0.3:3128 $AGENT run --host proxied --server $URL --spool "$W/spool2" >"$W/proxied.log" 2>&1 &
python3 - "$URL" $H $O $B $AGENT "$W" <<'PY' || { tail -n 20 "$W"/*.log; exit 1; }
import atexit, ctypes, json, os, socket, subprocess, sys, threading, time, urllib.request

url, HOST, OUT, BOX, AGENT, work = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000
failed = 0


def in_ns(ns, fn):
    """A socket belongs to the namespace its creating thread was in."""
    out = {}

    def work():
        with open(f"/run/netns/{ns}") as f:
            if libc.setns(f.fileno(), CLONE_NEWNET) != 0:
                os._exit(3)
        try:
            out["value"] = fn()
        except Exception as e:
            out["error"] = e

    t = threading.Thread(target=work)
    t.start()
    t.join()
    if "error" in out:
        raise out["error"]
    return out["value"]


def api(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, data=json.dumps(body).encode() if body else None)
    req.add_header("Authorization", "Bearer " + os.environ["NIGHTJAR_ADMIN_TOKEN"])
    req.add_header("Content-Type", "application/json")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return in_ns(OUT, lambda: json.load(opener.open(req, timeout=5)))


def until(what, fn, limit=40):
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


def act(host, body):
    i = api("POST", f"/api/v1/hosts/{host}/actions", body)["id"]
    row = until("an action result", lambda: next((a for a in api("GET", f"/api/v1/hosts/{host}/actions") if a["id"] == i and a["ok"] is not None), None))
    return row["ok"], row["result"]


def check(name, passed, detail=""):
    global failed
    failed += not passed
    print(f"{'PASS' if passed else 'FAIL'}  {name}{': ' if detail else ''}{detail}", flush=True)


def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def serve(ns, addr, port, handler, kind=socket.SOCK_STREAM):
    def make():
        s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, kind)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port))
        return s

    s = in_ns(ns, make)

    def loop():
        if kind == socket.SOCK_DGRAM:
            while True:
                data, peer = s.recvfrom(2048)
                s.sendto(data, peer)
        s.listen()
        while True:
            c, _ = s.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def echo(c):
    pump(c, c)


def relay(c):
    up = in_ns(OUT, lambda: socket.create_connection(("10.77.0.1", 8749)))
    threading.Thread(target=pump, args=(c, up), daemon=True).start()
    pump(up, c)


serve(OUT, "10.77.0.3", 3128, relay)
serve(OUT, "10.77.0.2", 9001, echo)
serve(OUT, "fd77::2", 9001, echo)
serve(OUT, "10.77.0.1", 9001, echo)
serve(OUT, "10.77.0.2", 9002, None, socket.SOCK_DGRAM)
serve(HOST, "10.77.0.10", 9003, echo)
serve(HOST, "127.0.0.1", 9004, echo)


def talks(s):
    try:
        s.settimeout(1.5)
        s.sendall(b"ping")
        return s.recv(16) == b"ping"
    except OSError:
        return False


def tcp(ns, addr, port, source=None):
    def go():
        try:
            with socket.create_connection((addr, port), 1.5, source) as s:
                return talks(s)
        except OSError:
            return False

    return in_ns(ns, go)


def udp(ns, addr, port):
    def go():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((addr, port))
            return talks(s)

    return in_ns(ns, go)


PROBES = {
    "host to attacker, IPv4": lambda: tcp(HOST, "10.77.0.2", 9001),
    "host to attacker, IPv6": lambda: tcp(HOST, "fd77::2", 9001),
    "host to attacker, UDP": lambda: udp(HOST, "10.77.0.2", 9002),
    "host to another port on the server": lambda: tcp(HOST, "10.77.0.1", 9001),
    "attacker to host": lambda: tcp(OUT, "10.77.0.10", 9003, ("10.77.0.2", 0)),
    "server address to host": lambda: tcp(OUT, "10.77.0.10", 9003, ("10.77.0.1", 0)),
    "container to attacker": lambda: tcp(BOX, "10.77.0.2", 9001),
}


def other_table():
    return subprocess.run(["nsenter", f"--net=/run/netns/{HOST}", "nft", "list", "table", "inet", "other"], capture_output=True, text=True, check=True).stdout


def flag(host):
    return next(h["isolated"] for h in api("GET", "/api/v1/hosts") if h["name"] == host)


def exec_key(marker):
    rows = api("GET", "/api/v1/hosts/direct/events?kind=exec&limit=500")
    return next((e["target"]["key"] for e in rows if marker in e["args"]), None)


STARTED = 0


def starts():
    return open(f"{work}/agent.log").read().count("collecting")


def start_agent():
    global STARTED
    STARTED += 1
    log = open(f"{work}/agent.log", "a")
    p = subprocess.Popen(["nsenter", f"--net=/run/netns/{HOST}", AGENT, "run", "--host", "direct", "--server", url, "--spool", f"{work}/spool1"], stdout=log, stderr=log)
    atexit.register(p.kill)
    return p


def in_host(*cmd):
    return subprocess.run(["nsenter", f"--net=/run/netns/{HOST}", *cmd], capture_output=True, text=True)


def boot_unit():
    """Returns systemd's word for whether the unit ran or was skipped."""
    subprocess.run(["systemctl", "restart", "nightjar-isolation.service"], check=True)
    return subprocess.run(["systemctl", "is-active", "nightjar-isolation.service"], capture_output=True, text=True).stdout.strip()


agent = start_agent()
until("both agents", lambda: {h["name"] for h in api("GET", "/api/v1/hosts")} >= {"direct", "proxied"})
for name, probe in PROBES.items():
    check(f"before: {name} works", probe())
others = other_table()

ok, msg = act("proxied", {"action": "isolate_host"})
check("isolation that would cut off the server is undone", not ok and "not isolated" in msg, msg)
check("the host is still connected", PROBES["host to attacker, IPv4"]() and not flag("proxied"))

session = in_ns(HOST, lambda: socket.create_connection(("10.77.0.2", 9001), 2))
check("before: an open session carries data", talks(session))
ok, msg = act("direct", {"action": "isolate_host"})
check("isolate", ok and flag("direct"), msg)
for name, probe in PROBES.items():
    check(f"isolated: {name} is blocked", not probe())
check("isolated: the open session is cut", not talks(session))
check("isolated: loopback works", tcp(HOST, "127.0.0.1", 9004))
marker = f"nj-isolated-{os.getpid()}"
child = subprocess.Popen(["bash", "-c", "read _", marker], stdin=subprocess.PIPE)
key = until("an event from the isolated host", lambda: exec_key(marker))
check("isolated: events still reach the server", True)
ok, msg = act("direct", {"action": "kill_process", "key": key})
check("isolated: kill still works", ok and child.wait(5) == -9, msg)

agent.kill()
agent.wait()
check("agent killed: the host stays isolated", not PROBES["host to attacker, IPv4"]())
in_host("nft", "delete", "table", "inet", "nightjar").check_returncode()
check("rules lost, as in a reboot: the host is open", PROBES["host to attacker, IPv4"]())
state = boot_unit()
for name, probe in PROBES.items():
    check(f"boot unit, agent not started: {name} is blocked", not probe())
check("boot unit ran", state == "active", state)
in_host("nft", "delete", "table", "inet", "nightjar").check_returncode()
agent = start_agent()
marker = f"nj-restarted-{os.getpid()}"
until("the restarted agent", lambda: starts() == STARTED)
check("agent alone also restores isolation", not PROBES["host to attacker, IPv4"]())
subprocess.run(["bash", "-c", ":", marker], check=True)
until("an event from the restarted agent", lambda: exec_key(marker))
check("restarted: events reach the server and it shows the host isolated", flag("direct"))

ok, msg = act("direct", {"action": "release_host"})
check("release", ok and not flag("direct"), msg)
for name, probe in PROBES.items():
    check(f"released: {name} works", probe())
state = boot_unit()
agent.kill()
agent.wait()
agent = start_agent()
until("the agent after release", lambda: starts() == STARTED)
check("a restart after release does not isolate again", state == "inactive" and PROBES["host to attacker, IPv4"](), f"boot unit {state}")
check("other firewall tables are untouched", other_table() == others and "dport 4444" in others)
sys.exit(1 if failed else 0)
PY
echo "all isolation checks passed"
