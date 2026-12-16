"""Posts synthetic macOS telemetry to a Nightjar server and reports sustained ingest throughput.

Each simulated host runs shells that spawn short-lived commands and write files, the mix a
developer laptop produces, so every event goes through storage, the process table and all rules.
"""
import argparse, gzip, json, random, time, urllib.request, uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

TOOLS = ["/bin/ls", "/usr/bin/git", "/bin/cat", "/usr/bin/grep", "/usr/bin/find", "/bin/ps", "/usr/bin/sed", "/usr/bin/awk"]


def proc(pid, ver, path, parent):
    return {"key": f"{pid}.{ver}", "pid": pid, "ppid": parent[0] if parent else 1,
            "parent": f"{parent[0]}.{parent[1]}" if parent else None, "responsible": None, "path": path,
            "uid": 501, "euid": 501, "start_time": None, "tty": None,
            "signing": {"signing_id": path.rsplit("/", 1)[-1], "team_id": None, "platform_binary": True, "cdhash": "ab", "adhoc": False}}


class Host:
    def __init__(self, name):
        self.name, self.seq, self.pid = name, 0, 1000
        self.t = datetime(2026, 12, 18, tzinfo=timezone.utc)
        self.shell = proc(900, 2, "/bin/zsh", (800, 1))

    def ev(self, actor, body):
        self.seq += 1
        self.t += timedelta(milliseconds=5)
        return {"host": self.name, "seq": self.seq, "time": self.t.isoformat(), "actor": actor, **body}

    def burst(self, n):
        out = []
        while len(out) < n:
            self.pid += 1
            sh = (self.shell["pid"], 2)
            fork, img = proc(self.pid, 1, "/bin/zsh", sh), proc(self.pid, 2, random.choice(TOOLS), sh)
            out.append(self.ev(self.shell, {"kind": "fork", "child": fork}))
            out.append(self.ev(fork, {"kind": "exec", "target": img, "args": [img["path"].rsplit("/", 1)[-1], "-a", f"/Users/u/src/f{self.pid}"], "cwd": "/Users/u/src", "script": None}))
            for i in range(3):
                out.append(self.ev(img, {"kind": "file_write", "path": f"/Users/u/src/out{self.pid}-{i}.txt"}))
            out.append(self.ev(img, {"kind": "exit", "status": 0, "signal": None}))
        return out


def post(url, token, host, session, events):
    body = gzip.compress(json.dumps({"host": host, "session": session, "os": "macos", "agent_version": "loadgen", "events": events}).encode(), 1)
    req = urllib.request.Request(f"{url}/api/v1/ingest", data=body, method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Content-Encoding": "gzip"})
    return json.load(urllib.request.urlopen(req, timeout=60))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--hosts", type=int, default=8)
    ap.add_argument("--batches", type=int, default=40)
    ap.add_argument("--batch-size", type=int, default=500)
    a = ap.parse_args()
    hosts = [Host(f"loadgen-{i:02d}") for i in range(a.hosts)]
    work = [(h, h.burst(a.batch_size)) for _ in range(a.batches) for h in hosts]
    sessions = {h.name: str(uuid.uuid4()) for h in hosts}
    latencies = []

    def send(item):
        h, evs = item
        t0 = time.perf_counter()
        r = post(a.url, a.token, h.name, sessions[h.name], evs)
        latencies.append(time.perf_counter() - t0)
        return r["accepted"]

    start = time.perf_counter()
    with ThreadPoolExecutor(a.hosts) as pool:
        accepted = sum(pool.map(send, work))
    wall = time.perf_counter() - start
    latencies.sort()
    p = lambda q: latencies[int(q * (len(latencies) - 1))] * 1000
    print(f"{accepted} events from {a.hosts} hosts in {wall:.1f} s: {accepted / wall:,.0f} events/s")
    print(f"batch latency p50 {p(0.5):.0f} ms, p95 {p(0.95):.0f} ms, p99 {p(0.99):.0f} ms")


if __name__ == "__main__":
    main()
