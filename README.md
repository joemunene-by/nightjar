# Nightjar

Nightjar is an open-source endpoint detection and response (EDR) system written in Rust. An agent on each Mac records process, file, authentication and network activity. A server stores it, rebuilds process trees, runs detection rules on every event as it arrives, groups related alerts into incidents, and sends response actions (kill a process, quarantine a file, isolate the host) back to the agent. A web console sits on top for triage.

The macOS agent needs no kernel extension and no Apple-granted entitlement. It reads the Endpoint Security feed through `/usr/bin/eslogger`, the signed tool Apple ships with macOS 13 and later. A Linux collector built on eBPF is in the same repository and has passed its own live simulation on a real kernel (see [Measured results](#measured-results)).

![Alert queue](docs/img/alert-queue.png)

## What it does

- **Telemetry.** On macOS: exec, fork, exit, file create, write, rename and delete, signals, task port access, remote thread creation, background item registration, sudo, su, authentication and login. Network connections and listeners come from socket table snapshots every 2 seconds, because Endpoint Security has no network events. Environment variables are dropped on the host.
- **Process trees.** Every image is keyed by pid and pidversion, so keys never collide after pid reuse and each exec links the old image to the new one. Trees read the way an analyst expects (`zsh > curl`, not `zsh > zsh > curl`).
- **Detection.** 65 rules (51 macOS, 14 Linux, three of the macOS rules also run on Linux) in a Sigma-style YAML syntax, mapped to MITRE ATT&CK. Three rule types: single event, ordered sequences with captured values, and thresholds with optional distinct counts. Rules can match on the subject process, its parent, every ancestor, and the signing state of each. Each rule runs only on hosts of its own platform. Full list: [docs/rules.md](docs/rules.md).
- **Incidents.** Alerts on the same host that share process lineage within a time window are grouped and scored.
- **Hunting.** Retro-hunt runs any rule over stored history on a read-only connection; indicator search finds paths, hashes, addresses and command lines.
- **Response.** Kill a process, quarantine a file and restore it once cleared, or isolate the host with a packet filter ruleset that keeps the agent's link to the server open. Every action is queued on the server, delivered once with the agent's next batch, and reported back with its result.
- **Console.** Alert queue with bulk triage, alert detail with the process tree and matched events, host pages with a timeline and the response panel, and a rules browser. Every response action needs explicit confirmation; isolation also needs the host name typed.

![Alert detail with process tree](docs/img/alert-detail.png)

## Measured results

Unless a figure names another machine, it comes from a Mac mini with an Apple M4 and 16 GB of memory, running macOS 26.6.

**Live detection.** `sim/macos.sh` re-enacts 13 attacker techniques harmlessly (download and execute, fake password prompt, keychain dump, quarantine removal, reverse shell, decoded payload, discovery burst, unsigned payload from a hidden folder, login item through AppleScript, history wipe, archive staging, bulk renames, sensor tampering). With the real agent and server running, `sim/live-check.sh` counts only alerts whose process descends from the simulation script:

```
13/13 techniques detected exactly once, 0 unexpected, 0 from other activity
```

**Live detection on Linux.** `sim/linux.sh` re-enacted the 16 techniques it covered on 19 December 2026 on a laptop running Linux Mint 22 (kernel 6.8, Intel Celeron N4100, 4 GB), with the eBPF collector and server built there in release mode. Details, and the faults the first run found, are in [docs/linux.md](docs/linux.md#checked-on-a-real-kernel). The same check, now with 17 techniques, runs in CI on every push, on kernel 7.0.

```
16/16 techniques detected exactly once, 0 unexpected, 0 from other activity
```

**Ingest throughput.** `tools/loadgen.py` posts 161,280 synthetic events from 8 hosts in 500-event gzip batches to a release build with all 64 rules loaded. Median of three runs, taken while other work kept the machine's load average near 4.5:

| Metric | Result |
|---|---:|
| Sustained ingest, store and detection | 45,532 events/s |
| Batch latency p50 / p95 / p99 | 86 / 99 / 109 ms |
| Storage per event (SQLite, WAL) | 897 bytes |

**Tests.** 134 workspace tests plus 32 in the Linux agent, and 300 rule fixtures (every rule has at least one case that must alert and one near miss that must not). The suite includes property tests for hostile input: deeply nested and alias-bomb YAML, oversized regexes, lineage loops, timestamps at the limits of the calendar, and memory bounds under 300,000 distinct hosts or process groups.

**Fuzzing.** Six cargo-fuzz targets ran for three minutes each: rule parsing (419,342 runs), glob compilation (268,295), alert text rendering (5,114,166), the event schema (8,649,296), eslogger parsing (2,906,539) and the full engine (840). The first fuzzing pass found 8 engine and loader defects, among them a way to push a pending download out of the download-then-execute rule with decoy files, and two ways to grow server memory without bound. All 8 are fixed, and each has a regression test.

**Response actions.** Run live on the Mac through the API: a decoy process was killed (exit status 137) after the agent confirmed the process identity against both its pidversion and its start time, and a file was quarantined with its SHA-256 recorded before the move. The isolation ruleset is validated with `pfctl -n` but has not been loaded on a live machine.

On Linux, `sim/respond-linux.sh` runs in CI against the runner's own kernel (7.0.0-1024-azure on 19 December 2026). A decoy process was killed and its exit recorded as status 137, a file was quarantined from `/tmp` and another from `/dev/shm`, and requests for `/usr/bin/env`, `/etc/passwd` and a symlink were refused. Each action took about 1 second from request to result.

`sim/isolate-linux.sh` runs there too, with the agent, the server, an attacker and a container in separate network namespaces. Isolation blocked all seven paths it probes (IPv4, IPv6, UDP, another port on the server, two inbound connections and container traffic) and cut an open session, while events and a kill still went through. Release restored every path. With the rules wiped, as a reboot would do, the boot unit alone blocked all seven paths again before the agent started, and a host that had been released stayed connected. A real restart of the Mint laptop gave the same result: it came back isolated, with the rules loaded before the network started.

`sim/isolate-macos.sh` checks isolation on a disposable CI Mac with the real pf, installer and boot job (the agent's collector is not part of it). Other addresses were blocked and an open session was cut while the server stayed reachable by name. Isolation survived a reload of the main pf ruleset, the boot job restored it after pf was wiped, and release left pf as it was found. When the agent could reach the server only through a proxy that isolation would block, it undid the rules and reported the failure.

![Host page with response actions](docs/img/host-response.png)

## Status

| Part | State |
|---|---|
| macOS agent (`crates/agent`) | Working; proven live on macOS 26.6 |
| Server, detection engine, incidents, hunting, retention | Working; tested and benchmarked |
| Web console (`console`) | Working against a live server |
| Response: kill, quarantine | Proven live on macOS, and on Linux in CI (kernel 7.0) |
| Response: host isolation | Proven live on Linux (CI, and across a real restart) and on macOS (CI, with a simulated restart) |
| Linux collector (`crates/agent-linux`, eBPF) | Proven live on kernel 6.8 (Linux Mint 22) and 7.0 (CI) |

## Download

Ready-built files for Linux (x86_64 and aarch64) and macOS (universal) are on the [releases page](https://github.com/joemunene-by/nightjar/releases). [docs/install.md](docs/install.md#downloads) explains what each one is and how to verify it. To build it yourself instead, carry on below.

## Quick start

Requirements: Rust (developed and tested with 1.96), Node 18 or later for the console, macOS 13 or later for the agent. The agent must run as root, and the terminal (or launchd job) that starts it needs Full Disk Access.

```sh
git clone https://github.com/joemunene-by/nightjar
cd nightjar
cargo build --release
(cd console && npm ci && npm run build)
```

Start the server with two different tokens of at least 24 characters each:

```sh
export NIGHTJAR_AGENT_TOKEN=$(openssl rand -hex 32)
export NIGHTJAR_ADMIN_TOKEN=$(openssl rand -hex 32)
./target/release/nightjar-server --rules rules --db nightjar.db
```

In a second terminal, start the agent:

```sh
sudo -E ./target/release/nightjar-agent run --server http://127.0.0.1:8740
```

Open `http://127.0.0.1:8740` and sign in with the admin token. To see detections, run the simulation (it touches only `/tmp/nj-sim` and cleans up after itself):

```sh
./sim/macos.sh
```

Or run the full check, which builds everything, starts a throwaway server and agent, runs the simulation and compares the alerts:

```sh
./sim/live-check.sh
```

For production installs (LaunchDaemon package, Docker Compose, systemd unit, TLS through a reverse proxy), see [docs/install.md](docs/install.md).

## Writing rules

A rule is a YAML file in `rules/macos` or `rules/linux`; the folder sets the platform unless the rule lists `platforms` itself. This is the sequence rule behind the first simulation step:

```yaml
id: download-then-execute
title: File downloaded to a temporary folder and then executed
severity: high
tactic: execution
techniques: [T1105, T1204.002]
summary: "{proc.name} ran a file downloaded moments earlier: {cmdline}"
sequence:
  scope: host
  within: 10m
  steps:
    - when:
        kind: [file_create, file_write, file_rename]
        actor.name: [curl, wget, python3, python, perl, ruby, nscurl]
        path|glob: ['/private/tmp/**', '/tmp/**', '/Users/Shared/**', '/Users/*/Downloads/**']
      capture:
        file: path
    - when:
        kind: exec
        any:
          - path: $file
          - script: $file
          - all:
              - proc.name: [sh, bash, zsh, python3, perl, ruby, node, osascript]
              - argpaths: $file
```

(Shortened; the full file also carries a description and known false positives.) Every rule ships with fixtures in `fixtures/rules`. The `nightjar-rules` tool checks and tests them:

```sh
cargo run -p nightjar-detect --bin nightjar-rules -- lint rules --fixtures fixtures/rules
cargo run -p nightjar-detect --bin nightjar-rules -- test rules fixtures/rules
```

Existing Sigma rules can be converted with `sigma-import`; see [docs/sigma.md](docs/sigma.md).

## Repository layout

| Path | Contents |
|---|---|
| `crates/proto` | Event schema shared by agents and server |
| `crates/agent` | macOS agent: eslogger parsing, network polling, shipping and spooling, response actions |
| `crates/agent-linux`, `crates/agent-linux-ebpf` | Linux collector and its eBPF programs (separate workspaces) |
| `crates/detect` | Detection engine, `nightjar-rules` and `sigma-import` |
| `crates/server` | Ingest API, SQLite store, process trees, incidents, hunting, retention |
| `console` | Web console (Preact, TypeScript, Vite) |
| `rules`, `fixtures/rules` | Detection rules and their test cases |
| `sim` | Harmless attack simulations for macOS and Linux, and the live check |
| `fuzz` | cargo-fuzz targets |
| `packaging` | macOS installer package and LaunchDaemon, Dockerfile, Compose and systemd files |
| `tools` | Load generator |

## Design notes

- **Why eslogger.** Shipping an Endpoint Security client normally needs an entitlement Apple grants only to approved vendors. eslogger already holds it and prints the same messages as JSON, so Nightjar gets the kernel feed without its own entitlement. The cost is one JSON hop and no ability to block events (Nightjar observes and responds; it does not veto execs).
- **Facts the mapping depends on, each covered by a test.** Exit status arrives as a raw wait status and is decoded into a code or a signal. Ad hoc signed binaries count as unsigned. `/private/tmp` and `/tmp` are the same place. eslogger drops events from its own process group, so the agent starts it in a new one.
- **One server, one file.** The server keeps everything in a single SQLite database in WAL mode. Retention deletes events older than 30 days in small batches (events tied to an alert are kept) and returns space to the disk incrementally.
- **Untrusted agents.** The server pulls event times more than 5 minutes in the future back to its own clock, rejects request bodies over 2 MB (measured after gzip decompression, so a small compressed body cannot expand past it), keeps at most 8 KB of each command line in the engine's process cache, bounds every piece of detection state, and limits both regex size and the text a regex may scan.

More in [docs/architecture.md](docs/architecture.md) and [docs/dev/storage.md](docs/dev/storage.md).

## Known limitations

- The server speaks plain HTTP; put a TLS reverse proxy in front of it (covered in the install guide).
- Network telemetry is sampled every 2 seconds, so a connection that opens and closes between snapshots can be missed.
- Exec events do not include the environment, so `DYLD_INSERT_LIBRARIES=x ./app` typed at a shell prompt is not visible as an injection; the `env`, `sh -c` and `launchctl setenv` forms are.
- A pipeline typed in an interactive shell (`curl url | sh`) arrives as sibling processes with no shared command line, and currently produces two separate incidents.
- One server instance; there is no clustering.

## License

Apache License 2.0; see [LICENSE](LICENSE). The eBPF object in `crates/agent-linux-ebpf` is dual licensed MIT or GPL-2.0, because the Linux kernel only lets GPL-compatible programs call the helpers it needs.

To report a vulnerability, see [SECURITY.md](SECURITY.md).
