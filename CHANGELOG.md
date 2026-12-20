# Changelog

## 0.1.1

Fixes the Linux x86_64 server, which could stop with "Illegal instruction" on processors without AVX2. That covers many Celeron and Pentium models and most PCs from before 2013. If you run the Linux x86_64 server from 0.1.0 on one of those, please update, even if it seems to work. The Linux agent, the ARM files, the macOS files and the Docker image did not have the problem, and nothing else has changed.

What Nightjar does, and what to know before installing it, is in the [0.1.0 notes](https://github.com/joemunene-by/nightjar/releases/tag/v0.1.0).

## 0.1.0

The first release.

### What it does

- **macOS agent** (macOS 13 or later): process, file, authentication and network activity through Apple's Endpoint Security events.
- **Linux agent** (x86_64 and aarch64, kernels with BTF): process, file, signal, ptrace, kernel module and TCP activity with eBPF. Run live on kernels 6.8 and 7.0.
- **Server**: stores events in SQLite, rebuilds process trees, runs 64 detection rules and groups alerts into incidents, with hunting queries and retention.
- **Web console**: alert queue, process trees, host pages and response actions.
- **Response** on both systems: kill a process, quarantine a file, isolate a host from the network and release it. Isolation survives a restart, and undoes itself if it would cut the host off from the server.

### Good to know before you install

- It is young and has had no outside security audit. Try it on machines you can afford to reinstall first.
- The server speaks plain HTTP. Put a TLS reverse proxy in front of it for anything beyond one machine.
- All agents share one token.
- The macOS files are not signed with a Developer ID or notarised, and the agent needs Full Disk Access. See the install guide.
- An isolated Mac may be reachable for a moment while it starts up. Linux has no such gap.
- Anyone with root on a machine can stop its agent or remove its isolation.

The [install guide](https://github.com/joemunene-by/nightjar/blob/main/docs/install.md) covers every file and how to verify it. Limits of the Linux agent are in [docs/linux.md](https://github.com/joemunene-by/nightjar/blob/main/docs/linux.md#limits).
