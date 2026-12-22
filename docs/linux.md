# Linux agent (eBPF)

`nightjar-agent-linux` collects process, file, signal, ptrace, kernel module and TCP telemetry
from the Linux kernel with eBPF and ships it to `nightjar-server` in the same event schema the
macOS agent uses. The server and the detection engine need no changes: a Linux event is just
another `Event` with a `Body` the rules already understand.

## Layout

- `crates/agent-linux`: the userspace binary. Loads the BPF object with
  [aya](https://aya-rs.dev), reads the ring buffer, turns records into `nightjar_proto::Event`
  and ships them with the same shipper as the macOS agent (`crates/agent/src/ship.rs`, included
  by path, so batching, gzip and the disk spool behave identically).
- `crates/agent-linux-ebpf`: the BPF programs, written in Rust with `aya-ebpf`.
- `crates/agent-linux/src/wire.rs`: the record layouts, shared by both crates.
- `rules/linux/*.yml`: Linux detections in the standard rule format.
- `sim/linux.sh`: harmless re-enactments of every Linux rule, for a disposable VM only.

Both crates have their own `[workspace]` table and are not members of the root workspace, so
`cargo build` on macOS never needs the BPF toolchain.

## What is collected

| Kernel hook | Event |
| --- | --- |
| raw tracepoint `sched_process_exec` | `exec`: new image path, arguments, working directory, script path for `#!` scripts |
| raw tracepoint `sched_process_fork` | `fork` (new processes only, threads are skipped) |
| raw tracepoint `sched_process_exit` | `exit`: exit code, or the signal that killed it |
| kprobe `security_path_mknod` | `file_create` (regular files) |
| kprobe `filp_flush` (or `filp_close` on older kernels) | `file_write`: a regular file opened for writing was closed |
| kprobe `security_path_rename` | `file_rename` |
| kprobe `security_path_unlink` | `file_delete` |
| raw tracepoint `signal_generate` | `signal` sent from user space to another process |
| kprobe `security_ptrace_access_check` | `process_access`: `ptrace_attach` (ptrace, process_vm_*) or `proc_mem` (/proc/PID/mem) |
| raw tracepoint `module_load` | `persistence` with mechanism `kernel_module` |
| `sock:inet_sock_set_state` | `network`: outbound TCP connect and TCP listen |

Paths are rebuilt in the kernel by walking dentries and crossing mount points, so they are
absolute and free of races with short-lived processes. The working directory comes from
`task->fs->pwd` the same way. Arguments are read from the new program's own memory, where the kernel
has just put them, so the process that called exec cannot change them afterwards. Writes under `/proc`, `/sys` and terminals are dropped as noise,
except cgroup `release_agent` files.

### Process identity

A `ProcKey` on Linux is `pid.start`, where `start` is the thread group leader's
`task_struct.start_boottime` in nanoseconds since boot. Keys survive pid reuse, and the parent
key comes from `real_parent` in the kernel, so process trees on the server are correct even for
processes that exit within a millisecond. Unlike macOS, exec does not change the key: the image
before and after exec share it, and the exec event carries the new path and arguments.

Signing fields are always empty on Linux, so `unsigned` is true for every Linux process. Rules
written for macOS that use `unsigned` will treat every Linux binary as unsigned.

### Event times

The kernel stamps events with time since boot. The agent adds the wall-clock time of boot, which it
measures again before each batch, so event times follow a corrected system clock. Shifts under
0.1 seconds are ignored, to keep a process's start time the same in all its events. Events already
sent before a correction keep the time the clock showed then.

### Kernel compatibility without CO-RE

The Rust BPF toolchain does not emit CO-RE relocations, so the agent reads the offsets of the
handful of kernel struct members it needs (`task_struct`, `cred`, `dentry`, `mount`, `file`,
`linux_binprm` and a few more) from `/sys/kernel/btf/vmlinux` at start-up and hands them to the
BPF programs as a read-only global. The kernel needs `CONFIG_DEBUG_INFO_BTF=y` (default on
Ubuntu, Debian, Fedora and RHEL 8.2+). `nightjar-agent-linux offsets` prints what it found.

## Build

The agent needs Rust 1.98 or later. The BPF side needs a nightly toolchain with `rust-src` and
[bpf-linker](https://github.com/aya-rs/bpf-linker). On an arm64 Linux box or VM (on Intel, use
`bpf-linker-x86_64-unknown-linux-musl.tar.zst` instead):

```sh
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain nightly --component rust-src
curl -sSfLO https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-aarch64-unknown-linux-musl.tar.zst
mkdir -p ~/.local/bin && tar -xpf bpf-linker-aarch64-unknown-linux-musl.tar.zst -C ~/.local/bin
export PATH="$HOME/.local/bin:$PATH"

cd crates/agent-linux-ebpf && cargo build --release
cd ../agent-linux && cargo build --release
```

`crates/agent-linux/build.rs` embeds the BPF object from
`crates/agent-linux-ebpf/target/bpfel-unknown-none/release/nightjar-ebpf` (or from
`$NIGHTJAR_BPF_OBJ`) when it exists. Without it the agent still builds, and `--bpf <file>`
names the object at run time.

`cargo test` in `crates/agent-linux` runs without root or a kernel, on Linux or macOS: it covers
the record mapping, the BTF reader, and a replay of every sim step through the real rule set.

## Run

```sh
export NIGHTJAR_AGENT_TOKEN=...   # 24+ characters
export NIGHTJAR_ADMIN_TOKEN=...   # 24+ characters, different from the agent token

nightjar-server --rules rules --db /var/lib/nightjar/nightjar.db &
sudo -E nightjar-agent-linux run --server http://127.0.0.1:8740
```

Without `--server` the agent prints NDJSON to stdout (or `--out FILE`), which is the quickest
way to see what it collects. Undeliverable batches wait in `--spool`
(default `/var/lib/nightjar/spool`).

## Install with systemd

After building the agent (above), on the machine to protect:

```sh
sudo install -m 0755 crates/agent-linux/target/release/nightjar-agent-linux /usr/local/bin/
sudo install -d -m 0755 /etc/nightjar
sudo install -m 0600 packaging/linux/agent.env.example /etc/nightjar/agent.env
sudoedit /etc/nightjar/agent.env    # server address and agent token
sudo install -m 0644 packaging/linux/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable nightjar-isolation
sudo systemctl enable --now nightjar-agent
journalctl -u nightjar-agent -f
```

systemd reads `agent.env` as root and hands the token to the agent in its environment, which only root can read. To run the agent by hand without putting the token in your shell or in sudo's log, put it in a file only root can read and pass `--token-file PATH` instead of `--token`. The agent refuses a file that group or others can read.

`nightjar-isolation` does nothing unless the host was isolated when it went down.

Checked with a real restart on 19 December 2026 (Linux Mint 22, kernel 6.8.0-155, Wi-Fi through
NetworkManager). The rules were loaded 12.339 s after boot, 3 ms before `network-pre.target` and
0.77 s before NetworkManager started. The laptop joined the network with the internet still
blocked, the server still showed it as isolated, and a release brought the connection back.

## Response

The agent carries out these actions and reports each result to the server:

- **Kill** opens a pidfd for the process, checks that the start time in `/proc/PID/stat` matches
  the one in the process key, then sends SIGKILL through the pidfd. A pid that was reused can
  never be hit. The agent waits up to 2 seconds and reports whether the process really exited. It
  refuses pid 1, itself and kernel threads. The key survives exec on Linux, so a target that has
  since run another program is still killed.
- **Quarantine** moves one regular file into `/var/lib/nightjar/quarantine`, named by its SHA-256,
  with all permissions removed and a JSON record of its path, owner and mode. It works through a
  descriptor of the parent folder, so a folder or file swapped during the move cannot redirect it.
  A file on another filesystem (such as `/dev/shm`) or with other hard links is copied and then
  unlinked; other hard links are left alone and counted in the result. It refuses symlinks, folders,
  special files, the agent's own files, `/usr`, `/bin`, `/sbin`, `/lib*`, `/boot`, `/proc`, `/sys`, `/dev`
  (except `/dev/shm`), and the files in `/etc` that logins and booting depend on. A process that
  is already running from the file keeps running, so kill it as well.
- **Restore** puts a quarantined file back, from the console's Restore button on a succeeded
  quarantine. The server names the file from its own record of that quarantine, so a request can
  only put back what the agent took, at the path it was taken from. The agent checks the held copy
  against its SHA-256, creates the file through a descriptor of the parent folder, refuses if
  anything already exists at the path or if the folder now resolves somewhere else, and sets the
  recorded owner, then mode, including setuid bits. A file can be restored once per quarantine.
- **Isolate** loads one nftables table, `inet nightjar`, that drops everything in, out and forwarded
  (containers included) except loopback, DHCP, IPv6 neighbour discovery, the server's address and
  port, and DNS when the server is given by name. Open connections are cut too. Other firewall
  tables are left as they are, and can still block traffic but not let it back in. The ruleset is
  validated with `nft -c` before it is loaded. The agent then makes a new request to the server, and
  if no answer comes it puts the previous rules back and reports a failure, so a proxy or a wrong
  address cannot strand the host. Needs the `nft` command. `--isolate-dry-run` validates only.
  The rules are also saved to `/var/lib/nightjar/isolation.nft`. After a restart
  `nightjar-isolation.service` loads them before the network comes up, and the agent loads them
  again when it starts. A saved file that anyone but root could have written is refused.
- **Release** deletes the saved rules and the table. By hand, as root:
  `rm /var/lib/nightjar/isolation.nft; nft delete table inet nightjar`.

Actions arrive in the reply to a batch. An agent with no events checks in every 5 seconds, so an
action on a quiet host does not wait for activity.

`sudo bash sim/respond-linux.sh` checks kill, quarantine and restore end to end with decoys, including the
refusals. `sudo bash sim/isolate-linux.sh` checks isolation between private network namespaces, so
the machine's own network is never touched.

## Simulation

Inside a throwaway VM, with the server and agent running:

```sh
sudo bash sim/linux.sh
curl -s -H "Authorization: Bearer $NIGHTJAR_ADMIN_TOKEN" http://127.0.0.1:8740/api/v1/alerts
```

Each `step` line names the rule it should raise. The steps write only comment-only or empty files
and remove them again, connect only to a closed port on 127.0.0.1, and unload the kernel module
they load (`dummy` by default, change it with `NJ_SIM_MODULE`).

`sudo bash sim/linux-live-check.sh` does all of it in one go: it starts a throwaway server and the
collector from the release builds, runs the simulation, and fails unless every technique is
detected exactly once with nothing unexpected. CI runs it on every push against the runner's own
kernel (16/16 on 7.0.0-1024-azure, 19 December 2026).

## Checked on a real kernel

On Linux Mint 22 (kernel 6.8.0-38-generic, Ubuntu 24.04 base, Intel Celeron N4100, 4 GB of memory).

Read from the running kernel on 18 December 2026:

- All six kprobe targets exist in `/proc/kallsyms`: `filp_flush`, `filp_close`, `security_path_mknod`, `security_path_rename`, `security_path_unlink`, `security_ptrace_access_check`.
- The `sock:inet_sock_set_state` field offsets in `/sys/kernel/tracing/events/.../format` match the ones the collector uses: oldstate 16, newstate 20, sport 24, dport 26, family 28, protocol 30, saddr 32, daddr 36, saddr_v6 40, daddr_v6 56.
- `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, `CONFIG_BPF_EVENTS`, `CONFIG_KPROBES`, `CONFIG_FTRACE_SYSCALLS` and `CONFIG_DEBUG_INFO_BTF` are all enabled, and `/sys/kernel/btf/vmlinux` is present.
- The `dummy` module used by the simulation has no dependencies.

Run live on 19 December 2026, with the server and collector built in release mode on that machine:

- The verifier accepts all 13 programs (11 since arguments moved into the exec record) and every
  probe attaches.
- `sim/linux.sh` followed by `sim/check.py`:

```
16/16 techniques detected exactly once, 0 unexpected, 0 from other activity
```

- Exit statuses arrive as recorded: 0 and 1 for normal exits, 137 for a process killed by
  SIGKILL and 143 for SIGTERM.
- The collector stops cleanly on SIGINT and SIGTERM and flushes what it holds.

`sim/args-linux.sh` runs short-lived commands on a busy machine and checks that each one is recorded
with its arguments. Before 0.1.0 they were read when execve was called, through a tracepoint that
kernel 7.0 could skip under load, and some commands arrived with only their path.

The first live run found four faults that synthetic tests could not:

- The dentry walk kept a running component count, which multiplied the states the verifier
  tracked until it stopped at its one million instruction limit. Each iteration now writes the
  slot of its own index, and a mount crossing leaves its slot empty for the reader to skip.
- Because Linux keeps the process key across exec, the server stored each exec as a link from a
  process to itself, and the next process tree request for it never returned. Such an exec now
  updates the process row in place, and the tree walk stops on any repeated key.
- The three OS-neutral rules (`sudoers-modified`, `decoded-payload-to-interpreter`,
  `reverse-shell-command-line`) live in `rules/macos` and so ran on macOS hosts only. They now
  list both platforms.
- The collector created a new SIGINT listener on every loop pass and could miss Ctrl-C under
  load. It now holds one for the whole run.

## Limits

- Only the first 8192 bytes of a command's arguments are kept.
- `file_write` reports a close of a file that was opened for writing, whether or not anything
  was written.
- Paths deeper than 24 components (mount crossings count as one each), or with a component over 63 bytes, are truncated; a
  truncated path starts with `<truncated>`.
- Inbound accepted TCP connections are not reported; outbound connects and listens are.
- chmod and chown are seen only as the commands that run them, not as syscalls, so a setuid bit
  set by a program other than `chmod` is missed.
- The environment of a new process is not collected, so `LD_PRELOAD` passed per process is not
  visible; `/etc/ld.so.preload` writes are.
- Isolation survives a restart only when the units in `packaging/linux` are installed. Someone who
  can boot the machine from other media, or who has root on it, can still remove it.
- Isolation filters IP traffic in the agent's own network namespace. Raw packet sockets, and
  containers or virtual machines bridged straight onto the physical network, bypass it, and a
  root user on the host can remove the table.
- When the server is given by name, its addresses are looked up once, at isolation. If they, or the
  host's resolvers, change while the host is isolated, the agent loses the server. DNS to the host's resolvers also stays
  open. Use an IP address for the server to avoid both.
- Quarantine uses the host's view of a path. Events from inside a container carry the container's
  own paths, so a path taken from such an event can name a different file on the host.
- Rules in `rules/macos` run on macOS hosts only unless they list `platforms: [macos, linux]`.
  `sudoers-modified`, `decoded-payload-to-interpreter` and `reverse-shell-command-line` do, because
  they match on paths and command lines that mean the same on both.
