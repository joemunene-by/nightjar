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
| `syscalls:sys_enter_execve`, `sys_enter_execveat` | argv (up to 24 arguments of 383 bytes), joined to the exec below |
| raw tracepoint `sched_process_exec` | `exec`: new image path, argv, working directory, script path for `#!` scripts |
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
`task->fs->pwd` the same way. Writes under `/proc`, `/sys` and terminals are dropped as noise,
except cgroup `release_agent` files.

### Process identity

A `ProcKey` on Linux is `pid.start`, where `start` is the thread group leader's
`task_struct.start_boottime` in nanoseconds since boot. Keys survive pid reuse, and the parent
key comes from `real_parent` in the kernel, so process trees on the server are correct even for
processes that exit within a millisecond. Unlike macOS, exec does not change the key: the image
before and after exec share it, and the exec event carries the new path and arguments.

Signing fields are always empty on Linux, so `unsigned` is true for every Linux process. Rules
written for macOS that use `unsigned` will treat every Linux binary as unsigned.

### Kernel compatibility without CO-RE

The Rust BPF toolchain does not emit CO-RE relocations, so the agent reads the offsets of the
handful of kernel struct members it needs (`task_struct`, `cred`, `dentry`, `mount`, `file`,
`linux_binprm` and a few more) from `/sys/kernel/btf/vmlinux` at start-up and hands them to the
BPF programs as a read-only global. The kernel needs `CONFIG_DEBUG_INFO_BTF=y` (default on
Ubuntu, Debian, Fedora and RHEL 8.2+). `nightjar-agent-linux offsets` prints what it found.

## Build

The BPF side needs a nightly toolchain with `rust-src` and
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

## Simulation

Inside a throwaway VM, with the server and agent running:

```sh
sudo bash sim/linux.sh
curl -s -H "Authorization: Bearer $NIGHTJAR_ADMIN_TOKEN" http://127.0.0.1:8740/api/v1/alerts
```

Each `step` line names the rule it should raise. The steps write only comment-only or empty files
and remove them again, connect only to a closed port on 127.0.0.1, and unload the kernel module
they load (`dummy` by default, change it with `NJ_SIM_MODULE`).

## Limits

- Arguments longer than 383 bytes are cut, and only the first 24 are kept.
- `file_write` reports a close of a file that was opened for writing, whether or not anything
  was written.
- Paths deeper than 20 components, or with a component over 63 bytes, are truncated; a
  truncated path starts with `<truncated>`.
- Inbound accepted TCP connections are not reported; outbound connects and listens are.
- chmod and chown are seen only as the commands that run them, not as syscalls, so a setuid bit
  set by a program other than `chmod` is missed.
- The environment of a new process is not collected, so `LD_PRELOAD` passed per process is not
  visible; `/etc/ld.so.preload` writes are.
- Response actions from the server (kill, quarantine, isolate) are received and logged but not
  carried out yet.
- Rules in `rules/macos` run on macOS hosts only unless they list `platforms: [macos, linux]`.
  `sudoers-modified`, `decoded-payload-to-interpreter` and `reverse-shell-command-line` do, because
  they match on paths and command lines that mean the same on both.
