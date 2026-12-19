use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use aya::maps::RingBuf;
use aya::programs::{KProbe, RawTracePoint, TracePoint};
use aya::{Ebpf, EbpfLoader};
use nightjar_proto::Event;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::signal::unix::{SignalKind, signal};

use crate::map::{LiveProc, Mapper};
use crate::wire::Offsets;
use crate::{btf, respond, ship};

#[derive(Clone, Copy)]
#[repr(transparent)]
struct Globals(Offsets);

// SAFETY: Offsets is repr(C) and made only of u32 fields.
unsafe impl aya::Pod for Globals {}

const KPROBES: &[(&str, &[&str])] = &[
    ("path_mknod", &["security_path_mknod"]),
    ("path_unlink", &["security_path_unlink"]),
    ("path_rename", &["security_path_rename"]),
    ("ptrace_check", &["security_ptrace_access_check"]),
    // close(2) drops the descriptor through filp_flush on 6.8+ and filp_close before that.
    ("write_close", &["filp_flush", "filp_close"]),
];
const RAW_TPS: &[(&str, &str)] = &[
    ("process_exec", "sched_process_exec"),
    ("process_fork", "sched_process_fork"),
    ("process_exit", "sched_process_exit"),
    ("signal_generate", "signal_generate"),
    ("module_load", "module_load"),
];
const TPS: &[(&str, &str, &str)] = &[
    ("execve_enter", "syscalls", "sys_enter_execve"),
    ("execveat_enter", "syscalls", "sys_enter_execveat"),
    ("sock_state", "sock", "inet_sock_set_state"),
];

fn load(bpf: Option<PathBuf>) -> Result<Ebpf> {
    let raw = std::fs::read("/sys/kernel/btf/vmlinux").context("reading kernel BTF (needs CONFIG_DEBUG_INFO_BTF)")?;
    let offsets = Globals(btf::Btf::parse(&raw)?.offsets()?);
    tracing::debug!(offsets = ?offsets.0, "kernel offsets");
    let mut loader = EbpfLoader::new();
    loader.override_global("OFFSETS", &offsets, true);
    let mut ebpf = match bpf {
        Some(p) => loader.load_file(&p).with_context(|| format!("loading {}", p.display()))?,
        None => embedded(&mut loader)?,
    };

    let mut attached = Vec::new();
    for (prog, fns) in KPROBES {
        let p: &mut KProbe = ebpf.program_mut(prog).context("program missing")?.try_into()?;
        p.load().with_context(|| format!("verifying {prog}"))?;
        match fns.iter().find_map(|f| p.attach(*f, 0).ok().map(|_| *f)) {
            Some(f) => attached.push(f.to_string()),
            None => tracing::warn!(prog, "no kernel function to attach to; this telemetry is off"),
        }
    }
    for (prog, tp) in RAW_TPS {
        let p: &mut RawTracePoint = ebpf.program_mut(prog).context("program missing")?.try_into()?;
        p.load().with_context(|| format!("verifying {prog}"))?;
        p.attach(tp).with_context(|| format!("attaching {tp}"))?;
        attached.push(tp.to_string());
    }
    for (prog, cat, name) in TPS {
        let p: &mut TracePoint = ebpf.program_mut(prog).context("program missing")?.try_into()?;
        p.load().with_context(|| format!("verifying {prog}"))?;
        p.attach(cat, name).with_context(|| format!("attaching {cat}:{name}"))?;
        attached.push(name.to_string());
    }
    tracing::info!(probes = attached.join(","), "attached");
    Ok(ebpf)
}

#[cfg(embedded_bpf)]
fn embedded(loader: &mut EbpfLoader) -> Result<Ebpf> {
    static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/nightjar.bpf.o"));
    Ok(loader.load(OBJ)?)
}

#[cfg(not(embedded_bpf))]
fn embedded(_: &mut EbpfLoader) -> Result<Ebpf> {
    anyhow::bail!("this build has no embedded BPF object; pass --bpf <path to nightjar-ebpf>")
}

/// Wall-clock time at boot, so boot-relative kernel timestamps can be stamped in UTC. None when the
/// thread was interrupted between the readings, which would look like a clock change.
fn boot_epoch_ns() -> Option<i128> {
    let now = |clock| {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: valid clock id and a properly sized out pointer.
        unsafe { libc::clock_gettime(clock, &mut ts) };
        ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128
    };
    let (before, wall, after) = (now(libc::CLOCK_BOOTTIME), now(libc::CLOCK_REALTIME), now(libc::CLOCK_BOOTTIME));
    (after - before < 1_000_000).then_some(wall - before)
}

enum Sink {
    Lines(Box<dyn Write + Send>),
    Server(tokio::sync::mpsc::Sender<Event>),
}

impl Sink {
    async fn send(&mut self, ev: Event) -> Result<()> {
        match self {
            Sink::Lines(w) => {
                serde_json::to_writer(&mut *w, &ev)?;
                w.write_all(b"\n")?;
                Ok(())
            }
            Sink::Server(tx) => tx.send(ev).await.map_err(|_| anyhow::anyhow!("shipper stopped")),
        }
    }
}

pub async fn run(
    host: &str,
    out: Option<PathBuf>,
    ship: Option<ship::ShipConfig>,
    bpf: Option<PathBuf>,
    isolate_dry_run: bool,
) -> Result<()> {
    if ship.is_some() && !isolate_dry_run {
        match respond::restore_isolation() {
            Ok(true) => tracing::warn!("this host is isolated; its rules were loaded again"),
            Ok(false) => {}
            Err(e) => tracing::error!("this host should be isolated but its rules could not be loaded: {e:#}"),
        }
    }
    let mut ebpf = load(bpf)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map missing")?)?;
    // SAFETY: the ring buffer owns its map fd and keeps it open until it is dropped with `ring`.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }.map_err(|e| e.into_parts().1)?;

    let mut shipper_task = None;
    let mut sink = match (ship, &out) {
        (Some(cfg), _) => {
            let (tx, rx) = tokio::sync::mpsc::channel(20_000);
            let (atx, mut arx) = tokio::sync::mpsc::channel(64);
            let responder =
                std::sync::Arc::new(respond::Responder::new(&cfg.url, cfg.token.clone(), cfg.spool.clone(), isolate_dry_run)?);
            let shipper = ship::Shipper::new(cfg)?;
            shipper_task = Some(tokio::spawn(shipper.run(rx, atx)));
            tokio::spawn(async move {
                while let Some(a) = arx.recv().await {
                    tracing::info!(id = a.id(), action = a.name(), "response action received");
                    tokio::spawn(responder.clone().handle(a));
                }
            });
            Sink::Server(tx)
        }
        (None, Some(p)) => {
            Sink::Lines(Box::new(std::io::BufWriter::new(std::fs::OpenOptions::new().create(true).append(true).open(p)?)))
        }
        (None, None) => Sink::Lines(Box::new(std::io::LineWriter::new(std::io::stdout()))),
    };

    let own = std::process::id() as i32;
    let mut mapper =
        Mapper::new(host.to_string(), (0..100).find_map(|_| boot_epoch_ns()).context("reading the system clock")?, LiveProc);
    let mut term = signal(SignalKind::terminate())?;
    // Created once: a fresh ctrl_c() per iteration misses a SIGINT that lands between polls, and
    // the ring buffer keeps this loop busy.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut seq = 0u64;
    let mut batch = Vec::new();
    tracing::info!(host, "collecting");
    loop {
        tokio::select! {
            guard = ring.readable_mut() => {
                let mut guard = guard?;
                if let Some(shift) = boot_epoch_ns().and_then(|ns| mapper.set_boot_epoch(ns)) {
                    tracing::warn!(seconds = shift as f64 / 1e9, "the system clock was changed; event times follow it");
                }
                let rb = guard.get_inner_mut();
                while let Some(item) = rb.next() {
                    if let Some(ev) = mapper.map(&item, seq)
                        && ev.actor.pid != own
                    {
                        batch.push(ev);
                        seq += 1;
                    }
                }
                guard.clear_ready();
                for ev in batch.drain(..) {
                    sink.send(ev).await?;
                }
            }
            _ = &mut ctrl_c => break,
            _ = term.recv() => break,
        }
    }
    if let Sink::Lines(w) = &mut sink {
        w.flush()?;
    }
    drop(sink);
    if let Some(t) = shipper_task {
        t.await??;
    }
    drop(ebpf);
    tracing::info!(events = seq, "stopped");
    Ok(())
}
