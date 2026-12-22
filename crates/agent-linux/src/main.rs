mod btf;
#[cfg(test)]
mod detect_tests;
#[cfg(target_os = "linux")]
#[path = "../../agent/src/held.rs"]
mod held;
#[cfg(target_os = "linux")]
mod isolate;
#[cfg(target_os = "linux")]
mod live;
mod map;
#[cfg(target_os = "linux")]
#[path = "../../agent/src/report.rs"]
mod report;
#[cfg(target_os = "linux")]
mod respond;
#[cfg(target_os = "linux")]
#[path = "../../agent/src/saved.rs"]
mod saved;
#[allow(dead_code)]
#[path = "../../agent/src/ship.rs"]
mod ship;
#[allow(dead_code)]
mod wire;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "nightjar-agent-linux", version, about = "Nightjar Linux telemetry agent (eBPF)")]
struct Cli {
    /// Host name stamped on every event. Defaults to the machine's node name.
    #[arg(long, global = true)]
    host: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Collect live telemetry from the kernel (needs root, or CAP_BPF plus CAP_PERFMON).
    Run {
        /// Write NDJSON here instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Ship to a Nightjar server instead of writing NDJSON.
        #[arg(long)]
        server: Option<String>,
        #[arg(long, env = "NIGHTJAR_AGENT_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Read the agent token from a root-only file instead of the environment.
        #[arg(long, conflicts_with = "token")]
        token_file: Option<PathBuf>,
        /// Where undeliverable batches wait for the server to come back.
        #[arg(long, default_value = "/var/lib/nightjar/spool")]
        spool: PathBuf,
        /// BPF object to load instead of the one embedded at build time.
        #[arg(long)]
        bpf: Option<PathBuf>,
        /// Validate isolation rulesets without loading them.
        #[arg(long)]
        isolate_dry_run: bool,
    },
    /// Load the isolation rules saved before a restart, if any. Run at boot, before the network.
    RestoreIsolation,
    /// Print the kernel struct offsets read from BTF, for checking a new kernel.
    Offsets {
        #[arg(long, default_value = "/sys/kernel/btf/vmlinux")]
        btf: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let host = cli.host.unwrap_or_else(node_name);
    match cli.cmd {
        Cmd::Offsets { btf } => {
            let raw = std::fs::read(&btf).with_context(|| format!("reading {}", btf.display()))?;
            println!("{:#?}", btf::Btf::parse(&raw)?.offsets()?);
            Ok(())
        }
        Cmd::RestoreIsolation => restore_isolation(),
        Cmd::Run { out, server, token, token_file, spool, bpf, isolate_dry_run } => {
            let token = match token_file {
                Some(f) => Some(read_token(&f)?),
                None => token,
            };
            let ship = match server {
                Some(url) => Some(ship::ShipConfig {
                    url,
                    token: token.context("--server needs --token, --token-file or NIGHTJAR_AGENT_TOKEN")?,
                    host: host.clone(),
                    spool,
                    max_batch: 500,
                    max_spool_files: 2000,
                }),
                None => None,
            };
            run(&host, out, ship, bpf, isolate_dry_run).await
        }
    }
}

#[cfg(target_os = "linux")]
async fn run(host: &str, out: Option<PathBuf>, ship: Option<ship::ShipConfig>, bpf: Option<PathBuf>, dry: bool) -> Result<()> {
    live::run(host, out, ship, bpf, dry).await
}

#[cfg(not(target_os = "linux"))]
async fn run(_: &str, _: Option<PathBuf>, _: Option<ship::ShipConfig>, _: Option<PathBuf>, _: bool) -> Result<()> {
    anyhow::bail!("live collection needs Linux; this build only supports `offsets`")
}

#[cfg(target_os = "linux")]
fn restore_isolation() -> Result<()> {
    if respond::restore_isolation()? {
        tracing::warn!("this host is isolated; its rules were loaded again");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restore_isolation() -> Result<()> {
    anyhow::bail!("restore-isolation needs Linux")
}

fn read_token(path: &std::path::Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.mode() & 0o077 != 0 {
        bail!("{} must not be readable by group or others", path.display());
    }
    let t = std::fs::read_to_string(path)?.trim().to_string();
    anyhow::ensure!(t.len() >= 24, "token in {} is shorter than 24 characters", path.display());
    Ok(t)
}

fn node_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}
