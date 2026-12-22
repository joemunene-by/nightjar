mod held;
mod isolate;
mod macos;
mod net;
mod report;
mod respond;
mod saved;
mod ship;

use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use nightjar_proto::Event;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Parser)]
#[command(name = "nightjar-agent", version, about = "Nightjar endpoint telemetry agent")]
struct Cli {
    /// Host name stamped on every event. Defaults to the machine's node name.
    #[arg(long, global = true)]
    host: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Collect live telemetry (macOS, needs root and Full Disk Access for the terminal).
    Run {
        /// Write NDJSON here instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Endpoint Security events to subscribe to.
        #[arg(long, value_delimiter = ',')]
        events: Option<Vec<String>>,
        /// Ship to a Nightjar server instead of writing NDJSON.
        #[arg(long)]
        server: Option<String>,
        #[arg(long, env = "NIGHTJAR_AGENT_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Read the agent token from a root-only file instead of the environment.
        #[arg(long, conflicts_with = "token")]
        token_file: Option<PathBuf>,
        /// Seconds between network socket snapshots; 0 turns network telemetry off.
        #[arg(long, default_value_t = net::DEFAULT_INTERVAL.as_secs())]
        net_interval: u64,
        /// Where undeliverable batches wait for the server to come back.
        #[arg(long, default_value = "/var/db/nightjar/spool")]
        spool: PathBuf,
        /// Validate isolate_host rulesets with `pfctl -n` but never load them (for testing).
        #[arg(long)]
        isolate_dry_run: bool,
    },
    /// Load the isolation rules saved before a restart, if any. Run at boot by its own LaunchDaemon.
    RestoreIsolation,
    /// Normalize a saved `eslogger --format json` capture into Nightjar NDJSON.
    Replay { file: PathBuf },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    let cli = Cli::parse();
    let host = cli.host.unwrap_or_else(node_name);
    match cli.cmd {
        Cmd::Replay { file } => replay(&file, &host),
        Cmd::RestoreIsolation => {
            if respond::restore_isolation()? {
                tracing::warn!("this host is isolated; its rules were loaded again");
            }
            Ok(())
        }
        Cmd::Run { out, events, server, token, token_file, net_interval, spool, isolate_dry_run } => {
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
            run(&host, out, events, ship, isolate_dry_run, net_interval).await
        }
    }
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
    std::process::Command::new("uname")
        .arg("-n")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn replay(file: &PathBuf, host: &str) -> Result<()> {
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut seq = 0;
    for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        match macos::parse_line(line, host, seq) {
            Ok(Some(ev)) => {
                emit(&mut out, &ev)?;
                seq += 1;
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(line = n + 1, "skipped: {e}"),
        }
    }
    Ok(())
}

enum Sink {
    Lines(Box<dyn Write + Send>),
    Server(tokio::sync::mpsc::Sender<Event>),
}

impl Sink {
    async fn send(&mut self, ev: Event) -> Result<()> {
        match self {
            Sink::Lines(w) => emit(w, &ev),
            Sink::Server(tx) => tx.send(ev).await.map_err(|_| anyhow::anyhow!("shipper stopped")),
        }
    }
}

async fn run(
    host: &str,
    out: Option<PathBuf>,
    events: Option<Vec<String>>,
    ship: Option<ship::ShipConfig>,
    isolate_dry_run: bool,
    net_interval: u64,
) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("live collection is macOS-only in this build; the Linux eBPF collector is a separate binary");
    }
    if ship.is_some() && !isolate_dry_run {
        match tokio::task::spawn_blocking(respond::restore_isolation).await? {
            Ok(true) => tracing::warn!("this host is isolated; its rules were loaded again"),
            Ok(false) => {}
            Err(e) => tracing::error!("this host should be isolated but its rules could not be loaded: {e:#}"),
        }
    }
    let events = events.unwrap_or_else(|| macos::DEFAULT_EVENTS.iter().map(|s| s.to_string()).collect());
    let mut child = Command::new("/usr/bin/eslogger")
        .args(&events)
        .args(["--format", "json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .env_remove("NIGHTJAR_AGENT_TOKEN")
        // eslogger drops events from its own process group, which would hide whatever
        // script launched the agent.
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .context("starting eslogger (is the agent running as root?)")?;
    let own = std::process::id() as i32;
    let es_pid = child.id().map(|p| p as i32).unwrap_or(-1);
    let mut lines = BufReader::new(child.stdout.take().context("eslogger stdout")?).lines();

    let mut shipper_task = None;
    let mut sink = match (ship, &out) {
        (Some(cfg), _) => {
            let (tx, rx) = tokio::sync::mpsc::channel(20_000);
            let (atx, mut arx) = tokio::sync::mpsc::channel(64);
            let responder = std::sync::Arc::new(respond::Responder::new(
                own,
                es_pid,
                cfg.url.clone(),
                cfg.token.clone(),
                cfg.spool.clone(),
                isolate_dry_run,
            )?);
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
    tracing::info!(host, events = events.len(), "collecting");

    let mut netpoll = net::NetPoller::new(host);
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(net_interval.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let mut seq = 0u64;
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Some(line) = line? else { bail!("eslogger exited") };
                match macos::parse_line(&line, host, seq) {
                    Ok(Some(ev)) => {
                        netpoll.observe(&ev);
                        if !is_self(&ev, own, es_pid) {
                            sink.send(ev).await?;
                            seq += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => tracing::debug!("skipped: {e}"),
                }
            }
            _ = tick.tick(), if net_interval > 0 => {
                for mut ev in netpoll.poll() {
                    ev.seq = seq;
                    sink.send(ev).await?;
                    seq += 1;
                }
            }
            _ = &mut ctrl_c => break,
            _ = sigterm.recv() => break,
        }
    }
    if let Sink::Lines(w) = &mut sink {
        w.flush()?;
    }
    drop(sink);
    if let Some(t) = shipper_task {
        t.await??;
    }
    tracing::info!(events = seq, "stopped");
    Ok(())
}

/// The agent's own writes and eslogger's activity would otherwise feed back into the stream.
fn is_self(ev: &Event, own: i32, es_pid: i32) -> bool {
    ev.actor.pid == own || ev.actor.pid == es_pid
}

fn emit(w: &mut impl Write, ev: &Event) -> Result<()> {
    serde_json::to_writer(&mut *w, ev)?;
    w.write_all(b"\n")?;
    Ok(())
}
