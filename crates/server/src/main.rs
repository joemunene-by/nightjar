mod api;
mod hunt;
mod incidents;
mod retention;
mod silence;
mod store;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::Parser;

#[derive(Parser)]
#[command(name = "nightjar-server", version, about = "Nightjar ingest, storage and detection server")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:8740")]
    listen: SocketAddr,
    #[arg(long, default_value = "nightjar.db")]
    db: PathBuf,
    #[arg(long, default_value = "rules")]
    rules: PathBuf,
    /// Built web console (console/dist) served at /; skipped when the folder is missing.
    #[arg(long, default_value = "console/dist")]
    console: PathBuf,
    /// Delete events older than this many days; 0 keeps everything. Alerted events are kept.
    #[arg(long, default_value_t = 30)]
    retention_days: u32,
    #[arg(long, default_value_t = 60)]
    retention_interval_mins: u64,
    /// Raise an alert when an agent has not checked in for this many minutes; 0 turns it off.
    #[arg(long, default_value_t = 5)]
    silent_after_mins: u32,
    /// Rewrite the database once so deleted space is returned to the disk, then exit. Run it with
    /// the server stopped; it needs about twice the database size free.
    #[arg(long)]
    compact: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    let cli = Cli::parse();
    if cli.compact {
        let conn = rusqlite::Connection::open(&cli.db)?;
        retention::convert_to_incremental(&conn)?;
        let s = retention::stats(&conn)?;
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(());
    }
    let agent_token = std::env::var("NIGHTJAR_AGENT_TOKEN").context("set NIGHTJAR_AGENT_TOKEN")?;
    let admin_token = std::env::var("NIGHTJAR_ADMIN_TOKEN").context("set NIGHTJAR_ADMIN_TOKEN")?;
    anyhow::ensure!(agent_token.len() >= 24 && admin_token.len() >= 24, "tokens must be at least 24 characters");
    anyhow::ensure!(agent_token != admin_token, "agent and admin tokens must differ");

    let engine = nightjar_detect::Engine::load_dir(&cli.rules)?;
    tracing::info!(rules = engine.rules().len(), "detection rules loaded");
    let store = store::Store::open(&cli.db)?;
    let window = chrono::Duration::minutes(incidents::Correlator::DEFAULT_WINDOW_MINUTES);
    let correlator = incidents::Correlator::resume(store.db(), &store, chrono::Utc::now(), window)?;
    let state = Arc::new(api::AppState {
        store: Mutex::new(store),
        engine: Mutex::new(engine),
        correlator: Mutex::new(correlator),
        db_path: cli.db.clone(),
        agent_token,
        admin_token,
    });
    if cli.retention_days > 0 {
        spawn_retention(cli.db.clone(), cli.retention_days, cli.retention_interval_mins);
    }
    if cli.silent_after_mins > 0 {
        spawn_silence_check(state.clone(), cli.silent_after_mins);
    }
    let app = with_console(api::router(state), &cli.console).layer(tower_http::trace::TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(cli.listen).await?;
    tracing::info!(addr = %cli.listen, db = %cli.db.display(), "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            tracing::info!("shutting down");
        })
        .await?;
    Ok(())
}

/// Runs on its own connection in short batches, so ingest waits at most one batch for the lock.
fn spawn_retention(db: PathBuf, days: u32, every_mins: u64) {
    let policy = retention::Policy::days(days);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(every_mins.max(1) * 60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let (db, policy) = (db.clone(), policy.clone());
            let res = tokio::task::spawn_blocking(move || -> Result<_> {
                let conn = rusqlite::Connection::open(&db)?;
                retention::run_pass(&conn, &policy, chrono::Utc::now())
            })
            .await;
            match res {
                Ok(Ok(p)) => tracing::info!(events = p.events, processes = p.processes, pages = p.vacuumed_pages, "retention pass"),
                Ok(Err(e)) => tracing::warn!(error = %e, "retention pass failed"),
                Err(e) => tracing::warn!(error = %e, "retention task panicked"),
            }
        }
    });
}

fn spawn_silence_check(state: Arc<api::AppState>, after_mins: u32) {
    let after = chrono::Duration::minutes(after_mins.into());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let state = state.clone();
            let res =
                tokio::task::spawn_blocking(move || silence::check(&state.store.lock().unwrap(), chrono::Utc::now(), after)).await;
            match res {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "silence check failed"),
                Err(e) => tracing::warn!(error = %e, "silence check panicked"),
            }
        }
    });
}

/// Unknown /api paths stay JSON 404s; every other path falls back to the console's index.html
/// so client-side routes survive a reload.
fn with_console(api: axum::Router, dir: &std::path::Path) -> axum::Router {
    use axum::http::StatusCode;
    use tower_http::services::{ServeDir, ServeFile};

    let api = api.route(
        "/api/{*rest}",
        axum::routing::any(|| async { (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({ "error": "not found" }))) }),
    );
    if !dir.join("index.html").is_file() {
        tracing::info!(dir = %dir.display(), "console not built; serving the API only");
        return api;
    }
    tracing::info!(dir = %dir.display(), "serving web console");
    api.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html"))))
}
