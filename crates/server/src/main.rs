mod api;
mod store;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::Parser;

#[derive(Parser)]
#[command(name = "nightjar-server", about = "Nightjar ingest, storage and detection server")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:8740")]
    listen: SocketAddr,
    #[arg(long, default_value = "nightjar.db")]
    db: PathBuf,
    #[arg(long, default_value = "rules")]
    rules: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    let cli = Cli::parse();
    let agent_token = std::env::var("NIGHTJAR_AGENT_TOKEN").context("set NIGHTJAR_AGENT_TOKEN")?;
    let admin_token = std::env::var("NIGHTJAR_ADMIN_TOKEN").context("set NIGHTJAR_ADMIN_TOKEN")?;
    anyhow::ensure!(agent_token.len() >= 24 && admin_token.len() >= 24, "tokens must be at least 24 characters");
    anyhow::ensure!(agent_token != admin_token, "agent and admin tokens must differ");

    let engine = nightjar_detect::Engine::load_dir(&cli.rules)?;
    tracing::info!(rules = engine.rules().len(), "detection rules loaded");
    let state = Arc::new(api::AppState {
        store: Mutex::new(store::Store::open(&cli.db)?),
        engine: Mutex::new(engine),
        agent_token,
        admin_token,
    });
    let app = api::router(state).layer(tower_http::trace::TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(cli.listen).await?;
    tracing::info!(addr = %cli.listen, db = %cli.db.display(), "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
