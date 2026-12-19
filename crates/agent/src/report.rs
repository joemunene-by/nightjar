//! Runs one response action off the async threads and reports its outcome to the server.
//! Shared by both agents.

use std::time::Duration;

use anyhow::{Context, Result};
use nightjar_proto::{Action, ActionResult};

pub struct Reporter {
    url: String,
    token: String,
    client: reqwest::Client,
}

impl Reporter {
    pub fn new(server_url: &str, token: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("nightjar-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { url: server_url.trim_end_matches('/').to_string(), token, client })
    }

    pub async fn run(&self, action: Action, execute: impl FnOnce(&Action) -> Result<String> + Send + 'static) {
        let id = action.id();
        let name = action.name();
        let res = tokio::task::spawn_blocking(move || execute(&action))
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("action task failed: {e}")));
        let result = match res {
            Ok(message) => ActionResult { ok: true, message },
            Err(e) => ActionResult { ok: false, message: format!("{e:#}") },
        };
        if result.ok {
            tracing::warn!(id, action = name, "{}", result.message);
        } else {
            tracing::error!(id, action = name, "refused or failed: {}", result.message);
        }
        self.report(id, &result).await;
    }

    async fn report(&self, id: i64, result: &ActionResult) {
        let url = format!("{}/api/v1/actions/{id}/result", self.url);
        for attempt in 0..5u32 {
            match self.client.post(&url).bearer_auth(&self.token).json(result).send().await {
                Ok(r) if r.status().is_success() || r.status().is_client_error() => {
                    if !r.status().is_success() {
                        tracing::warn!(id, code = %r.status(), "server rejected action result");
                    }
                    return;
                }
                Ok(r) => tracing::warn!(id, code = %r.status(), "reporting action result"),
                Err(e) => tracing::warn!(id, "reporting action result: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
        }
        tracing::error!(id, "gave up reporting action result");
    }
}

/// Asks the server for any HTTP response, from a thread that may block. A new client is used so an
/// already open connection cannot hide a blocked path, and it honours the same proxy settings as
/// the agent's own client.
pub fn server_answers(url: &str) -> Result<()> {
    let rt = tokio::runtime::Handle::try_current().context("no runtime to check the server from")?;
    rt.block_on(async {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
        if client.get(url).send().await.is_err() {
            client.get(url).send().await?;
        }
        Ok(())
    })
}
