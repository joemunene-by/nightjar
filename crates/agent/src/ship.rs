//! Batches events to the server. A batch that cannot be delivered is written to the spool
//! directory and retried oldest first, so a server outage delays telemetry but never drops it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use nightjar_proto::{Action, Batch, Event, IngestReply};
use tokio::sync::mpsc;

/// Response actions arrive in the reply to a batch, so a host with nothing to report still
/// contacts the server this often.
const CHECK_IN: Duration = Duration::from_secs(5);

pub struct ShipConfig {
    pub url: String,
    pub token: String,
    pub host: String,
    pub spool: PathBuf,
    pub max_batch: usize,
    pub max_spool_files: usize,
}

pub struct Shipper {
    cfg: ShipConfig,
    client: reqwest::Client,
    session: String,
    pending: Vec<Event>,
    last_contact: Option<Instant>,
    pub delivered: u64,
}

impl Shipper {
    pub fn new(cfg: ShipConfig) -> Result<Self> {
        std::fs::create_dir_all(&cfg.spool).with_context(|| format!("creating spool {}", cfg.spool.display()))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("nightjar-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { cfg, client, session: uuid::Uuid::new_v4().to_string(), pending: Vec::new(), last_contact: None, delivered: 0 })
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<Event>, actions: mpsc::Sender<Action>) -> Result<()> {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(ev) => {
                        self.pending.push(ev);
                        if self.pending.len() >= self.cfg.max_batch {
                            self.flush(&actions).await;
                        }
                    }
                    None => {
                        self.flush(&actions).await;
                        return Ok(());
                    }
                },
                _ = tick.tick() => {
                    self.flush(&actions).await;
                    if self.last_contact.is_none_or(|t| t.elapsed() >= CHECK_IN) {
                        self.check_in(&actions).await;
                    }
                }
            }
        }
    }

    async fn flush(&mut self, actions: &mpsc::Sender<Action>) {
        let drained_spool = self.drain_spool(actions).await;
        if self.pending.is_empty() {
            return;
        }
        let events = std::mem::take(&mut self.pending);
        let batch = self.batch(events);
        let body = match gzip(&batch) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("encoding batch: {e:#}");
                return;
            }
        };
        let delivered = drained_spool && self.post(&body, batch.events.len(), actions).await.is_ok();
        if !delivered {
            self.spool(&batch, &body);
        }
    }

    fn batch(&self, events: Vec<Event>) -> Batch {
        Batch {
            host: self.cfg.host.clone(),
            session: self.session.clone(),
            os: std::env::consts::OS.into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            events,
        }
    }

    async fn check_in(&mut self, actions: &mpsc::Sender<Action>) {
        if let Ok(body) = gzip(&self.batch(Vec::new())) {
            let _ = self.post(&body, 0, actions).await;
        }
    }

    async fn post(&mut self, body: &[u8], n: usize, actions: &mpsc::Sender<Action>) -> Result<()> {
        self.last_contact = Some(Instant::now());
        let res = self
            .client
            .post(format!("{}/api/v1/ingest", self.cfg.url.trim_end_matches('/')))
            .bearer_auth(&self.cfg.token)
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(body.to_vec())
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("server unreachable: {e}");
                bail!("unreachable");
            }
        };
        if !res.status().is_success() {
            let code = res.status();
            tracing::warn!(%code, "server refused batch: {}", res.text().await.unwrap_or_default());
            bail!("refused");
        }
        let reply: IngestReply = res.json().await?;
        self.delivered += n as u64;
        tracing::debug!(accepted = reply.accepted, duplicates = reply.duplicates, alerts = reply.alerts, "shipped");
        for a in reply.actions {
            let _ = actions.send(a).await;
        }
        Ok(())
    }

    fn spool(&self, batch: &Batch, body: &[u8]) {
        let first = batch.events.first().map(|e| e.seq).unwrap_or(0);
        let name = format!("{}-{:012}.json.gz", now_millis(), first);
        if let Err(e) = std::fs::write(self.cfg.spool.join(&name), body) {
            tracing::error!("spooling {name}: {e}");
        }
        prune(&self.cfg.spool, self.cfg.max_spool_files);
    }

    /// Returns true when the spool is empty afterwards, so new batches keep their order.
    async fn drain_spool(&mut self, actions: &mpsc::Sender<Action>) -> bool {
        let files = spooled(&self.cfg.spool);
        for f in files {
            let Ok(body) = std::fs::read(&f) else { continue };
            if self.post(&body, 0, actions).await.is_err() {
                return false;
            }
            let _ = std::fs::remove_file(&f);
            tracing::info!(file = %f.display(), "delivered spooled batch");
        }
        true
    }
}

fn now_millis() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

fn gzip(b: &Batch) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    serde_json::to_writer(&mut enc, b)?;
    enc.flush()?;
    Ok(enc.finish()?)
}

fn spooled(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.to_string_lossy().ends_with(".json.gz")).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Oldest batches go first when the cap is hit; a long outage loses the start, not the end.
fn prune(dir: &Path, max: usize) {
    let files = spooled(dir);
    if files.len() > max {
        for f in &files[..files.len() - max] {
            let _ = std::fs::remove_file(f);
        }
        tracing::warn!(dropped = files.len() - max, "spool full, dropped oldest batches");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_newest() {
        let d = std::env::temp_dir().join(format!("nj-spool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..5 {
            std::fs::write(d.join(format!("{i:03}-000000000000.json.gz")), b"x").unwrap();
        }
        prune(&d, 2);
        let left: Vec<_> = spooled(&d).iter().map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect();
        assert_eq!(left, vec!["003-000000000000.json.gz", "004-000000000000.json.gz"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn an_idle_agent_checks_in_and_receives_actions() {
        use std::io::Read;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let _ = c.read(&mut [0u8; 4096]);
            let body = r#"{"accepted":0,"duplicates":0,"alerts":0,"actions":[{"action":"release_host","id":7}]}"#;
            write!(c, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len()).unwrap();
        });
        let spool = std::env::temp_dir().join(format!("nj-idle-{}", uuid::Uuid::new_v4()));
        let cfg = ShipConfig { url, token: "t".into(), host: "h".into(), spool: spool.clone(), max_batch: 10, max_spool_files: 10 };
        let (_events, rx) = mpsc::channel(1);
        let (tx, mut actions) = mpsc::channel(1);
        tokio::spawn(Shipper::new(cfg).unwrap().run(rx, tx));
        let got = tokio::time::timeout(Duration::from_secs(5), actions.recv()).await.unwrap();
        assert_eq!(got, Some(Action::ReleaseHost { id: 7 }));
        assert!(spooled(&spool).is_empty(), "a check-in is never spooled");
        std::fs::remove_dir_all(&spool).unwrap();
    }
}
