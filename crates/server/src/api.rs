use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nightjar_proto::{Action, ActionResult, Batch, IngestReply, ProcKey};
use serde::Deserialize;
use tower_http::decompression::RequestDecompressionLayer;

use crate::store::{ResultOutcome, Store, StoreLineage};

pub struct AppState {
    pub store: Mutex<Store>,
    pub engine: Mutex<nightjar_detect::Engine>,
    pub correlator: Mutex<crate::incidents::Correlator>,
    pub db_path: std::path::PathBuf,
    pub agent_token: String,
    pub admin_token: String,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/ingest", post(ingest))
        .route("/api/v1/hosts", get(hosts))
        .route("/api/v1/hosts/{host}/events", get(host_events))
        .route("/api/v1/hosts/{host}/processes/{key}/tree", get(tree))
        .route("/api/v1/hosts/{host}/processes/{key}/events", get(process_events))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/alerts/{id}", get(alert_detail).patch(set_alert))
        .route("/api/v1/rules", get(rules))
        .route("/api/v1/hosts/{host}/actions", get(list_actions).post(request_action))
        .route("/api/v1/actions/{id}/result", post(action_result))
        .route("/api/v1/hunt", post(hunt))
        .route("/api/v1/search", get(search))
        .route("/api/v1/incidents", get(incidents))
        .route("/api/v1/storage", get(storage))
        .route("/api/v1/incidents/{id}", get(incident_detail))
        .layer(RequestDecompressionLayer::new())
        .with_state(state)
}

pub enum ApiError {
    Unauthorized,
    NotFound,
    BadRequest(String),
    Conflict(String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "missing or wrong token".to_string()),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::Internal(e) => {
                tracing::error!("{e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string())
            }
        };
        (code, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn require(headers: &HeaderMap, token: &str) -> Result<(), ApiError> {
    let given = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized)?;
    if constant_time_eq(given.as_bytes(), token.as_bytes()) { Ok(()) } else { Err(ApiError::Unauthorized) }
}

fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

async fn ingest(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(mut batch): Json<Batch>) -> ApiResult<IngestReply> {
    require(&headers, &s.agent_token)?;
    if !valid_host(&batch.host) {
        return Err(ApiError::BadRequest("invalid host name".into()));
    }
    if batch.events.iter().any(|e| e.host != batch.host) {
        return Err(ApiError::BadRequest("every event must carry the batch host".into()));
    }
    // A future timestamp would hold detection windows open, so it is pulled back to the
    // server's clock. Old timestamps are normal: spooled batches arrive late after an outage.
    let now = chrono::Utc::now();
    let mut clamped = 0;
    for e in &mut batch.events {
        if e.time > now + chrono::Duration::minutes(5) {
            e.time = now;
            clamped += 1;
        }
    }
    if clamped > 0 {
        tracing::warn!(host = %batch.host, clamped, "events stamped more than 5 minutes ahead were set to the server's time");
    }
    let mut store = s.store.lock().unwrap();
    let res = store.ingest(&batch)?;
    let mut engine = s.engine.lock().unwrap();
    engine.set_platform(&batch.host, &batch.os);
    let mut correlator = s.correlator.lock().unwrap();
    let mut raised = 0;
    for (id, ev) in &res.accepted {
        for a in engine.evaluate(ev, *id, &StoreLineage(&store)) {
            tracing::warn!(host = %a.host, rule = %a.rule, severity = ?a.severity, "{}", a.summary);
            let alert_id = store.insert_alert(&a)?;
            correlator.add_alert(crate::incidents::AlertRef::new(alert_id, &a), &*store);
            raised += 1;
        }
    }
    if raised > 0 {
        correlator.save(store.db())?;
    }
    let actions = store.take_pending_actions(&batch.host)?;
    for a in &actions {
        tracing::info!(host = %batch.host, id = a.id(), action = a.name(), "delivering response action");
    }
    Ok(Json(IngestReply { accepted: res.accepted.len(), duplicates: res.duplicates, alerts: raised, actions }))
}

async fn hosts(State(s): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult<Vec<crate::store::HostRow>> {
    require(&headers, &s.admin_token)?;
    Ok(Json(s.store.lock().unwrap().hosts()?))
}

#[derive(Deserialize)]
struct EventQuery {
    kind: Option<String>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    limit: Option<usize>,
}

async fn host_events(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Query(q): Query<EventQuery>,
) -> ApiResult<Vec<nightjar_proto::Event>> {
    require(&headers, &s.admin_token)?;
    let limit = q.limit.unwrap_or(200).min(5000);
    Ok(Json(s.store.lock().unwrap().recent_events(&host, q.kind.as_deref(), q.since, limit)?))
}

#[derive(Deserialize)]
struct TreeQuery {
    depth: Option<usize>,
}

async fn tree(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((host, key)): Path<(String, String)>,
    Query(q): Query<TreeQuery>,
) -> ApiResult<crate::store::Tree> {
    require(&headers, &s.admin_token)?;
    let depth = q.depth.unwrap_or(4).min(12);
    s.store.lock().unwrap().tree(&host, &key, depth)?.map(Json).ok_or(ApiError::NotFound)
}

async fn process_events(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((host, key)): Path<(String, String)>,
) -> ApiResult<Vec<nightjar_proto::Event>> {
    require(&headers, &s.admin_token)?;
    Ok(Json(s.store.lock().unwrap().events_for(&host, &key, 2000)?))
}

#[derive(Deserialize)]
struct AlertQuery {
    host: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
}

async fn alerts(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AlertQuery>,
) -> ApiResult<Vec<crate::store::AlertRow>> {
    require(&headers, &s.admin_token)?;
    let limit = q.limit.unwrap_or(200).min(2000);
    Ok(Json(s.store.lock().unwrap().alerts(q.host.as_deref(), q.status.as_deref(), limit)?))
}

#[derive(serde::Serialize)]
struct AlertDetail {
    alert: crate::store::AlertRow,
    events: Vec<nightjar_proto::Event>,
    tree: Option<crate::store::Tree>,
}

async fn alert_detail(State(s): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<AlertDetail> {
    require(&headers, &s.admin_token)?;
    let store = s.store.lock().unwrap();
    let alert = store.alerts(None, None, usize::MAX)?.into_iter().find(|a| a.id == id).ok_or(ApiError::NotFound)?;
    let events = store.events_by_id(&alert.events)?;
    let tree = store.tree(&alert.host, &alert.process, 3)?;
    Ok(Json(AlertDetail { alert, events, tree }))
}

#[derive(Deserialize)]
struct AlertPatch {
    status: String,
}

async fn set_alert(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(p): Json<AlertPatch>,
) -> Result<StatusCode, ApiError> {
    require(&headers, &s.admin_token)?;
    if !matches!(p.status.as_str(), "open" | "investigating" | "resolved" | "false_positive") {
        return Err(ApiError::BadRequest("status must be open, investigating, resolved or false_positive".into()));
    }
    if s.store.lock().unwrap().set_alert_status(id, &p.status)? { Ok(StatusCode::NO_CONTENT) } else { Err(ApiError::NotFound) }
}

#[derive(serde::Serialize)]
struct RuleInfo {
    id: String,
    title: String,
    description: String,
    severity: nightjar_detect::Severity,
    tactic: String,
    techniques: Vec<String>,
    false_positives: Vec<String>,
    kind: &'static str,
}

async fn rules(State(s): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult<Vec<RuleInfo>> {
    require(&headers, &s.admin_token)?;
    let e = s.engine.lock().unwrap();
    Ok(Json(
        e.rules()
            .iter()
            .map(|r| RuleInfo {
                id: r.id.clone(),
                title: r.title.clone(),
                description: r.description.trim().to_string(),
                severity: r.severity,
                tactic: r.tactic.clone(),
                techniques: r.techniques.clone(),
                false_positives: r.false_positives.clone(),
                kind: match r.logic {
                    nightjar_detect::Logic::Single(_) => "single",
                    nightjar_detect::Logic::Sequence { .. } => "sequence",
                    nightjar_detect::Logic::Threshold { .. } => "threshold",
                },
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ActionRequest {
    KillProcess {
        key: String,
    },
    QuarantineFile {
        path: String,
    },
    IsolateHost,
    ReleaseHost,
    /// `quarantine` is the id of the successful quarantine action whose file goes back.
    RestoreFile {
        quarantine: i64,
    },
}

#[derive(serde::Serialize)]
struct Created {
    id: i64,
}

async fn request_action(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(req): Json<ActionRequest>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    require(&headers, &s.admin_token)?;
    let mut store = s.store.lock().unwrap();
    if !store.host_exists(&host)? {
        return Err(ApiError::NotFound);
    }
    let id = match req {
        ActionRequest::KillProcess { key } => {
            let p = store.process(&host, &key)?.ok_or(ApiError::NotFound)?;
            if p.exited.is_some() {
                return Err(ApiError::Conflict("process already exited".into()));
            }
            if let Some(next) = &p.replaced_by {
                return Err(ApiError::Conflict(format!("process image was replaced by exec ({next}); target that key instead")));
            }
            let start_time = store.process_start_time(&host, &key)?;
            store.queue_action(&host, |id| Action::KillProcess { id, pid: p.pid, key: ProcKey(key), start_time })?
        }
        ActionRequest::QuarantineFile { path } => {
            if !path.starts_with('/') || path.len() > 1024 || path.contains('\0') {
                return Err(ApiError::BadRequest("path must be absolute and under 1024 bytes".into()));
            }
            store.queue_action(&host, |id| Action::QuarantineFile { id, path })?
        }
        ActionRequest::IsolateHost => store.queue_action(&host, |id| Action::IsolateHost { id, allow: vec![] })?,
        ActionRequest::ReleaseHost => store.queue_action(&host, |id| Action::ReleaseHost { id })?,
        ActionRequest::RestoreFile { quarantine } => {
            let (sha256, path) = restorable(&store, &host, quarantine)?;
            store.queue_action(&host, |id| Action::RestoreFile { id, quarantine, sha256, path })?
        }
    };
    tracing::info!(%host, id, "response action queued");
    Ok((StatusCode::CREATED, Json(Created { id })))
}

/// The server names the file to restore from its own record of the quarantine, so a request can
/// only ever put back what the agent took, at the path it was taken from.
fn restorable(store: &crate::store::Store, host: &str, quarantine: i64) -> Result<(String, String), ApiError> {
    let actions = store.actions(host, usize::MAX)?;
    let q = actions.iter().find(|a| a.id == quarantine).ok_or(ApiError::NotFound)?;
    let Ok(Action::QuarantineFile { path, .. }) = serde_json::from_value(q.action.clone()) else {
        return Err(ApiError::BadRequest(format!("action {quarantine} is not a quarantine")));
    };
    if q.ok != Some(true) {
        return Err(ApiError::Conflict("that quarantine has not succeeded, so there is nothing to restore".into()));
    }
    let sha256 = q
        .result
        .as_deref()
        .and_then(|r| r.split("/quarantine/").nth(1))
        .and_then(|rest| rest.get(..64))
        .filter(|d| d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| ApiError::Conflict("the agent's report does not say where it keeps the file".into()))?
        .to_string();
    let taken = actions.iter().any(|a| {
        a.id > quarantine
            && a.ok != Some(false)
            && matches!(serde_json::from_value(a.action.clone()), Ok(Action::RestoreFile { quarantine: q, .. }) if q == quarantine)
    });
    if taken {
        return Err(ApiError::Conflict("that file has already been restored, or a restore is waiting for the agent".into()));
    }
    Ok((sha256, path))
}

#[derive(Deserialize)]
struct ActionQuery {
    limit: Option<usize>,
}

async fn list_actions(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Query(q): Query<ActionQuery>,
) -> ApiResult<Vec<crate::store::ActionRow>> {
    require(&headers, &s.admin_token)?;
    let limit = q.limit.unwrap_or(200).min(2000);
    Ok(Json(s.store.lock().unwrap().actions(&host, limit)?))
}

async fn action_result(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(mut res): Json<ActionResult>,
) -> Result<StatusCode, ApiError> {
    require(&headers, &s.agent_token)?;
    if res.message.len() > 4096 {
        let mut cut = 4096;
        while !res.message.is_char_boundary(cut) {
            cut -= 1;
        }
        res.message.truncate(cut);
    }
    match s.store.lock().unwrap().record_action_result(id, &res)? {
        ResultOutcome::Recorded => {
            tracing::info!(id, ok = res.ok, "{}", res.message);
            Ok(StatusCode::NO_CONTENT)
        }
        ResultOutcome::NotFound => Err(ApiError::NotFound),
        ResultOutcome::NotDelivered => Err(ApiError::Conflict("action has not been delivered".into())),
        ResultOutcome::AlreadyRecorded => Err(ApiError::Conflict("result already recorded".into())),
    }
}

async fn storage(State(s): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult<crate::retention::Stats> {
    require(&headers, &s.admin_token)?;
    read_only(&s, crate::retention::stats).await
}

#[cfg(test)]
mod action_tests {
    use axum::body::Body as HttpBody;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use nightjar_proto::Body;
    use tower::ServiceExt;

    use super::*;
    use crate::store::testkit::*;

    const AGENT: &str = "agent-token-aaaaaaaaaaaaaaaa";
    const ADMIN: &str = "admin-token-bbbbbbbbbbbbbbbb";

    fn app() -> Router {
        router(Arc::new(AppState {
            store: Mutex::new(Store::memory().unwrap()),
            engine: Mutex::new(nightjar_detect::Engine::new(vec![])),
            correlator: Mutex::new(crate::incidents::Correlator::new(chrono::Duration::minutes(30))),
            db_path: "/nonexistent/nightjar.db".into(),
            agent_token: AGENT.into(),
            admin_token: ADMIN.into(),
        }))
    }

    async fn call(app: &Router, method: &str, uri: &str, token: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(if body.is_null() { HttpBody::empty() } else { HttpBody::from(body.to_string()) })
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let code = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (code, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    /// One running curl (601.2) and one python that already exited (603.2).
    fn seeded() -> nightjar_proto::Batch {
        let mut s = Script::new("mac-1");
        let zsh = proc(600, 2, "/bin/zsh", Some((1, 1)));
        let mut curl = s.spawn(&zsh, 601, "/usr/bin/curl", &["curl"]);
        curl.start_time = Some(chrono::DateTime::from_timestamp(1_766_000_000, 123_456_000).unwrap());
        s.push(&curl, Body::FileWrite { path: "/tmp/a.sh".into() });
        let py = s.spawn(&zsh, 603, "/usr/bin/python3", &["python3"]);
        s.push(&py, Body::Exit { status: 0, signal: None });
        s.batch("sess")
    }

    async fn ingest(app: &Router, seq_base: u64) -> serde_json::Value {
        let mut b = seeded();
        for e in &mut b.events {
            e.seq += seq_base;
        }
        let (code, reply) = call(app, "POST", "/api/v1/ingest", AGENT, serde_json::to_value(&b).unwrap()).await;
        assert_eq!(code, StatusCode::OK);
        reply
    }

    #[tokio::test]
    async fn future_event_times_are_pulled_back_to_the_server_clock() {
        let app = app();
        let mut b = seeded();
        b.events.truncate(1);
        b.events[0].time = chrono::DateTime::<chrono::Utc>::MAX_UTC;
        let (code, _) = call(&app, "POST", "/api/v1/ingest", AGENT, serde_json::to_value(&b).unwrap()).await;
        assert_eq!(code, StatusCode::OK);
        let (_, evs) = call(&app, "GET", &format!("/api/v1/hosts/{}/events", b.host), ADMIN, serde_json::Value::Null).await;
        let t: chrono::DateTime<chrono::Utc> = evs[0]["time"].as_str().unwrap().parse().unwrap();
        assert!(t <= chrono::Utc::now(), "stored time {t}");
    }

    #[tokio::test]
    async fn kill_is_delivered_once_with_pid_and_start_time() {
        let app = app();
        ingest(&app, 0).await;
        let (code, created) =
            call(&app, "POST", "/api/v1/hosts/mac-1/actions", ADMIN, serde_json::json!({"action":"kill_process","key":"601.2"})).await;
        assert_eq!(code, StatusCode::CREATED);
        let id = created["id"].as_i64().unwrap();

        let reply = ingest(&app, 100).await;
        let acts: Vec<Action> = serde_json::from_value(reply["actions"].clone()).unwrap();
        assert_eq!(acts.len(), 1);
        let Action::KillProcess { id: got, pid, key, start_time } = &acts[0] else { panic!("{acts:?}") };
        assert_eq!((*got, *pid, key.0.as_str()), (id, 601, "601.2"));
        assert_eq!(start_time.unwrap().timestamp_subsec_micros(), 123_456);

        let again = ingest(&app, 200).await;
        assert_eq!(again["actions"], serde_json::json!([]), "an action is never delivered twice");

        let (_, list) = call(&app, "GET", "/api/v1/hosts/mac-1/actions", ADMIN, serde_json::Value::Null).await;
        assert_eq!(list[0]["id"], id);
        assert_eq!(list[0]["action"]["action"], "kill_process");
        assert!(list[0]["delivered"].is_string());
        assert!(list[0]["result"].is_null() && list[0]["ok"].is_null());
    }

    #[tokio::test]
    async fn kill_refuses_unknown_and_exited_processes() {
        let app = app();
        let url = "/api/v1/hosts/mac-1/actions";
        let (code, _) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"isolate_host"})).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "unknown host");
        ingest(&app, 0).await;
        let (code, _) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"kill_process","key":"999.1"})).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let (code, _) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"kill_process","key":"603.2"})).await;
        assert_eq!(code, StatusCode::CONFLICT, "exited");
        let (code, _) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"kill_process","key":"601.1"})).await;
        assert_eq!(code, StatusCode::CONFLICT, "fork image replaced by exec");
        let (code, _) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"quarantine_file","path":"rel/x"})).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let (code, _) = call(&app, "POST", url, AGENT, serde_json::json!({"action":"isolate_host"})).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "the agent token cannot request actions");
    }

    #[tokio::test]
    async fn restore_names_the_file_from_the_quarantine_record_and_runs_once() {
        let app = app();
        ingest(&app, 0).await;
        let url = "/api/v1/hosts/mac-1/actions";
        let restore = |q: &serde_json::Value| serde_json::json!({"action":"restore_file","quarantine": q});
        let (_, q) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"quarantine_file","path":"/tmp/payload"})).await;
        let (code, _) = call(&app, "POST", url, ADMIN, restore(&q["id"])).await;
        assert_eq!(code, StatusCode::CONFLICT, "not carried out yet");

        ingest(&app, 100).await;
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let msg = format!("quarantined /tmp/payload as /var/lib/nightjar/quarantine/{digest}");
        call(&app, "POST", &format!("/api/v1/actions/{}/result", q["id"]), AGENT, serde_json::json!({"ok": true, "message": msg}))
            .await;
        let (_, iso) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"isolate_host"})).await;
        let (code, _) = call(&app, "POST", url, ADMIN, restore(&iso["id"])).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "only a quarantine can be restored");
        let (code, _) = call(&app, "POST", url, ADMIN, restore(&serde_json::json!(9999))).await;
        assert_eq!(code, StatusCode::NOT_FOUND);

        let (code, r) = call(&app, "POST", url, ADMIN, restore(&q["id"])).await;
        assert_eq!(code, StatusCode::CREATED);
        let (code, _) = call(&app, "POST", url, ADMIN, restore(&q["id"])).await;
        assert_eq!(code, StatusCode::CONFLICT, "one restore at a time");

        let reply = ingest(&app, 200).await;
        let acts: Vec<Action> = serde_json::from_value(reply["actions"].clone()).unwrap();
        let restore_action = acts.iter().find(|a| a.id() == r["id"].as_i64().unwrap()).unwrap();
        let expected = Action::RestoreFile {
            id: r["id"].as_i64().unwrap(),
            quarantine: q["id"].as_i64().unwrap(),
            sha256: digest.into(),
            path: "/tmp/payload".into(),
        };
        assert_eq!(restore_action, &expected);

        let fail = serde_json::json!({"ok": false, "message": "something already exists at /tmp/payload"});
        call(&app, "POST", &format!("/api/v1/actions/{}/result", r["id"]), AGENT, fail).await;
        let (code, _) = call(&app, "POST", url, ADMIN, restore(&q["id"])).await;
        assert_eq!(code, StatusCode::CREATED, "a failed restore can be tried again");
    }

    #[tokio::test]
    async fn results_flip_isolation_only_on_success_and_only_once() {
        let app = app();
        ingest(&app, 0).await;
        let url = "/api/v1/hosts/mac-1/actions";
        let (_, a) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"isolate_host"})).await;
        let iso = a["id"].as_i64().unwrap();
        let ok = serde_json::json!({"ok": true, "message": "anchor loaded"});
        let res_url = format!("/api/v1/actions/{iso}/result");

        let (code, _) = call(&app, "POST", &res_url, AGENT, ok.clone()).await;
        assert_eq!(code, StatusCode::CONFLICT, "not delivered yet");
        ingest(&app, 100).await;
        let (code, _) = call(&app, "POST", &res_url, ADMIN, ok.clone()).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "results need the agent token");
        let (code, _) = call(&app, "POST", &res_url, AGENT, ok.clone()).await;
        assert_eq!(code, StatusCode::NO_CONTENT);
        let (code, _) = call(&app, "POST", &res_url, AGENT, ok.clone()).await;
        assert_eq!(code, StatusCode::CONFLICT, "recorded once");
        let (code, _) = call(&app, "POST", "/api/v1/actions/9999/result", AGENT, ok.clone()).await;
        assert_eq!(code, StatusCode::NOT_FOUND);

        let isolated = |app: Router| async move {
            let (_, h) = call(&app, "GET", "/api/v1/hosts", ADMIN, serde_json::Value::Null).await;
            h[0]["isolated"].as_bool().unwrap()
        };
        assert!(isolated(app.clone()).await);

        let (_, r) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"release_host"})).await;
        ingest(&app, 200).await;
        let fail = serde_json::json!({"ok": false, "message": "pfctl failed"});
        call(&app, "POST", &format!("/api/v1/actions/{}/result", r["id"]), AGENT, fail).await;
        assert!(isolated(app.clone()).await, "a failed release leaves the host isolated");

        let (_, r) = call(&app, "POST", url, ADMIN, serde_json::json!({"action":"release_host"})).await;
        ingest(&app, 300).await;
        call(&app, "POST", &format!("/api/v1/actions/{}/result", r["id"]), AGENT, ok).await;
        assert!(!isolated(app.clone()).await);

        let (_, list) = call(&app, "GET", url, ADMIN, serde_json::Value::Null).await;
        let ids: Vec<i64> = list.as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert!(ids.windows(2).all(|w| w[0] > w[1]), "newest first: {ids:?}");
        assert_eq!(list[1]["ok"], false);
        assert_eq!(list[1]["result"], "pfctl failed");
    }
}

#[derive(Deserialize)]
struct HuntRequest {
    rule: String,
    hosts: Option<Vec<String>>,
    from: chrono::DateTime<chrono::Utc>,
    to: chrono::DateTime<chrono::Utc>,
    limit: Option<usize>,
}

async fn hunt(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<HuntRequest>) -> ApiResult<crate::hunt::HuntResult> {
    require(&headers, &s.admin_token)?;
    if req.rule.len() > 64 * 1024 {
        return Err(ApiError::BadRequest("rule is larger than 64 KiB".into()));
    }
    if req.hosts.as_ref().is_some_and(|h| h.is_empty() || h.len() > 1000 || !h.iter().all(|x| valid_host(x))) {
        return Err(ApiError::BadRequest("hosts must list 1 to 1000 valid host names".into()));
    }
    let limit = req.limit.unwrap_or(200).clamp(1, 5000);
    read_only(&s, move |db| crate::hunt::retro_hunt(db, &req.rule, req.hosts.as_deref(), req.from, req.to, limit)).await
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    limit: Option<usize>,
}

async fn search(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SearchQuery>,
) -> ApiResult<crate::hunt::IocResult> {
    require(&headers, &s.admin_token)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    read_only(&s, move |db| crate::hunt::ioc_search(db, &q.q, limit)).await
}

/// Hunts run on their own read-only connection off the async runtime, so a long replay never
/// holds the store lock that ingest needs; WAL lets both proceed.
async fn read_only<T: Send + 'static>(
    s: &AppState,
    f: impl FnOnce(&rusqlite::Connection) -> anyhow::Result<T> + Send + 'static,
) -> ApiResult<T> {
    let path = s.db_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        let db = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        f(&db)
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    match res {
        Ok(v) => Ok(Json(v)),
        Err(e) => match e.downcast_ref::<crate::hunt::BadInput>() {
            Some(b) => Err(ApiError::BadRequest(b.0.clone())),
            None => Err(ApiError::Internal(e)),
        },
    }
}

#[derive(Deserialize)]
struct IncidentQuery {
    host: Option<String>,
    min_score: Option<u32>,
    limit: Option<usize>,
}

async fn incidents(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<IncidentQuery>,
) -> ApiResult<Vec<crate::incidents::IncidentRow>> {
    require(&headers, &s.admin_token)?;
    let limit = q.limit.unwrap_or(100).min(1000);
    Ok(Json(crate::incidents::list(s.store.lock().unwrap().db(), q.host.as_deref(), q.min_score, limit)?))
}

async fn incident_detail(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<crate::incidents::IncidentDetail> {
    require(&headers, &s.admin_token)?;
    crate::incidents::detail(s.store.lock().unwrap().db(), id)?.map(Json).ok_or(ApiError::NotFound)
}
