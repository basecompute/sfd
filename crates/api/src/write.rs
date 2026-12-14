//! One transaction per write: the change, its `api.request` audit record and the idempotency record
//! commit together.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_state::{AuditLog, KvExpect, KvState, NewAuditRecord, Store, WriteTx};
use sha2::{Digest, Sha256};
use tokio::sync::{MappedMutexGuard, MutexGuard};

use crate::access::Access;
use crate::auth::Principal;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::{RequestCtx, RouteMeta};
use crate::routes::Idempotency;
use crate::state::AppState;

/// Key-value namespace of idempotency records.
pub const NAMESPACE: &str = "api.idempotency";
/// How long a completed request's key is remembered.
pub const TTL: chrono::Duration = chrono::Duration::hours(24);
const MAX_STORED_BODY: usize = 48 * 1024;

/// Keys currently being processed in this process.
#[derive(Debug, Default)]
pub struct InFlight(Mutex<HashSet<String>>);

struct Guard<'a>(&'a InFlight, String);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.0.lock().expect("inflight").remove(&self.1);
    }
}

/// A stored idempotency record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub request_hash: String,
    pub status: Option<u16>,
    pub body: Option<String>,
    pub etag: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub base_revision: Option<u64>,
}

/// The request's idempotency context, for handlers that must record a pending marker.
#[derive(Debug, Clone)]
pub struct IdempotencyCtx {
    pub kv_key: String,
    pub request_hash: String,
    pub pending: Option<Record>,
    pub owner: &'static str,
}

/// The writer-telemetry label (`Store::begin_write_as`) of the API area a route belongs to.
pub fn owner(tag: &str) -> &'static str {
    match tag {
        "auth" => "api.auth",
        "users" => "api.users",
        "tokens" => "api.tokens",
        "findings" | "evidence" | "entities" | "observations" | "overview" => "api.findings",
        "deliveries" => "api.deliveries",
        "config" | "sources" | "outputs" | "packs" | "monitors" | "runtime" | "links" => {
            "api.config"
        }
        "investigations" | "escalations" => "api.investigations",
        "inference" => "api.inference",
        "audit" => "api.audit",
        "stream" | "ingest" => "api.stream",
        _ => "api.other",
    }
}

/// Fault points between the steps of a write, for tests of atomicity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    AfterChange,
    AfterAudit,
    BeforeCommit,
}

/// Armed fault points; each fires once.
#[derive(Debug, Default)]
pub struct Faults(Mutex<Vec<FaultPoint>>);

impl Faults {
    pub fn arm(&self, p: FaultPoint) {
        self.0.lock().expect("faults").push(p);
    }

    fn fire(&self, p: FaultPoint) -> Result<(), ApiError> {
        let mut v = self.0.lock().expect("faults");
        match v.iter().position(|x| *x == p) {
            Some(i) => {
                v.remove(i);
                Err(ApiError::internal(format!("injected fault at {p:?}")))
            }
            None => Ok(()),
        }
    }
}

/// The request's write transaction, begun on first use.
#[derive(Clone)]
pub struct WriteScope {
    store: Store,
    owner: &'static str,
    tx: Arc<tokio::sync::Mutex<Option<WriteTx>>>,
}

impl WriteScope {
    fn new(store: Store, owner: &'static str) -> Self {
        Self {
            store,
            owner,
            tx: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// The transaction (begun now if needed).
    pub async fn tx(&self) -> Result<MappedMutexGuard<'_, WriteTx>, ApiError> {
        let mut guard = self.tx.lock().await;
        if guard.is_none() {
            *guard = Some(self.store.begin_write_as(self.owner).await?);
        }
        Ok(MutexGuard::map(guard, |o| o.as_mut().expect("begun")))
    }

    async fn take(&self) -> Option<WriteTx> {
        self.tx.lock().await.take()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for WriteScope {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts
            .extensions
            .get::<WriteScope>()
            .cloned()
            .ok_or_else(|| ApiError::internal("write scope missing on a write route"))
    }
}

fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

/// The idempotency-record key for (caller, client key).
pub fn record_key(principal: &Principal, key: &str) -> String {
    hex::encode(Sha256::digest(format!("{}\n{key}", principal.actor())))
}

/// Reads a live record.
pub async fn read_record(state: &AppState, kv_key: &str) -> Result<Option<Record>, ApiError> {
    let mut db = state.store.read().await?;
    let entry = KvState::get(&mut db, state.tenant(), NAMESPACE, kv_key).await?;
    Ok(entry.and_then(|e| serde_json::from_slice::<Record>(&e.value).ok()))
}

/// Writes a record in `tx`, expiring after [`TTL`].
pub async fn put_record(
    tx: &mut WriteTx,
    state: &AppState,
    kv_key: &str,
    record: &Record,
) -> Result<(), ApiError> {
    let value = serde_json::to_vec(record).map_err(ApiError::internal)?;
    let expires = tx.now() + TTL;
    KvState::put_with_expiry(
        tx,
        state.tenant(),
        NAMESPACE,
        kv_key,
        &value,
        KvExpect::Any,
        expires,
    )
    .await?;
    Ok(())
}

fn replay(rec: Record) -> Response {
    let Some(body) = rec.body else {
        return ApiError::conflict(
            ErrorCode::IdempotencyReplayUnavailable,
            "this request was already processed; its response is not replayable \
             (it contained a secret shown only once)",
        )
        .into_response();
    };
    let mut resp = (
        StatusCode::from_u16(rec.status.unwrap_or(200)).unwrap_or(StatusCode::OK),
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response();
    resp.headers_mut()
        .insert("idempotent-replayed", HeaderValue::from_static("true"));
    if let Some(etag) = rec.etag.and_then(|e| HeaderValue::from_str(&e).ok()) {
        resp.headers_mut().insert(header::ETAG, etag);
    }
    resp
}

/// The per-route write pipeline (installed on every route by the router).
pub async fn pipeline(
    State((state, meta)): State<(AppState, RouteMeta)>,
    req: Request,
    next: Next,
) -> Response {
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let principal = req.extensions().get::<Arc<Principal>>().cloned();
    let (Some(principal), true, false) = (principal, unsafe_method, meta.access == Access::Ingest)
    else {
        return next.run(req).await;
    };
    let ctx = req.extensions().get::<RequestCtx>().cloned();
    let method = req.method().to_string();
    let target = req.uri().path().to_owned();

    let key = match req.headers().get("idempotency-key") {
        None => None,
        Some(v) if meta.idempotency != Idempotency::None => {
            match v.to_str().ok().filter(|k| valid_key(k)) {
                Some(k) => Some(k.to_owned()),
                None => {
                    return ApiError::bad_request(
                        "Idempotency-Key must be 1-128 printable ASCII characters",
                    )
                    .into_response();
                }
            }
        }
        Some(_) => None,
    };

    let (mut parts, body) = req.into_parts();
    let limit = parts
        .extensions
        .get::<BodyLimit>()
        .map(|b| b.0)
        .unwrap_or(crate::routes::JSON_BODY_LIMIT);
    let bytes = match to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => return ApiError::from_status(StatusCode::PAYLOAD_TOO_LARGE).into_response(),
    };

    let mut _guard = None;
    let mut idem: Option<IdempotencyCtx> = None;
    if let Some(key) = &key {
        let mut h = Sha256::new();
        h.update(parts.method.as_str());
        h.update(b"\n");
        h.update(parts.uri.to_string());
        h.update(b"\n");
        h.update(&bytes);
        let request_hash = hex::encode(h.finalize());
        let kv_key = record_key(&principal, key);
        {
            let mut set = state.idempotency.0.lock().expect("inflight");
            if !set.insert(kv_key.clone()) {
                return ApiError::conflict(
                    ErrorCode::IdempotencyInProgress,
                    "a request with this Idempotency-Key is still being processed",
                )
                .into_response();
            }
        }
        _guard = Some(Guard(&state.idempotency, kv_key.clone()));
        let existing = match read_record(&state, &kv_key).await {
            Ok(r) => r,
            Err(e) => return e.into_response(),
        };
        let mut pending = None;
        if let Some(rec) = existing {
            if rec.request_hash != request_hash {
                return ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::IdempotencyKeyReused,
                    "this Idempotency-Key was used with a different request",
                )
                .into_response();
            }
            if rec.status.is_some() {
                return replay(rec);
            }
            pending = Some(rec);
        }
        idem = Some(IdempotencyCtx {
            kv_key,
            request_hash,
            pending,
            owner: owner(meta.tag),
        });
    }

    let scope = WriteScope::new(state.store.clone(), owner(meta.tag));
    parts.extensions.insert(scope.clone());
    if let Some(i) = &idem {
        parts.extensions.insert(i.clone());
    }
    let resp = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let status = resp.status();
    let tx = scope.take().await;
    let actor = principal.actor();
    let detail = |status: u16| {
        json!({
            "operation": meta.operation_id,
            "method": method,
            "status": status,
            "outcome": if status < 400 { "success" } else { "failure" },
            "request_id": ctx.as_ref().map(|c| c.request_id.clone()),
            "client_ip": ctx.as_ref().map(|c| c.client_ip.to_string()),
        })
    };

    if !status.is_success() {
        drop(tx);
        if let Err(e) = crate::audit::append(
            &state,
            &actor,
            "api.request",
            &target,
            detail(status.as_u16()),
        )
        .await
        {
            tracing::error!(target: "sfd_api", error = %e, "audit write failed");
        }
        return resp;
    }

    let (resp_parts, body) = resp.into_parts();
    let body = match to_bytes(body, 8 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return ApiError::internal(e).into_response(),
    };
    let result: Result<(), ApiError> = async {
        let mut tx = match tx {
            Some(tx) => tx,
            None => state.store.begin_write_as(owner(meta.tag)).await?,
        };
        state.faults.fire(FaultPoint::AfterChange)?;
        AuditLog::append(
            &mut tx,
            state.tenant(),
            NewAuditRecord::new(&actor, "api.request", &target, detail(status.as_u16())),
        )
        .await?;
        state.faults.fire(FaultPoint::AfterAudit)?;
        if let Some(i) = &idem {
            let store_body =
                meta.idempotency == Idempotency::Replay && body.len() <= MAX_STORED_BODY;
            let rec = Record {
                request_hash: i.request_hash.clone(),
                status: Some(status.as_u16()),
                body: store_body.then(|| String::from_utf8_lossy(&body).into_owned()),
                etag: resp_parts
                    .headers
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                created_at: tx.now(),
                base_revision: None,
            };
            put_record(&mut tx, &state, &i.kv_key, &rec).await?;
        }
        state.faults.fire(FaultPoint::BeforeCommit)?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = result {
        return e.into_response();
    }
    state.hub.notify();
    Response::from_parts(resp_parts, Body::from(body))
}

/// The route's body limit, inserted by the router for middleware that reads the body.
#[derive(Debug, Clone, Copy)]
pub struct BodyLimit(pub usize);

/// Deletes expired idempotency records (called periodically; bounded per call).
pub async fn prune(state: &AppState) -> sfd_state::Result<u64> {
    let mut total = 0;
    loop {
        let mut tx = state.store.begin_write_as("api.maintenance").await?;
        let n = KvState::prune_expired(&mut tx, state.tenant(), NAMESPACE, 1000).await?;
        tx.commit().await?;
        total += n;
        if n < 1000 {
            return Ok(total);
        }
    }
}
