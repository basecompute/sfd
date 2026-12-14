use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct Reply {
    pub content: Value,
    pub delay: Duration,
    pub status: u16,
}

impl Reply {
    pub fn json(v: Value) -> Self {
        Self {
            content: v,
            delay: Duration::ZERO,
            status: 200,
        }
    }
    pub fn after(mut self, d: Duration) -> Self {
        self.delay = d;
        self
    }
    pub fn error(status: u16) -> Self {
        Self {
            content: Value::Null,
            delay: Duration::ZERO,
            status,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Call {
    pub model: String,
    pub idempotency_key: Option<String>,
    pub stream: bool,
    pub body: Value,
}

#[derive(Default)]
struct S {
    scripts: BTreeMap<String, VecDeque<Reply>>,
    calls: Vec<Call>,
    /// Requests that arrived (even if their reply was never sent: a killed client).
    started: usize,
}

#[derive(Clone)]
pub struct ModelServer {
    pub port: u16,
    state: Arc<Mutex<S>>,
    models: Arc<Vec<String>>,
}

impl ModelServer {
    pub async fn start(models: &[&str]) -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::start_on(l, models).await
    }

    pub async fn start_on(l: tokio::net::TcpListener, models: &[&str]) -> Self {
        let port = l.local_addr().unwrap().port();
        let s = Self {
            port,
            state: Arc::default(),
            models: Arc::new(models.iter().map(|m| m.to_string()).collect()),
        };
        let app = Router::new().fallback(handle).with_state(s.clone());
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        s
    }

    pub fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn push(&self, model: &str, r: Reply) {
        self.state
            .lock()
            .unwrap()
            .scripts
            .entry(model.to_owned())
            .or_default()
            .push_back(r);
    }

    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn calls_to(&self, model: &str) -> usize {
        self.calls().iter().filter(|c| c.model == model).count()
    }
}

fn models_body(models: &[String]) -> Value {
    json!({"object": "list", "data": models.iter().map(|m| json!({
        "id": m, "object": "model", "owned_by": "superfluid", "loaded": true,
        "meta": {"n_ctx": 32768}, "architecture": {"input_modalities": ["text"]},
        "runtime": {"id": "basert"},
        "capabilities": {"descriptor_version": 1, "workload": {"causal_generation": true, "embedding": "not an embedding model"}}
    })).collect::<Vec<_>>()})
}

fn completion(model: &str, text: &str) -> Value {
    json!({
        "id": "chatcmpl-test", "object": "chat.completion", "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}
    })
}

fn sse(model: &str, text: &str) -> String {
    let chunk = |delta: Value, finish: Value, usage: Value| {
        let mut c = json!({"id": "chatcmpl-test", "object": "chat.completion.chunk", "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
        if !usage.is_null() {
            c["usage"] = usage;
        }
        format!("data: {c}\n\n")
    };
    let mut out = chunk(json!({"role": "assistant"}), Value::Null, Value::Null);
    let chars: Vec<char> = text.chars().collect();
    for p in chars.chunks(16) {
        out.push_str(&chunk(
            json!({"content": p.iter().collect::<String>()}),
            Value::Null,
            Value::Null,
        ));
    }
    out.push_str(&chunk(
        json!({}),
        json!("stop"),
        json!({"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}),
    ));
    out.push_str("data: [DONE]\n\n");
    out
}

async fn handle(
    State(s): State<ModelServer>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match uri.path() {
        "/v1/models" => axum::Json(models_body(&s.models)).into_response(),
        "/health" => axum::Json(json!({"status": "ok"})).into_response(),
        "/v1/chat/completions" => {
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let model = v["model"].as_str().unwrap_or_default().to_owned();
            let stream = v["stream"] == json!(true);
            let reply = {
                let mut st = s.state.lock().unwrap();
                st.started += 1;
                st.calls.push(Call {
                    model: model.clone(),
                    idempotency_key: headers
                        .get("idempotency-key")
                        .or_else(|| headers.get("x-idempotency-key"))
                        .and_then(|h| h.to_str().ok())
                        .map(str::to_owned),
                    stream,
                    body: v.clone(),
                });
                st.scripts.get_mut(&model).and_then(|q| q.pop_front())
            };
            let Some(r) = reply else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(
                        json!({"error": {"message": "no scripted reply", "type": "server_error"}}),
                    ),
                )
                    .into_response();
            };
            if !r.delay.is_zero() {
                tokio::time::sleep(r.delay).await;
            }
            if r.status != 200 {
                return (
                    StatusCode::from_u16(r.status).unwrap(),
                    axum::Json(
                        json!({"error": {"message": "scripted failure", "type": "server_error"}}),
                    ),
                )
                    .into_response();
            }
            let text = serde_json::to_string(&r.content).unwrap();
            if stream {
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(sse(&model, &text)))
                    .unwrap()
            } else {
                axum::Json(completion(&model, &text)).into_response()
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
