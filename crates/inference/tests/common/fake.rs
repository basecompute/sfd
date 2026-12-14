#![allow(dead_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct Scripted {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub delay: Option<Duration>,
}

impl Scripted {
    pub fn json(status: u16, v: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: v.to_string(),
            delay: None,
        }
    }
    pub fn raw(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![],
            body: body.into(),
            delay: None,
        }
    }
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn delayed(mut self, d: Duration) -> Self {
        self.delay = Some(d);
        self
    }
}

#[derive(Default)]
pub struct FakeState {
    pub requests: Vec<Recorded>,
    pub scripts: HashMap<String, VecDeque<Scripted>>,
    pub defaults: HashMap<String, Scripted>,
    pub enforce_idempotency: bool,
    pub idempotency: HashMap<String, IdemEntry>,
    pub computed: usize,
}

#[derive(Clone)]
pub struct Fake {
    pub port: u16,
    pub state: Arc<Mutex<FakeState>>,
}

impl Fake {
    pub fn push(&self, path: &str, s: Scripted) {
        self.state
            .lock()
            .unwrap()
            .scripts
            .entry(path.into())
            .or_default()
            .push_back(s);
    }
    pub fn set_default(&self, path: &str, s: Scripted) {
        self.state.lock().unwrap().defaults.insert(path.into(), s);
    }
    pub fn enforce_idempotency(&self) {
        self.state.lock().unwrap().enforce_idempotency = true;
    }
    pub fn computed(&self) -> usize {
        self.state.lock().unwrap().computed
    }
    pub fn requests(&self) -> Vec<Recorded> {
        self.state.lock().unwrap().requests.clone()
    }
    pub fn requests_to(&self, path: &str) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(|r| r.path == path)
            .collect()
    }
}

type IdemEntry = (Vec<u8>, Option<Scripted>);

async fn handle(
    State(st): State<Arc<Mutex<FakeState>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    enum Idem {
        Compute,
        Replay,
        Conflict,
    }
    let mut idem = Idem::Compute;
    let script = {
        let mut s = st.lock().unwrap();
        s.requests.push(Recorded {
            method: method.to_string(),
            path: path.clone(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                .collect(),
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        });
        if s.enforce_idempotency
            && let Some(k) = &key
        {
            match s.idempotency.get(k) {
                Some((b, _)) if b.as_slice() == body.as_ref() => idem = Idem::Replay,
                Some(_) => idem = Idem::Conflict,
                None => {
                    s.idempotency.insert(k.clone(), (body.to_vec(), None));
                }
            }
        }
        match idem {
            Idem::Compute => {
                if method == Method::POST {
                    s.computed += 1;
                }
                let next = s.scripts.get_mut(&path).and_then(|q| q.pop_front());
                next.or_else(|| s.defaults.get(&path).cloned())
            }
            _ => None,
        }
    };
    match idem {
        Idem::Conflict => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": {"message": "this Idempotency-Key was sent with another request; use a new key for it",
                    "type": "invalid_request_error", "param": "idempotency-key", "code": "idempotency_key"}})
                .to_string(),
            )
                .into_response();
        }
        Idem::Replay => {
            let k = key.unwrap_or_default();
            let cached = loop {
                if let Some(c) = st
                    .lock()
                    .unwrap()
                    .idempotency
                    .get(&k)
                    .and_then(|e| e.1.clone())
                {
                    break c;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            return respond(cached.header("idempotent-replayed", "true"));
        }
        Idem::Compute => {}
    }
    let Some(sc) = script else {
        return (
            StatusCode::NOT_FOUND,
            json!({"error": {"message": "unknown route", "type": "invalid_request_error", "param": null, "code": null}}).to_string(),
        )
            .into_response();
    };
    // Computed on its own task, so (like the real server with a key) the work completes and is
    // cached even if this client disconnects.
    let st2 = st.clone();
    let work = tokio::spawn(async move {
        if let Some(d) = sc.delay {
            tokio::time::sleep(d).await;
        }
        let wants_stream =
            serde_json::from_slice::<Value>(&body).is_ok_and(|b| b["stream"] == json!(true));
        let sc = if wants_stream
            && sc.status == 200
            && let Ok(v) = serde_json::from_str::<Value>(&sc.body)
            && v.get("choices").is_some()
        {
            Scripted {
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
                body: to_sse(&v),
                delay: None,
            }
        } else {
            Scripted { delay: None, ..sc }
        };
        if let Some(k) = key {
            let mut s = st2.lock().unwrap();
            if s.enforce_idempotency
                && let Some(e) = s.idempotency.get_mut(&k)
            {
                e.1 = Some(sc.clone());
            }
        }
        sc
    });
    let sc = work.await.unwrap();
    respond(sc)
}

fn respond(sc: Scripted) -> Response {
    let mut resp = Response::builder().status(sc.status);
    for (k, v) in &sc.headers {
        resp = resp.header(k, v);
    }
    resp.body(axum::body::Body::from(sc.body)).unwrap()
}

pub async fn start() -> Fake {
    let state = Arc::new(Mutex::new(FakeState::default()));
    let app = Router::new().fallback(handle).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Fake { port, state }
}

pub async fn superfluid() -> Fake {
    let f = start().await;
    f.set_default(
        "/v1/models",
        Scripted::json(
            200,
            json!({"object": "list", "data": [
                {"id": "Qwen3-4B-Q4_K_M", "object": "model", "owned_by": "superfluid", "loaded": true,
                 "meta": {"n_ctx": 8192}, "architecture": {"input_modalities": ["text"]},
                 "runtime": {"id": "llamacpp", "version": "llama.cpp b11284"},
                 "capabilities": {"descriptor_version": 1, "workload": {"embedding": "the llamacpp runtime serves no embeddings"},
                                  "dialect": {"enable_thinking": true}}},
                {"id": "embed-base", "object": "model", "owned_by": "superfluid", "loaded": true,
                 "meta": {"n_ctx": 2048}, "runtime": {"id": "basert", "version": "0.3.0"},
                 "capabilities": {"descriptor_version": 1, "workload": {"embedding": true}}},
                {"id": "cold-model", "object": "model", "owned_by": "superfluid", "loaded": false,
                 "meta": {"n_ctx": 8192}}
            ]}),
        ),
    );
    f.set_default("/health", Scripted::json(200, json!({"status": "ok"})));
    f.set_default("/v1/chat/completions", Scripted::json(200, chat_text("ok")));
    f
}

pub fn chat_text(text: &str) -> Value {
    json!({
        "id": "chatcmpl-superfluid-17", "object": "chat.completion", "model": "Qwen3-4B",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text, "reasoning_content": "hidden"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160, "prompt_tokens_details": {"cached_tokens": 96}}
    })
}

pub fn chat_tool_call(name: &str, args: &str) -> Value {
    json!({
        "id": "chatcmpl-superfluid-18", "object": "chat.completion", "model": "Qwen3-4B",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": null,
            "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": name, "arguments": args}}]},
            "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60}
    })
}

pub fn oai_error(status: u16, code: Option<&str>, message: &str) -> Scripted {
    Scripted::json(
        status,
        json!({"error": {"message": message, "type": "invalid_request_error", "param": null, "code": code}}),
    )
}

pub async fn anthropic() -> Fake {
    let f = start().await;
    f.set_default("/v1/messages", Scripted::json(200, message_text("ok")));
    f.set_default(
        "/v1/models",
        Scripted::json(200, json!({"data": [], "has_more": false})),
    );
    f
}

pub fn message_text(text: &str) -> Value {
    json!({
        "id": "msg_01", "type": "message", "role": "assistant", "model": "frontier-2026",
        "content": [{"type": "thinking", "thinking": "hidden", "signature": ""}, {"type": "text", "text": text}],
        "stop_reason": "end_turn", "stop_sequence": null,
        "usage": {"input_tokens": 24, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 96, "output_tokens": 58}
    })
}

pub fn anthropic_error(status: u16, etype: &str) -> Scripted {
    Scripted::json(
        status,
        json!({"type": "error", "error": {"type": etype, "message": "nope"}, "request_id": "req_011"}),
    )
}

pub fn to_sse(v: &Value) -> String {
    let id = v["id"].clone();
    let model = v["model"].clone();
    let chunk = |choice: Value, usage: Value| {
        let mut c = json!({"id": id, "object": "chat.completion.chunk", "model": model, "choices": [choice]});
        c["usage"] = usage;
        format!("data: {c}\n\n")
    };
    let msg = &v["choices"][0]["message"];
    let mut out = chunk(
        json!({"index": 0, "delta": {"role": "assistant"}, "finish_reason": null}),
        Value::Null,
    );
    out.push_str(": keep-alive\n\n");
    if let Some(text) = msg["content"].as_str() {
        let chars: Vec<char> = text.chars().collect();
        for piece in chars.chunks(3) {
            let p: String = piece.iter().collect();
            out.push_str(&chunk(
                json!({"index": 0, "delta": {"content": p}, "finish_reason": null}),
                Value::Null,
            ));
        }
    }
    if let Some(calls) = msg["tool_calls"].as_array() {
        for (i, tc) in calls.iter().enumerate() {
            out.push_str(&chunk(
                json!({"index": 0, "delta": {"tool_calls": [{"index": i, "id": tc["id"], "type": "function",
                    "function": {"name": tc["function"]["name"], "arguments": ""}}]}, "finish_reason": null}),
                Value::Null,
            ));
            let args: Vec<char> = tc["function"]["arguments"]
                .as_str()
                .unwrap_or("")
                .chars()
                .collect();
            for piece in args.chunks(4) {
                let p: String = piece.iter().collect();
                out.push_str(&chunk(
                    json!({"index": 0, "delta": {"tool_calls": [{"index": i, "function": {"arguments": p}}]}, "finish_reason": null}),
                    Value::Null,
                ));
            }
        }
    }
    out.push_str(&chunk(
        json!({"index": 0, "delta": {}, "finish_reason": v["choices"][0]["finish_reason"]}),
        v["usage"].clone(),
    ));
    out.push_str("data: [DONE]\n\n");
    out
}
