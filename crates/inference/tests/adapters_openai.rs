//! OpenAI-compatible and Superfluid adapters against contract-faithful local fakes.

mod common;

use common::fake::{self, Scripted, chat_text, chat_tool_call, oai_error};
use common::*;
use serde_json::json;
use sfd_connectors::{NetworkMode, SecretRef};
use sfd_contracts::Classification;
use sfd_inference::content::{AssistantTurn, OutputSchema, ToolDefinition, ToolResult};
use sfd_inference::gateway::CallOptions;
use sfd_inference::provider::ErrorKind;
use sfd_inference::{
    AttemptOutcome, EmbedRequest, GenerateRequest, Ineligible, InferenceFailure, Priority,
    RerankRequest,
};
use std::time::Duration;

fn yaml(port: u16, extra_provider: &str, roles: &str) -> String {
    format!(
        r#"providers:
  local:
    type: superfluid
    endpoint: http://127.0.0.1:{port}
    trust_zone: local
    enabled: true
    timeout: 300ms
    max_response_bytes: 65536
{extra_provider}
health: {{failure_threshold: 100}}
roles:
  classifier:
    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}
    requires: [generation, structured-output]
  embedding:
    primary: {{provider: local, model: embed-base}}
    requires: [embeddings]
  rerank:
    primary: {{provider: local, model: embed-base}}
    requires: [reranking]
{roles}
"#
    )
}

async fn setup(f: &fake::Fake, roles: &str) -> (Env, sfd_inference::InferenceGateway) {
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let gw = env.gateway(&yaml(f.port, "", roles), vec![]).await;
    (env, gw)
}

fn opts(role: &str, p: Priority) -> CallOptions {
    CallOptions::new(tenant(), role, p)
}

fn failed_kind(err: &InferenceFailure) -> ErrorKind {
    match &err.attempts().last().unwrap().outcome {
        AttemptOutcome::Failed { error, .. } => *error,
        o => panic!("unexpected {o:?}"),
    }
}

#[tokio::test]
async fn superfluid_discovery_generation_structured_tools_and_qos() {
    let f = fake::superfluid().await;
    let (_env, gw) = setup(&f, "").await;
    assert!(
        !f.requests_to("/v1/models").is_empty(),
        "capabilities were discovered"
    );

    f.push(
        "/v1/chat/completions",
        Scripted::json(200, chat_text("  {\"decision\": \"dismiss\"}")),
    );
    let schema = OutputSchema::new("triage", schema_json(), Classification::Public).unwrap();
    let req = GenerateRequest::new(256)
        .system(prompt("You are a triage model."))
        .user(vec![ev_part("evidence one", Classification::Internal, 1)])
        .structured_output(schema);
    let c = gw
        .generate(opts("classifier", Priority::Urgent), req)
        .await
        .unwrap();
    let g = &c.output;
    assert_eq!(g.structured, Some(json!({"decision": "dismiss"})));
    assert_eq!(g.model_reported, "Qwen3-4B");
    assert_eq!(
        g.model_revision.as_deref(),
        Some("llamacpp:llama.cpp b11284")
    );
    let u = g.usage.unwrap();
    assert_eq!(
        (u.input_tokens, u.output_tokens, u.cached_input_tokens),
        (120, 40, Some(96))
    );
    assert_eq!(
        g.provider_request_id.as_deref(),
        Some("chatcmpl-superfluid-17")
    );
    let sent = f.requests_to("/v1/chat/completions").pop().unwrap();
    assert_eq!(
        sent.headers.get("x-superfluid-qos").map(String::as_str),
        Some("interactive")
    );
    assert_eq!(sent.body["model"], "Qwen3-4B-Q4_K_M");
    assert_eq!(sent.body["max_tokens"], 256);
    assert_eq!(sent.body["stream"], true);
    assert_eq!(sent.body["stream_options"]["include_usage"], true);
    assert_eq!(sent.headers["accept"], "text/event-stream");
    assert_eq!(sent.body["temperature"], 0.0);
    assert_eq!(sent.body["response_format"]["type"], "json_schema");
    assert_eq!(
        sent.body["response_format"]["json_schema"]["schema"],
        schema_json()
    );
    assert_eq!(sent.body["messages"][0]["role"], "system");
    assert_eq!(sent.body["messages"][1]["content"], "evidence one");
    assert!(!sent.headers.contains_key("authorization"));

    let tool = ToolDefinition::new(
        "lookup",
        "Look up a host",
        json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
        Classification::Public,
    )
    .unwrap();
    f.push(
        "/v1/chat/completions",
        Scripted::json(200, chat_tool_call("lookup", "{\"id\": \"h1\"}")),
    );
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("which?", Classification::Public, 1)])
        .tool(tool.clone());
    let first = gw
        .generate(opts("classifier", Priority::Background), req.clone())
        .await
        .unwrap();
    assert_eq!(first.output.tool_calls[0].name(), "lookup");
    assert_eq!(first.output.tool_calls[0].arguments(), &json!({"id": "h1"}));
    let sent = f.requests_to("/v1/chat/completions").pop().unwrap();
    assert_eq!(
        sent.headers.get("x-superfluid-qos").map(String::as_str),
        Some("background")
    );
    assert_eq!(sent.body["tools"][0]["function"]["name"], "lookup");
    assert_eq!(sent.body["tool_choice"], "auto");

    let call = first.output.tool_calls[0].clone();
    let cont = req
        .assistant(AssistantTurn::from_generation(&first.output))
        .tool_results(vec![ToolResult::new(
            &call,
            ev_part("h1 is a printer", Classification::Internal, 2),
            false,
        )]);
    gw.generate(opts("classifier", Priority::Interactive), cont)
        .await
        .unwrap();
    let sent = f.requests_to("/v1/chat/completions").pop().unwrap();
    assert_eq!(
        sent.headers.get("x-superfluid-qos").map(String::as_str),
        Some("agent")
    );
    let msgs = sent.body["messages"].as_array().unwrap();
    assert_eq!(msgs[1]["role"], "assistant");
    assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_1");
    assert_eq!(
        msgs[1]["tool_calls"][0]["function"]["arguments"],
        "{\"id\":\"h1\"}"
    );
    assert_eq!(msgs[2]["role"], "tool");
    assert_eq!(msgs[2]["tool_call_id"], "call_1");
    assert_eq!(msgs[2]["content"], "h1 is a printer");

    f.push(
        "/v1/chat/completions",
        Scripted::json(200, chat_tool_call("rm_rf", "{}")),
    );
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("x", Classification::Public, 1)])
        .tool(tool);
    let err = gw
        .generate(opts("classifier", Priority::Interactive), req)
        .await
        .unwrap_err();
    assert_eq!(failed_kind(&err), ErrorKind::InvalidToolCall);
}

#[tokio::test]
async fn superfluid_embeddings_and_rerank() {
    let f = fake::superfluid().await;
    f.set_default(
        "/v1/embeddings",
        Scripted::json(
            200,
            json!({"object": "list", "model": "embed-base",
            "data": [{"object": "embedding", "index": 1, "embedding": [0.5, 0.25]},
                     {"object": "embedding", "index": 0, "embedding": [1.0, 0.0]}],
            "usage": {"prompt_tokens": 7, "total_tokens": 7}}),
        ),
    );
    f.set_default(
        "/v1/rerank",
        Scripted::json(
            200,
            json!({"model": "embed-base", "results": [
            {"index": 0, "relevance_score": 0.2}, {"index": 1, "relevance_score": 0.9}]}),
        ),
    );
    let (_env, gw) = setup(&f, "").await;
    let c = gw
        .embed(
            opts("embedding", Priority::Background),
            EmbedRequest::new(vec![
                ev_part("a", Classification::Internal, 1),
                ev_part("b", Classification::Internal, 2),
            ]),
        )
        .await
        .unwrap();
    assert_eq!(c.output.vectors, vec![vec![1.0, 0.0], vec![0.5, 0.25]]);
    assert_eq!(c.output.dims, 2);
    assert_eq!(c.output.model.revision.as_deref(), Some("basert:0.3.0"));
    assert!(c.output.namespace.as_str().starts_with("emb_"));
    let sent = f.requests_to("/v1/embeddings").pop().unwrap();
    assert_eq!(sent.body["input"], json!(["a", "b"]));
    assert_eq!(sent.body["encoding_format"], "float");

    let c = gw
        .rerank(
            opts("rerank", Priority::Interactive),
            RerankRequest::new(
                ev_part("q", Classification::Public, 1),
                vec![
                    ev_part("d0", Classification::Public, 2),
                    ev_part("d1", Classification::Public, 3),
                ],
                Some(2),
            ),
        )
        .await
        .unwrap();
    assert_eq!(c.output.results[0].index, 1);
    let sent = f.requests_to("/v1/rerank").pop().unwrap();
    assert_eq!(sent.body["query"], "q");
    assert_eq!(sent.body["documents"], json!(["d0", "d1"]));
    assert_eq!(sent.body["top_n"], 2);
    assert_eq!(sent.body["return_documents"], false);
}

#[tokio::test]
async fn capability_discovery_refuses_mismatched_roles() {
    let f = fake::superfluid().await;
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let bad = "  emb2:\n    primary: {provider: local, model: Qwen3-4B-Q4_K_M}\n    requires: [embeddings]\n";
    let err = env
        .try_gateway(&yaml(f.port, "", bad), vec![])
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("lacks required capabilities"),
        "{err}"
    );
    let cold =
        "  emb3:\n    primary: {provider: local, model: cold-model}\n    requires: [embeddings]\n";
    assert!(
        env.try_gateway(&yaml(f.port, "", cold), vec![])
            .await
            .is_err()
    );
    // An unknown model cannot be verified: the route stays ineligible, nothing is sent.
    let unknown = "  ghost:\n    primary: {provider: local, model: no-such-model}\n";
    let gw = env.gateway(&yaml(f.port, "", unknown), vec![]).await;
    let before = f.requests_to("/v1/chat/completions").len();
    let err = gw
        .generate(
            opts("ghost", Priority::Interactive),
            GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::CapabilitiesUnverified { .. }
        }
    ));
    assert_eq!(f.requests_to("/v1/chat/completions").len(), before);
    let big = "y".repeat(40_000);
    let err = gw
        .generate(
            opts("classifier", Priority::Interactive),
            GenerateRequest::new(8).user(vec![ev_part(&big, Classification::Public, 1)]),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ContextTooSmall { limit: 8192, .. }
        }
    ));
}

#[tokio::test]
async fn error_mapping_streamed() {
    error_mapping("").await;
}

#[tokio::test]
async fn error_mapping_buffered_fallback() {
    error_mapping("    stream: false\n").await;
}

async fn error_mapping(extra: &str) {
    let f = fake::superfluid().await;
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let gw = env.gateway(&yaml(f.port, extra, ""), vec![]).await;
    let call = || {
        gw.generate(
            opts("classifier", Priority::Interactive),
            GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]),
        )
    };
    let path = "/v1/chat/completions";

    f.push(path, oai_error(500, None, "worker failure"));
    assert_eq!(failed_kind(&call().await.unwrap_err()), ErrorKind::Server);

    f.push(path, Scripted::raw(200, "{not json"));
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::MalformedResponse
    );

    f.push(path, Scripted::raw(200, &"x".repeat(70_000)));
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::ResponseTooLarge
    );

    f.push(
        path,
        oai_error(400, Some("context_length_exceeded"), "too long"),
    );
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::ContextLength
    );

    f.push(
        path,
        oai_error(
            400,
            None,
            "response_format grammar did not compile on this engine: x",
        ),
    );
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::SchemaRejected
    );

    f.push(path, oai_error(400, Some("unsupported_model"), "no"));
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::UnsupportedByModel
    );

    f.push(path, oai_error(401, Some("invalid_api_key"), "bad key"));
    assert_eq!(failed_kind(&call().await.unwrap_err()), ErrorKind::Auth);

    f.push(
        path,
        Scripted::json(200, chat_text("late")).delayed(Duration::from_secs(2)),
    );
    assert_eq!(failed_kind(&call().await.unwrap_err()), ErrorKind::Timeout);

    f.push(path, Scripted::raw(200, "   {\"error\": {\"message\": \"x\", \"type\": \"server_error\", \"code\": \"context_length_exceeded\"}}"));
    assert_eq!(
        failed_kind(&call().await.unwrap_err()),
        ErrorKind::ContextLength
    );
    f.push(
        path,
        Scripted::raw(200, &format!("      {}", chat_text("padded"))),
    );
    assert_eq!(call().await.unwrap().output.text, "padded");

    f.push(
        path,
        oai_error(429, Some("rate_limit_exceeded"), "slow down").header("retry-after", "7"),
    );
    let err = call().await.unwrap_err();
    match &err.attempts()[0].outcome {
        AttemptOutcome::Failed { error, code } => {
            assert_eq!(*error, ErrorKind::RateLimited);
            assert_eq!(code.as_deref(), Some("rate_limit_exceeded"));
        }
        o => panic!("{o:?}"),
    }
    let h = gw.health_snapshot();
    assert_eq!(
        h["local"].backoff_until,
        Some(env.clock_now() + chrono::Duration::seconds(7))
    );
    let n = f.requests_to(path).len();
    assert!(call().await.is_err());
    assert_eq!(
        f.requests_to(path).len(),
        n,
        "backed-off provider not contacted"
    );
    env.clock.advance_by(chrono::Duration::seconds(8));
    assert!(call().await.is_ok());
}

impl EnvExt for Env {
    fn clock_now(&self) -> chrono::DateTime<chrono::Utc> {
        use sfd_contracts::Clock;
        self.clock.now()
    }
}
trait EnvExt {
    fn clock_now(&self) -> chrono::DateTime<chrono::Utc>;
}

#[tokio::test]
async fn cancellation_closes_the_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (got_req_tx, got_req_rx) = tokio::sync::oneshot::channel::<()>();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut got_req_tx = Some(got_req_tx);
        let mut closed_tx = Some(closed_tx);
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = sock.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            if head.starts_with("GET /v1/models") {
                let body = r#"{"object":"list","data":[{"id":"m","loaded":true,"meta":{"n_ctx":8192},"capabilities":{}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                continue;
            }
            if let Some(t) = got_req_tx.take() {
                let _ = t.send(());
            }
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            if let Some(t) = closed_tx.take() {
                let _ = t.send(());
            }
        }
    });
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![port];
    let cfg = format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:{port}\n    trust_zone: local\n    enabled: true\n    timeout: 60s\nroles:\n  r:\n    primary: {{provider: local, model: m}}\n"
    );
    let gw = env.gateway(&cfg, vec![]).await;
    let o = opts("r", Priority::Interactive);
    let cancel = o.cancel.clone();
    let call = tokio::spawn({
        let gw = gw.clone();
        async move {
            gw.generate(
                o,
                GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), got_req_rx)
        .await
        .unwrap()
        .unwrap();
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("the connection was not closed after cancellation")
        .unwrap();
    let res = call.await.unwrap();
    assert!(
        matches!(res, Err(InferenceFailure::Cancelled { .. })),
        "{res:?}"
    );
    let attempts = res.unwrap_err().attempts().to_vec();
    assert_eq!(attempts.last().unwrap().outcome, AttemptOutcome::Cancelled);
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());
}

#[tokio::test]
async fn datacentre_credentials_are_resolved_at_call_time_and_never_leak() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = Buf::default();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer({
            let l = logs.clone();
            move || l.clone()
        })
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);

    const SECRET: &str = "sk-test-SECRET-9b1e";
    let f = fake::superfluid().await;
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    env.secrets
        .insert(&SecretRef::parse("secret://dc-key").unwrap(), SECRET);
    let dc = format!(
        "  datacentre:\n    type: openai-compatible\n    endpoint: http://127.0.0.1:{}/v1\n    trust_zone: private-datacentre\n    enabled: true\n    credential_ref: secret://dc-key\n    models:\n      dc-model: {{capabilities: [generation, structured-output]}}\n",
        f.port
    );
    let roles = "  dc:\n    primary: {provider: datacentre, model: dc-model}\n";
    let gw = env.gateway(&yaml(f.port, &dc, roles), vec![]).await;
    let req = || GenerateRequest::new(8).user(vec![ev_part("x", Classification::Internal, 1)]);
    gw.generate(opts("dc", Priority::Interactive), req())
        .await
        .unwrap();
    let sent = f.requests_to("/v1/chat/completions").pop().unwrap();
    assert_eq!(sent.headers["authorization"], format!("Bearer {SECRET}"));
    env.secrets
        .insert(&SecretRef::parse("secret://dc-key").unwrap(), "sk-rotated");
    f.push(
        "/v1/chat/completions",
        oai_error(401, Some("invalid_api_key"), "bad key"),
    );
    let err = gw
        .generate(opts("dc", Priority::Interactive), req())
        .await
        .unwrap_err();
    assert_eq!(
        f.requests_to("/v1/chat/completions").pop().unwrap().headers["authorization"],
        "Bearer sk-rotated"
    );
    env.secrets
        .remove(&SecretRef::parse("secret://dc-key").unwrap());
    let err2 = gw
        .generate(opts("dc", Priority::Interactive), req())
        .await
        .unwrap_err();
    assert_eq!(failed_kind(&err2), ErrorKind::Credential);
    let everything = format!(
        "{err}{err:?}{err2}{err2:?}{gw:?}{}{}",
        serde_json::to_string(&gw.providers_view()).unwrap(),
        String::from_utf8_lossy(&logs.0.lock().unwrap())
    );
    assert!(everything.contains("secret://dc-key"));
    assert!(!everything.contains(SECRET));
    assert!(!everything.contains("sk-rotated"));
}

#[tokio::test]
async fn non_loopback_plain_http_is_refused() {
    let env = Env::new(NetworkMode::LocalOnly).await;
    let cfg = "providers:\n  dc:\n    type: openai-compatible\n    endpoint: http://dc.test/v1\n    trust_zone: private-datacentre\n    enabled: true\n    models:\n      m: {capabilities: [generation]}\nroles:\n  r:\n    primary: {provider: dc, model: m}\n";
    let err = env.try_gateway(cfg, vec![]).await.unwrap_err();
    assert!(err.to_string().contains("http"), "{err}");
}

#[tokio::test]
async fn exact_token_count_overrides_a_refusing_estimate() {
    let f = fake::superfluid().await;
    let (_env, gw) = setup(&f, "").await;
    let prose = "The host transferred an unusual volume of data. ".repeat(800);
    let req = || GenerateRequest::new(8).user(vec![ev_part(&prose, Classification::Public, 1)]);
    f.push(
        "/v1/tokenize",
        Scripted::json(200, json!({"tokens": [], "count": 7000})),
    );
    gw.generate(opts("classifier", Priority::Interactive), req())
        .await
        .unwrap();
    let tok = f.requests_to("/v1/tokenize").pop().unwrap();
    assert_eq!(tok.body["model"], "Qwen3-4B-Q4_K_M");
    assert!(
        tok.body["content"]
            .as_str()
            .unwrap()
            .contains("unusual volume")
    );
    let before = f.requests_to("/v1/chat/completions").len();
    f.push(
        "/v1/tokenize",
        Scripted::json(200, json!({"tokens": [], "count": 9000})),
    );
    let err = gw
        .generate(opts("classifier", Priority::Interactive), req())
        .await
        .unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible { reason: Ineligible::ContextTooSmall { needed, limit: 8192 } } if needed > 9000
    ));
    assert_eq!(f.requests_to("/v1/chat/completions").len(), before);
    // The exact count runs only after the policy gate: a denied request is never tokenized.
    let n = f.requests_to("/v1/tokenize").len();
    let denied = GenerateRequest::new(8).user(vec![ev_part(&prose, Classification::Unknown, 1)]);
    let mut env2 = Env::new(NetworkMode::LocalOnly).await;
    env2.loopback_ports = vec![f.port];
    let gw2 = env2
        .gateway(
            &yaml(f.port, "", "").replace(
                "roles:",
                "policies:\n  default:\n    unknown_classification: deny\nroles:",
            ),
            vec![],
        )
        .await;
    assert!(
        gw2.generate(opts("classifier", Priority::Interactive), denied)
            .await
            .is_err()
    );
    assert_eq!(f.requests_to("/v1/tokenize").len(), n);
}
