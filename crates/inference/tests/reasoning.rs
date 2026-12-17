//! Reasoning ("thinking") control, reasoning-only answers and the whitespace-loop guard, against
//! the raw streaming fake, the buffered fake, and (when it is running) the real local Superfluid.

mod common;

use common::fake::{self, Scripted};
use common::raw::{self, Act};
use common::*;
use serde_json::{Value, json};
use sfd_connectors::NetworkMode;
use sfd_contracts::Classification;
use sfd_inference::content::OutputSchema;
use sfd_inference::gateway::CallOptions;
use sfd_inference::provider::ErrorKind;
use sfd_inference::{AttemptOutcome, GenerateRequest, InferenceFailure, Priority};
use std::time::Duration;

fn yaml(port: u16, provider_extra: &str, models: &str) -> String {
    format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:{port}\n    trust_zone: local\n    enabled: true\n    timeout: 10s\n{provider_extra}{models}health: {{failure_threshold: 100}}\nroles:\n  r:\n    primary: {{provider: local, model: m}}\n"
    )
}

async fn gw(port: u16, provider_extra: &str, models: &str) -> sfd_inference::InferenceGateway {
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![port];
    let g = env
        .gateway(&yaml(port, provider_extra, models), vec![])
        .await;
    std::mem::forget(env);
    g
}

fn opts() -> CallOptions {
    CallOptions::new(tenant(), "r", Priority::Interactive)
}

fn structured() -> GenerateRequest {
    GenerateRequest::new(64)
        .user(vec![ev_part("decide", Classification::Public, 1)])
        .structured_output(
            OutputSchema::new("triage", schema_json(), Classification::Public).unwrap(),
        )
}

fn plain() -> GenerateRequest {
    GenerateRequest::new(64).user(vec![ev_part("hello", Classification::Public, 1)])
}

fn sse(events: &[Value]) -> Vec<u8> {
    let mut out = String::new();
    for e in events {
        out.push_str(&format!("data: {e}\n\n"));
    }
    out.push_str("data: [DONE]\n\n");
    out.into_bytes()
}

fn chunk(delta: Value, finish: Value) -> Value {
    json!({"id": "c1", "model": "m", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
}

fn answer(text: &str) -> Vec<Act> {
    vec![Act::Bytes(sse(&[
        chunk(json!({"content": text}), Value::Null),
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 9, "completion_tokens": 4}}),
    ]))]
}

fn failed(err: &InferenceFailure) -> (ErrorKind, Option<String>) {
    match &err.attempts().last().unwrap().outcome {
        AttemptOutcome::Failed { error, code } => (*error, code.clone()),
        o => panic!("unexpected {o:?}"),
    }
}

#[tokio::test]
async fn reasoning_switch_follows_configuration_and_discovery() {
    let r = raw::start().await;
    for _ in 0..4 {
        r.push(answer("{\"decision\": \"dismiss\"}"));
    }
    // Default (auto): off for structured output, untouched otherwise.
    let g = gw(r.port, "", "").await;
    let caps = g.provider_view("local").unwrap().models["m"]
        .capabilities
        .clone()
        .unwrap();
    assert_eq!(caps.reasoning_switch, Some(true));
    assert_eq!(caps.lanes, Some(8));
    g.generate(opts(), structured()).await.unwrap();
    g.generate(opts(), plain()).await.unwrap();
    let b = r.bodies();
    assert_eq!(
        b[0]["chat_template_kwargs"],
        json!({"enable_thinking": false})
    );
    assert!(b[1].get("chat_template_kwargs").is_none());
    let g = gw(r.port, "", "    models:\n      m: {reasoning: on}\n").await;
    g.generate(opts(), structured()).await.unwrap();
    assert_eq!(
        r.bodies()[2]["chat_template_kwargs"],
        json!({"enable_thinking": true})
    );
    let g = gw(r.port, "", "    models:\n      m: {reasoning: off}\n").await;
    g.generate(opts(), plain()).await.unwrap();
    assert_eq!(
        r.bodies()[3]["chat_template_kwargs"],
        json!({"enable_thinking": false})
    );
}

#[tokio::test]
async fn no_switch_is_sent_when_the_template_has_none() {
    let f = fake::superfluid().await;
    f.set_default(
        "/v1/models",
        Scripted::json(
            200,
            json!({"data": [{"id": "m", "loaded": true, "meta": {"n_ctx": 8192},
            "capabilities": {"dialect": {"enable_thinking": false}}}]}),
        ),
    );
    f.set_default(
        "/v1/chat/completions",
        Scripted::json(200, fake::chat_text("{\"decision\": \"dismiss\"}")),
    );
    let g = gw(f.port, "    stream: false\n", "").await;
    g.generate(opts(), structured()).await.unwrap();
    assert!(
        f.requests_to("/v1/chat/completions")[0]
            .body
            .get("chat_template_kwargs")
            .is_none()
    );
}

#[tokio::test]
async fn reasoning_only_answers_are_classified_and_never_kept() {
    const SECRET_REASONING: &str = "REASONING-CANARY {\"decision\": \"dismiss\"}";
    let r = raw::start().await;
    let ev = vec![
        chunk(json!({"role": "assistant"}), Value::Null),
        chunk(json!({"reasoning_content": SECRET_REASONING}), Value::Null),
        chunk(json!({"content": ""}), Value::Null),
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 70, "completion_tokens": 14}}),
    ];
    r.push(vec![Act::Bytes(sse(&ev))]);
    let g = gw(r.port, "", "    models:\n      m: {reasoning: on}\n").await;
    let err = g.generate(opts(), structured()).await.unwrap_err();
    assert_eq!(
        failed(&err),
        (ErrorKind::ReasoningOnly, Some("reasoning_only".into()))
    );
    let a = err.attempts().last().unwrap();
    assert_eq!(
        (a.input_tokens, a.output_tokens),
        (Some(70), Some(14)),
        "reported usage is kept: {err:?}"
    );
    let dump = format!("{err}{err:?}{}", serde_json::to_string(a).unwrap());
    assert!(!dump.contains("REASONING-CANARY"));
    assert!(dump.contains("reasoning_only"));

    let f = fake::superfluid().await;
    f.set_default(
        "/v1/models",
        Scripted::json(200, json!({"data": [{"id": "m", "loaded": true, "meta": {"n_ctx": 8192}, "capabilities": {}}]})),
    );
    f.push(
        "/v1/chat/completions",
        Scripted::json(200, json!({"id": "x", "model": "m", "choices": [{"index": 0, "message": {"role": "assistant",
            "content": "", "reasoning_content": SECRET_REASONING}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 70, "completion_tokens": 14}})),
    );
    let g = gw(f.port, "    stream: false\n", "").await;
    let err = g.generate(opts(), structured()).await.unwrap_err();
    assert_eq!(failed(&err).0, ErrorKind::ReasoningOnly);
    assert!(!format!("{err:?}").contains("REASONING-CANARY"));
}

#[tokio::test]
async fn whitespace_loop_in_a_structured_stream_is_aborted_early() {
    let r = raw::start().await;
    let mut acts = vec![Act::Bytes(
        sse(&[chunk(json!({"content": "{\n"}), Value::Null)])
            .split_last()
            .map(|_| {
                let mut s = format!(
                    "data: {}\n\n",
                    chunk(json!({"content": "{\n"}), Value::Null)
                );
                s.push_str(&format!(
                    "data: {}\n\n",
                    chunk(json!({"content": "  "}), Value::Null)
                ));
                s.into_bytes()
            })
            .unwrap(),
    )];
    for _ in 0..200 {
        acts.push(Act::Bytes(
            format!(
                "data: {}\n\n",
                chunk(json!({"content": "\n\n  "}), Value::Null)
            )
            .into_bytes(),
        ));
    }
    acts.push(Act::HoldUntilClosed);
    r.push(acts);
    let g = gw(r.port, "    max_whitespace_run: 64\n", "").await;
    let started = std::time::Instant::now();
    let closed = r.closed.notified();
    tokio::pin!(closed);
    closed.as_mut().enable();
    let err = g.generate(opts(), structured()).await.unwrap_err();
    assert_eq!(
        failed(&err),
        (
            ErrorKind::InvalidStructuredOutput,
            Some("whitespace_loop".into())
        )
    );
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("the aborted stream's connection was closed");
    assert!(started.elapsed() < Duration::from_secs(5));
    let a = err.attempts().last().unwrap();
    assert_eq!(
        a.estimated_cost,
        Some(a.reservation.unwrap().estimated_cost)
    );

    let r = raw::start().await;
    r.push(answer("{\n    \"decision\":\n        \"dismiss\"\n}"));
    r.push(answer(&format!("hello{}world", " ".repeat(500))));
    let g = gw(r.port, "    max_whitespace_run: 64\n", "").await;
    assert!(g.generate(opts(), structured()).await.is_ok());
    assert!(g.generate(opts(), plain()).await.is_ok());
}

/// Against the running local Superfluid, if any (never started here).
#[tokio::test]
async fn live_superfluid_reasoning_models() {
    let up = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect("127.0.0.1:8453"),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    if !up {
        println!("SKIPPED: nothing listens on 127.0.0.1:8453 (no local Superfluid running)");
        return;
    }
    if !local_superfluid_serves(&["basecompute/Qwen3-8B", "basecompute/Qwen3.8-27B"]).await {
        println!(
            "SKIPPED: the running server does not serve basecompute/Qwen3-8B and basecompute/Qwen3.8-27B"
        );
        return;
    }
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![8453];
    let cfg = |models: &str| {
        format!(
            "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:8453\n    trust_zone: local\n    enabled: true\n    timeout: 180s\n{models}roles:\n  small:\n    primary: {{provider: local, model: basecompute/Qwen3-8B}}\n    requires: [generation, structured-output]\n  large:\n    primary: {{provider: local, model: basecompute/Qwen3.8-27B}}\n    requires: [generation, structured-output]\n"
        )
    };
    let Ok(g) = env.try_gateway(&cfg(""), vec![]).await else {
        println!(
            "SKIPPED: the running server does not serve basecompute/Qwen3-8B and basecompute/Qwen3.8-27B"
        );
        return;
    };
    let req = || {
        GenerateRequest::new(200)
            .system(prompt("You are a security triage model. Answer with the JSON decision object only."))
            .user(vec![ev_part(
                "Host 10.0.0.13 sent 9.8 GB to 203.0.113.7 over 40 minutes at 03:10; baseline 50 MB/day; new destination; no change ticket.",
                Classification::Internal,
                1,
            )])
            .structured_output(OutputSchema::new("triage", schema_json(), Classification::Public).unwrap())
    };
    for role in ["small", "large"] {
        let c = g
            .generate(
                CallOptions::new(tenant(), role, Priority::Background),
                req(),
            )
            .await
            .unwrap_or_else(|e| panic!("{role}: {e} {:?}", e.attempts()));
        println!(
            "VERIFIED: {role} ({}) with reasoning auto (off for structured output): valid structured answer {} in {:?}, usage {:?}",
            c.output.model_reported,
            c.output.structured.clone().unwrap(),
            c.output.latency,
            c.output.usage
        );
    }
    let caps = g.provider_view("local").unwrap().models;
    for (m, s) in &caps {
        println!(
            "VERIFIED: discovery for {m}: reasoning_switch {:?}, lanes {:?}, context {:?}",
            s.capabilities.as_ref().and_then(|c| c.reasoning_switch),
            s.capabilities.as_ref().and_then(|c| c.lanes),
            s.capabilities.as_ref().and_then(|c| c.context_limit)
        );
    }
    // Thinking forced on for the 27B: the constrained JSON arrives as reasoning only, and the
    // attempt is classified as such instead of "response is not JSON".
    let g = env
        .try_gateway(
            &cfg("    models:\n      basecompute/Qwen3.8-27B: {reasoning: on}\n"),
            vec![],
        )
        .await
        .unwrap();
    match g
        .generate(
            CallOptions::new(tenant(), "large", Priority::Background),
            req(),
        )
        .await
    {
        Err(e) => {
            let k = failed(&e).0;
            println!("VERIFIED: Qwen3.8-27B with reasoning on: attempt failed as {k:?}");
            assert_eq!(k, ErrorKind::ReasoningOnly);
        }
        Ok(c) => println!(
            "NOTE: Qwen3.8-27B with reasoning on answered in content this time: {:?}",
            c.output.structured
        ),
    }
}
