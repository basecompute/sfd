mod common;

use common::fake::{self, Scripted, to_sse};
use common::raw::{self, Act, every_byte, split_at};
use common::*;
use serde_json::{Value, json};
use sfd_connectors::NetworkMode;
use sfd_contracts::Classification;
use sfd_inference::content::{OutputSchema, ToolDefinition};
use sfd_inference::gateway::CallOptions;
use sfd_inference::provider::ErrorKind;
use sfd_inference::{AttemptOutcome, GenerateRequest, InferenceFailure, Priority};
use std::time::Duration;

const TEXT: &str = "héllo wörld ✓ {\"k\": [1, 2]} — done";

fn completion() -> Value {
    json!({
        "id": "chatcmpl-superfluid-77", "object": "chat.completion", "model": "Qwen3-4B",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": TEXT,
            "tool_calls": [
                {"id": "call_a", "type": "function", "function": {"name": "lookup", "arguments": "{\"id\": \"hôst-é1\", \"n\": 12345}"}},
                {"id": "call_b", "type": "function", "function": {"name": "lookup", "arguments": "{\"id\": \"h2\"}"}}
            ]},
            "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    })
}

fn tool() -> ToolDefinition {
    ToolDefinition::new(
        "lookup",
        "Look up a host",
        json!({"type": "object", "properties": {"id": {"type": "string"}, "n": {"type": "integer"}}, "required": ["id"]}),
        Classification::Public,
    )
    .unwrap()
}

fn yaml(port: u16, extra: &str) -> String {
    format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:{port}\n    trust_zone: local\n    enabled: true\n    timeout: 5s\n{extra}health: {{failure_threshold: 100}}\nroles:\n  r:\n    primary: {{provider: local, model: m}}\n"
    )
}

async fn gw_for(port: u16, extra: &str) -> (Env, sfd_inference::InferenceGateway) {
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![port];
    let gw = env.gateway(&yaml(port, extra), vec![]).await;
    (env, gw)
}

fn opts() -> CallOptions {
    CallOptions::new(tenant(), "r", Priority::Interactive)
}

fn req() -> GenerateRequest {
    GenerateRequest::new(64)
        .user(vec![ev_part("q", Classification::Public, 1)])
        .tool(tool())
}

fn failed_kind(err: &InferenceFailure) -> ErrorKind {
    match &err.attempts().last().unwrap().outcome {
        AttemptOutcome::Failed { error, .. } => *error,
        o => panic!("unexpected {o:?}"),
    }
}

fn summary(g: &sfd_inference::Generation) -> Value {
    json!({
        "text": g.text, "model": g.model_reported, "finish": g.finish, "usage": g.usage,
        "id": g.provider_request_id,
        "tools": g.tool_calls.iter().map(|c| json!([c.id(), c.name(), c.arguments()])).collect::<Vec<_>>(),
    })
}

#[tokio::test]
async fn arbitrary_splits_assemble_exactly_the_buffered_response() {
    let f = fake::superfluid().await;
    f.set_default(
        "/v1/models",
        Scripted::json(200, json!({"data": [{"id": "m", "loaded": true, "meta": {"n_ctx": 100000}, "capabilities": {}}]})),
    );
    f.push("/v1/chat/completions", Scripted::json(200, completion()));
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let buffered_gw = env
        .gateway(&yaml(f.port, "    stream: false\n"), vec![])
        .await;
    let buffered = buffered_gw.generate(opts(), req()).await.unwrap().output;
    assert_eq!(
        f.requests_to("/v1/chat/completions")[0].body["stream"],
        false
    );
    let expected = summary(&buffered);
    assert_eq!(expected["usage"]["input_tokens"], 11);

    let r = raw::start().await;
    let sse = to_sse(&completion()).into_bytes();
    r.push(every_byte(&sse));
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let cuts: Vec<usize> = (0..120)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % sse.len() as u64) as usize
        })
        .collect();
    r.push(split_at(&sse, &cuts));
    let lf: Vec<usize> = sse
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .map(|(i, _)| i)
        .collect();
    r.push(split_at(&sse, &lf));
    let mut slow = Vec::new();
    for a in split_at(&sse, &cuts[..20]) {
        slow.push(a);
        slow.push(Act::Sleep(Duration::from_millis(5)));
    }
    r.push(slow);
    let (_env, gw) = gw_for(r.port, "").await;
    for _ in 0..4 {
        let got = gw.generate(opts(), req()).await.unwrap().output;
        assert_eq!(summary(&got), expected);
    }
    let body = &r.bodies()[0];
    assert_eq!(body["stream"], true);
    assert_eq!(body["stream_options"]["include_usage"], true);
}

#[tokio::test]
async fn structured_output_is_validated_on_the_complete_text() {
    let r = raw::start().await;
    let mut c = completion();
    c["choices"][0]["message"] =
        json!({"role": "assistant", "content": "{\"decision\": \"dismiss\"}"});
    c["choices"][0]["finish_reason"] = json!("stop");
    r.push(every_byte(to_sse(&c).as_bytes()));
    c["choices"][0]["message"]["content"] = json!("{\"decision\": \"maybe\"}");
    r.push(every_byte(to_sse(&c).as_bytes()));
    let (_env, gw) = gw_for(r.port, "").await;
    let schema = OutputSchema::new("triage", schema_json(), Classification::Public).unwrap();
    let rq = || {
        GenerateRequest::new(64)
            .user(vec![ev_part("q", Classification::Public, 1)])
            .structured_output(schema.clone())
    };
    let ok = gw.generate(opts(), rq()).await.unwrap();
    assert_eq!(ok.output.structured, Some(json!({"decision": "dismiss"})));
    let err = gw.generate(opts(), rq()).await.unwrap_err();
    assert_eq!(failed_kind(&err), ErrorKind::InvalidStructuredOutput);
}

#[tokio::test]
async fn incomplete_streams_keep_the_full_reservation() {
    let r = raw::start().await;
    let sse = to_sse(&completion());
    let without_done = sse.replace("data: [DONE]\n\n", "");
    r.push(split_at(without_done.as_bytes(), &[10, 200]));
    let half = &sse.as_bytes()[..sse.len() / 2];
    r.push(vec![Act::Bytes(half.to_vec()), Act::Abort]);
    r.push(vec![
        Act::Bytes(half.to_vec()),
        Act::Sleep(Duration::from_secs(3)),
    ]);
    let (_env, gw) = gw_for(r.port, "    stream_idle_timeout: 300ms\n").await;
    for expected in [
        ErrorKind::StreamIncomplete,
        ErrorKind::Transport,
        ErrorKind::Timeout,
    ] {
        let err = gw.generate(opts(), req()).await.unwrap_err();
        assert_eq!(failed_kind(&err), expected);
        let a = err.attempts().last().unwrap();
        assert_eq!(
            a.estimated_cost,
            Some(a.reservation.unwrap().estimated_cost),
            "usage unknown: the full reservation is kept"
        );
    }
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());
}

#[tokio::test]
async fn bounds_and_error_frames() {
    let r = raw::start().await;
    let mut big = completion();
    big["choices"][0]["message"]["content"] = json!("x".repeat(5000));
    r.push(
        every_byte(to_sse(&big).as_bytes())
            .chunks(64)
            .map(|c| {
                Act::Bytes(
                    c.iter()
                        .flat_map(|a| match a {
                            Act::Bytes(b) => b.clone(),
                            _ => vec![],
                        })
                        .collect(),
                )
            })
            .collect(),
    );
    let (_env, gw) = gw_for(r.port, "    max_stream_bytes: 4000\n").await;
    assert_eq!(
        failed_kind(&gw.generate(opts(), req()).await.unwrap_err()),
        ErrorKind::ResponseTooLarge
    );

    let r = raw::start().await;
    let long_line = format!(
        "data: {}\n\n",
        json!({"choices": [{"index": 0, "delta": {"content": "y".repeat(2000)}}]})
    );
    r.push(every_byte(long_line.as_bytes()));
    let (_env, gw) = gw_for(r.port, "    max_line_bytes: 512\n").await;
    assert_eq!(
        failed_kind(&gw.generate(opts(), req()).await.unwrap_err()),
        ErrorKind::ResponseTooLarge
    );

    let r = raw::start().await;
    let frames = "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n\
                  data: {\"error\": {\"message\": \"x\", \"type\": \"invalid_request_error\", \"code\": \"context_length_exceeded\"}}\n\n\
                  data: [DONE]\n\n";
    r.push(split_at(frames.as_bytes(), &[7, 80, 81]));
    r.push(split_at(
        frames
            .replace("context_length_exceeded", "worker_failed")
            .as_bytes(),
        &[3],
    ));
    let (_env, gw) = gw_for(r.port, "").await;
    assert_eq!(
        failed_kind(&gw.generate(opts(), req()).await.unwrap_err()),
        ErrorKind::ContextLength
    );
    assert_eq!(
        failed_kind(&gw.generate(opts(), req()).await.unwrap_err()),
        ErrorKind::Server
    );
}

#[tokio::test]
async fn cancelling_mid_stream_closes_the_connection() {
    let r = raw::start().await;
    let first = "data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n: keep-alive\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n";
    r.push(vec![
        Act::Bytes(first.as_bytes().to_vec()),
        Act::HoldUntilClosed,
    ]);
    let (_env, gw) = gw_for(r.port, "    timeout: 60s\n").await;
    let o = opts();
    let cancel = o.cancel.clone();
    let closed = r.closed.notified();
    tokio::pin!(closed);
    closed.as_mut().enable();
    let call = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(o, req()).await }
    });
    while r.bodies().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("the server did not see the client close the connection");
    assert_eq!(
        r.closed_by_client.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let res = call.await.unwrap();
    assert!(
        matches!(res, Err(InferenceFailure::Cancelled { .. })),
        "{res:?}"
    );
}
