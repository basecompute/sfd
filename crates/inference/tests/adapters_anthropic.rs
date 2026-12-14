mod common;

use common::fake::{self, Scripted, anthropic_error, message_text, oai_error};
use common::*;
use serde_json::json;
use sfd_connectors::{NetworkMode, SecretRef};
use sfd_contracts::Classification;
use sfd_inference::content::{AssistantTurn, OutputSchema, ToolDefinition, ToolResult};
use sfd_inference::gateway::CallOptions;
use sfd_inference::provider::ErrorKind;
use sfd_inference::{AttemptOutcome, GenerateRequest, InferenceFailure, Priority};

const KEY: &str = "sk-ant-test-0000-SECRET";

fn yaml(port: u16, extra_model_caps: &str, roles: &str) -> String {
    format!(
        r#"providers:
  hosted:
    type: anthropic
    endpoint: http://127.0.0.1:{port}
    trust_zone: external-hosted
    enabled: true
    credential_ref: secret://hosted-api-key
    timeout: 2s
    models:
      frontier: {{capabilities: [generation, structured-output, tool-calling{extra_model_caps}], context_limit: 200000, max_output_tokens: 8192}}
    pricing:
      frontier: {{input_usd_per_mtok: 3.0, output_usd_per_mtok: 15.0}}
health: {{failure_threshold: 100}}
policies:
  default:
    allow_external: true
roles:
  hosted:
    primary: {{provider: hosted, model: frontier}}
    requires: [generation]
{roles}
"#
    )
}

async fn setup(f: &fake::Fake) -> (Env, sfd_inference::InferenceGateway) {
    let mut env = Env::new(NetworkMode::External).await;
    env.loopback_ports = vec![f.port];
    env.secrets
        .insert(&SecretRef::parse("secret://hosted-api-key").unwrap(), KEY);
    let gw = env.gateway(&yaml(f.port, "", ""), vec![]).await;
    (env, gw)
}

fn opts() -> CallOptions {
    CallOptions::new(tenant(), "hosted", Priority::Interactive)
}

fn failed(err: &InferenceFailure) -> (ErrorKind, Option<String>) {
    match &err.attempts().last().unwrap().outcome {
        AttemptOutcome::Failed { error, code } => (*error, code.clone()),
        o => panic!("unexpected {o:?}"),
    }
}

#[tokio::test]
async fn messages_request_and_response_shapes() {
    let f = fake::anthropic().await;
    f.set_default(
        "/v1/models/frontier",
        Scripted::json(
            200,
            json!({"id": "frontier", "display_name": "Frontier", "max_input_tokens": 150000,
            "max_tokens": 4096, "capabilities": {"structured_outputs": {"supported": true}}}),
        ),
    );
    let (_env, gw) = setup(&f).await;
    let schema = OutputSchema::new("triage", schema_json(), Classification::Public).unwrap();
    f.push(
        "/v1/messages",
        Scripted::json(200, message_text("{\"decision\":\"emit_finding\"}"))
            .header("request-id", "req_abc"),
    );
    let req = GenerateRequest::new(512)
        .system(prompt("Be terse."))
        .user(vec![
            ev_part("first", Classification::Public, 1),
            ev_part("second", Classification::Internal, 2),
        ])
        .structured_output(schema);
    let c = gw.generate(opts(), req).await.unwrap();
    let g = &c.output;
    assert_eq!(g.structured, Some(json!({"decision": "emit_finding"})));
    assert_eq!(g.model_reported, "frontier-2026");
    assert!(
        !g.text.contains("hidden"),
        "thinking blocks are not returned"
    );
    let u = g.usage.unwrap();
    assert_eq!(
        (u.input_tokens, u.output_tokens, u.cached_input_tokens),
        (120, 58, Some(96))
    );
    assert_eq!(g.provider_request_id.as_deref(), Some("req_abc"));
    assert_eq!(g.estimated_cost, Some(sfd_contracts::UsdMicros(1230)));

    let sent = f.requests_to("/v1/messages").pop().unwrap();
    assert_eq!(sent.headers["x-api-key"], KEY);
    assert_eq!(sent.headers["anthropic-version"], "2026-10-21");
    assert!(sent.headers["idempotency-key"].starts_with("sfd1-"));
    assert!(!sent.headers.contains_key("authorization"));
    let b = &sent.body;
    assert_eq!(b["model"], "frontier");
    assert_eq!(b["max_tokens"], 512);
    assert_eq!(b["system"], "Be terse.");
    assert_eq!(b["messages"][0]["role"], "user");
    assert_eq!(
        b["messages"][0]["content"][0],
        json!({"type": "text", "text": "first"})
    );
    assert_eq!(b["messages"][0]["content"][1]["text"], "second");
    assert_eq!(b["output_config"]["format"]["type"], "json_schema");
    assert_eq!(b["output_config"]["format"]["schema"], schema_json());
    for k in ["temperature", "top_p", "top_k", "output_format"] {
        assert!(b.get(k).is_none(), "{k} must not be sent");
    }
    assert!(!f.requests_to("/v1/models/frontier").is_empty());
}

#[tokio::test]
async fn tool_use_and_tool_result_blocks() {
    let f = fake::anthropic().await;
    let (_env, gw) = setup(&f).await;
    let tool = ToolDefinition::new(
        "get_weather",
        "Weather by city",
        json!({"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}),
        Classification::Public,
    )
    .unwrap();
    f.push(
        "/v1/messages",
        Scripted::json(200, json!({
            "id": "msg_2", "type": "message", "role": "assistant", "model": "frontier",
            "content": [{"type": "text", "text": "Let me check."},
                        {"type": "tool_use", "id": "toolu_418", "name": "get_weather", "input": {"city": "Oslo"}}],
            "stop_reason": "tool_use", "stop_sequence": null,
            "usage": {"input_tokens": 10, "output_tokens": 5}})),
    );
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("Weather in Oslo?", Classification::Public, 1)])
        .tool(tool);
    let first = gw.generate(opts(), req.clone()).await.unwrap();
    assert_eq!(first.output.finish, sfd_inference::FinishReason::ToolCalls);
    assert_eq!(first.output.tool_calls[0].id(), "toolu_418");
    let sent = f.requests_to("/v1/messages").pop().unwrap();
    assert_eq!(
        sent.body["tools"][0]["input_schema"]["required"],
        json!(["city"])
    );

    let call = first.output.tool_calls[0].clone();
    let cont = req
        .assistant(AssistantTurn::from_generation(&first.output))
        .tool_results(vec![ToolResult::new(
            &call,
            ev_part("4C, rain", Classification::Public, 2),
            false,
        )])
        .user(vec![prompt("Summarise.")]);
    gw.generate(opts(), cont).await.unwrap();
    let b = f.requests_to("/v1/messages").pop().unwrap().body;
    let msgs = b["messages"].as_array().unwrap();
    assert_eq!(
        msgs.len(),
        3,
        "tool result and following user text merge into one user turn"
    );
    assert_eq!(msgs[1]["role"], "assistant");
    assert_eq!(
        msgs[1]["content"][1],
        json!({"type": "tool_use", "id": "toolu_418", "name": "get_weather", "input": {"city": "Oslo"}})
    );
    assert_eq!(msgs[2]["role"], "user");
    assert_eq!(
        msgs[2]["content"][0],
        json!({"type": "tool_result", "tool_use_id": "toolu_418", "content": "4C, rain", "is_error": false})
    );
    assert_eq!(msgs[2]["content"][1]["text"], "Summarise.");
}

#[tokio::test]
async fn error_mapping_with_retry_hints() {
    let f = fake::anthropic().await;
    let (env, gw) = setup(&f).await;
    let call = || {
        gw.generate(
            opts(),
            GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]),
        )
    };
    use sfd_contracts::Clock;

    f.push(
        "/v1/messages",
        anthropic_error(529, "overloaded_error").header("retry-after", "3"),
    );
    let err = call().await.unwrap_err();
    assert_eq!(failed(&err).0, ErrorKind::Overloaded);
    assert_eq!(
        gw.health_snapshot()["hosted"].backoff_until,
        Some(env.clock.now() + chrono::Duration::seconds(3))
    );
    env.clock.advance_by(chrono::Duration::seconds(4));

    f.push(
        "/v1/messages",
        anthropic_error(429, "rate_limit_error").header("retry-after", "5"),
    );
    let err = call().await.unwrap_err();
    assert_eq!(
        failed(&err),
        (ErrorKind::RateLimited, Some("rate_limit_error".into()))
    );
    env.clock.advance_by(chrono::Duration::seconds(6));

    f.push("/v1/messages", anthropic_error(500, "api_error"));
    assert_eq!(failed(&call().await.unwrap_err()).0, ErrorKind::Server);
    f.push("/v1/messages", anthropic_error(504, "timeout_error"));
    assert_eq!(failed(&call().await.unwrap_err()).0, ErrorKind::Server);
    f.push(
        "/v1/messages",
        anthropic_error(400, "invalid_request_error"),
    );
    assert_eq!(failed(&call().await.unwrap_err()).0, ErrorKind::BadRequest);
    f.push(
        "/v1/messages",
        oai_error(401, Some("invalid_api_key"), "bad key"),
    );
    assert_eq!(
        failed(&call().await.unwrap_err()),
        (ErrorKind::Auth, Some("invalid_api_key".into()))
    );
    f.push(
        "/v1/messages",
        Scripted::json(200, json!({"type": "message", "content": "oops"})),
    );
    assert_eq!(
        failed(&call().await.unwrap_err()).0,
        ErrorKind::MalformedResponse
    );
    let s = format!("{:?}", f.requests().len());
    assert!(!s.contains(KEY));
}

#[tokio::test]
async fn discovery_can_remove_structured_output() {
    let f = fake::anthropic().await;
    f.set_default(
        "/v1/models/frontier",
        Scripted::json(
            200,
            json!({"id": "frontier", "max_input_tokens": 1000, "max_tokens": 512,
            "capabilities": {"structured_outputs": {"supported": false}}}),
        ),
    );
    let mut env = Env::new(NetworkMode::External).await;
    env.loopback_ports = vec![f.port];
    env.secrets
        .insert(&SecretRef::parse("secret://hosted-api-key").unwrap(), KEY);
    let roles = "  structured:\n    primary: {provider: hosted, model: frontier}\n    requires: [structured-output]\n";
    let err = env
        .try_gateway(&yaml(f.port, "", roles), vec![])
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("structured-output")
            || err.to_string().contains("StructuredOutput"),
        "{err}"
    );
}
