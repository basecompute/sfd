mod common;

use common::fake::{self, Scripted, chat_text, oai_error};
use common::*;
use serde_json::json;
use sfd_connectors::NetworkMode;
use sfd_contracts::{Classification, IdempotencyKey, UsdMicros};
use sfd_inference::gateway::{CallOptions, IdempotencySupport};
use sfd_inference::provider::ErrorKind;
use sfd_inference::{AttemptOutcome, GenerateRequest, Priority};
use std::time::Duration;

const PATH: &str = "/v1/chat/completions";

fn yaml(port: u16, extra: &str) -> String {
    format!(
        r#"providers:
  local:
    type: superfluid
    endpoint: http://127.0.0.1:{port}
    trust_zone: local
    enabled: true
    timeout: 300ms
    stream: false
{extra}    pricing:
      Qwen3-4B-Q4_K_M: {{input_usd_per_mtok: 1.0, output_usd_per_mtok: 1.0}}
      embed-base: {{input_usd_per_mtok: 1.0, output_usd_per_mtok: 1.0}}
health: {{failure_threshold: 100}}
roles:
  r:
    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}
    retries_per_route: 1
  hop:
    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}
    fallback: [{{provider: local, model: embed-base}}]
"#
    )
}

async fn setup(f: &fake::Fake, extra: &str) -> (Env, sfd_inference::InferenceGateway) {
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let gw = env.gateway(&yaml(f.port, extra), vec![]).await;
    (env, gw)
}

fn req() -> GenerateRequest {
    GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)])
}

fn key_of(r: &fake::Recorded) -> String {
    r.headers["idempotency-key"].clone()
}

#[tokio::test]
async fn retries_reuse_the_key_only_after_ambiguous_failures() {
    let f = fake::superfluid().await;
    f.enforce_idempotency();
    let (_env, gw) = setup(&f, "").await;
    let opts = || CallOptions::new(tenant(), "r", Priority::Interactive);

    // A definitive error is cached by an enforcing server: the retry uses a new key and is computed
    // (instead of replaying the cached 500).
    f.push(PATH, oai_error(500, None, "worker failure"));
    let c = gw.generate(opts(), req()).await.unwrap();
    let sent = f.requests_to(PATH);
    assert_eq!(sent.len(), 2);
    assert_ne!(key_of(&sent[0]), key_of(&sent[1]));
    assert!(key_of(&sent[0]).starts_with("sfd1-"));
    assert!(!c.output.replayed);

    let before = f.computed();
    f.push(
        PATH,
        Scripted::json(200, chat_text("late but done")).delayed(Duration::from_millis(450)),
    );
    let c = gw.generate(opts(), req()).await.unwrap();
    let sent = f.requests_to(PATH);
    assert_eq!(key_of(&sent[2]), key_of(&sent[3]));
    assert_eq!(f.computed(), before + 1, "computed once");
    assert!(c.output.replayed);
    assert_eq!(c.output.text, "late but done");
    assert_eq!(c.output.estimated_cost, Some(UsdMicros::ZERO));
    let (timed_out, replay) = (&c.attempts[0], &c.attempts[1]);
    assert!(matches!(
        timed_out.outcome,
        AttemptOutcome::Failed {
            error: ErrorKind::Timeout,
            ..
        }
    ));
    assert_eq!(
        timed_out.estimated_cost,
        Some(timed_out.reservation.unwrap().estimated_cost)
    );
    assert!(replay.replayed);
    assert_eq!(replay.estimated_cost, Some(UsdMicros::ZERO));
    assert_eq!(
        replay.input_tokens,
        Some(120),
        "reported tokens are kept for the record"
    );
    assert_eq!(
        gw.provider_view("local").unwrap().idempotency,
        IdempotencySupport::Honoured
    );

    gw.generate(opts(), req()).await.unwrap();
    let sent = f.requests_to(PATH);
    assert_ne!(key_of(&sent[4]), key_of(&sent[3]));
}

#[tokio::test]
async fn caller_keys_are_scoped_by_route_body_and_store() {
    let f = fake::superfluid().await;
    f.enforce_idempotency();
    let (_env, gw) = setup(&f, "").await;
    let key = IdempotencyKey::new("escalation:acme:inv_1:deep-local:esc_1").unwrap();
    let with_key = |role: &str| {
        let mut o = CallOptions::new(tenant(), role, Priority::Interactive);
        o.idempotency_key = Some(key.clone());
        o
    };
    gw.generate(with_key("r"), req()).await.unwrap();
    let again = gw.generate(with_key("r"), req()).await.unwrap();
    assert!(again.output.replayed);
    assert_eq!(again.attempts[0].estimated_cost, Some(UsdMicros::ZERO));
    let rebuilt = GenerateRequest::new(8).user(vec![ev_part("y", Classification::Public, 1)]);
    let c = gw.generate(with_key("r"), rebuilt).await.unwrap();
    assert!(!c.output.replayed);
    f.push(PATH, oai_error(500, None, "worker failure"));
    gw.generate(with_key("hop"), req()).await.ok();
    let sent = f.requests_to(PATH);
    let n = sent.len();
    assert_ne!(key_of(&sent[n - 1]), key_of(&sent[n - 2]));
    assert!(
        sent.iter()
            .all(|r| r.headers.contains_key("idempotency-key"))
    );
    // Another store (another deployment) with the same caller key never meets these keys.
    let (_env2, gw2) = setup(&f, "").await;
    let other = gw2.generate(with_key("r"), req()).await.unwrap();
    assert!(!other.output.replayed);
    assert_ne!(key_of(&f.requests_to(PATH)[n]), key_of(&sent[0]));
}

#[tokio::test]
async fn key_conflict_is_a_distinct_non_retryable_error() {
    let f = fake::superfluid().await;
    let (_env, gw) = setup(&f, "").await;
    f.push(
        PATH,
        Scripted::json(
            422,
            json!({"error": {"message": "this Idempotency-Key was sent with another request; use a new key for it",
                "type": "invalid_request_error", "param": "idempotency-key", "code": "idempotency_key"}}),
        ),
    );
    let err = gw
        .generate(
            CallOptions::new(tenant(), "r", Priority::Interactive),
            req(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.attempts().len(), 1);
    match &err.attempts()[0].outcome {
        AttemptOutcome::Failed { error, code } => {
            assert_eq!(*error, ErrorKind::IdempotencyConflict);
            assert_eq!(code.as_deref(), Some("idempotency_key"));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(err.attempts()[0].estimated_cost, Some(UsdMicros::ZERO));
}

#[tokio::test]
async fn keys_can_be_switched_off_and_support_is_observed_by_the_connectivity_test() {
    let f = fake::superfluid().await;
    let (_env, gw) = setup(&f, "    idempotency_keys: false\n").await;
    gw.generate(
        CallOptions::new(tenant(), "r", Priority::Interactive),
        req(),
    )
    .await
    .unwrap();
    assert!(
        !f.requests_to(PATH)[0]
            .headers
            .contains_key("idempotency-key")
    );

    let plain = fake::superfluid().await;
    let (_e1, g1) = setup(&plain, "").await;
    assert_eq!(
        g1.test_provider("local").await.unwrap().idempotency,
        Some(IdempotencySupport::CorrelationOnly)
    );
    assert_eq!(
        g1.provider_view("local").unwrap().idempotency,
        IdempotencySupport::CorrelationOnly
    );
    let enforcing = fake::superfluid().await;
    enforcing.enforce_idempotency();
    let (_e2, g2) = setup(&enforcing, "").await;
    assert_eq!(
        g2.test_provider("local").await.unwrap().idempotency,
        Some(IdempotencySupport::Honoured)
    );
    assert_eq!(
        g2.provider_view("local").unwrap().idempotency,
        IdempotencySupport::Honoured
    );
    assert_eq!(
        enforcing.computed(),
        1,
        "the probe's second send was a replay"
    );
}

/// Against the running local Superfluid, if any (never started here).
#[tokio::test]
async fn live_superfluid_enforces_keys() {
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
    if !local_superfluid_serves(&["basecompute/Qwen3-8B"]).await {
        println!("SKIPPED: the running server does not serve basecompute/Qwen3-8B");
        return;
    }
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![8453];
    let yaml = "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:8453\n    trust_zone: local\n    enabled: true\n    timeout: 120s\n    models:\n      basecompute/Qwen3-8B: {reasoning: off}\n    pricing:\n      basecompute/Qwen3-8B: {input_usd_per_mtok: 1.0, output_usd_per_mtok: 1.0}\nroles:\n  r:\n    primary: {provider: local, model: basecompute/Qwen3-8B}\n";
    let Ok(gw) = env.try_gateway(yaml, vec![]).await else {
        println!("SKIPPED: the running server does not serve basecompute/Qwen3-8B");
        return;
    };
    let r = gw.test_provider("local").await.unwrap();
    println!(
        "VERIFIED: connectivity test idempotency probe: {:?}",
        r.idempotency
    );
    assert_eq!(r.idempotency, Some(IdempotencySupport::Honoured));
    // A fresh random component, as the orchestrator now uses: never a stale cached answer.
    let caller = IdempotencyKey::new(format!(
        "live-test:{}",
        sfd_contracts::AttemptId::generate(env_clock(&env).as_ref())
    ))
    .unwrap();
    let opts = || {
        let mut o = CallOptions::new(tenant(), "r", Priority::Background);
        o.idempotency_key = Some(caller.clone());
        o
    };
    let rq = || GenerateRequest::new(16).user(vec![prompt("Name one colour.")]);
    let first = gw.generate(opts(), rq()).await.unwrap();
    let again = gw.generate(opts(), rq()).await.unwrap();
    println!(
        "VERIFIED: re-dispatch with the same caller key: replayed={} same text={} first cost {:?}, replay cost {:?}, replay latency {:?}",
        again.output.replayed,
        again.output.text == first.output.text,
        first.output.estimated_cost,
        again.output.estimated_cost,
        again.output.latency
    );
    assert!(!first.output.replayed && again.output.replayed);
    assert_eq!(again.output.estimated_cost, Some(UsdMicros::ZERO));
    let other = gw
        .generate(
            opts(),
            GenerateRequest::new(16).user(vec![prompt("Name one fruit.")]),
        )
        .await
        .unwrap();
    println!(
        "VERIFIED: same caller key, different request: replayed={}",
        other.output.replayed
    );
    assert!(!other.output.replayed);
}

fn env_clock(env: &Env) -> sfd_contracts::SharedClock {
    std::sync::Arc::new(env.clock.clone())
}
