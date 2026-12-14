//! Record/replay (byte-identical, misses are errors, no network in replay, no hosted calls without
//! the flag) and usage records (no prompt or completion text in stored bytes).

mod common;

use common::fake::{self, Scripted, chat_text};
use common::*;
use serde_json::json;
use sfd_connectors::NetworkMode;
use sfd_contracts::{Classification, TrustZone};
use sfd_inference::gateway::{CallOptions, ProviderWrapper};
use sfd_inference::mock::MockReply;
use sfd_inference::provider::ErrorKind;
use sfd_inference::replay::{RecordReplayProvider, ReplayFlags, ReplayMode};
use sfd_inference::usage::UsageQuery;
use sfd_inference::{
    AttemptOutcome, EmbedRequest, GenerateRequest, InferenceConfig, InferenceGateway,
    InferenceProvider, Priority,
};
use std::sync::Arc;

fn opts(role: &str) -> CallOptions {
    CallOptions::new(tenant(), role, Priority::Background)
}

fn local_yaml(port: u16) -> String {
    format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:{port}\n    trust_zone: local\n    enabled: true\nroles:\n  r:\n    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}\n"
    )
}

fn wrapper(dir: std::path::PathBuf, mode: ReplayMode) -> ProviderWrapper {
    Arc::new(move |inner: Arc<dyn InferenceProvider>| {
        let caps = sfd_inference::ModelCapabilities::declared([GEN, SO]);
        Arc::new(
            RecordReplayProvider::new(pid("local"), dir.clone(), mode)
                .with_inner(inner, TrustZone::Local)
                .with_model_revision("Qwen3-4B-Q4_K_M", "llamacpp:b11284")
                .with_capabilities("Qwen3-4B-Q4_K_M", caps),
        ) as Arc<dyn InferenceProvider>
    })
}

fn req(text: &str) -> GenerateRequest {
    GenerateRequest::new(32)
        .system(prompt("triage"))
        .user(vec![ev_part(text, Classification::Internal, 1)])
}

#[tokio::test]
async fn record_then_replay_byte_identical_without_network() {
    let f = fake::superfluid().await;
    f.push(
        "/v1/chat/completions",
        Scripted::json(200, chat_text("recorded answer")),
    );
    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];

    let (gw, _) = InferenceGateway::builder(env.deps())
        .wrap_provider("local", wrapper(dir.path().into(), ReplayMode::Record))
        .build(
            InferenceConfig::from_yaml(&local_yaml(f.port)).unwrap(),
            rev("r1"),
        )
        .await
        .unwrap();
    let rec = gw
        .generate(opts("r"), req("packet one"))
        .await
        .unwrap()
        .output;
    assert_eq!(rec.text, "recorded answer");
    let files: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(files.len(), 1);
    let fixture_path = files[0].as_ref().unwrap().path();
    let fixture_bytes = std::fs::read(&fixture_path).unwrap();
    assert!(
        !String::from_utf8_lossy(&fixture_bytes).contains("packet one"),
        "no prompt in fixtures"
    );
    let sent = f.requests_to("/v1/chat/completions").len();

    let (gw2, _) = InferenceGateway::builder(env.deps())
        .wrap_provider("local", wrapper(dir.path().into(), ReplayMode::Replay))
        .build(
            InferenceConfig::from_yaml(&local_yaml(f.port)).unwrap(),
            rev("r1"),
        )
        .await
        .unwrap();
    let models_before = f.requests().len();
    let rep = gw2
        .generate(opts("r"), req("packet one"))
        .await
        .unwrap()
        .output;
    let rep2 = gw2
        .generate(opts("r"), req("packet one"))
        .await
        .unwrap()
        .output;
    assert_eq!(
        f.requests().len(),
        models_before,
        "replay contacted the server"
    );
    assert_eq!(f.requests_to("/v1/chat/completions").len(), sent);
    let ser = |g: &sfd_inference::Generation| {
        serde_json::to_vec(&json!({
            "text": g.text, "model": g.model_reported, "usage": g.usage,
            "finish": g.finish, "id": g.provider_request_id, "tools": g.tool_calls,
        }))
        .unwrap()
    };
    assert_eq!(ser(&rec), ser(&rep));
    assert_eq!(ser(&rep), ser(&rep2));
    assert_eq!(std::fs::read(&fixture_path).unwrap(), fixture_bytes);

    // A miss is a typed error, never a live call.
    let err = gw2
        .generate(opts("r"), req("packet two"))
        .await
        .unwrap_err();
    match &err.attempts()[0].outcome {
        AttemptOutcome::Failed { error, .. } => assert_eq!(*error, ErrorKind::ReplayMiss),
        o => panic!("{o:?}"),
    }
    assert_eq!(f.requests_to("/v1/chat/completions").len(), sent);
}

#[tokio::test]
async fn hosted_inner_needs_the_explicit_flag() {
    let env = Env::new(NetworkMode::External).await;
    let dir = tempfile::tempdir().unwrap();
    let inner = mock("hosted", &[("frontier", &[GEN])]);
    let caps = sfd_inference::ModelCapabilities::declared([GEN]);
    let mk = |flags: ReplayFlags, mode| {
        Arc::new(
            RecordReplayProvider::new(pid("hosted"), dir.path(), mode)
                .with_inner(inner.clone(), TrustZone::ExternalHosted)
                .with_flags(flags)
                .with_capabilities("frontier", caps.clone()),
        ) as Arc<dyn InferenceProvider>
    };
    let yaml = "providers:\n  hosted:\n    type: anthropic\n    endpoint: https://hosted.test\n    trust_zone: external-hosted\n    enabled: true\n    models:\n      frontier: {capabilities: [generation]}\npolicies:\n  default: {allow_external: true}\nroles:\n  r:\n    primary: {provider: hosted, model: frontier}\n";
    for (flags, mode) in [
        (ReplayFlags::default(), ReplayMode::Record),
        (
            ReplayFlags {
                allow_live_on_miss: true,
                allow_hosted_live: false,
            },
            ReplayMode::Replay,
        ),
    ] {
        let gw = env.gateway(yaml, vec![("hosted", mk(flags, mode))]).await;
        assert!(gw.generate(opts("r"), req("x")).await.is_err());
    }
    assert_eq!(inner.received_count(), 0);
    let flags = ReplayFlags {
        allow_live_on_miss: true,
        allow_hosted_live: true,
    };
    let gw = env
        .gateway(yaml, vec![("hosted", mk(flags, ReplayMode::Replay))])
        .await;
    gw.generate(opts("r"), req("x")).await.unwrap();
    assert_eq!(inner.received_count(), 1);
}

#[tokio::test]
async fn usage_records_never_contain_prompt_or_completion_text() {
    const PROMPT_CANARY: &str = "PROMPT-CANARY-51c0";
    const OUTPUT_CANARY: &str = "OUTPUT-CANARY-9d2e";
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let roles = "  local:\n    primary: {provider: local, model: small}\n  hosted:\n    primary: {provider: hosted, model: frontier}\n  emb:\n    primary: {provider: local, model: small}\n";
    let gw = env
        .gateway(
            &three_zone_yaml(roles, "  default:\n    allow_external: true\n", ""),
            overrides(&l, &d, &h),
        )
        .await;
    l.push_reply(MockReply::text(OUTPUT_CANARY).with_usage(100, 20));
    let c = gw
        .generate(
            opts("local"),
            GenerateRequest::new(32).user(vec![ev_part(
                PROMPT_CANARY,
                Classification::Internal,
                7,
            )]),
        )
        .await
        .unwrap();
    assert_eq!(c.output.text, OUTPUT_CANARY);
    let _ = gw
        .generate(
            opts("hosted"),
            GenerateRequest::new(32).user(vec![ev_part(
                PROMPT_CANARY,
                Classification::Restricted,
                8,
            )]),
        )
        .await;
    l.push_error(sfd_inference::ProviderError::Server {
        status: 500,
        code: None,
    });
    let _ = gw
        .generate(
            opts("local"),
            GenerateRequest::new(32).user(vec![ev_part(
                PROMPT_CANARY,
                Classification::Internal,
                9,
            )]),
        )
        .await;
    gw.embed(
        opts("emb"),
        EmbedRequest::new(vec![ev_part(PROMPT_CANARY, Classification::Internal, 10)]),
    )
    .await
    .unwrap();

    let mut conn = env.store.read().await.unwrap();
    let now0 = env.clock_now();
    let page = sfd_state::InferenceUsage::list(
        &mut conn,
        &tenant(),
        now0 - chrono::Duration::hours(1),
        now0 + chrono::Duration::hours(1),
        &sfd_state::UsageFilter::default(),
        None,
        100,
    )
    .await
    .unwrap();
    assert_eq!(page.items.len(), 4);
    let all: Vec<u8> = page
        .items
        .iter()
        .flat_map(|r| serde_json::to_vec(&r.record).unwrap())
        .collect();
    let text = String::from_utf8_lossy(&all);
    assert!(!text.contains(PROMPT_CANARY) && !text.contains(OUTPUT_CANARY));
    for ev in ["ev_007", "ev_009", "ev_010"] {
        assert!(text.contains(ev), "{ev} missing");
    }
    assert!(text.contains("\"outcome\":\"denied\""));
    drop(conn);
    let path = env.store.path().to_path_buf();
    for suffix in ["", "-wal"] {
        let p = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if let Ok(bytes) = std::fs::read(&p) {
            let s = String::from_utf8_lossy(&bytes);
            assert!(
                !s.contains(PROMPT_CANARY),
                "{} holds prompt text",
                p.display()
            );
            assert!(
                !s.contains(OUTPUT_CANARY),
                "{} holds completion text",
                p.display()
            );
        }
    }

    let now = env.clock_now();
    let s = gw
        .usage()
        .summarise(
            &tenant(),
            &UsageQuery {
                from: now - chrono::Duration::hours(1),
                to: now + chrono::Duration::hours(1),
                bucket: chrono::Duration::hours(1),
                max_records: 10_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(s.records, 4);
    let local = s
        .groups
        .iter()
        .find(|(g, _)| g.provider == "local" && g.role == "local")
        .unwrap();
    assert_eq!(
        (local.1.attempts, local.1.succeeded, local.1.failed),
        (2, 1, 1)
    );
    assert_eq!(local.1.input_tokens, 100);
    assert_eq!(local.1.errors.get("server"), Some(&1));
    assert!(local.1.latency_ms.is_some() && local.1.queue_ms.is_some());
    let hosted = s
        .groups
        .iter()
        .find(|(g, _)| g.provider == "hosted")
        .unwrap();
    assert_eq!(hosted.1.denied, 1);
}

trait Now {
    fn clock_now(&self) -> chrono::DateTime<chrono::Utc>;
}
impl Now for Env {
    fn clock_now(&self) -> chrono::DateTime<chrono::Utc> {
        use sfd_contracts::Clock;
        self.clock.now()
    }
}
