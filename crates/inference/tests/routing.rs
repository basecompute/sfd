//! Role routing: configuration-only provider switching, exact fallback order, disabled and revoked
//! providers (including revocation between queueing and dispatch), revision pinning.

mod common;

use common::fake::{self, Scripted};
use common::*;
use sfd_connectors::{NetworkMode, SecretRef};
use sfd_contracts::Classification;
use sfd_inference::content::ToolDefinition;
use sfd_inference::gateway::CallOptions;
use sfd_inference::mock::{MockProvider, MockStep};
use sfd_inference::{
    AttemptOutcome, GenerateRequest, Ineligible, InferenceConfig, InferenceFailure, Priority,
    ProviderError,
};
use std::sync::Arc;
use std::time::Duration;

fn opts(role: &str) -> CallOptions {
    CallOptions::new(tenant(), role, Priority::Interactive)
}

fn req() -> GenerateRequest {
    GenerateRequest::new(16)
        .system(prompt("system"))
        .user(vec![ev_part("internal data", Classification::Internal, 1)])
}

#[tokio::test]
async fn same_pack_switches_local_datacentre_hosted_by_configuration_only() {
    let local = fake::superfluid().await;
    let dc = fake::superfluid().await;
    dc.set_default(
        "/v1/models",
        Scripted::json(
            200,
            serde_json::json!({"object": "list", "data": [{"id": "big", "max_model_len": 32768}]}),
        ),
    );
    let hosted = fake::anthropic().await;
    let mut env = Env::new(NetworkMode::External).await;
    env.loopback_ports = vec![local.port, dc.port, hosted.port];
    env.secrets
        .insert(&SecretRef::parse("secret://h").unwrap(), "k");
    let cfg = |primary: &str, model: &str| {
        format!(
            r#"providers:
  local:
    type: superfluid
    endpoint: http://127.0.0.1:{}
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: http://127.0.0.1:{}/v1
    trust_zone: private-datacentre
    enabled: true
    models:
      big: {{capabilities: [generation, structured-output]}}
  hosted:
    type: anthropic
    endpoint: http://127.0.0.1:{}
    trust_zone: external-hosted
    credential_ref: secret://h
    enabled: true
    models:
      frontier: {{capabilities: [generation, structured-output]}}
    pricing:
      frontier: {{input_usd_per_mtok: 1.0, output_usd_per_mtok: 1.0}}
policies:
  default:
    allow_external: true
roles:
  investigator:
    primary: {{provider: {primary}, model: {model}}}
    requires: [generation]
"#,
            local.port, dc.port, hosted.port
        )
    };
    let (gw, _) = sfd_inference::InferenceGateway::builder(env.deps())
        .build(
            InferenceConfig::from_yaml(&cfg("local", "Qwen3-4B-Q4_K_M")).unwrap(),
            rev("r1"),
        )
        .await
        .unwrap();
    async fn run(gw: &sfd_inference::InferenceGateway) -> String {
        let c = gw.generate(opts("investigator"), req()).await.unwrap();
        format!("{}@{}", c.output.target.provider, c.config_revision)
    }
    assert_eq!(run(&gw).await, "local@r1");
    gw.activate(
        InferenceConfig::from_yaml(&cfg("datacentre", "big")).unwrap(),
        rev("r2"),
    )
    .await
    .unwrap();
    assert_eq!(run(&gw).await, "datacentre@r2");
    gw.activate(
        InferenceConfig::from_yaml(&cfg("hosted", "frontier")).unwrap(),
        rev("r3"),
    )
    .await
    .unwrap();
    assert_eq!(run(&gw).await, "hosted@r3");
    assert_eq!(local.requests_to("/v1/chat/completions").len(), 1);
    assert_eq!(dc.requests_to("/v1/chat/completions").len(), 1);
    assert_eq!(hosted.requests_to("/v1/messages").len(), 1);
}

fn mocks_yaml(roles: &str, sched: &str) -> String {
    format!(
        r#"providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  spare:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: true
    models:
      dc-model: {{capabilities: [generation]}}
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: true
    models:
      frontier: {{capabilities: [generation, tool-calling]}}
policies:
  default:
    allow_external: true
health: {{failure_threshold: 100}}
{sched}
roles:
{roles}
"#
    )
}

struct Mocks {
    local: Arc<MockProvider>,
    spare: Arc<MockProvider>,
    dc: Arc<MockProvider>,
    hosted: Arc<MockProvider>,
}

impl Mocks {
    fn new() -> Self {
        Self {
            local: mock("local", &[("small", &[GEN])]),
            spare: mock("spare", &[("small", &[GEN])]),
            dc: mock("datacentre", &[("dc-model", &[GEN])]),
            hosted: mock("hosted", &[("frontier", &[GEN, TOOLS])]),
        }
    }
    fn ov(&self) -> Vec<(&'static str, Arc<dyn sfd_inference::InferenceProvider>)> {
        vec![
            (
                "local",
                self.local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
            ),
            ("spare", self.spare.clone() as _),
            ("datacentre", self.dc.clone() as _),
            ("hosted", self.hosted.clone() as _),
        ]
    }
}

fn server_error() -> ProviderError {
    ProviderError::Server {
        status: 500,
        code: None,
    }
}

#[tokio::test]
async fn fallback_follows_the_list_exactly_and_never_beyond() {
    let env = Env::new(NetworkMode::External).await;
    let m = Mocks::new();
    let roles = r#"  chain:
    primary: {provider: local, model: small}
    fallback: [{provider: datacentre, model: dc-model}, {provider: hosted, model: frontier}]
  local-only:
    primary: {provider: local, model: small}"#;
    let gw = env.gateway(&mocks_yaml(roles, ""), m.ov()).await;
    m.local.push_error(server_error());
    m.dc.push_error(ProviderError::Timeout(Duration::from_secs(1)));
    m.hosted.push_error(server_error());
    let err = gw.generate(opts("chain"), req()).await.unwrap_err();
    let InferenceFailure::AllRoutesFailed { attempts, .. } = &err else {
        panic!("{err:?}")
    };
    let order: Vec<_> = attempts
        .iter()
        .map(|a| (a.route_index, a.target.provider.to_string()))
        .collect();
    assert_eq!(
        order,
        vec![
            (0, "local".into()),
            (1, "datacentre".into()),
            (2, "hosted".into())
        ]
    );
    assert_eq!(m.spare.received_count(), 0);
    m.local.push_error(server_error());
    let c = gw.generate(opts("chain"), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "datacentre");
    assert_eq!(c.attempts.len(), 2);
    let before = (
        m.dc.received_count(),
        m.hosted.received_count(),
        m.spare.received_count(),
    );
    m.local.push_error(server_error());
    let err = gw.generate(opts("local-only"), req()).await.unwrap_err();
    assert!(matches!(err, InferenceFailure::AllRoutesFailed { .. }));
    assert_eq!(
        before,
        (
            m.dc.received_count(),
            m.hosted.received_count(),
            m.spare.received_count()
        )
    );
    let tool = ToolDefinition::new(
        "t",
        "",
        serde_json::json!({"type": "object"}),
        Classification::Public,
    )
    .unwrap();
    let c = gw.generate(opts("chain"), req().tool(tool)).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "hosted");
    assert!(matches!(
        &c.attempts[0].outcome,
        AttemptOutcome::Ineligible { reason: Ineligible::CapabilityMismatch { missing } } if missing == &vec![TOOLS]
    ));
}

#[tokio::test]
async fn disabled_and_revoked_providers() {
    let env = Env::new(NetworkMode::External).await;
    let m = Mocks::new();
    let roles = "  r:\n    primary: {provider: local, model: small}\n    fallback: [{provider: spare, model: small}]\n";
    let yaml = mocks_yaml(roles, "").replacen(
        "trust_zone: local\n    enabled: true",
        "trust_zone: local\n    enabled: false",
        1,
    );
    let gw = env.gateway(&yaml, m.ov()).await;
    let c = gw.generate(opts("r"), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "spare");
    assert!(matches!(
        c.attempts[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ProviderDisabled
        }
    ));
    gw.revoke(&pid("spare"));
    let err = gw.generate(opts("r"), req()).await.unwrap_err();
    assert!(matches!(err, InferenceFailure::NoEligibleRoute { .. }));
    assert_eq!(m.local.received_count(), 0);
    assert_eq!(m.spare.received_count(), 1);
}

#[tokio::test]
async fn revoked_between_queue_and_dispatch() {
    let env = Env::new(NetworkMode::External).await;
    let m = Mocks::new();
    let roles = "  r:\n    primary: {provider: hosted, model: frontier}\n";
    let gw = env
        .gateway(
            &mocks_yaml(roles, "scheduling: {max_in_flight: 1, reserved_urgent: 0}"),
            m.ov(),
        )
        .await;
    m.hosted.push(MockStep::Hang);
    let first = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts("r"), req()).await }
    });
    while m.hosted.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    let second = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts("r"), req()).await }
    });
    while gw.scheduler_snapshot().queued[1] == 0 {
        tokio::task::yield_now().await;
    }
    gw.revoke(&pid("hosted"));
    m.hosted.release();
    assert!(first.await.unwrap().is_ok());
    let err = second.await.unwrap().unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ProviderRevoked
        }
    ));
    assert_eq!(m.hosted.received_count(), 1);

    gw.unrevoke(&pid("hosted"));
    let pinned = gw.pin();
    let disabled = mocks_yaml(roles, "scheduling: {max_in_flight: 1, reserved_urgent: 0}").replace(
        "trust_zone: external-hosted\n    enabled: true",
        "trust_zone: external-hosted\n    enabled: false",
    );
    gw.activate(InferenceConfig::from_yaml(&disabled).unwrap(), rev("r2"))
        .await
        .unwrap();
    let mut o = opts("r");
    o.pinned = Some(pinned);
    let err = gw.generate(o, req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ProviderDisabled
        }
    ));
    assert_eq!(m.hosted.received_count(), 1);
}

#[tokio::test]
async fn runs_are_pinned_to_their_revision() {
    let env = Env::new(NetworkMode::External).await;
    let m = Mocks::new();
    let r1 = mocks_yaml("  r:\n    primary: {provider: local, model: small}\n", "");
    let r2 = mocks_yaml("  r:\n    primary: {provider: spare, model: small}\n", "");
    let gw = env.gateway(&r1, m.ov()).await;
    let pinned = gw.pin();
    assert_eq!(pinned.revision().as_str(), "r1");
    gw.activate(InferenceConfig::from_yaml(&r2).unwrap(), rev("r2"))
        .await
        .unwrap();
    let mut o = opts("r");
    o.pinned = Some(pinned.clone());
    let c = gw.generate(o, req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
    assert_eq!(c.attempts[0].config_revision.as_str(), "r1");
    let c = gw.generate(opts("r"), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "spare");
    assert_eq!(c.attempts[0].config_revision.as_str(), "r2");
    let bad = mocks_yaml("  r:\n    primary: {provider: nope, model: small}\n", "");
    assert!(
        gw.activate(InferenceConfig::from_yaml(&bad).unwrap(), rev("r3"))
            .await
            .is_err()
    );
    assert_eq!(gw.revision().as_str(), "r2");
    assert!(matches!(
        gw.generate(opts("nope"), req()).await.unwrap_err(),
        InferenceFailure::UnknownRole { .. }
    ));
}
