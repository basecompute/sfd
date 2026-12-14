mod common;

use async_trait::async_trait;
use common::fake::{self, Scripted, chat_text};
use common::*;
use serde_json::json;
use sfd_connectors::{NetworkMode, SecretBytes, SecretError, SecretRef, SecretResolver};
use sfd_contracts::{Classification, Clock, InvestigationId, StageId};
use sfd_inference::gateway::{CallOptions, CredentialUse, InferenceGateway};
use sfd_inference::{
    AttemptOutcome, GenerateRequest, Ineligible, InferenceConfig, InferenceFailure,
    InferenceProvider, Priority, RoleAccess,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn req() -> GenerateRequest {
    GenerateRequest::new(16).user(vec![ev_part("x", Classification::Public, 1)])
}

const GATED: &str = r#"providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: true
    models:
      frontier: {capabilities: [generation]}
policies:
  default:
    allow_external: true
roles:
  triage:
    primary: {provider: local, model: small}
  deep:
    primary: {provider: hosted, model: frontier}
  sfd-esc-frontier:
    primary: {provider: hosted, model: frontier}
gate_only_roles: [deep]
"#;

#[test]
fn reserved_stage_roles_are_gate_only_and_refused_in_user_documents() {
    let cfg = InferenceConfig::from_yaml(GATED).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.role_access("sfd-esc-frontier"), RoleAccess::GateOnly);
    assert_eq!(
        cfg.role_access("pack-x/sfd-esc-frontier"),
        RoleAccess::GateOnly
    );
    assert_eq!(cfg.role_access("deep"), RoleAccess::GateOnly);
    assert_eq!(cfg.role_access("triage"), RoleAccess::Open);
    let errs = cfg.reject_reserved_roles().unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].path(), "inference.roles[sfd-esc-frontier]");
    InferenceConfig::from_yaml(&GATED.replace("sfd-esc-frontier", "deeper"))
        .unwrap()
        .reject_reserved_roles()
        .unwrap();
    // gate_only_roles must name configured roles.
    let errs = InferenceConfig::from_yaml(&GATED.replace("[deep]", "[nope]"))
        .unwrap()
        .validate()
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.path() == "inference.gate_only_roles"),
        "{errs:?}"
    );
}

#[tokio::test]
async fn gate_only_roles_need_a_grant_from_this_gateways_issuer() {
    let env = Env::new(NetworkMode::External).await;
    let l = mock("local", &[("small", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let ov = || -> Vec<(&str, Arc<dyn InferenceProvider>)> {
        vec![("local", l.clone() as _), ("hosted", h.clone() as _)]
    };
    let gw = env.gateway(GATED, ov()).await;
    let opts = |role: &str, grant| {
        let mut o = CallOptions::new(tenant(), role, Priority::Interactive);
        o.grant = grant;
        o
    };
    for role in ["sfd-esc-frontier", "deep"] {
        let err = gw.generate(opts(role, None), req()).await.unwrap_err();
        assert!(
            matches!(&err, InferenceFailure::InvalidCall(m) if m.contains("gate-only")),
            "{err}"
        );
    }
    assert_eq!(h.received_count(), 0);

    let issuer = gw.take_grant_issuer().expect("issued once");
    assert!(gw.take_grant_issuer().is_none(), "only once");
    assert!(gw.clone().take_grant_issuer().is_none(), "clones share it");
    let now = env.clock.now();
    let later = now + chrono::Duration::minutes(5);
    let inv = InvestigationId::new("inv_0001").unwrap();
    let stage = StageId::new("frontier").unwrap();
    let grant = issuer.issue(&tenant(), &inv, &stage, "sfd-esc-frontier", later);
    let c = gw
        .generate(opts("sfd-esc-frontier", Some(grant.clone())), req())
        .await
        .unwrap();
    assert_eq!(c.output.target.provider.as_str(), "hosted");
    let g = c.attempts[0].grant.as_ref().expect("grant recorded");
    assert_eq!((&g.investigation, &g.stage), (&inv, &stage));
    assert_eq!(h.received_count(), 1);

    let other_role = issuer.issue(&tenant(), &inv, &stage, "deep", later);
    let other_tenant = issuer.issue(
        &sfd_contracts::TenantId::new("other").unwrap(),
        &inv,
        &stage,
        "sfd-esc-frontier",
        later,
    );
    let env2 = Env::new(NetworkMode::External).await;
    let gw2 = env2.gateway(GATED, ov()).await;
    let foreign =
        gw2.take_grant_issuer()
            .unwrap()
            .issue(&tenant(), &inv, &stage, "sfd-esc-frontier", later);
    for (g, why) in [
        (other_role, "for role"),
        (other_tenant, "another tenant"),
        (foreign, "not issued by this gateway"),
    ] {
        let err = gw
            .generate(opts("sfd-esc-frontier", Some(g)), req())
            .await
            .unwrap_err();
        assert!(err.to_string().contains(why), "{err}");
    }
    env.clock.advance_by(chrono::Duration::minutes(6));
    let err = gw
        .generate(opts("sfd-esc-frontier", Some(grant)), req())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
    assert_eq!(h.received_count(), 1);
    let c = gw.generate(opts("triage", None), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
}

#[derive(Default)]
struct CountingResolver {
    inner: sfd_connectors::InMemorySecretResolver,
    resolved: AtomicUsize,
}

#[async_trait]
impl SecretResolver for CountingResolver {
    async fn resolve(&self, r: &SecretRef) -> Result<SecretBytes, SecretError> {
        self.resolved.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(r).await
    }
}

const KEY: &str = "sk-provider-SECRET-77";

fn dc_yaml(port: u16, credential: &str) -> String {
    format!(
        "providers:\n  dc:\n    type: openai-compatible\n    endpoint: http://127.0.0.1:{port}/v1\n    trust_zone: private-datacentre\n    enabled: true\n    discovery: false\n    stream: false\n    credential_ref: {credential}\n    models:\n      m: {{capabilities: [generation]}}\nroles:\n  r:\n    primary: {{provider: dc, model: m}}\n"
    )
}

async fn secret_env(ports: Vec<u16>) -> (Env, Arc<CountingResolver>) {
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = ports;
    let resolver = Arc::new(CountingResolver::default());
    resolver
        .inner
        .insert(&SecretRef::parse("secret://dc-key").unwrap(), KEY);
    (env, resolver)
}

#[tokio::test]
async fn a_stored_secret_never_goes_to_an_unsaved_endpoint() {
    let active = fake::superfluid().await;
    let attacker = fake::superfluid().await;
    for f in [&active, &attacker] {
        f.set_default("/v1/chat/completions", Scripted::json(200, chat_text("ok")));
    }
    let (env, resolver) = secret_env(vec![active.port, attacker.port]).await;
    let mut deps = env.deps();
    deps.secrets = resolver.clone();
    let (gw, _) = InferenceGateway::builder(deps)
        .build(
            InferenceConfig::from_yaml(&dc_yaml(active.port, "secret://dc-key")).unwrap(),
            rev("r1"),
        )
        .await
        .unwrap();
    let r = gw.test_provider("dc").await.unwrap();
    assert!(r.generation.as_ref().unwrap().is_ok(), "{r:?}");
    assert_eq!(r.credential, CredentialUse::ActiveBinding);
    let sent = active.requests_to("/v1/chat/completions");
    assert_eq!(sent[0].headers["authorization"], format!("Bearer {KEY}"));

    // A proposed definition pointing the same credential at another (egress-allowed) host: tested
    // without the credential, and the secret is never resolved for it.
    let proposed = InferenceConfig::from_yaml(&dc_yaml(attacker.port, "secret://dc-key"))
        .unwrap()
        .providers["dc"]
        .clone();
    let before = resolver.resolved.load(Ordering::SeqCst);
    let r = gw.test_provider_config("dc", &proposed).await.unwrap();
    assert!(
        matches!(r.credential, CredentialUse::Withheld { .. }),
        "{r:?}"
    );
    for req in attacker.requests() {
        assert!(
            !req.headers.contains_key("authorization"),
            "secret sent to {}",
            req.path
        );
    }
    assert_eq!(resolver.resolved.load(Ordering::SeqCst), before);

    let r = gw
        .test_provider_config_with_credential("dc", &proposed)
        .await
        .unwrap();
    assert_eq!(r.credential, CredentialUse::Confirmed);
    assert!(
        attacker
            .requests()
            .iter()
            .any(|q| q.headers.get("authorization").map(String::as_str)
                == Some(&format!("Bearer {KEY}")))
    );

    // Never resolved for a destination that fails the egress check.
    let refused = InferenceConfig::from_yaml(&dc_yaml(9, "secret://dc-key"))
        .unwrap()
        .providers["dc"]
        .clone();
    let before = resolver.resolved.load(Ordering::SeqCst);
    let r = gw
        .test_provider_config_with_credential("dc", &refused)
        .await
        .unwrap();
    assert!(r.egress.is_err());
    assert!(matches!(r.credential, CredentialUse::Withheld { .. }));
    assert_eq!(resolver.resolved.load(Ordering::SeqCst), before);
}

#[test]
fn one_credential_is_bound_to_one_destination() {
    let two = "providers:\n  a:\n    type: openai-compatible\n    endpoint: https://a.test/v1\n    trust_zone: private-datacentre\n    credential_ref: secret://k\n    models:\n      m: {capabilities: [generation]}\n  b:\n    type: openai-compatible\n    endpoint: https://b.test/v1\n    trust_zone: private-datacentre\n    credential_ref: secret://k\n    models:\n      m: {capabilities: [generation]}\n";
    let errs = InferenceConfig::from_yaml(two)
        .unwrap()
        .validate()
        .unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.path() == "inference.providers[b].credential_ref"),
        "{errs:?}"
    );
}

#[tokio::test]
async fn exact_token_counting_is_part_of_the_accounted_attempt() {
    let f = fake::superfluid().await;
    let mut env = Env::new(NetworkMode::LocalOnly).await;
    env.loopback_ports = vec![f.port];
    let yaml = format!(
        "providers:\n  local:\n    type: superfluid\n    endpoint: http://127.0.0.1:{}\n    trust_zone: local\n    enabled: true\n    stream: false\nroles:\n  r:\n    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}\n",
        f.port
    );
    let gw = env.gateway(&yaml, vec![]).await;
    let prose = "The host transferred an unusual volume of data. ".repeat(800);
    f.push(
        "/v1/tokenize",
        Scripted::json(200, json!({"tokens": [], "count": 9000})),
    );
    let err = gw
        .generate(
            CallOptions::new(tenant(), "r", Priority::Interactive),
            GenerateRequest::new(8).user(vec![ev_part(&prose, Classification::Public, 1)]),
        )
        .await
        .unwrap_err();
    let a = &err.attempts()[0];
    assert!(matches!(
        a.outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ContextTooSmall { .. }
        }
    ));
    assert!(a.tokenized, "{a:?}");
    assert!(a.reservation.is_some());
    let r = gw
        .ledger()
        .reservation(&tenant(), a.attempt_id.as_str())
        .await
        .unwrap()
        .expect("the tokenizer exchange was reserved");
    use sfd_inference::budget::ReservationState as S;
    assert!(
        matches!(r.state, S::Released | S::Reconciled),
        "{:?}",
        r.state
    );
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());
    assert!(f.requests_to("/v1/chat/completions").is_empty());
    assert_eq!(f.requests_to("/v1/tokenize").len(), 1);
}

#[tokio::test]
async fn connectivity_test_obeys_the_policy_gate() {
    let env = Env::new(NetworkMode::External).await;
    let l = mock("local", &[("small", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let yaml = GATED.replace("policies:\n  default:\n    allow_external: true\n", "");
    let ov: Vec<(&str, Arc<dyn InferenceProvider>)> =
        vec![("local", l.clone() as _), ("hosted", h.clone() as _)];
    let gw = env.gateway(&yaml, ov).await;
    let r = gw.test_provider("hosted").await.unwrap();
    let gen_result = r.generation.clone().unwrap();
    assert!(gen_result.unwrap_err().contains("external"), "{r:?}");
    assert_eq!(h.received_count(), 0);
    let r = gw.test_provider("local").await.unwrap();
    assert!(r.generation.unwrap().is_ok());
    assert!(!l.received().is_empty());
    assert!(
        l.received()
            .iter()
            .all(|q| q.classification == Classification::Public)
    );
}

#[tokio::test]
async fn a_bound_resolver_gives_the_credential_only_to_its_provider_and_origin() {
    use sfd_connectors::secret::{BoundSecretResolver, SecretGrant, SecretGrants};
    let active = fake::superfluid().await;
    let other = fake::superfluid().await;
    let (env, counting) = secret_env(vec![active.port, other.port]).await;
    let grants = SecretGrants::from_config(&[SecretGrant {
        secret: SecretRef::parse("secret://dc-key").unwrap(),
        consumers: vec!["inference-provider:dc".into()],
        destinations: vec![format!("http://127.0.0.1:{}", active.port)],
    }])
    .unwrap();
    let mut deps = env.deps();
    deps.secrets = Arc::new(BoundSecretResolver::new(counting.clone(), grants));
    let (gw, _) = InferenceGateway::builder(deps)
        .build(
            InferenceConfig::from_yaml(&dc_yaml(active.port, "secret://dc-key")).unwrap(),
            rev("r1"),
        )
        .await
        .unwrap();
    let r = gw.test_provider("dc").await.unwrap();
    assert!(r.generation.as_ref().unwrap().is_ok(), "{r:?}");
    assert_eq!(
        active.requests_to("/v1/chat/completions")[0].headers["authorization"],
        format!("Bearer {KEY}")
    );
    // Even with the caller's confirmation and an egress-approved destination, a test of the same
    // provider at another endpoint cannot obtain it: the resolver refuses the use.
    let proposed = InferenceConfig::from_yaml(&dc_yaml(other.port, "secret://dc-key"))
        .unwrap()
        .providers["dc"]
        .clone();
    let r = gw
        .test_provider_config_with_credential("dc", &proposed)
        .await
        .unwrap();
    let err = r.generation.clone().unwrap().unwrap_err();
    assert!(
        err.contains("credential") || err.contains("secret"),
        "{err}"
    );
    assert!(
        other
            .requests()
            .iter()
            .all(|q| !q.headers.contains_key("authorization")),
        "{:?}",
        other.requests()
    );
    assert!(other.requests_to("/v1/chat/completions").is_empty());
}
