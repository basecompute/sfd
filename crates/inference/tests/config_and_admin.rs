//! Configuration (spec 16 shape), price arithmetic, estimator, provider admin views and the
//! synthetic connectivity test.

mod common;

use common::*;
use sfd_connectors::NetworkMode;
use sfd_contracts::{TrustZone, UsdMicros};
use sfd_inference::InferenceConfig;
use sfd_inference::budget::{Price, TokenEstimator};
use sfd_inference::config::{EstimatorConfig, PriceConfig, endpoint_base};
use sfd_inference::gateway::SYNTHETIC_PROMPT;

const SPEC_16: &str = r#"
providers:
  local:
    type: superfluid
    endpoint: http://127.0.0.1:8453
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: https://inference.internal/v1
    trust_zone: private-datacentre
    credential_ref: secret://datacentre-api-key
    enabled: false
  hosted:
    type: anthropic
    endpoint: https://api.anthropic.com
    trust_zone: external-hosted
    credential_ref: secret://hosted-api-key
    enabled: false
    pricing:
      frontier-model: {input_usd_per_mtok: 0.0, output_usd_per_mtok: 0.0}
roles:
  classifier:
    primary: {provider: local, model: small-model}
    requires: [generation, structured-output]
    fallback: []
  investigator:
    primary: {provider: local, model: reasoning-model}
    requires: [generation, tool-calling]
    fallback: []
escalation:
  enabled: true
  initial_role: classifier
  stages:
    - id: deep-local
      routes: [{provider: local, model: reasoning-model}]
  accept_model_requests: true
  max_hosted_cost_usd_per_tenant_day: 0.0
policies:
  default:
    allowed_providers: [local]
    allow_external: false
    unknown_classification: deny-external
  network-security:
    allowed_providers: [local]
    allow_external: false
"#;

#[test]
fn spec_16_block_parses_and_validates() {
    let cfg = InferenceConfig::from_yaml(SPEC_16).unwrap();
    assert_eq!(cfg.providers.len(), 3);
    assert_eq!(
        cfg.providers["hosted"].trust_zone(),
        TrustZone::ExternalHosted
    );
    assert!(cfg.escalation.is_some());
    cfg.validate().unwrap();
    let err = InferenceConfig::from_yaml("providers:\n  local:\n    type: superfluid\n    endpoint: http://x\n    trust_zone: local\n    bogus: 1\n").unwrap_err();
    assert!(err.to_string().contains("providers.local"), "{err}");
    let err = InferenceConfig::from_yaml("providers:\n  l:\n    type: superfluid\n    endpoint: http://x\n    trust_zone: somewhere\n").unwrap_err();
    assert!(err.to_string().contains("trust_zone"), "{err}");
}

#[test]
fn static_validation_names_fields() {
    let bad = r#"
providers:
  dc:
    type: openai-compatible
    endpoint: https://user:pw@dc.test/v1
    trust_zone: private-datacentre
    pricing:
      m: {input_usd_per_mtok: -1.0, output_usd_per_mtok: 1.0}
roles:
  r:
    primary: {provider: dc, model: m}
    fallback: [{provider: dc, model: m}, {provider: ghost, model: x}]
policies:
  default:
    allowed_providers: [nobody]
"#;
    let errs = InferenceConfig::from_yaml(bad)
        .unwrap()
        .validate()
        .unwrap_err();
    let all = errs
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "credentials",
        "pricing.m",
        "route listed twice",
        "unknown provider \"ghost\"",
        "not declared under providers.dc.models",
        "unknown provider \"nobody\"",
    ] {
        assert!(all.contains(needle), "missing {needle:?} in\n{all}");
    }
}

#[test]
fn prices_estimator_and_endpoints() {
    let p = Price::from_config(&PriceConfig {
        input_usd_per_mtok: 3.0,
        output_usd_per_mtok: 15.0,
    });
    assert_eq!(p.cost(1_000_000, 0), UsdMicros(3_000_000));
    assert_eq!(p.cost(1, 1), UsdMicros(18));
    let cheap = Price::from_config(&PriceConfig {
        input_usd_per_mtok: 0.5,
        output_usd_per_mtok: 0.0,
    });
    assert_eq!(cheap.cost(1, 0), UsdMicros(1));
    let e = TokenEstimator::new(EstimatorConfig::default());
    assert_eq!(e.budget_prompt_tokens(1000, 2), 1000 + 16 + 32);
    assert_eq!(e.context_prompt_tokens(900, 0), 300 + 32);
    assert_eq!(
        endpoint_base("http://127.0.0.1:8453").unwrap().as_str(),
        "http://127.0.0.1:8453/"
    );
    assert_eq!(
        endpoint_base("https://inference.internal/v1/")
            .unwrap()
            .path(),
        "/"
    );
    assert_eq!(
        endpoint_base("https://h/proxy/v1").unwrap().path(),
        "/proxy"
    );
    assert!(endpoint_base("ftp://h").is_err());
}

#[tokio::test]
async fn provider_views_and_synthetic_connectivity_test() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let enabled_yaml = three_zone_yaml(
        "  r:\n    primary: {provider: local, model: small}\n",
        "",
        "",
    );
    let yaml = enabled_yaml.replace(
        "trust_zone: private-datacentre\n    enabled: true",
        "trust_zone: private-datacentre\n    enabled: false",
    );
    let gw = env.gateway(&yaml, overrides(&l, &d, &h)).await;
    let views = gw.providers_view();
    let dc = views.iter().find(|v| v.id == "datacentre").unwrap();
    assert!(!dc.enabled);
    assert_eq!(dc.trust_zone, TrustZone::PrivateDatacentre);
    let r = gw.test_provider("datacentre").await.unwrap();
    assert!(r.egress.is_ok(), "{r:?}");
    assert!(r.health.is_ok());
    assert!(r.models["dc-model"].is_ok());
    assert!(
        matches!(&r.generation, Some(Err(m)) if m.contains("disabled")),
        "{r:?}"
    );
    assert_eq!(d.received_count(), 0);
    gw.activate(
        InferenceConfig::from_yaml(&enabled_yaml).unwrap(),
        rev("r2"),
    )
    .await
    .unwrap();
    let r = gw.test_provider("datacentre").await.unwrap();
    assert!(matches!(r.generation, Some(Ok(_))), "{r:?}");
    let got = d.received();
    assert_eq!(got.len(), 2);
    for g in &got {
        assert_eq!(g.all_text(), SYNTHETIC_PROMPT);
        assert_eq!(g.classification, sfd_contracts::Classification::Public);
    }
    assert_eq!(
        r.idempotency,
        Some(sfd_inference::gateway::IdempotencySupport::CorrelationOnly)
    );
    assert!(gw.test_provider("nope").await.is_err());
}
