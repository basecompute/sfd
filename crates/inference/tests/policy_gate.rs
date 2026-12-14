mod common;

use common::*;
use serde_json::json;
use sfd_connectors::NetworkMode;
use sfd_contracts::{Classification, PackId, TrustZone};
use sfd_inference::content::{AssistantTurn, OutputSchema, ToolDefinition, ToolResult};
use sfd_inference::gateway::CallOptions;
use sfd_inference::mock::{MockReply, MockStep};
use sfd_inference::policy::{EffectivePolicy, GateDestination, PartAction, preview_generate};
use sfd_inference::provider::RouteTarget;
use sfd_inference::{
    AttemptOutcome, DenyReason, EmbedRequest, GenerateRequest, InferenceFailure, PolicyOutcome,
    Priority, ProviderError, RerankRequest,
};

const CANARY: &str = "CANARY-restricted-7f3a";

fn opts(role: &str) -> CallOptions {
    CallOptions::new(tenant(), role, Priority::Interactive)
}

fn roles() -> &'static str {
    r#"  to-hosted:
    primary: {provider: hosted, model: frontier}
    requires: [generation]
    fallback: [{provider: local, model: small}]
  hosted-only:
    primary: {provider: hosted, model: frontier}
  dc-only:
    primary: {provider: datacentre, model: dc-model}
    retries_per_route: 1
  local-then-hosted:
    primary: {provider: local, model: small}
    fallback: [{provider: hosted, model: frontier}]
  local-then-dc:
    primary: {provider: local, model: small}
    fallback: [{provider: datacentre, model: dc-model}]
  local:
    primary: {provider: local, model: small}
  embedding:
    primary: {provider: hosted, model: frontier}
    fallback: [{provider: datacentre, model: dc-model}, {provider: local, model: small}]
  rerank:
    primary: {provider: hosted, model: frontier}
    fallback: [{provider: datacentre, model: dc-model}, {provider: local, model: small}]"#
}

fn allow_external() -> &'static str {
    "  default:\n    allow_external: true\n"
}

fn never_received(m: &sfd_inference::mock::MockProvider) {
    for r in m.received() {
        assert!(
            !r.all_text().contains(CANARY),
            "{} received the restricted canary",
            r.target
        );
        for p in &r.parts {
            assert!(
                !matches!(
                    p.classification,
                    Classification::Restricted | Classification::Unknown
                ),
                "{} received a {} part",
                r.target,
                p.classification
            );
        }
    }
}

#[tokio::test]
async fn default_policy_is_no_external_inference() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), "", ""), overrides(&l, &d, &h))
        .await;
    let req =
        GenerateRequest::new(64).user(vec![ev_part("public data", Classification::Public, 1)]);
    let err = gw.generate(opts("hosted-only"), req).await.unwrap_err();
    let InferenceFailure::NoEligibleRoute { attempts, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].outcome, AttemptOutcome::Denied);
    let d = attempts[0].policy.as_ref().unwrap();
    assert!(matches!(
        d.deny_reason,
        Some(DenyReason::ExternalNotAllowed { .. })
    ));
    assert_eq!(h.received_count(), 0);
}

#[tokio::test]
async fn first_attempt_restricted_part_falls_back_to_local_only() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    let req = GenerateRequest::new(64)
        .system(prompt("You triage."))
        .user(vec![
            ev_part("ordinary", Classification::Internal, 1),
            ev_part(CANARY, Classification::Restricted, 2),
        ]);
    let c = gw.generate(opts("to-hosted"), req).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
    assert_eq!(c.attempts.len(), 2);
    assert_eq!(c.attempts[0].outcome, AttemptOutcome::Denied);
    assert!(matches!(
        c.attempts[0].policy.as_ref().unwrap().deny_reason,
        Some(DenyReason::EssentialPartAboveCeiling { part: 2, .. })
    ));
    assert_eq!(h.received_count(), 0);
    let got = l.received();
    assert_eq!(got.len(), 1);
    assert!(got[0].all_text().contains(CANARY));
    assert_eq!(c.output.classification, Classification::Restricted);
}

#[tokio::test]
async fn unknown_classification_never_reaches_datacentre_or_hosted() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    for role in ["hosted-only", "dc-only"] {
        let req = GenerateRequest::new(64).user(vec![ev_part(CANARY, Classification::Unknown, 1)]);
        let err = gw.generate(opts(role), req).await.unwrap_err();
        assert!(
            matches!(err, InferenceFailure::NoEligibleRoute { .. }),
            "{err:?}"
        );
    }
    assert_eq!(d.received_count() + h.received_count(), 0);
}

#[tokio::test]
async fn retries_reevaluate_the_gate_and_restricted_never_reaches_datacentre() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    d.push_error(ProviderError::Server {
        status: 500,
        code: None,
    });
    let req = GenerateRequest::new(64).user(vec![ev_part("fine", Classification::Confidential, 1)]);
    let c = gw.generate(opts("dc-only"), req).await.unwrap();
    assert_eq!(c.attempts.len(), 2);
    assert_eq!(c.attempts[1].retry, 1);
    for a in &c.attempts {
        assert_eq!(a.policy.as_ref().unwrap().outcome, PolicyOutcome::Allowed);
    }
    assert_eq!(d.received_count(), 2);
    // Restricted content with retries configured: never dispatched, so never retried either.
    let req = GenerateRequest::new(64).user(vec![ev_part(CANARY, Classification::Restricted, 2)]);
    assert!(gw.generate(opts("dc-only"), req).await.is_err());
    assert_eq!(d.received_count(), 2);
    never_received(&d);
}

#[tokio::test]
async fn fallback_hop_passes_the_same_gate() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    l.push_error(ProviderError::Server {
        status: 503,
        code: None,
    });
    let req = GenerateRequest::new(64).user(vec![ev_part(CANARY, Classification::Restricted, 1)]);
    let err = gw
        .generate(opts("local-then-hosted"), req)
        .await
        .unwrap_err();
    let InferenceFailure::AllRoutesFailed { attempts, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(attempts.len(), 2);
    assert!(matches!(attempts[0].outcome, AttemptOutcome::Failed { .. }));
    assert_eq!(attempts[1].outcome, AttemptOutcome::Denied);
    assert_eq!(h.received_count(), 0);

    l.push_error(ProviderError::Timeout(std::time::Duration::from_secs(1)));
    let req = GenerateRequest::new(64).user(vec![ev_part(CANARY, Classification::Restricted, 1)]);
    assert!(gw.generate(opts("local-then-dc"), req).await.is_err());
    assert_eq!(d.received_count(), 0);
}

#[tokio::test]
async fn tool_result_continuation_is_reevaluated_and_output_cannot_launder() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    let tool = ToolDefinition::new(
        "lookup",
        "Look up an entity",
        json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
        Classification::Public,
    )
    .unwrap();
    l.push_reply(MockReply::tool_call(
        "c1",
        "lookup",
        json!({"id": "host_042"}),
    ));
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("which host?", Classification::Public, 1)])
        .tool(tool.clone());
    let first = gw.generate(opts("local"), req.clone()).await.unwrap();
    assert_eq!(first.output.tool_calls.len(), 1);
    assert_eq!(first.output.classification, Classification::Public);

    let call = first.output.tool_calls[0].clone();
    let cont = req
        .clone()
        .assistant(AssistantTurn::from_generation(&first.output))
        .tool_results(vec![ToolResult::new(
            &call,
            ev_part(CANARY, Classification::Restricted, 9),
            false,
        )]);
    let err = gw.generate(opts("hosted-only"), cont).await.unwrap_err();
    assert!(matches!(err, InferenceFailure::NoEligibleRoute { .. }));
    assert_eq!(h.received_count(), 0);

    // Model output inherits its input's class: a local turn over confidential data cannot be
    // replayed to a hosted model with an internal ceiling, even though the output "looks" clean.
    l.push_reply(MockReply::tool_call("c2", "lookup", json!({"id": "x"})));
    let req2 = GenerateRequest::new(64)
        .user(vec![ev_part("secret-ish", Classification::Confidential, 3)])
        .tool(tool);
    let g = gw.generate(opts("local"), req2.clone()).await.unwrap();
    assert_eq!(g.output.classification, Classification::Confidential);
    let call2 = g.output.tool_calls[0].clone();
    let cont2 = GenerateRequest::new(64)
        .user(vec![ev_part("public question", Classification::Public, 4)])
        .assistant(AssistantTurn::from_generation(&g.output))
        .tool_results(vec![ToolResult::new(
            &call2,
            ev_part("public answer", Classification::Public, 5),
            false,
        )]);
    let err = gw.generate(opts("hosted-only"), cont2).await.unwrap_err();
    let d0 = err.attempts()[0].policy.as_ref().unwrap();
    assert!(matches!(
        &d0.deny_reason,
        Some(DenyReason::EssentialPartAboveCeiling { source_kind, .. }) if source_kind == "tool_call"
    ));
    assert_eq!(h.received_count(), 0);
}

#[tokio::test]
async fn embeddings_and_rerank_pass_the_gate() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    let emb = EmbedRequest::new(vec![
        ev_part("public", Classification::Public, 1),
        ev_part(CANARY, Classification::Restricted, 2),
    ]);
    let c = gw.embed(opts("embedding"), emb).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
    assert_eq!(c.attempts.len(), 3);
    assert_eq!(h.received_count() + d.received_count(), 0);
    assert_eq!(c.output.vectors.len(), 2);

    let rr = RerankRequest::new(
        ev_part("query", Classification::Public, 1),
        vec![
            ev_part("doc a", Classification::Internal, 2),
            ev_part(CANARY, Classification::Unknown, 3),
        ],
        None,
    );
    let c = gw.rerank(opts("rerank"), rr).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
    assert_eq!(h.received_count() + d.received_count(), 0);
    // A droppable mark cannot drop an embedding input (indices must line up).
    let emb = EmbedRequest::new(vec![
        ev_part(CANARY, Classification::Restricted, 2).droppable(),
    ]);
    let c = gw.embed(opts("embedding"), emb).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "local");
    never_received(&h);
    never_received(&d);
}

#[tokio::test]
async fn explicit_authorisation_allows_restricted_to_hosted() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let pol = "  default:\n    allow_external: true\n    unknown_classification: treat-as-restricted\n    max_classification: {external-hosted: restricted}\n";
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol, ""), overrides(&l, &d, &h))
        .await;
    let req = GenerateRequest::new(64).user(vec![ev_part(CANARY, Classification::Unknown, 1)]);
    let c = gw.generate(opts("hosted-only"), req).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "hosted");
    assert!(h.received()[0].all_text().contains(CANARY));
}

#[tokio::test]
async fn most_restrictive_policy_composition() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let pol = r#"  default:
    allowed_providers: [local, hosted, datacentre]
    allow_external: true
    max_classification: {external-hosted: confidential}
  network-security:
    allowed_providers: [local, datacentre]
  acme:
    max_classification: {external-hosted: internal}
"#;
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol, ""), overrides(&l, &d, &h))
        .await;
    let mut o = opts("hosted-only");
    o.pack = Some(PackId::new("network-security").unwrap());
    let req = GenerateRequest::new(64).user(vec![ev_part("x", Classification::Public, 1)]);
    let err = gw.generate(o, req).await.unwrap_err();
    let dec = err.attempts()[0].policy.as_ref().unwrap();
    assert!(matches!(
        dec.deny_reason,
        Some(DenyReason::ProviderNotAllowed { .. })
    ));
    assert!(dec.policies.contains(&"network-security".to_string()));
    let req = GenerateRequest::new(64).user(vec![ev_part("x", Classification::Confidential, 1)]);
    assert!(gw.generate(opts("hosted-only"), req).await.is_err());
    let req = GenerateRequest::new(64).user(vec![ev_part("x", Classification::Internal, 1)]);
    assert!(gw.generate(opts("hosted-only"), req).await.is_ok());

    let cfg = sfd_inference::InferenceConfig::from_yaml(&format!("policies:\n{pol}")).unwrap();
    let p = EffectivePolicy::compose(
        &cfg.policies,
        &tenant(),
        Some(&PackId::new("network-security").unwrap()),
    );
    assert!(p.allow_external);
    assert_eq!(
        p.allowed_providers.unwrap().into_iter().collect::<Vec<_>>(),
        vec!["datacentre".to_string(), "local".to_string()]
    );
    assert_eq!(
        p.ceilings.external_hosted,
        sfd_contracts::EffectiveClassification::Internal
    );
}

#[tokio::test]
async fn minimisation_projection_and_essential_rule() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let pol = r#"  default:
    allow_external: true
    projections:
      - id: entity-minimal
        sources: [evidence]
        keep_fields: [entity_type, score]
        result_class: internal
"#;
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol, ""), overrides(&l, &d, &h))
        .await;
    let req = GenerateRequest::new(64).user(vec![
        ev_part("keep me", Classification::Internal, 1),
        ev_part(CANARY, Classification::Restricted, 2).droppable(),
        fields_part(
            json!({"entity_type": "host", "score": 0.9, "hostname": CANARY}),
            Classification::Restricted,
            3,
        ),
    ]);
    let c = gw.generate(opts("hosted-only"), req).await.unwrap();
    let dec = c.attempts[0].policy.as_ref().unwrap();
    assert_eq!(dec.outcome, PolicyOutcome::AllowedMinimised);
    assert_eq!(dec.parts[1].action, PartAction::Dropped);
    assert!(matches!(dec.parts[2].action, PartAction::Projected { .. }));
    let got = &h.received()[0];
    assert!(!got.all_text().contains(CANARY));
    assert!(got.all_text().contains("\"entity_type\":\"host\""));
    assert_eq!(c.output.classification, Classification::Internal);
    assert_eq!(
        dec.data_policy_result().outcome,
        sfd_contracts::escalation::DataPolicyOutcome::AllowedWithRedaction
    );

    // An essential part that cannot be projected denies the call ("abstain").
    let req = GenerateRequest::new(64).user(vec![
        ev_part("keep me", Classification::Internal, 1),
        ev_part(CANARY, Classification::Restricted, 2),
    ]);
    let err = gw.generate(opts("hosted-only"), req).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].policy.as_ref().unwrap().deny_reason,
        Some(DenyReason::EssentialPartAboveCeiling { .. })
    ));
    let req = GenerateRequest::new(64).user(vec![
        ev_part(CANARY, Classification::Restricted, 2).droppable(),
    ]);
    let err = gw.generate(opts("hosted-only"), req).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].policy.as_ref().unwrap().deny_reason,
        Some(DenyReason::MessageEmptied { .. })
    ));
    assert_eq!(h.received_count(), 1);
}

#[tokio::test]
async fn labelled_definitions_count_too() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await;
    let schema = OutputSchema::new("triage", schema_json(), Classification::Restricted).unwrap();
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("x", Classification::Public, 1)])
        .structured_output(schema);
    assert!(gw.generate(opts("hosted-only"), req).await.is_err());
    assert_eq!(h.received_count(), 0);
}

#[tokio::test]
async fn local_only_network_mode() {
    let env = Env::new(NetworkMode::LocalOnly).await;
    let (l, d, h) = three_mocks();
    // An enabled hosted provider cannot even be activated in local-only mode.
    let err = env
        .try_gateway(
            &three_zone_yaml(roles(), allow_external(), ""),
            overrides(&l, &d, &h),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("providers[hosted]"), "{err}");
    let cfg =
        sfd_inference::InferenceConfig::from_yaml(&format!("policies:\n{}", allow_external()))
            .unwrap();
    let p = EffectivePolicy::compose(&cfg.policies, &tenant(), None);
    let dest = GateDestination {
        target: RouteTarget {
            provider: pid("hosted"),
            model: "frontier".into(),
            trust_zone: TrustZone::ExternalHosted,
        },
        enabled: true,
        revoked: false,
    };
    let req = GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]);
    let dec = preview_generate(&p, NetworkMode::LocalOnly, &dest, &req);
    assert_eq!(dec.deny_reason, Some(DenyReason::NetworkModeLocalOnly));
    let dec = preview_generate(&p, NetworkMode::External, &dest, &req);
    assert!(dec.is_allowed());
    let yaml = three_zone_yaml(roles(), "", "").replace(
        "trust_zone: external-hosted\n    enabled: true",
        "trust_zone: external-hosted\n    enabled: false",
    );
    let gw = env.gateway(&yaml, overrides(&l, &d, &h)).await;
    let req = GenerateRequest::new(8).user(vec![ev_part("x", Classification::Restricted, 1)]);
    assert!(gw.generate(opts("local"), req).await.is_ok());
}

#[tokio::test]
async fn trust_zone_is_cross_checked_against_resolved_addresses() {
    let mut env = Env::new(NetworkMode::External).await;
    env.loopback_ports = vec![9];
    let m = mock("p", &[("m", ALL)]);
    let yaml = |zone: &str, endpoint: &str| {
        format!(
            "providers:\n  p:\n    type: superfluid\n    endpoint: {endpoint}\n    trust_zone: {zone}\n    enabled: true\nroles:\n  r:\n    primary: {{provider: p, model: m}}\n"
        )
    };
    let ov = || {
        vec![(
            "p",
            m.clone() as std::sync::Arc<dyn sfd_inference::InferenceProvider>,
        )]
    };
    let err = env
        .try_gateway(&yaml("local", "https://hosted.test"), ov())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("trust_zone"), "{err}");
    let err = env
        .try_gateway(&yaml("private-datacentre", "https://hosted.test"), ov())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("public"), "{err}");
    env.resolver
        .set("sneaky.test", vec![std::net::IpAddr::from([8, 8, 4, 4])]);
    let mut env2 = env;
    env2.loopback_ports = vec![9];
    let guard_yaml = yaml("local", "http://sneaky.test:8453");
    let err = {
        let deps = {
            let mut d = env2.deps();
            let policy = sfd_connectors::egress::EgressPolicy::from_config(
                &sfd_connectors::egress::EgressPolicyConfig {
                    network_mode: NetworkMode::External,
                    allow: vec![rule(
                        "sneaky.test",
                        sfd_connectors::AddressClass::Loopback,
                        vec![8453],
                    )],
                },
            )
            .unwrap();
            d.egress = std::sync::Arc::new(sfd_connectors::egress::EgressGuard::new(
                policy,
                env2.resolver.clone(),
            ));
            d
        };
        let cfg = sfd_inference::InferenceConfig::from_yaml(&guard_yaml).unwrap();
        sfd_inference::InferenceGateway::builder(deps)
            .provider_override("p", m.clone())
            .build(cfg, rev("r1"))
            .await
            .unwrap_err()
    };
    assert!(err.to_string().contains("8.8.4.4"), "{err}");
    let err = env2
        .try_gateway(&yaml("external-hosted", "https://unlisted.example"), ov())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("allow"), "{err}");
    // A disabled provider is not checked and never eligible.
    let y = yaml("local", "https://hosted.test").replace("enabled: true", "enabled: false");
    let gw = env2.gateway(&y, ov()).await;
    let req = GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]);
    let err = gw.generate(opts("r"), req).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible { .. }
    ));
    assert_eq!(m.received_count(), 0);
}

#[tokio::test]
async fn invalid_structured_output_is_a_typed_failure() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), "", ""), overrides(&l, &d, &h))
        .await;
    let schema = OutputSchema::new("triage", schema_json(), Classification::Public).unwrap();
    l.push_reply(MockReply::text(format!("{{\"decision\": \"{CANARY}\"}}")));
    let req = GenerateRequest::new(64)
        .user(vec![ev_part("x", Classification::Public, 1)])
        .structured_output(schema.clone());
    let err = gw.generate(opts("local"), req.clone()).await.unwrap_err();
    let InferenceFailure::AllRoutesFailed { attempts, .. } = &err else {
        panic!("{err:?}")
    };
    assert!(matches!(
        attempts[0].outcome,
        AttemptOutcome::Failed {
            error: sfd_inference::provider::ErrorKind::InvalidStructuredOutput,
            ..
        }
    ));
    assert!(!format!("{err:?}{err}").contains(CANARY));
    l.push_reply(MockReply::json(json!({"decision": "dismiss"})));
    let ok = gw.generate(opts("local"), req).await.unwrap();
    assert_eq!(ok.output.structured, Some(json!({"decision": "dismiss"})));
    l.push(MockStep::Fail(ProviderError::RateLimited {
        retry_after: Some(std::time::Duration::from_secs(5)),
        code: Some("rate_limit_exceeded".into()),
    }));
    let req = GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]);
    let err = gw.generate(opts("local"), req.clone()).await.unwrap_err();
    assert!(matches!(err, InferenceFailure::AllRoutesFailed { .. }));
    let before = l.received_count();
    let err = gw.generate(opts("local"), req).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: sfd_inference::Ineligible::BackedOff { .. }
        }
    ));
    assert_eq!(l.received_count(), before);
}
