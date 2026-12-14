//! Run-time egress changes: `set_egress` / `activate_with_egress` replace the guard atomically with
//! a configuration revision.

mod common;

use common::*;
use sfd_connectors::egress::{EgressGuard, EgressPolicy, EgressPolicyConfig};
use sfd_connectors::{AddressClass, NetworkMode};
use sfd_contracts::Classification;
use sfd_inference::gateway::CallOptions;
use sfd_inference::mock::MockStep;
use sfd_inference::provider::ErrorKind;
use sfd_inference::{AttemptOutcome, GenerateRequest, Ineligible, Priority, ProviderError};
use std::sync::Arc;

fn guard(env: &Env, mode: NetworkMode, hosted: bool) -> Arc<EgressGuard> {
    let mut allow = vec![rule("local.test", AddressClass::Loopback, vec![8453])];
    if hosted {
        allow.push(rule("hosted.test", AddressClass::Public, vec![]));
    }
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: mode,
        allow,
    })
    .unwrap();
    Arc::new(EgressGuard::new(policy, env.resolver.clone()))
}

const YAML: &str = r#"providers:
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
    pricing:
      frontier: {input_usd_per_mtok: 3.0, output_usd_per_mtok: 15.0}
policies:
  default:
    allow_external: true
health: {failure_threshold: 100}
roles:
  hosted:
    primary: {provider: hosted, model: frontier}
    fallback: [{provider: local, model: small}]
  hosted-only:
    primary: {provider: hosted, model: frontier}
  local:
    primary: {provider: local, model: small}
"#;

fn req() -> GenerateRequest {
    GenerateRequest::new(16).user(vec![ev_part("x", Classification::Public, 1)])
}

fn opts(role: &str) -> CallOptions {
    CallOptions::new(tenant(), role, Priority::Interactive)
}

#[tokio::test]
async fn narrowing_cancels_in_flight_calls_and_widening_restores_without_restart() {
    let env = Env::new(NetworkMode::External).await;
    let l = mock("local", &[("small", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let gw = env
        .gateway(
            YAML,
            vec![("local", l.clone() as _), ("hosted", h.clone() as _)],
        )
        .await;
    // Health state on an unchanged provider must survive the change.
    l.push_error(ProviderError::Server {
        status: 500,
        code: None,
    });
    assert!(gw.generate(opts("local"), req()).await.is_err());
    let health_before = gw.health_snapshot()["local"].clone();
    assert_eq!(health_before.consecutive_failures, 1);

    h.push(MockStep::Hang);
    let call = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts("hosted"), req()).await }
    });
    while h.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    let report = gw
        .set_egress(guard(&env, NetworkMode::LocalOnly, false), rev("r2"))
        .await
        .unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("providers[hosted]")),
        "{:?}",
        report.warnings
    );
    assert_eq!(gw.revision().as_str(), "r2");
    let c = call.await.unwrap().unwrap();
    let denied = &c.attempts[0];
    assert!(matches!(
        denied.outcome,
        AttemptOutcome::Failed {
            error: ErrorKind::EgressDenied,
            ..
        }
    ));
    assert_eq!(
        denied.estimated_cost,
        Some(denied.reservation.unwrap().estimated_cost)
    );
    assert_eq!(c.output.target.provider.as_str(), "local");
    let n = h.received_count();
    let err = gw.generate(opts("hosted-only"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::EgressDenied { .. }
        }
    ));
    assert_eq!(h.received_count(), n);
    assert_eq!(
        gw.health_snapshot()["local"].last_error,
        health_before.last_error
    );
    assert!(
        gw.provider_view("local").unwrap().models["small"]
            .capabilities
            .is_some()
    );

    gw.set_egress(guard(&env, NetworkMode::External, true), rev("r3"))
        .await
        .unwrap();
    let c = gw.generate(opts("hosted-only"), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "hosted");
    assert_eq!(c.config_revision.as_str(), "r3");

    gw.set_egress(guard(&env, NetworkMode::LocalOnly, true), rev("r4"))
        .await
        .unwrap();
    let n = h.received_count();
    let err = gw.generate(opts("hosted-only"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::EgressDenied { .. }
        }
    ));
    assert_eq!(h.received_count(), n);
    assert_eq!(gw.config_view().network_mode, NetworkMode::LocalOnly);
}

#[tokio::test]
async fn a_pinned_run_follows_the_guard_in_force() {
    let env = Env::new(NetworkMode::External).await;
    let l = mock("local", &[("small", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let gw = env
        .gateway(
            YAML,
            vec![("local", l.clone() as _), ("hosted", h.clone() as _)],
        )
        .await;
    let pinned = gw.pin();
    gw.set_egress(guard(&env, NetworkMode::External, false), rev("r2"))
        .await
        .unwrap();
    let mut o = opts("hosted-only");
    o.pinned = Some(pinned);
    let err = gw.generate(o, req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::EgressDenied { .. }
        }
    ));
    assert_eq!(h.received_count(), 0);
    let bad = sfd_inference::InferenceConfig::from_yaml(
        "roles:\n  x:\n    primary: {provider: nope, model: m}\n",
    )
    .unwrap();
    assert!(
        gw.activate_with_egress(bad, rev("r9"), guard(&env, NetworkMode::LocalOnly, false))
            .await
            .is_err()
    );
    assert_eq!(gw.revision().as_str(), "r2");
    assert_eq!(gw.config_view().network_mode, NetworkMode::External);
}

#[tokio::test]
async fn fresh_build_can_fail_closed_with_typed_reports() {
    use sfd_inference::gateway::{ActivationIssueKind, InferenceGateway};
    let env = Env::new(NetworkMode::External).await;
    let l = mock("local", &[("small", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let cfg = || sfd_inference::InferenceConfig::from_yaml(YAML).unwrap();
    let mut deps = env.deps();
    deps.egress = guard(&env, NetworkMode::LocalOnly, false);
    let builder = || {
        InferenceGateway::builder(deps.clone())
            .provider_override("local", l.clone())
            .provider_override("hosted", h.clone())
    };
    assert!(builder().build(cfg(), rev("r1")).await.is_err());
    let (gw, report) = builder()
        .egress_fail_closed(true)
        .build(cfg(), rev("r1"))
        .await
        .unwrap();
    let issue = report
        .issues
        .iter()
        .find(|i| i.provider.as_deref() == Some("hosted"))
        .unwrap();
    assert_eq!(issue.kind, ActivationIssueKind::EgressFailClosed);
    assert!(
        issue.detail.contains("no egress allow rule"),
        "{}",
        issue.detail
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("inference.providers[hosted]: fails closed"))
    );
    let view = gw.provider_view("hosted").unwrap();
    assert_eq!(view.egress_denied.as_deref(), Some(issue.detail.as_str()));
    assert_eq!(view.health.egress_denied, view.egress_denied);
    assert_eq!(
        gw.health_snapshot()["hosted"].egress_denied,
        view.egress_denied
    );
    assert!(gw.provider_view("local").unwrap().egress_denied.is_none());
    let err = gw.generate(opts("hosted-only"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::EgressDenied { .. }
        }
    ));
    assert!(gw.generate(opts("local"), req()).await.is_ok());
    let report = gw
        .set_egress(guard(&env, NetworkMode::External, true), rev("r2"))
        .await
        .unwrap();
    assert!(
        report
            .issues
            .iter()
            .all(|i| i.kind != ActivationIssueKind::EgressFailClosed)
    );
    assert!(gw.provider_view("hosted").unwrap().egress_denied.is_none());
    assert!(
        gw.health_snapshot()
            .get("hosted")
            .is_none_or(|h| h.egress_denied.is_none())
    );
    assert!(gw.generate(opts("hosted-only"), req()).await.is_ok());
    let report = gw
        .set_egress(guard(&env, NetworkMode::External, false), rev("r3"))
        .await
        .unwrap();
    assert_eq!(
        report
            .issues
            .iter()
            .filter(|i| i.kind == ActivationIssueKind::EgressFailClosed)
            .map(|i| i.provider.clone().unwrap())
            .collect::<Vec<_>>(),
        vec!["hosted".to_string()]
    );
}

const MATRIX: &str = r#"providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  dc:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: true
    models: {m: {capabilities: [generation]}}
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: true
    models: {frontier: {capabilities: [generation]}}
  cidr:
    type: openai-compatible
    endpoint: https://10.0.0.7/v1
    trust_zone: private-datacentre
    enabled: true
    models: {m: {capabilities: [generation]}}
  plain:
    type: openai-compatible
    endpoint: http://plain.test:8080/v1
    trust_zone: private-datacentre
    enabled: true
    models: {m: {capabilities: [generation]}}
  mislabelled:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: local
    enabled: true
    models: {m: {capabilities: [generation]}}
  ghost:
    type: openai-compatible
    endpoint: https://ghost.test/v1
    trust_zone: private-datacentre
    enabled: true
    models: {m: {capabilities: [generation]}}
  off:
    type: openai-compatible
    endpoint: https://nowhere.test/v1
    trust_zone: private-datacentre
    enabled: false
    models: {m: {capabilities: [generation]}}
policies:
  default:
    allow_external: true
roles:
  local:
    primary: {provider: local, model: small}
"#;

#[derive(Clone)]
struct Rules {
    mode: NetworkMode,
    local_ports: Vec<u16>,
    dc_class: AddressClass,
    hosted_class: AddressClass,
    cidr: &'static str,
    plaintext: bool,
}

impl Rules {
    fn wide() -> Self {
        Self {
            mode: NetworkMode::External,
            local_ports: vec![8453],
            dc_class: AddressClass::Private,
            hosted_class: AddressClass::Public,
            cidr: "10.0.0.0/24",
            plaintext: true,
        }
    }

    fn guard(&self, env: &Env) -> Arc<EgressGuard> {
        let mut plain = rule("plain.test", AddressClass::Private, vec![8080]);
        plain.allow_plaintext = self.plaintext;
        let mut cidr = rule("unused", AddressClass::Private, vec![]);
        cidr.host = None;
        cidr.cidr = Some(self.cidr.into());
        let allow = vec![
            rule(
                "local.test",
                AddressClass::Loopback,
                self.local_ports.clone(),
            ),
            rule("dc.test", self.dc_class, vec![]),
            rule("hosted.test", self.hosted_class, vec![]),
            rule("ghost.test", AddressClass::Private, vec![]),
            cidr,
            plain,
        ];
        let policy = EgressPolicy::from_config(&EgressPolicyConfig {
            network_mode: self.mode,
            allow,
        })
        .unwrap();
        Arc::new(EgressGuard::new(policy, env.resolver.clone()))
    }
}

#[tokio::test]
async fn the_dry_run_verdict_is_what_activation_does() {
    use sfd_inference::gateway::{
        ActivationIssueKind, EgressVerdict, InferenceGateway, ProviderEgressCheck,
    };
    use std::collections::BTreeMap;
    let env = Env::new(NetworkMode::External).await;
    env.resolver
        .set("plain.test", vec![std::net::IpAddr::from([10, 0, 0, 6])]);
    let cfg = sfd_inference::InferenceConfig::from_yaml(MATRIX).unwrap();
    let mut deps = env.deps();
    deps.egress = Rules::wide().guard(&env);
    let mut b = InferenceGateway::builder(deps).egress_fail_closed(true);
    for id in cfg.providers.keys() {
        b = b.provider_override(
            id,
            mock(
                id,
                &[("small", &[GEN]), ("m", &[GEN]), ("frontier", &[GEN])],
            ),
        );
    }
    let (gw, _) = b.build(cfg.clone(), rev("r0")).await.unwrap();

    let narrowings: Vec<(&str, Rules, &[&str])> = vec![
        ("none", Rules::wide(), &[]),
        (
            "port",
            Rules {
                local_ports: vec![9999],
                ..Rules::wide()
            },
            &["local"],
        ),
        (
            "transport",
            Rules {
                mode: NetworkMode::LocalOnly,
                ..Rules::wide()
            },
            &["hosted"],
        ),
        (
            "address class",
            Rules {
                dc_class: AddressClass::Public,
                ..Rules::wide()
            },
            &["dc"],
        ),
        (
            "cidr",
            Rules {
                cidr: "10.0.1.0/24",
                ..Rules::wide()
            },
            &["cidr"],
        ),
        (
            "trust zone",
            Rules {
                hosted_class: AddressClass::Private,
                ..Rules::wide()
            },
            &["hosted"],
        ),
        (
            "plaintext",
            Rules {
                plaintext: false,
                ..Rules::wide()
            },
            &["plain"],
        ),
    ];
    let by_id = |v: Vec<ProviderEgressCheck>| -> BTreeMap<String, EgressVerdict> {
        v.into_iter().map(|c| (c.provider, c.verdict)).collect()
    };
    for (i, (name, rules, cut)) in narrowings.into_iter().enumerate() {
        let g = rules.guard(&env);
        let quick = by_id(InferenceGateway::check_provider_egress(&cfg, &g));
        let full = by_id(InferenceGateway::check_provider_egress_resolved(&cfg, &g).await);
        let report = gw
            .activate_with_egress(cfg.clone(), rev(&format!("r{}", i + 1)), g)
            .await
            .unwrap();
        let issues = |kind: ActivationIssueKind| -> BTreeMap<String, String> {
            report
                .issues
                .iter()
                .filter(|x| x.kind == kind)
                .map(|x| (x.provider.clone().unwrap(), x.detail.clone()))
                .collect()
        };
        let refused: BTreeMap<String, String> = full
            .iter()
            .filter_map(|(p, v)| match v {
                EgressVerdict::Refused { detail, .. } => Some((p.clone(), detail.clone())),
                _ => None,
            })
            .collect();
        let deferred: BTreeMap<String, String> = full
            .iter()
            .filter_map(|(p, v)| match v {
                EgressVerdict::Deferred { detail } => Some((p.clone(), detail.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            refused,
            issues(ActivationIssueKind::EgressFailClosed),
            "{name}"
        );
        assert_eq!(
            deferred,
            issues(ActivationIssueKind::ResolutionDeferred),
            "{name}"
        );
        for (p, v) in &full {
            let denied = gw.provider_view(p).unwrap().egress_denied;
            match v {
                EgressVerdict::Refused { detail, .. } => {
                    assert_eq!(denied.as_ref(), Some(detail), "{name} {p}")
                }
                _ => assert!(denied.is_none(), "{name} {p}: {denied:?}"),
            }
        }
        for (p, v) in &quick {
            if let EgressVerdict::Refused { detail, .. } = v {
                assert_eq!(refused.get(p), Some(detail), "{name} {p}");
            }
        }
        assert_eq!(quick["off"], EgressVerdict::NotChecked);
        assert_eq!(full["off"], EgressVerdict::NotChecked);
        for p in ["plain", "mislabelled"] {
            assert!(
                matches!(quick[p], EgressVerdict::Refused { .. }),
                "{name} {p}"
            );
        }
        for p in cut {
            assert!(
                refused.contains_key(*p),
                "{name}: {p} should be cut: {full:?}"
            );
        }
        if name == "none" {
            let refused: Vec<&String> = refused.keys().collect();
            assert_eq!(refused, ["mislabelled", "plain"], "{full:?}");
        }
    }
}
