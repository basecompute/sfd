mod common;

use common::*;
use sfd_connectors::NetworkMode;
use sfd_contracts::{Classification, UsdMicros};
use sfd_inference::admin::ProviderPatch;
use sfd_inference::config::{RoleConfig, RouteConfig};
use sfd_inference::gateway::CallOptions;
use sfd_inference::{
    AttemptOutcome, GenerateRequest, Ineligible, InferenceConfig, InferenceFailure,
    InferenceGateway, Priority,
};

fn roles() -> &'static str {
    "  investigator:\n    primary: {provider: hosted, model: frontier}\n  classifier:\n    primary: {provider: local, model: small}\n    fallback: [{provider: datacentre, model: dc-model}]\n"
}

fn pol() -> &'static str {
    "  default:\n    allow_external: true\n"
}

#[tokio::test]
async fn views_and_validation_without_activation() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol(), ""), overrides(&l, &d, &h))
        .await;

    let cv = gw.config_view();
    assert_eq!(cv.revision.as_str(), "r1");
    assert_eq!(cv.network_mode, NetworkMode::External);
    let json = serde_json::to_string(&cv).unwrap();
    assert!(json.contains("\"providers\""));

    let p = gw.provider_view("local").unwrap();
    assert!(p.enabled && p.streaming);
    assert!(p.models["small"].capabilities.is_some());
    assert!(gw.provider_view("nope").is_none());

    let r = gw.role_view("classifier").unwrap();
    assert_eq!(r.fallback.len(), 1);
    assert_eq!(r.routes.len(), 2);
    assert_eq!(
        r.coverage.eligible["restricted"],
        vec!["local/small".to_string()]
    );
    assert_eq!(r.coverage.eligible["confidential"].len(), 2);
    serde_json::to_string(&gw.roles_view()).unwrap();
    assert!(gw.policy_view("default").unwrap().allow_external.unwrap());
    serde_json::to_string(&gw.policies_view()).unwrap();

    let current = gw.config_view().config;
    let report = gw.validate_config(&current).await;
    assert!(report.valid, "{report:?}");
    let msgs: Vec<_> = report.warnings.iter().map(|w| w.message.clone()).collect();
    assert!(
        msgs.contains(
            &"role investigator would have no eligible route for confidential data".to_string()
        ),
        "{msgs:?}"
    );
    assert!(msgs.contains(
        &"role investigator would have no eligible route for restricted data".to_string()
    ));
    let bad = current.clone().with_role(
        "ghosted",
        RoleConfig {
            primary: RouteConfig {
                provider: "nobody".into(),
                model: "m".into(),
            },
            requires: vec![sfd_inference::Capability::Classification],
            fallback: vec![],
            retries_per_route: 0,
            max_output_tokens: None,
            timeout: None,
        },
    );
    let report = gw.validate_config(&bad).await;
    assert!(!report.valid);
    let paths: Vec<_> = report
        .errors
        .iter()
        .map(|e| (e.path.clone(), e.message.clone()))
        .collect();
    assert!(paths.iter().any(|(p, m)| p == "inference.roles[ghosted].primary" && m.contains("unknown provider")), "{paths:?}");
    assert!(
        paths
            .iter()
            .any(|(p, m)| p == "inference.roles[ghosted].requires"
                && m.contains("not supported in this build")),
        "{paths:?}"
    );
    assert_eq!(gw.revision().as_str(), "r1");
    let patched = current
        .clone()
        .patch_provider(
            "hosted",
            &ProviderPatch {
                enabled: Some(false),
                ..ProviderPatch::default()
            },
        )
        .unwrap();
    let report = gw.validate_config(&patched).await;
    assert!(report.valid);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.message == "role investigator would have no eligible route for any data (disabled providers or policy)"));
    assert!(
        current
            .clone()
            .patch_provider("nope", &ProviderPatch::default())
            .is_err()
    );
    let r = sfd_inference::admin::validate_config_with(&env.deps(), &bad).await;
    assert!(!r.valid);
}

#[tokio::test]
async fn proposed_provider_can_be_tested_with_synthetic_input() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol(), ""), overrides(&l, &d, &h))
        .await;
    let mut cfg = gw.config_view().config.providers["datacentre"].clone();
    cfg.enabled = false;
    let before = d.received_count();
    let r = gw.test_provider_config("datacentre", &cfg).await.unwrap();
    assert!(r.egress.is_ok(), "{r:?}");
    assert!(
        r.generation
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap_err()
            .contains("disabled"),
        "{r:?}"
    );
    assert_eq!(d.received_count(), before);
    cfg.enabled = true;
    let r = gw.test_provider_config("datacentre", &cfg).await.unwrap();
    assert!(r.egress.is_ok(), "{r:?}");
    assert_eq!(
        d.received().last().unwrap().all_text(),
        sfd_inference::gateway::SYNTHETIC_PROMPT
    );
    cfg.trust_zone = sfd_inference::config::TrustZoneConfig::Local;
    cfg.endpoint = "https://hosted.test".into();
    let r = gw.test_provider_config("newone", &cfg).await.unwrap();
    assert!(r.egress.is_err());
}

#[tokio::test]
async fn hosted_day_limit_precedence_lower_wins() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let cfg = InferenceConfig::from_yaml(&three_zone_yaml(
        roles(),
        pol(),
        "  max_hosted_cost_usd_per_tenant_day: 1.0\n",
    ))
    .unwrap();
    let mut b =
        InferenceGateway::builder(env.deps()).hosted_tenant_day_limit(Some(UsdMicros(500_000)));
    for (id, p) in overrides(&l, &d, &h) {
        b = b.provider_override(id, p);
    }
    let (gw, _) = b.build(cfg, rev("r1")).await.unwrap();
    let lim = gw.effective_limits();
    assert_eq!(lim.hosted_per_tenant_day, Some(UsdMicros(500_000)));
    assert_eq!(
        lim.hosted_per_tenant_day_from_config,
        Some(UsdMicros(1_000_000))
    );
    gw.set_hosted_tenant_day_limit(Some(UsdMicros(2_000_000)));
    assert_eq!(
        gw.effective_limits().hosted_per_tenant_day,
        Some(UsdMicros(1_000_000))
    );
    gw.set_hosted_tenant_day_limit(Some(UsdMicros(0)));
    let req = GenerateRequest::new(16).user(vec![ev_part("x", Classification::Public, 1)]);
    let err = gw
        .generate(
            CallOptions::new(tenant(), "investigator", Priority::Interactive),
            req,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::BudgetDenied { .. }
    ));
    assert_eq!(h.received_count(), 0);
}

#[tokio::test]
async fn usage_aggregation_and_oversized_records_are_summarised() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol(), ""), overrides(&l, &d, &h))
        .await;
    let parts: Vec<_> = (0..3000)
        .map(|i| ev_part("e", Classification::Internal, i))
        .collect();
    let c = gw
        .generate(
            CallOptions::new(tenant(), "classifier", Priority::Background),
            GenerateRequest::new(16).user(parts),
        )
        .await
        .unwrap();
    assert_eq!(c.attempts[0].policy.as_ref().unwrap().parts.len(), 3000);
    use sfd_contracts::Clock;
    let now = env.clock.now();
    let (stored, _) = gw
        .usage()
        .list(
            &tenant(),
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            10,
        )
        .await
        .unwrap();
    assert_eq!(stored.len(), 1, "the record was kept, not dropped");
    let p = stored[0].policy.as_ref().unwrap();
    assert!(p.parts.is_empty());
    let sum = p.parts_summary.as_ref().unwrap();
    assert_eq!(sum.total, 3000);
    assert_eq!(sum.counts["evidence/sent"], 3000);
    assert!(stored[0].evidence_refs.len() + stored[0].evidence_refs_omitted == 3000);

    let agg = gw
        .usage_aggregate(&sfd_state::UsageAggregation {
            range: sfd_contracts::TimeRange::new(
                now - chrono::Duration::hours(1),
                now + chrono::Duration::hours(1),
            )
            .unwrap(),
            bucket: chrono::Duration::hours(1),
            group_by: sfd_state::UsageGroupBy::Provider,
            filter: sfd_state::UsageFilter::default(),
        })
        .await
        .unwrap();
    let local = agg.buckets.iter().find(|b| b.key == "local").unwrap();
    assert_eq!(local.attempts, 1);
    assert_eq!(local.outcomes["succeeded"], 1);
    let page = gw
        .usage_page(
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            &sfd_state::UsageFilter::default(),
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
}

#[tokio::test]
async fn a_reservation_that_cannot_be_persisted_fails_the_call_before_dispatch() {
    let env = Env::new(NetworkMode::External).await;
    let (l, d, h) = three_mocks();
    let gw = env
        .gateway(&three_zone_yaml(roles(), pol(), ""), overrides(&l, &d, &h))
        .await;
    env.store.close().await;
    let err = gw
        .generate(
            CallOptions::new(tenant(), "classifier", Priority::Interactive),
            GenerateRequest::new(16).user(vec![ev_part("x", Classification::Public, 1)]),
        )
        .await
        .unwrap_err();
    let InferenceFailure::NoEligibleRoute { attempts, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(attempts.len(), 1);
    assert!(matches!(
        attempts[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::BudgetUnavailable { .. }
        }
    ));
    assert_eq!(l.received_count() + d.received_count(), 0);
}
