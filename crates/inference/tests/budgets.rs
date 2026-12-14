//! Budgets: durable worst-case reservations before dispatch, reconciliation, restart recovery,
//! tenant-day limits on the injected clock, unpriced hosted models, concurrency and rate.

mod common;

use common::*;
use sfd_connectors::NetworkMode;
use sfd_contracts::{Classification, SharedClock, TrustZone, UsdMicros};
use sfd_inference::budget::{
    BudgetDenial, BudgetLedger, BudgetLimits, ReservationState, ReserveSpec, ScopeBudget,
    Settlement,
};
use sfd_inference::gateway::CallOptions;
use sfd_inference::mock::{MockProvider, MockReply, MockStep};
use sfd_inference::{AttemptOutcome, GenerateRequest, Ineligible, InferenceFailure, Priority};
use std::sync::Arc;

fn yaml(budgets: &str, hosted_extra: &str) -> String {
    yaml_with(budgets, hosted_extra, budgets == "{}")
}

fn yaml_with(budgets: &str, hosted_extra: &str, with_unpriced: bool) -> String {
    format!(
        r#"providers:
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
{hosted_extra}
    models:
      frontier: {{capabilities: [generation]}}
      unpriced: {{capabilities: [generation]}}
    pricing:
      frontier: {{input_usd_per_mtok: 3.0, output_usd_per_mtok: 15.0}}
policies:
  default:
    allow_external: true
roles:
  hosted:
    primary: {{provider: hosted, model: frontier}}
{unpriced}  local:
    primary: {{provider: local, model: small}}
budgets: {budgets}
"#,
        unpriced = if with_unpriced {
            "  unpriced:\n    primary: {provider: hosted, model: unpriced}\n"
        } else {
            ""
        }
    )
}

fn mocks() -> (Arc<MockProvider>, Arc<MockProvider>) {
    (
        mock("local", &[("small", &[GEN])]),
        mock("hosted", &[("frontier", &[GEN]), ("unpriced", &[GEN])]),
    )
}

fn ov(
    l: &Arc<MockProvider>,
    h: &Arc<MockProvider>,
) -> Vec<(&'static str, Arc<dyn sfd_inference::InferenceProvider>)> {
    vec![("local", l.clone() as _), ("hosted", h.clone() as _)]
}

fn opts(role: &str) -> CallOptions {
    CallOptions::new(tenant(), role, Priority::Background)
}

fn req() -> GenerateRequest {
    GenerateRequest::new(100).user(vec![ev_part(
        "incident packet",
        Classification::Internal,
        1,
    )])
}

#[tokio::test]
async fn reservation_is_durable_before_dispatch_and_reconciled_after() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    h.push(MockStep::Hang);
    let call = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts("hosted"), req()).await }
    });
    while h.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    let held = gw.ledger().outstanding(&tenant()).await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].state, ReservationState::Dispatched);
    assert!(held[0].reserved.0 > 0);
    assert_eq!(held[0].max_output_tokens, 100);
    h.push_reply(MockReply::text("done").with_usage(1000, 10));
    h.release();
    let c = call.await.unwrap().unwrap();
    assert_eq!(c.output.estimated_cost, Some(UsdMicros(3150)));
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());
    let r = gw
        .ledger()
        .reservation(&tenant(), c.output.attempt_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.state, ReservationState::Reconciled);
    assert_eq!(r.charged, Some(UsdMicros(3150)));
    let day = gw
        .ledger()
        .day_totals(&tenant(), "2026-12-12")
        .await
        .unwrap();
    assert_eq!((day.hosted.committed, day.hosted.held), (3150, 0));
}

#[tokio::test]
async fn unknown_usage_keeps_the_full_reservation() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    h.push_reply(MockReply::text("ok").without_usage());
    let c = gw.generate(opts("hosted"), req()).await.unwrap();
    let reserved = c.attempts[0].reservation.unwrap().estimated_cost;
    assert_eq!(c.output.estimated_cost, Some(reserved));
    h.push_error(sfd_inference::ProviderError::Timeout(
        std::time::Duration::from_secs(1),
    ));
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert_eq!(err.attempts()[0].estimated_cost, Some(reserved));
    h.push_error(sfd_inference::ProviderError::RateLimited {
        retry_after: None,
        code: None,
    });
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert_eq!(err.attempts()[0].estimated_cost, Some(UsdMicros::ZERO));
    let day = gw
        .ledger()
        .day_totals(&tenant(), "2026-12-12")
        .await
        .unwrap();
    assert_eq!(day.hosted.committed, reserved.0 * 2);
    assert_eq!(day.hosted.held, 0);
}

#[tokio::test]
async fn crash_between_reserve_and_dispatch_then_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock = sfd_contracts::ManualClock::new(
        chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 12, 12, 23, 0, 0).unwrap(),
    );
    let shared: SharedClock = Arc::new(clock.clone());
    let spec = |id: &str| ReserveSpec {
        id: id.into(),
        scope: Some(ScopeBudget {
            id: "inv_001".into(),
            limit: UsdMicros(1_000_000),
        }),
        extra_scopes: vec![],
        provider: pid("hosted"),
        model: "frontier".into(),
        trust_zone: TrustZone::ExternalHosted,
        max_input_tokens: 100,
        max_output_tokens: 100,
        amount: UsdMicros(500),
    };
    {
        let store = sfd_state::Store::open(&path, shared.clone()).await.unwrap();
        let ledger = BudgetLedger::new(store.clone());
        ledger
            .reserve(&tenant(), spec("att_a"), BudgetLimits::default())
            .await
            .unwrap();
        ledger
            .reserve(&tenant(), spec("att_b"), BudgetLimits::default())
            .await
            .unwrap();
        ledger.mark_dispatched(&tenant(), "att_b").await.unwrap();
        store.close().await;
    }
    clock.advance_by(chrono::Duration::hours(2));
    let store = sfd_state::Store::open(&path, shared).await.unwrap();
    let ledger = BudgetLedger::new(store);
    let out = ledger.outstanding(&tenant()).await.unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].day, "2026-12-12");
    let day = ledger.day_totals(&tenant(), "2026-12-12").await.unwrap();
    assert_eq!(day.hosted.held, 1000);
    let summary = ledger.recover(&tenant()).await.unwrap();
    assert_eq!(summary.released, vec!["att_a".to_string()]);
    assert_eq!(summary.kept_unknown, vec!["att_b".to_string()]);
    let day = ledger.day_totals(&tenant(), "2026-12-12").await.unwrap();
    assert_eq!((day.hosted.held, day.hosted.committed), (0, 500));
    assert_eq!(
        ledger
            .scope_totals(&tenant(), "inv_001")
            .await
            .unwrap()
            .committed,
        500
    );
    assert_eq!(ledger.recover(&tenant()).await.unwrap(), Default::default());
    let again = ledger
        .reconcile(&tenant(), "att_b", Settlement::Actual(UsdMicros(1)))
        .await
        .unwrap();
    assert_eq!(again.state, ReservationState::KeptUnknown);
    assert_eq!(again.charged, Some(UsdMicros(500)));
    let day2 = ledger.day_totals(&tenant(), "2026-12-12").await.unwrap();
    assert_eq!(day2, day);
}

#[tokio::test]
async fn tenant_day_limit_across_the_day_boundary() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    let r = gw.generate(opts("hosted"), req()).await.unwrap().attempts[0]
        .reservation
        .unwrap()
        .estimated_cost
        .0;

    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let limit_usd = (r as f64 * 1.5) / 1e6;
    let gw = env
        .gateway(
            &yaml(
                &format!("{{max_hosted_cost_usd_per_tenant_day: {limit_usd}}}"),
                "",
            ),
            ov(&l, &h),
        )
        .await;
    let usage_free = || MockReply::text("ok").without_usage();
    h.push_reply(usage_free());
    gw.generate(opts("hosted"), req()).await.unwrap();
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert!(matches!(
        &err.attempts()[0].outcome,
        AttemptOutcome::BudgetDenied { denial: BudgetDenial::TenantDay { day, .. } } if day == "2026-12-12"
    ));
    assert!(matches!(err, InferenceFailure::NoEligibleRoute { .. }));
    assert_eq!(h.received_count(), 1);
    assert!(gw.generate(opts("local"), req()).await.is_ok());
    env.clock.advance_to(
        chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 12, 12, 23, 59, 59).unwrap(),
    );
    assert!(gw.generate(opts("hosted"), req()).await.is_err());
    env.clock.advance_by(chrono::Duration::seconds(1));
    h.push_reply(usage_free());
    assert!(gw.generate(opts("hosted"), req()).await.is_ok());
    assert_eq!(h.received_count(), 2);
}

#[tokio::test]
async fn per_request_and_scope_limits() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env
        .gateway(&yaml("{max_request_cost_usd: 0.000001}", ""), ov(&l, &h))
        .await;
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::BudgetDenied {
            denial: BudgetDenial::PerRequest { .. }
        }
    ));
    assert_eq!(h.received_count(), 0);

    let env = Env::new(NetworkMode::External).await;
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    let mut o = opts("hosted");
    o.scope_budget = Some(ScopeBudget {
        id: "inv_042".into(),
        limit: UsdMicros(5_000),
    });
    h.push_reply(MockReply::text("ok").with_usage(1000, 100));
    gw.generate(o.clone(), req()).await.unwrap();
    let err = gw.generate(o, req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::BudgetDenied {
            denial: BudgetDenial::Scope { .. }
        }
    ));
    assert_eq!(
        gw.ledger()
            .scope_totals(&tenant(), "inv_042")
            .await
            .unwrap()
            .committed,
        4500
    );
}

#[tokio::test]
async fn unpriced_hosted_model_is_ineligible_under_a_cost_budget() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let err = env
        .try_gateway(
            &yaml_with("{max_hosted_cost_usd_per_tenant_day: 1.0}", "", true),
            ov(&l, &h),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no price entry"), "{err}");
    // Without a global budget it activates, but a call with a scope budget cannot use it.
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    let mut o = opts("unpriced");
    o.scope_budget = Some(ScopeBudget {
        id: "inv_1".into(),
        limit: UsdMicros(1_000_000),
    });
    let err = gw.generate(o, req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::UnpricedHostedModel
        }
    ));
    assert_eq!(h.received_count(), 0);
}

#[tokio::test]
async fn provider_concurrency_and_rate_limits() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env
        .gateway(&yaml("{}", "    max_concurrency: 1\n"), ov(&l, &h))
        .await;
    h.push(MockStep::Hang);
    let first = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts("hosted"), req()).await }
    });
    while h.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::ProviderBusy
        }
    ));
    h.release();
    first.await.unwrap().unwrap();
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());

    let env = Env::new(NetworkMode::External).await;
    let gw = env
        .gateway(&yaml("{}", "    requests_per_second: 1\n"), ov(&l, &h))
        .await;
    gw.generate(opts("hosted"), req()).await.unwrap();
    let err = gw.generate(opts("hosted"), req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::Ineligible {
            reason: Ineligible::LocalRateLimit
        }
    ));
    let env = Env::new(NetworkMode::External).await;
    let gw = env
        .gateway(&yaml("{requests_per_second: 1}", ""), ov(&l, &h))
        .await;
    gw.generate(opts("local"), req()).await.unwrap();
    assert!(gw.generate(opts("local"), req()).await.is_err());
}

#[tokio::test]
async fn zone_filtered_scopes_are_charged_only_by_matching_routes() {
    let env = Env::new(NetworkMode::External).await;
    let d = mock("datacentre", &[("dc-model", &[GEN])]);
    let h = mock("hosted", &[("frontier", &[GEN])]);
    let yaml = r#"providers:
  datacentre:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: true
    models:
      dc-model: {capabilities: [generation]}
    pricing:
      dc-model: {input_usd_per_mtok: 1.0, output_usd_per_mtok: 1.0}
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
  r:
    primary: {provider: datacentre, model: dc-model}
    fallback: [{provider: hosted, model: frontier}]
"#;
    let gw = env
        .gateway(
            yaml,
            vec![("datacentre", d.clone() as _), ("hosted", h.clone() as _)],
        )
        .await;
    let scoped = |hosted_limit: u64| {
        let mut o = opts("r");
        o.scope_budgets = vec![
            sfd_inference::budget::ZonedScopeBudget::all(ScopeBudget {
                id: "inv_9:total".into(),
                limit: UsdMicros(10_000_000),
            }),
            sfd_inference::budget::ZonedScopeBudget::only(
                ScopeBudget {
                    id: "inv_9:hosted".into(),
                    limit: UsdMicros(hosted_limit),
                },
                [TrustZone::ExternalHosted],
            ),
        ];
        o
    };
    d.push_error(sfd_inference::ProviderError::Server {
        status: 500,
        code: None,
    });
    h.push_reply(MockReply::text("ok").with_usage(1000, 100));
    let c = gw.generate(scoped(10_000_000), req()).await.unwrap();
    assert_eq!(c.output.target.provider.as_str(), "hosted");
    let dc_cost = c.attempts[0].estimated_cost.unwrap().0;
    let total = gw
        .ledger()
        .scope_totals(&tenant(), "inv_9:total")
        .await
        .unwrap();
    let hosted = gw
        .ledger()
        .scope_totals(&tenant(), "inv_9:hosted")
        .await
        .unwrap();
    assert_eq!(total.held + hosted.held, 0, "everything settled");
    assert_eq!(total.committed, dc_cost + 4500);
    assert_eq!(
        hosted.committed, 4500,
        "the private attempt never touched the hosted scope"
    );
    let day = gw
        .ledger()
        .day_totals(&tenant(), "2026-12-12")
        .await
        .unwrap();
    assert_eq!(day.hosted.committed, 4500);
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());

    d.push_error(sfd_inference::ProviderError::Server {
        status: 500,
        code: None,
    });
    let err = gw.generate(scoped(10), req()).await.unwrap_err();
    assert!(matches!(
        &err.attempts()[1].outcome,
        AttemptOutcome::BudgetDenied { denial: BudgetDenial::Scope { scope, .. } } if scope == "inv_9:hosted"
    ));
    assert_eq!(h.received_count(), 1);
    let hosted_after = gw
        .ledger()
        .scope_totals(&tenant(), "inv_9:hosted")
        .await
        .unwrap();
    assert_eq!(hosted_after, hosted);
    assert!(gw.ledger().outstanding(&tenant()).await.unwrap().is_empty());
}

#[tokio::test]
async fn duplicate_scopes_are_charged_once_at_the_lower_limit() {
    let env = Env::new(NetworkMode::External).await;
    let (l, h) = mocks();
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    let mut o = opts("hosted");
    o.scope_budget = Some(ScopeBudget {
        id: "inv_5".into(),
        limit: UsdMicros(10_000_000),
    });
    o.scope_budgets = vec![
        sfd_inference::budget::ZonedScopeBudget::all(ScopeBudget {
            id: "inv_5".into(),
            limit: UsdMicros(5_000),
        }),
        sfd_inference::budget::ZonedScopeBudget::all(ScopeBudget {
            id: "inv_5".into(),
            limit: UsdMicros(9_000_000),
        }),
    ];
    h.push_reply(MockReply::text("ok").with_usage(1000, 100));
    gw.generate(o.clone(), req()).await.unwrap();
    assert_eq!(
        gw.ledger()
            .scope_totals(&tenant(), "inv_5")
            .await
            .unwrap()
            .committed,
        4500
    );
    let err = gw.generate(o, req()).await.unwrap_err();
    assert!(matches!(
        err.attempts()[0].outcome,
        AttemptOutcome::BudgetDenied {
            denial: BudgetDenial::Scope { .. }
        }
    ));
}

#[tokio::test]
async fn legacy_companion_reservations_recover_cleanly() {
    let env = Env::new(NetworkMode::External).await;
    let mut tx = env.store.begin_write().await.unwrap();
    for (id, scope, zone) in [
        ("att_legacy", "inv_7:total", TrustZone::ExternalHosted),
        ("att_legacy~1", "inv_7:hosted", TrustZone::Local),
    ] {
        let out = sfd_state::InferenceBudget::reserve(
            &mut tx,
            &tenant(),
            &sfd_state::NewReservation {
                id: id.into(),
                scope: Some((scope.into(), UsdMicros(1_000_000))),
                provider_id: pid("hosted"),
                model: "frontier".into(),
                trust_zone: zone,
                max_input_tokens: 10,
                max_output_tokens: 10,
                amount: UsdMicros(700),
            },
            &Default::default(),
        )
        .await
        .unwrap();
        assert!(matches!(out, sfd_state::ReserveOutcome::Reserved(_)));
        sfd_state::InferenceBudget::mark_dispatched(&mut tx, &tenant(), id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let ledger = BudgetLedger::new(env.store.clone());
    assert_eq!(ledger.outstanding(&tenant()).await.unwrap().len(), 2);
    let s = ledger.recover(&tenant()).await.unwrap();
    assert_eq!(s.kept_unknown.len(), 2);
    assert!(s.released.is_empty());
    assert!(ledger.outstanding(&tenant()).await.unwrap().is_empty());
    for scope in ["inv_7:total", "inv_7:hosted"] {
        let t = ledger.scope_totals(&tenant(), scope).await.unwrap();
        assert_eq!((t.held, t.committed), (0, 700));
    }
    let day = ledger.day_totals(&tenant(), "2026-12-12").await.unwrap();
    assert_eq!((day.all.held, day.hosted.held), (0, 0));
    assert_eq!(day.hosted.committed, 700);
    assert_eq!(ledger.recover(&tenant()).await.unwrap(), Default::default());
    let (l, h) = mocks();
    let gw = env.gateway(&yaml("{}", ""), ov(&l, &h)).await;
    assert!(gw.generate(opts("hosted"), req()).await.is_ok());
}
