//! New `IncompleteReason` variants and `EscalationOriginKind::HostPolicy`.

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use sfd_contracts::escalation::{EscalationOrigin, EscalationOriginKind};
use sfd_contracts::investigation::{BudgetLimits, IncompleteReason, NewInvestigation, Trigger};
use sfd_contracts::*;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

const OLD: [(IncompleteReason, &str); 5] = [
    (IncompleteReason::WaitExpired, "wait_expired"),
    (IncompleteReason::RouteUnavailable, "route_unavailable"),
    (IncompleteReason::EscalationDenied, "escalation_denied"),
    (IncompleteReason::InvalidModelOutput, "invalid_model_output"),
    (
        IncompleteReason::EvidenceUnavailable,
        "evidence_unavailable",
    ),
];

const NEW_COMPLETED: [(IncompleteReason, &str); 7] = [
    (IncompleteReason::ModelAbstained, "model_abstained"),
    (
        IncompleteReason::MandatoryDismissalIgnored,
        "mandatory_dismissal_ignored",
    ),
    (IncompleteReason::MaxRoundsReached, "max_rounds_reached"),
    (IncompleteReason::AmbiguousModelCall, "ambiguous_model_call"),
    (IncompleteReason::RouteWaitExpired, "route_wait_expired"),
    (
        IncompleteReason::ModelCallBudgetDenied,
        "model_call_budget_denied",
    ),
    (
        IncompleteReason::ModelCallPolicyDenied,
        "model_call_policy_denied",
    ),
];

const NEW_CANCELLED: [(IncompleteReason, &str); 4] = [
    (IncompleteReason::OperatorCancelled, "operator_cancelled"),
    (IncompleteReason::AdmissionGrouped, "admission_grouped"),
    (IncompleteReason::AdmissionQueueFull, "admission_queue_full"),
    (
        IncompleteReason::AdmissionNotEligible,
        "admission_not_eligible",
    ),
];

fn all() -> impl Iterator<Item = (IncompleteReason, &'static str)> {
    OLD.into_iter().chain(NEW_COMPLETED).chain(NEW_CANCELLED)
}

#[test]
fn reasons_serialise_as_snake_case_and_round_trip() {
    for (r, s) in all() {
        assert_eq!(serde_json::to_value(r).unwrap(), json!(s));
        assert_eq!(r.as_str(), s);
        let back: IncompleteReason = serde_json::from_value(json!(s)).unwrap();
        assert_eq!(back, r);
    }
    for (r, _) in OLD.into_iter().chain(NEW_COMPLETED) {
        assert_eq!(r.required_status(), InvestigationStatus::Completed, "{r:?}");
    }
    for (r, _) in NEW_CANCELLED {
        assert_eq!(r.required_status(), InvestigationStatus::Cancelled, "{r:?}");
    }
    assert!(serde_json::from_value::<IncompleteReason>(json!("something_new")).is_err());
}

fn investigation() -> Investigation {
    Investigation::new(NewInvestigation {
        investigation_id: InvestigationId::new("inv_001").unwrap(),
        tenant_id: TenantId::new("tenant_a").unwrap(),
        trigger: Trigger::Observation {
            observation_id: ObservationId::new("obs_001").unwrap(),
        },
        observation_refs: vec![],
        scope: Default::default(),
        policy_id: PolicyId::new("default").unwrap(),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        budget: BudgetLimits {
            max_wall_clock_seconds: 120,
            max_model_tokens: 4096,
            max_tool_calls: 12,
            max_query_lookback_seconds: 86_400,
            max_result_bytes: 1 << 20,
            max_concurrency: 4,
            max_hosted_cost: UsdMicros::ZERO,
        },
        classification: Classification::Internal,
        created_at: t0(),
    })
}

#[test]
fn completed_reasons_pair_with_completed() {
    for (r, _) in OLD.into_iter().chain(NEW_COMPLETED) {
        let mut inv = investigation();
        inv.start(t0()).unwrap();
        inv.finish(InvestigationStatus::Completed, Some(r), t0())
            .unwrap();
        inv.validate().unwrap();
        let back: Investigation =
            serde_json::from_value(serde_json::to_value(&inv).unwrap()).unwrap();
        assert_eq!(back, inv);

        let mut inv = investigation();
        inv.start(t0()).unwrap();
        let err = inv
            .finish(InvestigationStatus::Cancelled, Some(r), t0())
            .unwrap_err();
        assert!(
            err.to_string().contains("only a completed investigation"),
            "{err}"
        );
        assert_eq!(
            inv.status,
            InvestigationStatus::Running,
            "unchanged on error"
        );
    }
}

#[test]
fn cancellation_and_admission_reasons_pair_with_cancelled() {
    for (r, _) in NEW_CANCELLED {
        for start in [false, true] {
            let mut inv = investigation();
            if start {
                inv.start(t0()).unwrap();
            }
            inv.finish(InvestigationStatus::Cancelled, Some(r), t0())
                .unwrap();
            assert_eq!(inv.incomplete_reason, Some(r));
            inv.validate().unwrap();
            let back: Investigation =
                serde_json::from_value(serde_json::to_value(&inv).unwrap()).unwrap();
            assert_eq!(back, inv);
        }
        let mut inv = investigation();
        inv.start(t0()).unwrap();
        let err = inv
            .finish(InvestigationStatus::Completed, Some(r), t0())
            .unwrap_err();
        assert!(
            err.to_string().contains("requires status cancelled"),
            "{err}"
        );
    }
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    inv.begin_wait(
        investigation::WaitingReason::ApprovalRequired,
        t0(),
        Duration::hours(1),
    )
    .unwrap();
    inv.finish(
        InvestigationStatus::Cancelled,
        Some(IncompleteReason::OperatorCancelled),
        t0(),
    )
    .unwrap();
    inv.validate().unwrap();
}

#[test]
fn validate_rejects_a_reason_that_disagrees_with_the_status() {
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    inv.finish(InvestigationStatus::Completed, None, t0())
        .unwrap();
    inv.incomplete_reason = Some(IncompleteReason::OperatorCancelled);
    assert!(inv.validate().is_err());

    let mut inv = investigation();
    inv.finish(InvestigationStatus::Cancelled, None, t0())
        .unwrap();
    inv.validate().unwrap();
    inv.incomplete_reason = Some(IncompleteReason::ModelAbstained);
    let err = inv.validate().unwrap_err();
    assert!(
        err.to_string()
            .contains("only a completed investigation can be incomplete")
    );
    inv.incomplete_reason = Some(IncompleteReason::AdmissionQueueFull);
    inv.validate().unwrap();

    for status in [
        InvestigationStatus::BudgetExhausted,
        InvestigationStatus::Failed,
    ] {
        let mut inv = investigation();
        inv.start(t0()).unwrap();
        inv.finish(status, None, t0()).unwrap();
        for (r, _) in all() {
            inv.incomplete_reason = Some(r);
            assert!(inv.validate().is_err(), "{status:?} with {r:?}");
        }
    }
}

#[test]
fn old_investigation_json_still_parses() {
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    inv.finish(
        InvestigationStatus::Completed,
        Some(IncompleteReason::RouteUnavailable),
        t0(),
    )
    .unwrap();
    let v = serde_json::to_value(&inv).unwrap();
    assert_eq!(v["incomplete_reason"], "route_unavailable");
    let back: Investigation = serde_json::from_value(v).unwrap();
    back.validate().unwrap();
    assert_eq!(back, inv);
}

#[test]
fn host_policy_origin() {
    let o = EscalationOrigin {
        kind: EscalationOriginKind::HostPolicy,
        id: Some("invalid_output".into()),
    };
    let v = serde_json::to_value(&o).unwrap();
    assert_eq!(v, json!({"kind": "host_policy", "id": "invalid_output"}));
    assert_eq!(serde_json::from_value::<EscalationOrigin>(v).unwrap(), o);
    for (k, s) in [
        (EscalationOriginKind::Model, "model"),
        (EscalationOriginKind::Detector, "detector"),
        (EscalationOriginKind::MonitorRule, "monitor_rule"),
        (EscalationOriginKind::Operator, "operator"),
    ] {
        assert_eq!(serde_json::to_value(k).unwrap(), json!(s));
        assert_eq!(
            serde_json::from_value::<EscalationOriginKind>(json!(s)).unwrap(),
            k
        );
    }
}
