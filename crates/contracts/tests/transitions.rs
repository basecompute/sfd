use chrono::{DateTime, Duration, TimeZone, Utc};
use sfd_contracts::escalation::EscalationStatus;
use sfd_contracts::finding::{RecurrenceAction, RecurrencePolicy, RevisionChange};
use sfd_contracts::investigation::{BudgetLimits, IncompleteReason, NewInvestigation, Trigger};
use sfd_contracts::*;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

#[test]
fn investigation_transition_table() {
    use InvestigationStatus::*;
    let allowed = [
        (Queued, Running),
        (Queued, Cancelled),
        (Running, Waiting),
        (Running, Completed),
        (Running, Failed),
        (Running, Cancelled),
        (Running, BudgetExhausted),
        (Waiting, Running),
        (Waiting, Completed),
        (Waiting, Cancelled),
    ];
    for from in InvestigationStatus::ALL {
        for to in InvestigationStatus::ALL {
            let expected = allowed.contains(&(from, to));
            assert_eq!(from.can_transition_to(to), expected, "{from:?} -> {to:?}");
            assert_eq!(from.transition(to).is_ok(), expected);
        }
    }
    for s in [Completed, Failed, Cancelled, BudgetExhausted] {
        assert!(s.is_terminal());
        assert!(
            InvestigationStatus::ALL
                .iter()
                .all(|&to| !s.can_transition_to(to))
        );
    }
    assert!(!Queued.can_transition_to(Waiting));
    assert!(!Queued.can_transition_to(Completed));
    assert!(!Waiting.can_transition_to(Failed));
    assert!(!Running.can_transition_to(Queued));
}

fn investigation() -> Investigation {
    Investigation::new(NewInvestigation {
        investigation_id: InvestigationId::new("inv_001").unwrap(),
        tenant_id: TenantId::new("tenant_a").unwrap(),
        trigger: Trigger::Observation {
            observation_id: ObservationId::new("obs_001").unwrap(),
        },
        observation_refs: vec![ObservationId::new("obs_001").unwrap()],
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
fn investigation_wait_and_resume() {
    let mut inv = investigation();
    inv.validate().unwrap();
    assert!(
        inv.begin_wait(WaitingReason::RateLimited, t0(), Duration::minutes(5))
            .is_err()
    );
    inv.start(t0()).unwrap();
    inv.begin_wait(WaitingReason::ApprovalRequired, t0(), Duration::minutes(5))
        .unwrap();
    assert_eq!(inv.status, InvestigationStatus::Waiting);
    assert_eq!(inv.waiting_reason, Some(WaitingReason::ApprovalRequired));
    inv.validate().unwrap();

    assert!(!inv.expire_wait(t0() + Duration::minutes(4)).unwrap());
    inv.resume(t0() + Duration::minutes(4)).unwrap();
    assert_eq!(inv.status, InvestigationStatus::Running);
    assert_eq!(inv.waiting_reason, None);
    inv.validate().unwrap();

    inv.finish(
        InvestigationStatus::Completed,
        None,
        t0() + Duration::minutes(6),
    )
    .unwrap();
    assert_eq!(inv.completed_at, Some(t0() + Duration::minutes(6)));
    inv.validate().unwrap();
    assert!(inv.start(t0()).is_err(), "terminal");
}

#[test]
fn investigation_wait_expiry_completes_as_incomplete() {
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    inv.begin_wait(WaitingReason::RouteUnavailable, t0(), Duration::minutes(5))
        .unwrap();
    assert!(inv.expire_wait(t0() + Duration::minutes(5)).unwrap());
    assert_eq!(inv.status, InvestigationStatus::Completed);
    assert_eq!(inv.incomplete_reason, Some(IncompleteReason::WaitExpired));
    assert_eq!(inv.waiting_reason, Some(WaitingReason::RouteUnavailable));
    inv.validate().unwrap();
    let back: Investigation = serde_json::from_value(serde_json::to_value(&inv).unwrap()).unwrap();
    assert_eq!(back, inv);
}

#[test]
fn investigation_invalid_states_are_rejected() {
    let mut inv = investigation();
    inv.status = InvestigationStatus::Waiting;
    assert!(inv.validate().is_err(), "waiting without a reason");
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    assert!(
        inv.finish(
            InvestigationStatus::Failed,
            Some(IncompleteReason::RouteUnavailable),
            t0()
        )
        .is_err()
    );
    assert!(
        inv.finish(InvestigationStatus::Waiting, None, t0())
            .is_err()
    );
}

#[test]
fn budget_exhaustion_and_cost_reservation() {
    let mut inv = investigation();
    assert_eq!(inv.budget.exhausted(), None);
    inv.budget.used.tool_calls = 12;
    assert_eq!(
        inv.budget.exhausted(),
        Some(investigation::BudgetDimension::ToolCalls)
    );
    assert!(
        !inv.budget.can_reserve_hosted_cost(UsdMicros(1)),
        "default: no hosted spend"
    );
    assert!(inv.budget.can_reserve_hosted_cost(UsdMicros::ZERO));
    inv.budget.limits.max_hosted_cost = UsdMicros(1_000_000);
    inv.budget.used.hosted_cost_reserved = UsdMicros(600_000);
    assert!(inv.budget.can_reserve_hosted_cost(UsdMicros(400_000)));
    assert!(!inv.budget.can_reserve_hosted_cost(UsdMicros(400_001)));
}

#[test]
fn finding_transition_table() {
    use FindingStatus::*;
    let allowed = [
        (Open, Acknowledged),
        (Open, Investigating),
        (Open, Resolved),
        (Open, Suppressed),
        (Open, FalsePositive),
        (Acknowledged, Investigating),
        (Acknowledged, Resolved),
        (Acknowledged, Suppressed),
        (Acknowledged, FalsePositive),
        (Investigating, Acknowledged),
        (Investigating, Resolved),
        (Investigating, Suppressed),
        (Investigating, FalsePositive),
        (Resolved, Open),
        (Suppressed, Open),
        (FalsePositive, Open),
    ];
    for from in FindingStatus::ALL {
        for to in FindingStatus::ALL {
            let expected = allowed.contains(&(from, to));
            assert_eq!(from.can_transition_to(to), expected, "{from:?} -> {to:?}");
            assert_eq!(from.transition(to).is_ok(), expected);
        }
    }
    assert!(!Resolved.can_transition_to(Investigating));
    assert!(!Acknowledged.can_transition_to(Open));
    assert!(!FalsePositive.can_transition_to(Resolved));
}

#[test]
fn finding_recurrence_policy() {
    use FindingStatus::*;
    let p = RecurrencePolicy::default();
    let closed = Some(t0());
    let later = t0() + Duration::days(3);
    assert_eq!(
        Open.on_recurrence(None, later, &p),
        RecurrenceAction::UpdateInPlace
    );
    assert_eq!(
        Acknowledged.on_recurrence(None, later, &p),
        RecurrenceAction::UpdateInPlace
    );
    assert_eq!(
        Investigating.on_recurrence(None, later, &p),
        RecurrenceAction::UpdateInPlace
    );
    assert_eq!(
        Resolved.on_recurrence(closed, later, &p),
        RecurrenceAction::Reopen
    );
    assert_eq!(
        Suppressed.on_recurrence(closed, later, &p),
        RecurrenceAction::RecordOnly
    );
    assert_eq!(
        FalsePositive.on_recurrence(closed, later, &p),
        RecurrenceAction::RecordOnly
    );

    let windowed = RecurrencePolicy {
        reopen_window_seconds: Some(86_400),
        ..p
    };
    assert_eq!(
        Resolved.on_recurrence(closed, t0() + Duration::hours(23), &windowed),
        RecurrenceAction::Reopen
    );
    assert_eq!(
        Resolved.on_recurrence(closed, later, &windowed),
        RecurrenceAction::NewFinding
    );

    let no_reopen = RecurrencePolicy {
        reopen_resolved: false,
        ..p
    };
    assert_eq!(
        Resolved.on_recurrence(closed, later, &no_reopen),
        RecurrenceAction::NewFinding
    );

    let reopen_fp = RecurrencePolicy {
        reopen_false_positive: true,
        ..p
    };
    assert_eq!(
        FalsePositive.on_recurrence(closed, later, &reopen_fp),
        RecurrenceAction::Reopen
    );
}

fn finding() -> Finding {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/finding.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn finding_reopens_on_recurrence_with_new_revision() {
    let mut f = finding();
    let resolved_at = t0() + Duration::hours(1);
    let rev = f.transition(FindingStatus::Resolved, resolved_at).unwrap();
    assert_eq!(rev.revision, 2);
    assert_eq!(
        rev.change,
        RevisionChange::StatusChanged {
            from: FindingStatus::Open,
            to: FindingStatus::Resolved
        }
    );
    assert_eq!(f.closed_at, Some(resolved_at));
    f.validate().unwrap();

    let again = t0() + Duration::hours(5);
    let (action, rev) = f.apply_recurrence(again, &RecurrencePolicy::default());
    assert_eq!(action, RecurrenceAction::Reopen);
    assert_eq!(rev.unwrap().revision, 3);
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(f.closed_at, None);
    assert_eq!(f.last_observed_at, again);
    assert_eq!(
        f.finding_id.as_str(),
        "fnd_001",
        "same finding, not a new incident"
    );
    f.validate().unwrap();

    assert!(f.transition(FindingStatus::Open, again).is_err());
    assert_eq!(
        f.revision, 3,
        "a rejected transition does not bump the revision"
    );
}

#[test]
fn analysis_state_presentation_rule() {
    assert!(AnalysisState::Complete.may_present_as_cleared());
    assert!(AnalysisState::NotRequested.may_present_as_cleared());
    assert!(!AnalysisState::Pending.may_present_as_cleared());
    assert!(!AnalysisState::Incomplete.may_present_as_cleared());
    assert!(!AnalysisState::Denied.may_present_as_cleared());
    let mut f = finding();
    assert!(f.set_analysis_state(AnalysisState::Pending, t0()).is_none());
    assert_eq!(
        f.set_analysis_state(AnalysisState::Denied, t0())
            .unwrap()
            .revision,
        2
    );
}

#[test]
fn escalation_status_transitions() {
    use EscalationStatus::*;
    let all = [Pending, Dispatched, Completed, Failed, Cancelled];
    let allowed = [
        (Pending, Dispatched),
        (Pending, Cancelled),
        (Dispatched, Completed),
        (Dispatched, Failed),
        (Dispatched, Cancelled),
        (Failed, Dispatched),
    ];
    for from in all {
        for to in all {
            assert_eq!(
                from.can_transition_to(to),
                allowed.contains(&(from, to)),
                "{from:?}->{to:?}"
            );
        }
    }
}
