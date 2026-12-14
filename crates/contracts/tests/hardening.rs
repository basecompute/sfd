use chrono::{DateTime, Duration, TimeZone, Utc};
use sfd_contracts::finding::{RecurrenceAction, RecurrencePolicy};
use sfd_contracts::*;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

#[test]
fn c3_huge_reopen_window_does_not_panic() {
    let closed = Some(t0());
    for secs in [
        u64::MAX,
        i64::MAX as u64,
        (i64::MAX / 1000) as u64 + 1,
        10_000_000_000_000_000,
    ] {
        let p = RecurrencePolicy {
            reopen_window_seconds: Some(secs),
            ..RecurrencePolicy::default()
        };
        for later in [t0() + Duration::days(1), t0() + Duration::days(365 * 1000)] {
            assert_eq!(
                FindingStatus::Resolved.on_recurrence(closed, later, &p),
                RecurrenceAction::Reopen,
                "{secs}"
            );
        }
        assert!(p.validate().is_err(), "{secs} is rejected at load");
    }
}

#[test]
fn c3_recurrence_policy_validate_bounds() {
    let p = |s| RecurrencePolicy {
        reopen_window_seconds: s,
        ..RecurrencePolicy::default()
    };
    assert!(p(None).validate().is_ok());
    assert!(p(Some(1)).validate().is_ok());
    assert!(
        p(Some(RecurrencePolicy::MAX_REOPEN_WINDOW_SECONDS))
            .validate()
            .is_ok()
    );
    assert!(p(Some(0)).validate().is_err());
    assert!(
        p(Some(RecurrencePolicy::MAX_REOPEN_WINDOW_SECONDS + 1))
            .validate()
            .is_err()
    );
    let w = p(Some(3600));
    let closed = Some(t0());
    assert_eq!(
        FindingStatus::Resolved.on_recurrence(closed, t0() + Duration::minutes(59), &w),
        RecurrenceAction::Reopen
    );
    assert_eq!(
        FindingStatus::Resolved.on_recurrence(closed, t0() + Duration::minutes(61), &w),
        RecurrenceAction::NewFinding
    );
}

fn investigation() -> Investigation {
    use sfd_contracts::investigation::{BudgetLimits, NewInvestigation, Trigger};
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
fn c3_overflowing_max_wait_is_an_error_not_a_panic() {
    let mut inv = investigation();
    inv.start(t0()).unwrap();
    let before = inv.clone();
    let err = inv
        .begin_wait(
            investigation::WaitingReason::RateLimited,
            t0(),
            chrono::TimeDelta::MAX,
        )
        .unwrap_err();
    assert!(err.to_string().contains("max_wait"), "{err}");
    assert_eq!(inv, before, "unchanged on error");
    inv.begin_wait(
        investigation::WaitingReason::RateLimited,
        t0(),
        Duration::minutes(5),
    )
    .unwrap();
    assert_eq!(inv.wait_deadline, Some(t0() + Duration::minutes(5)));
}

fn finding() -> Finding {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/finding.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn year_2100() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap()
}

#[test]
fn c1_far_future_last_observed_is_clamped_as_an_update_revision() {
    use sfd_contracts::finding::{
        FindingField, OBSERVED_TIME_REPAIR_COMPONENT, RevisionActor, RevisionChange,
    };
    let mut f = finding();
    f.apply_update(
        finding::FindingUpdate {
            last_observed_at: Some(year_2100()),
            ..Default::default()
        },
        t0(),
    )
    .unwrap()
    .unwrap();
    let first = f.first_observed_at;
    let now = t0() + Duration::hours(1);
    let bound = now + Duration::minutes(5);

    let actor = RevisionActor::Engine {
        component: Some(OBSERVED_TIME_REPAIR_COMPONENT.into()),
    };
    let rev = f
        .clamp_observed_times_by(bound, now, actor.clone())
        .expect("a repair");
    assert_eq!(f.last_observed_at, bound);
    assert_eq!(f.first_observed_at, first, "already within the bound");
    assert_eq!(rev.actor, Some(actor));
    assert_eq!(rev.revision.revision, 3);
    assert_eq!(rev.revision.revised_at, now);
    assert_eq!(
        rev.revision.change,
        RevisionChange::Updated {
            fields: vec![FindingField::LastObservedAt],
            severity: None,
            confidence: None,
        }
    );
    f.validate().unwrap();

    assert_eq!(f.clamp_observed_times(bound, now), None);
    assert_eq!(f.revision, 3);

    let real = bound + Duration::minutes(1);
    let (action, _) = f.apply_recurrence_at(real, real, &RecurrencePolicy::default());
    assert_eq!(action, RecurrenceAction::UpdateInPlace);
    assert_eq!(f.last_observed_at, real);
}

#[test]
fn c1_clamp_moves_both_times_when_both_are_in_the_future() {
    use sfd_contracts::finding::{FindingField, RevisionChange};
    let mut f = finding();
    f.first_observed_at = year_2100();
    f.last_observed_at = year_2100() + Duration::minutes(15);
    f.validate().unwrap();
    let bound = t0();
    let rev = f.clamp_observed_times(bound, t0()).unwrap();
    assert_eq!(f.first_observed_at, bound);
    assert_eq!(f.last_observed_at, bound);
    assert_eq!(
        rev.change,
        RevisionChange::Updated {
            fields: vec![FindingField::FirstObservedAt, FindingField::LastObservedAt],
            severity: None,
            confidence: None,
        }
    );
    f.validate().unwrap();
}

#[test]
fn c1_clamp_is_a_no_op_within_the_bound() {
    let mut f = finding();
    let before = f.clone();
    assert_eq!(f.clamp_observed_times(f.last_observed_at, t0()), None);
    assert_eq!(
        f.clamp_observed_times(f.last_observed_at + Duration::days(1), t0()),
        None
    );
    assert_eq!(f, before);
}
