//! `apply_recurrence_at`: event time vs clock time for recurrences.

use chrono::{DateTime, Duration, TimeZone, Utc};
use sfd_contracts::finding::{RecurrenceAction, RecurrencePolicy, RevisionActor};
use sfd_contracts::*;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

fn finding() -> Finding {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/finding.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

fn variants(closed: DateTime<Utc>) -> Vec<Finding> {
    let mut out = vec![finding()];
    for s in [
        FindingStatus::Acknowledged,
        FindingStatus::Resolved,
        FindingStatus::Suppressed,
        FindingStatus::FalsePositive,
    ] {
        let mut f = finding();
        f.transition(s, closed).unwrap();
        out.push(f);
    }
    out
}

#[test]
fn equal_times_match_the_old_method() {
    let closed = t0() + Duration::hours(1);
    let policies = [
        RecurrencePolicy::default(),
        RecurrencePolicy {
            reopen_window_seconds: Some(3600),
            reopen_false_positive: true,
            ..RecurrencePolicy::default()
        },
    ];
    let times = [
        t0() - Duration::hours(1),
        t0() + Duration::minutes(30),
        closed + Duration::minutes(30),
        closed + Duration::hours(5),
    ];
    for policy in &policies {
        for at in times {
            for base in variants(closed) {
                let (mut a, mut b) = (base.clone(), base.clone());
                let old = a.apply_recurrence(at, policy);
                let new = b.apply_recurrence_at(at, at, policy);
                assert_eq!(old, new, "{:?} at {at}", base.status);
                assert_eq!(a, b);

                let (mut c, mut d) = (base.clone(), base);
                let old = c.apply_recurrence_by(at, policy, RevisionActor::engine());
                let new = d.apply_recurrence_at_by(at, at, policy, RevisionActor::engine());
                assert_eq!(old, new);
                assert_eq!(c, d);
            }
        }
    }
}

#[test]
fn event_time_and_clock_time_land_in_the_right_fields() {
    let mut f = finding();
    let first = f.first_observed_at;
    let event_time = f.last_observed_at + Duration::minutes(10);
    let clock = event_time + Duration::minutes(3);
    let (action, rev) = f.apply_recurrence_at(event_time, clock, &RecurrencePolicy::default());
    assert_eq!(action, RecurrenceAction::UpdateInPlace);
    let rev = rev.unwrap();
    assert_eq!(rev.revised_at, clock);
    assert_eq!(f.updated_at, Some(clock));
    assert_eq!(f.last_observed_at, event_time);
    assert_eq!(f.first_observed_at, first);

    let mut f = finding();
    let closed = t0() + Duration::hours(1);
    f.transition(FindingStatus::Resolved, closed).unwrap();
    let event_time = closed + Duration::hours(2);
    let clock = event_time + Duration::seconds(5);
    let (action, rev) = f.apply_recurrence_at_by(
        event_time,
        clock,
        &RecurrencePolicy::default(),
        RevisionActor::engine(),
    );
    assert_eq!(action, RecurrenceAction::Reopen);
    let rev = rev.unwrap();
    assert_eq!(rev.revision.revised_at, clock);
    assert_eq!(rev.actor, Some(RevisionActor::engine()));
    assert_eq!(f.status, FindingStatus::Open);
    assert_eq!(f.closed_at, None);
    assert_eq!(f.last_observed_at, event_time);
    assert_eq!(f.first_observed_at, finding().first_observed_at);
    assert_eq!(f.updated_at, Some(clock));
    f.validate().unwrap();
}

#[test]
fn reopen_window_uses_the_recurrence_event_time() {
    let closed = t0() + Duration::hours(1);
    let policy = RecurrencePolicy {
        reopen_window_seconds: Some(3600),
        ..RecurrencePolicy::default()
    };
    let resolved = || {
        let mut f = finding();
        f.transition(FindingStatus::Resolved, closed).unwrap();
        f
    };

    let mut f = resolved();
    let (action, _) = f.apply_recurrence_at(
        closed + Duration::minutes(30),
        closed + Duration::hours(10),
        &policy,
    );
    assert_eq!(action, RecurrenceAction::Reopen);

    let mut f = resolved();
    let before = f.clone();
    let (action, rev) = f.apply_recurrence_at(
        closed + Duration::hours(2),
        closed + Duration::minutes(10),
        &policy,
    );
    assert_eq!(action, RecurrenceAction::NewFinding);
    assert_eq!(rev, None);
    assert_eq!(f, before);
}

#[test]
fn an_older_recurrence_does_not_move_last_observed_backwards() {
    let mut f = finding();
    let last = f.last_observed_at;
    let clock = last + Duration::hours(1);
    let (action, rev) = f.apply_recurrence_at(
        last - Duration::minutes(5),
        clock,
        &RecurrencePolicy::default(),
    );
    assert_eq!(action, RecurrenceAction::UpdateInPlace);
    assert_eq!(f.last_observed_at, last);
    assert_eq!(rev.unwrap().revised_at, clock);
    assert_eq!(f.updated_at, Some(clock));
}
