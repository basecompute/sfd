mod common;

use common::*;
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{FindingId, FindingStatus, Observation};
use sfd_findings::{FindingEngine, FindingOps, FindingPolicy, Outcome, PolicySet};
use sfd_state::{Findings, Store};

fn op() -> RevisionActor {
    RevisionActor::Operator { id: "alice".into() }
}

fn in_2100(mut o: Observation) -> Observation {
    let start = chrono::DateTime::parse_from_rfc3339("2100-01-01T00:00:00Z")
        .unwrap()
        .to_utc();
    o.window = TimeRange::new(start, start + mins(1)).unwrap();
    o
}

async fn get(store: &Store, id: &FindingId) -> sfd_contracts::Finding {
    let mut conn = store.read().await.unwrap();
    Findings::get(&mut conn, &tenant(), id)
        .await
        .unwrap()
        .unwrap()
}

/// C1: one future-dated record must not make a key ignore every later real recurrence.
#[tokio::test]
async fn c1_a_future_dated_observation_cannot_blind_later_recurrences() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = match &run(&e, &store, &clock, &[obs(1, "K", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let out = run(&e, &store, &clock, &[in_2100(obs(2, "K", 0))]).await;
    assert!(
        !matches!(out[0], Outcome::Updated(..) | Outcome::Created(_)),
        "a future-dated observation must not be applied: {:?}",
        out[0]
    );
    let f = get(&store, &id).await;
    assert!(f.last_observed_at < t0() + chrono::Duration::days(1));
    ops.resolve(&tenant(), &id, f.revision, op()).await.unwrap();
    let out = run(&e, &store, &clock, &[obs(3, "K", 30)]).await;
    assert!(
        matches!(out[0], Outcome::Reopened(..)),
        "a real recurrence after the future-dated record: {:?}",
        out[0]
    );
    assert_eq!(get(&store, &id).await.status, FindingStatus::Open);
}

const OTHER_PACK: &str = r#"
pack_id: deployment
rules:
  - id: worker-rule
    match: {signal_types: [network.outbound.volume]}
    finding:
      type: worker.anything
      title: "Rewritten by {attr.who}"
      summary: "Rewritten"
      severity: {fixed: info}
"#;

/// C2: a plugin of another pack cannot rewrite or pre-empt a finding through its dedupe key.
#[tokio::test]
async fn c2_another_pack_cannot_rewrite_a_finding_through_its_dedupe_key() {
    let (store, clock) = store().await;
    let real = engine(&["webhook"]);
    let other = FindingEngine::new(policies(OTHER_PACK), routing(&["webhook"]));
    let key = "network-security--outbound-volume:host:10.0.0.13:rise";
    let id = match &run(&real, &store, &clock, &[obs(1, key, 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let before = get(&store, &id).await;
    let mut hostile = obs(2, key, 1);
    hostile.entities.push(host("attacker-chosen"));
    hostile
        .attributes
        .insert("who".into(), serde_json::json!("the attacker"));
    let out = run(&other, &store, &clock, &[hostile]).await;
    assert!(
        matches!(out[0], Outcome::Created(_)),
        "a separate finding for the other pack: {:?}",
        out[0]
    );
    assert_eq!(
        get(&store, &id).await,
        before,
        "the first finding is unchanged"
    );
}

/// C3: out-of-range durations are refused when the policy is loaded, never at use.
#[test]
fn c3_out_of_range_policy_durations_are_refused_at_load() {
    let with = |extra_rule: &str, recurrence: &str| {
        format!(
            r#"
pack_id: p
{recurrence}
rules:
  - id: r
    match: {{signal_types: [a.b]}}
    finding:
      type: t.x
      title: "x"
      summary: "y"
      {extra_rule}
"#
        )
    };
    for bad in [
        with("update_interval_seconds: 10000000000000000", ""),
        with("update_interval_seconds: 0", ""),
        with(
            "",
            "recurrence: {reopen_resolved: true, reopen_false_positive: false, reopen_window_seconds: 18446744073709551615}",
        ),
        with(
            "recurrence: {reopen_resolved: true, reopen_false_positive: false, reopen_window_seconds: 99999999999}",
            "",
        ),
    ] {
        assert!(FindingPolicy::from_yaml(&bad).is_err(), "{bad}");
    }
    let ok = with(
        "update_interval_seconds: 34560000",
        "recurrence: {reopen_resolved: true, reopen_false_positive: false, reopen_window_seconds: 1}",
    );
    assert!(PolicySet::new(vec![FindingPolicy::from_yaml(&ok).unwrap()]).is_ok());
}

fn permissive() -> FindingEngine {
    FindingEngine::new(policies(POLICY), routing(&["webhook"])).with_config(
        sfd_findings::EngineConfig {
            max_future_skew: chrono::Duration::days(365 * 200),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn c1_findings_poisoned_before_the_fix_are_repaired() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());

    let id = match &run(&permissive(), &store, &clock, &[in_2100(obs(1, "L", 0))]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    assert!(
        get(&store, &id)
            .await
            .last_observed_at
            .format("%Y")
            .to_string()
            == "2100"
    );
    ops.resolve(&tenant(), &id, 1, op()).await.unwrap();
    clock.advance_by(chrono::Duration::hours(1));
    let mut real = obs(2, "L", 24 * 60 + 30);
    real.attributes
        .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
    assert!(matches!(
        run(&e, &store, &clock, &[real]).await[0],
        Outcome::Reopened(..)
    ));

    // (b) An open finding whose pending content is pinned to the 2100 bucket: the next real
    // observation moves it back to a real bucket, and a flush never applies the future time.
    let id2 = match &run(&e, &store, &clock, &[obs(3, "M", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    run(&permissive(), &store, &clock, &[in_2100(obs(4, "M", 0))]).await;
    let mut conn = store.read().await.unwrap();
    let pinned = sfd_findings::read_ledger(&mut conn, &tenant(), &id2)
        .await
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    assert_eq!(pinned.bucket_end.format("%Y").to_string(), "2100");
    drop(conn);
    run(&e, &store, &clock, &[obs(5, "M", 20)]).await;
    let mut conn = store.read().await.unwrap();
    let repaired = sfd_findings::read_ledger(&mut conn, &tenant(), &id2)
        .await
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    use sfd_contracts::Clock;
    assert!(repaired.bucket_end <= clock.now() + chrono::Duration::minutes(5));
    drop(conn);
    flush_all(&e, &store, &clock).await;
    let f = get(&store, &id2).await;
    assert!(f.last_observed_at <= clock.now() + chrono::Duration::minutes(5));
    assert!(f.revision >= 2, "the held content was applied");
}

#[tokio::test]
async fn c2_legacy_raw_key_findings_stay_reachable_for_their_own_pack_only() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let seed = match &run(&e, &store, &clock, &[obs(1, "seed", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let mut legacy = get(&store, &seed).await;
    legacy.finding_id = FindingId::new("fnd_legacy").unwrap();
    legacy.dedupe_key = sfd_contracts::DedupeKey::new("legacy-key").unwrap();
    legacy.external_refs.clear();
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &tenant(), &legacy).await.unwrap();
    tx.commit().await.unwrap();
    let mut more = obs(2, "legacy-key", 1);
    more.entities.push(host("host_100"));
    assert_eq!(
        run(&e, &store, &clock, &[more]).await[0],
        Outcome::Updated(legacy.finding_id.clone(), 2)
    );
    let other = FindingEngine::new(policies(OTHER_PACK), routing(&["webhook"]));
    let before = get(&store, &legacy.finding_id).await;
    assert!(matches!(
        run(&other, &store, &clock, &[obs(3, "legacy-key", 2)]).await[0],
        Outcome::Created(_)
    ));
    assert_eq!(get(&store, &legacy.finding_id).await, before);
}

#[tokio::test]
async fn c2_finding_keys_are_namespaced_by_pack() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let other = FindingEngine::new(policies(OTHER_PACK), routing(&["webhook"]));
    let own = "network-security--outbound-volume:host:10.0.0.13:rise";
    let long = "x".repeat(500);
    let cases = [
        (&e, own.to_string(), own.to_string()),
        (
            &e,
            "plain".to_string(),
            "network-security|plain".to_string(),
        ),
        (&other, own.to_string(), format!("deployment|{own}")),
    ];
    for (n, (eng, key, want)) in cases.into_iter().enumerate() {
        let id = match &run(eng, &store, &clock, &[obs(10 + n as u64, &key, 0)]).await[0] {
            Outcome::Created(id) => id.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(get(&store, &id).await.dedupe_key.as_str(), want);
    }
    let id = match &run(&e, &store, &clock, &[obs(20, &long, 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let k = get(&store, &id).await.dedupe_key;
    assert!(k.as_str().starts_with("network-security|sha256:"), "{k}");
}

#[tokio::test]
async fn c1_a_poisoned_finding_is_corrected_on_its_next_observation_without_a_delivery() {
    use sfd_contracts::Clock;
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = match &run(&permissive(), &store, &clock, &[in_2100(obs(1, "P", 0))]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        get(&store, &id)
            .await
            .last_observed_at
            .format("%Y")
            .to_string(),
        "2100"
    );
    let deliveries_before = outbox_all(&store).await.len();

    run(&e, &store, &clock, &[obs(2, "P", 10)]).await;
    let bound = clock.now() + chrono::Duration::minutes(5);
    let f = get(&store, &id).await;
    assert_eq!(
        f.last_observed_at, bound,
        "corrected to the clock plus max_future_skew"
    );
    assert!(f.first_observed_at <= f.last_observed_at);

    let mut conn = store.read().await.unwrap();
    let history = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    let repairs: Vec<_> = history
        .iter()
        .filter(|r| {
            r.actor
                == Some(RevisionActor::Engine {
                    component: Some(sfd_contracts::finding::OBSERVED_TIME_REPAIR_COMPONENT.into()),
                })
        })
        .collect();
    assert_eq!(repairs.len(), 1, "exactly one repair revision");
    let repair_rev = repairs[0].revision.revision;
    drop(conn);
    let after = outbox_all(&store).await;
    assert!(
        after.iter().all(|d| d.revision != repair_rev),
        "the repair revision is never delivered"
    );
    assert_eq!(
        after.len(),
        deliveries_before,
        "no delivery at all for this observation"
    );
    run(&e, &store, &clock, &[obs(3, "P", 11)]).await;
    let mut conn = store.read().await.unwrap();
    let again = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .iter()
        .filter(|r| r.revision.revision > repair_rev && r.actor == repairs[0].actor)
        .count();
    assert_eq!(again, 0);
}

#[tokio::test]
async fn c1_refusals_stale_recurrences_and_repairs_are_counted() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    assert_eq!(e.metrics(), sfd_findings::EngineMetrics::default());
    assert_eq!(
        run(&e, &store, &clock, &[in_2100(obs(1, "F", 0))]).await[0],
        Outcome::FutureRefused
    );
    let id = match &run(&e, &store, &clock, &[obs(2, "S", 10)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    ops.resolve(&tenant(), &id, 1, op()).await.unwrap();
    assert!(matches!(
        run(&e, &store, &clock, &[obs(3, "S", 5)]).await[0],
        Outcome::StaleIgnored(_)
    ));
    run(&permissive(), &store, &clock, &[in_2100(obs(4, "R1", 0))]).await;
    run(&e, &store, &clock, &[obs(5, "R1", 10)]).await;
    let r2 = match &run(&permissive(), &store, &clock, &[in_2100(obs(6, "R2", 0))]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let mut more = obs(7, "R2", 10);
    more.evidence_refs
        .push(sfd_contracts::EvidenceId::new("ev_more").unwrap());
    run(&permissive(), &store, &clock, &[more]).await;
    let mut conn = store.read().await.unwrap();
    let held = sfd_findings::read_ledger(&mut conn, &tenant(), &r2)
        .await
        .unwrap()
        .unwrap();
    assert!(held.pending.is_some(), "content held for its bucket");
    drop(conn);
    assert_eq!(
        e.metrics().observed_time_repairs,
        1,
        "the observation-path repair"
    );
    flush_all(&e, &store, &clock).await;
    assert_ne!(
        get(&store, &r2)
            .await
            .last_observed_at
            .format("%Y")
            .to_string(),
        "2100"
    );
    let m = e.metrics();
    assert_eq!(
        (m.future_refused, m.stale_ignored, m.observed_time_repairs),
        (1, 1, 2)
    );
    assert_eq!(
        engine(&["webhook"]).metrics(),
        sfd_findings::EngineMetrics::default()
    );
}
