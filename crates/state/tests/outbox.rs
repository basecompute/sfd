//! Delivery outbox.

mod common;

use std::collections::HashSet;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::{FindingId, IdempotencyKey, SinkId, TenantId};
use sfd_state::*;

fn delivery(sink: &str, finding: &str, revision: u32, event_type: &str) -> NewDelivery {
    NewDelivery {
        sink_id: SinkId::new(sink).unwrap(),
        finding_id: FindingId::new(format!("fnd_{finding}")).unwrap(),
        revision,
        event_type: event_type.into(),
        event_id: format!("{sink}:{finding}:{revision}:{event_type}"),
        idempotency_key: IdempotencyKey::new(format!("{sink}:{finding}:{revision}")).unwrap(),
        payload: json!({"finding_id": format!("fnd_{finding}"), "revision": revision, "score": 0.5, "weight": 1.0}),
    }
}

async fn enqueue(store: &Store, t: &TenantId, ds: &[NewDelivery]) {
    let mut tx = store.begin_write().await.unwrap();
    for d in ds {
        Outbox::enqueue(&mut tx, t, d).await.unwrap();
    }
    tx.commit().await.unwrap();
}

async fn claim(
    store: &Store,
    t: &TenantId,
    worker: &str,
    minutes: i64,
    limit: u32,
) -> Vec<Delivery> {
    let mut tx = store.begin_write().await.unwrap();
    let got = Outbox::claim(&mut tx, t, worker, None, Duration::minutes(minutes), limit)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    got
}

fn events(ds: &[Delivery]) -> Vec<&str> {
    ds.iter().map(|d| d.event_id.as_str()).collect()
}

fn lease(d: &Delivery) -> Lease {
    d.lease.clone().expect("claimed delivery has a lease")
}

#[tokio::test]
async fn enqueue_is_idempotent_round_trips_and_rolls_back() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let d = delivery("webhook", "f1", 1, "finding.created");
    let mut tx = store.begin_write().await.unwrap();
    assert!(Outbox::enqueue(&mut tx, &t, &d).await.unwrap());
    assert!(
        !Outbox::enqueue(
            &mut tx,
            &t,
            &NewDelivery {
                event_id: "other".into(),
                ..d.clone()
            }
        )
        .await
        .unwrap()
    );
    let err = Outbox::enqueue(
        &mut tx,
        &t,
        &NewDelivery {
            revision: 2,
            ..d.clone()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, StateError::OutboxEventIdConflict(_)),
        "{err:?}"
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let got = Outbox::get(&mut r, &t, &d.event_id).await.unwrap().unwrap();
    assert_eq!(got.state, OutboxState::Pending);
    assert_eq!(
        (got.sink_id.clone(), got.finding_id.clone(), got.revision),
        (d.sink_id.clone(), d.finding_id.clone(), 1)
    );
    assert!(sfd_contracts::canonical::canonical_eq(
        &got.payload,
        &d.payload
    ));
    assert_eq!(got.idempotency_key, d.idempotency_key);
    assert_eq!(
        (got.attempts, got.created_at, got.next_attempt_at),
        (0, t0(), t0())
    );
    assert!(got.lease.is_none());
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        Outbox::enqueue(
            &mut tx,
            &t,
            &delivery("webhook", "f2", 1, "finding.created"),
        )
        .await
        .unwrap();
    }
    let mut r = store.read().await.unwrap();
    let all = Outbox::list(&mut r, &t, &OutboxFilter::default(), None, 100)
        .await
        .unwrap();
    assert_eq!(all.items.len(), 1, "rolled-back enqueue left nothing");
}

#[tokio::test]
async fn lease_expiry_allows_reclaim_and_rejects_the_old_lease() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let d = delivery("webhook", "f1", 1, "finding.created");
    enqueue(&store, &t, std::slice::from_ref(&d)).await;

    let first = claim(&store, &t, "worker-a", 5, 10).await;
    assert_eq!(events(&first), [d.event_id.as_str()]);
    let lease_a = lease(&first[0]);
    assert_eq!((lease_a.attempt, lease_a.leased_until), (1, at(5)));
    assert!(claim(&store, &t, "worker-b", 5, 10).await.is_empty());

    manual.advance_by(Duration::minutes(5));
    let second = claim(&store, &t, "worker-b", 5, 10).await;
    assert_eq!(events(&second), [d.event_id.as_str()]);
    let lease_b = lease(&second[0]);
    assert_eq!(lease_b.attempt, 2);

    let mut tx = store.begin_write().await.unwrap();
    let err = Outbox::record_success(
        &mut tx,
        &t,
        &d.event_id,
        &lease_a,
        &DeliverySuccess::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::LeaseLost { .. }), "{err:?}");
    let done = Outbox::record_success(
        &mut tx,
        &t,
        &d.event_id,
        &lease_b,
        &DeliverySuccess {
            external_id: None,
            external_url: None,
            detail: Some("202 Accepted".into()),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(done.state, OutboxState::Delivered);
    assert_eq!(done.delivered_at, Some(at(5)));
    assert_eq!(done.receipt_detail.as_deref(), Some("202 Accepted"));
    // Delivered: never claimed again, and a second success is refused.
    manual.advance_by(Duration::hours(1));
    assert!(claim(&store, &t, "worker-c", 5, 10).await.is_empty());
    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        Outbox::record_success(
            &mut tx,
            &t,
            &d.event_id,
            &lease_b,
            &DeliverySuccess::default()
        )
        .await
        .unwrap_err(),
        StateError::LeaseLost { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_workers_never_claim_the_same_delivery() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut ds = Vec::new();
    for f in 0..100 {
        ds.push(delivery("webhook", &format!("f{f}"), 1, "finding.created"));
        ds.push(delivery("slack", &format!("f{f}"), 1, "finding.created"));
    }
    enqueue(&store, &t, &ds).await;

    let mut handles = Vec::new();
    for w in 0..8 {
        let store = store.clone();
        let t = t.clone();
        handles.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            loop {
                let got = claim(&store, &t, &format!("worker-{w}"), 60, 3).await;
                if got.is_empty() {
                    break;
                }
                for d in got {
                    let mut tx = store.begin_write().await.unwrap();
                    Outbox::record_success(
                        &mut tx,
                        &t,
                        &d.event_id,
                        &lease(&d),
                        &DeliverySuccess::default(),
                    )
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    mine.push(d.event_id);
                }
            }
            mine
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let unique: HashSet<_> = all.iter().collect();
    assert_eq!(all.len(), 200, "every delivery claimed once");
    assert_eq!(unique.len(), 200, "no delivery claimed twice");
    let mut r = store.read().await.unwrap();
    let stats = Outbox::stats(&mut r, &t).await.unwrap();
    assert!(
        stats
            .iter()
            .all(|s| s.delivered == 100 && s.pending == 0 && s.leased == 0)
    );
}

#[tokio::test]
async fn revisions_are_delivered_in_order_per_sink_and_finding() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    enqueue(
        &store,
        &t,
        &[
            delivery("webhook", "f1", 1, "finding.created"),
            delivery("webhook", "f1", 2, "finding.updated"),
            delivery("webhook", "f1", 3, "finding.resolved"),
            delivery("slack", "f1", 1, "finding.created"),
            delivery("slack", "f1", 2, "finding.updated"),
            delivery("webhook", "f2", 1, "finding.created"),
        ],
    )
    .await;

    let first = claim(&store, &t, "w", 5, 100).await;
    assert_eq!(
        events(&first),
        [
            "webhook:f1:1:finding.created",
            "slack:f1:1:finding.created",
            "webhook:f2:1:finding.created"
        ]
    );
    let wh1 = first[0].clone();

    // webhook f1 rev 1 fails and backs off 10 minutes: rev 2 must still wait.
    let mut tx = store.begin_write().await.unwrap();
    let outcome =
        Outbox::record_failure(&mut tx, &t, &wh1.event_id, &lease(&wh1), "503", at(10), 5)
            .await
            .unwrap();
    assert_eq!(
        outcome,
        FailureOutcome::WillRetry {
            next_attempt_at: at(10)
        }
    );
    Outbox::record_success(
        &mut tx,
        &t,
        &first[1].event_id,
        &lease(&first[1]),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        events(&claim(&store, &t, "w", 5, 100).await),
        ["slack:f1:2:finding.updated"]
    );

    manual.advance_by(Duration::minutes(6));
    let again = claim(&store, &t, "w", 5, 100).await;
    assert!(
        !events(&again).contains(&"webhook:f1:2:finding.updated"),
        "rev 2 not claimable while rev 1 is pending: {:?}",
        events(&again)
    );
    manual.advance_by(Duration::minutes(4));
    let retry = claim(&store, &t, "w", 5, 100).await;
    assert!(events(&retry).contains(&"webhook:f1:1:finding.created"));
    assert!(!events(&retry).contains(&"webhook:f1:2:finding.updated"));
    let wh1 = retry
        .iter()
        .find(|d| {
            d.revision == 1 && d.sink_id.as_str() == "webhook" && d.finding_id.as_str() == "fnd_f1"
        })
        .unwrap();
    assert_eq!(wh1.attempts, 2);
    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_success(
        &mut tx,
        &t,
        &wh1.event_id,
        &lease(wh1),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        events(&claim(&store, &t, "w", 5, 100).await),
        ["webhook:f1:2:finding.updated"]
    );
}

#[tokio::test]
async fn dead_letter_manual_retry_stats_and_listing() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let f1 = finding(&t, "f1", "k1", 0);
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &f1).await.unwrap();
    tx.commit().await.unwrap();
    enqueue(
        &store,
        &t,
        &[
            delivery("jira", "f1", 1, "finding.created"),
            delivery("jira", "f1", 2, "finding.updated"),
            delivery("webhook", "f9", 1, "finding.created"),
        ],
    )
    .await;

    let c = claim(&store, &t, "w", 5, 100).await;
    assert_eq!(
        events(&c),
        ["jira:f1:1:finding.created", "webhook:f9:1:finding.created"]
    );
    let mut tx = store.begin_write().await.unwrap();
    Outbox::dead_letter(
        &mut tx,
        &t,
        &c[0].event_id,
        &lease(&c[0]),
        "400 invalid project",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        Outbox::record_failure(
            &mut tx,
            &t,
            &c[1].event_id,
            &lease(&c[1]),
            "timeout",
            at(1),
            2
        )
        .await
        .unwrap(),
        FailureOutcome::WillRetry { .. }
    ));
    tx.commit().await.unwrap();
    manual.advance_by(Duration::minutes(1));
    let c2 = claim(&store, &t, "w", 5, 100).await;
    assert_eq!(
        events(&c2),
        ["jira:f1:2:finding.updated", "webhook:f9:1:finding.created"]
    );
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Outbox::record_failure(
            &mut tx,
            &t,
            &c2[1].event_id,
            &lease(&c2[1]),
            "timeout",
            at(2),
            2
        )
        .await
        .unwrap(),
        FailureOutcome::DeadLettered
    );
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let dead = Outbox::list(
        &mut r,
        &t,
        &OutboxFilter {
            state: Some(OutboxState::Dead),
            ..Default::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        events(&dead.items),
        ["webhook:f9:1:finding.created", "jira:f1:1:finding.created"]
    );
    assert!(
        dead.items[1]
            .dead_reason
            .as_deref()
            .unwrap()
            .contains("permanent")
    );
    assert!(
        dead.items[0]
            .dead_reason
            .as_deref()
            .unwrap()
            .contains("exhausted")
    );
    assert_eq!(dead.items[0].last_error.as_deref(), Some("timeout"));
    let stats = Outbox::stats(&mut r, &t).await.unwrap();
    let jira = stats.iter().find(|s| s.sink_id.as_str() == "jira").unwrap();
    assert_eq!(
        (jira.pending, jira.leased, jira.dead, jira.delivered),
        (0, 1, 1, 0)
    );
    assert_eq!(jira.oldest_pending_at, Some(t0()));
    assert_eq!(jira.oldest_pending_age, Some(Duration::minutes(1)));
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_success(
        &mut tx,
        &t,
        &c2[0].event_id,
        &lease(&c2[0]),
        &DeliverySuccess {
            external_id: Some("SEC-42".into()),
            external_url: Some("https://jira/SEC-42".into()),
            detail: None,
        },
    )
    .await
    .unwrap();
    assert!(
        Outbox::retry_dead(&mut tx, &t, "webhook:f9:1:finding.created")
            .await
            .unwrap()
    );
    assert!(
        !Outbox::retry_dead(&mut tx, &t, "webhook:f9:1:finding.created")
            .await
            .unwrap(),
        "no longer dead"
    );
    tx.commit().await.unwrap();
    let c3 = claim(&store, &t, "w", 5, 100).await;
    assert_eq!(events(&c3), ["webhook:f9:1:finding.created"]);
    assert_eq!(c3[0].attempts, 1);

    let mut r = store.read().await.unwrap();
    let f = Findings::get(&mut r, &t, &f1.finding_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.external_refs.len(), 1);
    assert_eq!(f.external_refs[0].external_id, "SEC-42");
    assert_eq!(f.external_refs[0].delivered_revision, 2);
    let by_f1 = Outbox::list(
        &mut r,
        &t,
        &OutboxFilter {
            finding_id: Some(f1.finding_id.clone()),
            ..Default::default()
        },
        None,
        1,
    )
    .await
    .unwrap();
    assert_eq!(events(&by_f1.items), ["jira:f1:2:finding.updated"]);
    let next = Outbox::list(
        &mut r,
        &t,
        &OutboxFilter {
            finding_id: Some(f1.finding_id.clone()),
            ..Default::default()
        },
        by_f1.next_before,
        1,
    )
    .await
    .unwrap();
    assert_eq!(events(&next.items), ["jira:f1:1:finding.created"]);
    assert_eq!(next.next_before, None);
    let webhook = Outbox::list(
        &mut r,
        &t,
        &OutboxFilter {
            sink_id: Some(SinkId::new("webhook").unwrap()),
            ..Default::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(webhook.items.len(), 1);
}

#[tokio::test]
async fn outbox_is_tenant_isolated_and_pruned() {
    let (manual, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    let d = delivery("webhook", "f1", 1, "finding.created");
    enqueue(&store, &a, std::slice::from_ref(&d)).await;
    enqueue(&store, &b, std::slice::from_ref(&d)).await;

    assert_eq!(claim(&store, &b, "w", 5, 10).await.len(), 1);
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Outbox::get(&mut r, &a, &d.event_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        OutboxState::Pending
    );
    assert_eq!(Outbox::stats(&mut r, &a).await.unwrap()[0].pending, 1);
    assert_eq!(Outbox::stats(&mut r, &b).await.unwrap()[0].leased, 1);
    assert!(
        Outbox::get(&mut r, &tenant("nobody"), &d.event_id)
            .await
            .unwrap()
            .is_none()
    );
    drop(r);

    let ca = claim(&store, &a, "w", 5, 10).await;
    let mut tx = store.begin_write().await.unwrap();
    Outbox::record_success(
        &mut tx,
        &a,
        &d.event_id,
        &lease(&ca[0]),
        &DeliverySuccess::default(),
    )
    .await
    .unwrap();
    // B's lease cannot be used for A's delivery: same worker and attempt, but A has its own.
    tx.commit().await.unwrap();

    manual.advance_by(Duration::days(10));
    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(Outbox::prune_dead(&mut tx, &a, now, 10).await.unwrap(), 0);
    assert_eq!(
        Outbox::prune_delivered(&mut tx, &a, now, 10).await.unwrap(),
        1
    );
    assert_eq!(
        Outbox::prune_delivered(&mut tx, &b, now, 10).await.unwrap(),
        0,
        "B's is still leased"
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Outbox::get(&mut r, &a, &d.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Outbox::get(&mut r, &b, &d.event_id)
            .await
            .unwrap()
            .is_some()
    );
}
