mod common;

use common::*;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{FindingId, FindingStatus};
use sfd_findings::{
    DeliveryAdmin, ExternalAction, ExternalReport, ExternalSubject, FindingLedger, FindingOps,
    OperatorAction, ReconcileOutcome, RetryOutcome, read_ledger,
};
use sfd_state::{ChangeFeed, Findings, KvExpect, KvState, Outbox, OutboxState, Store};

fn op() -> RevisionActor {
    RevisionActor::Operator { id: "alice".into() }
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    finding: sfd_contracts::Finding,
    history: usize,
    outbox: Vec<(String, OutboxState)>,
    feed_head: u64,
    ledger: Option<FindingLedger>,
}

async fn snapshot(store: &Store, id: &FindingId) -> Snapshot {
    let mut conn = store.read().await.unwrap();
    Snapshot {
        finding: Findings::get(&mut conn, &tenant(), id)
            .await
            .unwrap()
            .unwrap(),
        history: Findings::history(&mut conn, &tenant(), id)
            .await
            .unwrap()
            .len(),
        outbox: outbox_all(store)
            .await
            .into_iter()
            .map(|d| (d.event_id, d.state))
            .collect(),
        feed_head: ChangeFeed::head(&mut conn, &tenant()).await.unwrap(),
        ledger: read_ledger(&mut conn, &tenant(), id).await.unwrap(),
    }
}

async fn finding_with_pending(
    store: &Store,
    clock: &sfd_contracts::ManualClock,
) -> (sfd_findings::FindingEngine, FindingId) {
    let e = engine(&["webhook", "pagerduty"]);
    let id = match &run(&e, store, clock, &[obs(1, "k1", 0)]).await[0] {
        sfd_findings::Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    run(&e, store, clock, &[obs(2, "k1", 1)]).await;
    let mut conn = store.read().await.unwrap();
    let l = read_ledger(&mut conn, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert!(l.pending.is_some());
    (e, id)
}

#[tokio::test]
async fn apply_in_rolled_back_leaves_nothing_and_commits_atomically_with_the_callers_writes() {
    let (store, clock) = store().await;
    let (e, id) = finding_with_pending(&store, &clock).await;
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let before = snapshot(&store, &id).await;

    let mut tx = store.begin_write().await.unwrap();
    let f = ops
        .apply_in(
            &mut tx,
            &tenant(),
            &id,
            1,
            OperatorAction::Acknowledge,
            op(),
        )
        .await
        .unwrap();
    assert_eq!((f.status, f.revision), (FindingStatus::Acknowledged, 3));
    tx.rollback().await.unwrap();
    assert_eq!(snapshot(&store, &id).await, before);

    let mut tx = store.begin_write().await.unwrap();
    ops.apply_in(
        &mut tx,
        &tenant(),
        &id,
        1,
        OperatorAction::Acknowledge,
        op(),
    )
    .await
    .unwrap();
    KvState::put(
        &mut tx,
        &tenant(),
        "api.idempotency",
        "req-1",
        b"done",
        KvExpect::Absent,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let after = snapshot(&store, &id).await;
    assert_eq!(
        (after.finding.status, after.finding.revision),
        (FindingStatus::Acknowledged, 3)
    );
    assert!(after.ledger.unwrap().pending.is_none());
    assert_eq!(after.outbox.len(), before.outbox.len() + 4);
    assert!(
        after.feed_head > before.feed_head,
        "storage wrote change-feed entries"
    );
    let mut conn = store.read().await.unwrap();
    assert!(
        KvState::get(&mut conn, &tenant(), "api.idempotency", "req-1")
            .await
            .unwrap()
            .is_some()
    );
    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        ops.apply_in(&mut tx, &tenant(), &id, 1, OperatorAction::Resolve, op())
            .await,
        Err(sfd_findings::LifecycleError::RevisionConflict { actual: 3, .. })
    ));
}

#[tokio::test]
async fn reconcile_external_in_follows_the_callers_transaction() {
    let (store, clock) = store().await;
    let (e, id) = finding_with_pending(&store, &clock).await;
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let report = ExternalReport {
        sink_id: sink("pagerduty"),
        subject: ExternalSubject::Finding(id.clone()),
        action: ExternalAction::Resolved,
        observed_revision: Some(1),
        channel: "returned-finding".into(),
        origin: Some(sfd_findings::VerifiedOrigin::authenticated_for(
            sink("pagerduty"),
            "hmac-sha256+nonce",
        )),
    };
    let before = snapshot(&store, &id).await;
    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        ops.reconcile_external_in(&mut tx, &tenant(), &report)
            .await
            .unwrap(),
        ReconcileOutcome::Applied(_)
    ));
    drop(tx);
    assert_eq!(snapshot(&store, &id).await, before);

    let mut tx = store.begin_write().await.unwrap();
    ops.reconcile_external_in(&mut tx, &tenant(), &report)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let after = snapshot(&store, &id).await;
    assert_eq!(after.finding.status, FindingStatus::Resolved);
    let resolved: Vec<_> = outbox_all(&store)
        .await
        .into_iter()
        .filter(|d| d.event_type == "finding.resolved")
        .map(|d| d.sink_id.to_string())
        .collect();
    assert_eq!(resolved, ["webhook"]);
}

#[tokio::test]
async fn retry_dead_in_follows_the_callers_transaction() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    run(&e, &store, &clock, &[obs(1, "k1", 0)]).await;
    let d = outbox_all(&store).await.remove(0);
    let mut tx = store.begin_write().await.unwrap();
    let c = Outbox::claim(
        &mut tx,
        &tenant(),
        "w",
        None,
        chrono::Duration::minutes(2),
        1,
    )
    .await
    .unwrap();
    Outbox::dead_letter(
        &mut tx,
        &tenant(),
        &d.event_id,
        c[0].lease.as_ref().unwrap(),
        "x",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        DeliveryAdmin::retry_dead_in(&mut tx, &tenant(), &d.event_id, "alice")
            .await
            .unwrap(),
        RetryOutcome::Requeued
    );
    tx.rollback().await.unwrap();
    let state = |s: &Store| {
        let s = s.clone();
        let id = d.event_id.clone();
        async move {
            let mut conn = s.read().await.unwrap();
            Outbox::get(&mut conn, &tenant(), &id)
                .await
                .unwrap()
                .unwrap()
                .state
        }
    };
    assert_eq!(state(&store).await, OutboxState::Dead);
    let mut tx = store.begin_write().await.unwrap();
    DeliveryAdmin::retry_dead_in(&mut tx, &tenant(), &d.event_id, "alice")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(state(&store).await, OutboxState::Pending);
}
