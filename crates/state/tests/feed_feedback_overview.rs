//! Change feed, finding feedback and overview aggregates.

mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{DetectorId, FindingStatus, PackId, Severity, TenantId};
use sfd_state::*;

async fn read_all(store: &Store, t: &TenantId, cursor: u64) -> FeedRead {
    ChangeFeed::read_after(&mut store.read().await.unwrap(), t, cursor, 1000)
        .await
        .unwrap()
}

fn entries(read: &FeedRead) -> Vec<(u64, String, String)> {
    match read {
        FeedRead::Entries { entries, .. } => entries
            .iter()
            .map(|e| (e.seq, e.kind.clone(), e.subject_id.clone()))
            .collect(),
        other => panic!("expected entries, got {other:?}"),
    }
}

fn change(kind: &str, id: &str) -> NewChange {
    NewChange {
        kind: kind.into(),
        subject_type: "config".into(),
        subject_id: id.into(),
        revision: Some(1),
        pack_id: None,
        severity: None,
        status: None,
        entities: vec![],
        min_role: Role::Administrator,
        detail: json!({"comment": "x"}),
    }
}

#[tokio::test]
async fn finding_writes_append_to_the_feed_in_the_same_transaction() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let f = finding(&t, "f1", "k1", 10);

    {
        let mut tx = store.begin_write().await.unwrap();
        Findings::create(&mut tx, &t, &f).await.unwrap();
        let inside = ChangeFeed::read_after(&mut tx, &t, 0, 10).await.unwrap();
        assert_eq!(entries(&inside).len(), 1, "visible inside the transaction");
    }
    assert_eq!(entries(&read_all(&store, &t, 0).await), vec![]);
    assert_eq!(
        ChangeFeed::head(&mut store.read().await.unwrap(), &t)
            .await
            .unwrap(),
        0
    );

    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &f).await.unwrap();
    tx.commit().await.unwrap();
    let mut next = f.clone();
    let r2 = next
        .transition(FindingStatus::Acknowledged, at(20))
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 1, &next, &[r2])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut done = next.clone();
    let r3 = done
        .transition_by(
            FindingStatus::Resolved,
            at(30),
            sfd_contracts::finding::RevisionActor::Operator { id: "alice".into() },
        )
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update_attributed(&mut tx, &t, 2, &done, &[r3])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let read = read_all(&store, &t, 0).await;
    assert_eq!(
        entries(&read),
        vec![
            (1, "finding.created".into(), "fnd_f1".into()),
            (2, "finding.updated".into(), "fnd_f1".into()),
            (3, "finding.resolved".into(), "fnd_f1".into()),
        ]
    );
    let FeedRead::Entries {
        entries: es,
        next_cursor,
        head,
    } = read
    else {
        unreachable!()
    };
    assert_eq!((next_cursor, head), (3, 3));
    let last = &es[2];
    assert_eq!(last.revision, Some(3));
    assert_eq!(
        last.pack_id.as_ref().map(|p| p.as_str()),
        Some("network-security")
    );
    assert_eq!(last.severity, Some(Severity::High));
    assert_eq!(last.status.as_deref(), Some("resolved"));
    assert_eq!(last.entities, f.entities);
    assert_eq!(last.min_role, Role::Viewer);
    assert_eq!(last.detail["previous_status"], json!("acknowledged"));
    assert_eq!(last.detail["changes"][0]["change"], json!("status_changed"));
    assert_eq!(last.detail["changes"][0]["actor"], json!("operator"));
    assert_eq!(es[0].recorded_at, t0());

    assert_eq!(entries(&read_all(&store, &t, 2).await).len(), 1);
    assert_eq!(entries(&read_all(&store, &t, 3).await), vec![]);
    assert_eq!(
        entries(&read_all(&store, &tenant("other"), 0).await),
        vec![]
    );
}

#[tokio::test]
async fn feed_cursor_older_than_retention_is_reported() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    for i in 0..10 {
        let mut tx = store.begin_write().await.unwrap();
        ChangeFeed::append(
            &mut tx,
            &t,
            &change("config.committed", &format!("rev-{i}")),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        manual.advance_by(Duration::minutes(1));
    }
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        ChangeFeed::prune_to_count(&mut tx, &t, 6, 3).await.unwrap(),
        3
    );
    assert_eq!(
        ChangeFeed::prune_to_count(&mut tx, &t, 6, 3).await.unwrap(),
        1
    );
    assert_eq!(
        ChangeFeed::prune_to_count(&mut tx, &t, 6, 3).await.unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        ChangeFeed::oldest_retained(&mut r, &t).await.unwrap(),
        Some(5)
    );
    assert_eq!(ChangeFeed::head(&mut r, &t).await.unwrap(), 10);
    drop(r);

    assert_eq!(
        entries(&read_all(&store, &t, 4).await).first().map(|e| e.0),
        Some(5)
    );
    assert_eq!(
        read_all(&store, &t, 3).await,
        FeedRead::HistoryUnavailable {
            cursor: 3,
            oldest_retained: Some(5),
            head: 10
        }
    );
    assert!(matches!(
        read_all(&store, &t, 11).await,
        FeedRead::HistoryUnavailable { .. }
    ));
    let page = ChangeFeed::read_after(&mut store.read().await.unwrap(), &t, 4, 2)
        .await
        .unwrap();
    assert!(
        matches!(page, FeedRead::Entries { ref entries, next_cursor: 6, head: 10 } if entries.len() == 2)
    );

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        ChangeFeed::prune_older_than(&mut tx, &t, at(100), 100)
            .await
            .unwrap(),
        6
    );
    tx.commit().await.unwrap();
    assert_eq!(
        read_all(&store, &t, 9).await,
        FeedRead::HistoryUnavailable {
            cursor: 9,
            oldest_retained: None,
            head: 10
        }
    );
    assert_eq!(entries(&read_all(&store, &t, 10).await), vec![]);
    let mut tx = store.begin_write().await.unwrap();
    let e = ChangeFeed::append(&mut tx, &t, &change("config.committed", "rev-new"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(e.seq, 11);
    assert_eq!(entries(&read_all(&store, &t, 10).await).len(), 1);

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        ChangeFeed::append(&mut tx, &t, &change("Not Dotted", "x"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn feedback_is_append_only_audited_and_aggregated() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut fa = finding(&t, "a", "ka", 10);
    fa.finding_type = sfd_contracts::FindingType::new("security.port_scan").unwrap();
    let fb = finding(&t, "b", "kb", 10);
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &fa).await.unwrap();
    Findings::create(&mut tx, &t, &fb).await.unwrap();
    tx.commit().await.unwrap();

    let det = |s: &str| DetectorId::new(s).unwrap();
    let give =
        |finding: &sfd_contracts::Finding, verdict: Verdict, dets: Vec<DetectorId>| NewFeedback {
            finding_id: finding.finding_id.clone(),
            revision: 1,
            verdict,
            note: Some("checked with\nthe owner".into()),
            actor: "user:alice".into(),
            detector_ids: dets,
        };
    let mut tx = store.begin_write().await.unwrap();
    let first = FindingFeedback::record(
        &mut tx,
        &t,
        &give(&fa, Verdict::FalsePositive, vec![det("scan"), det("scan")]),
    )
    .await
    .unwrap();
    manual.advance_by(Duration::minutes(1));
    FindingFeedback::record(&mut tx, &t, &give(&fa, Verdict::Unsure, vec![det("scan")]))
        .await
        .unwrap();
    FindingFeedback::record(
        &mut tx,
        &t,
        &give(&fb, Verdict::TruePositive, vec![det("volume"), det("scan")]),
    )
    .await
    .unwrap();
    FindingFeedback::record(&mut tx, &t, &give(&fb, Verdict::BenignTruePositive, vec![]))
        .await
        .unwrap();
    // Revision must exist; finding must exist; note is bounded.
    assert!(
        FindingFeedback::record(
            &mut tx,
            &t,
            &NewFeedback {
                revision: 2,
                ..give(&fa, Verdict::Unsure, vec![])
            }
        )
        .await
        .is_err()
    );
    let mut missing = give(&fa, Verdict::Unsure, vec![]);
    missing.finding_id = sfd_contracts::FindingId::new("fnd_none").unwrap();
    assert!(matches!(
        FindingFeedback::record(&mut tx, &t, &missing)
            .await
            .unwrap_err(),
        StateError::NotFound { .. }
    ));
    let long = NewFeedback {
        note: Some("x".repeat(MAX_FEEDBACK_NOTE_BYTES + 1)),
        ..give(&fa, Verdict::Unsure, vec![])
    };
    assert!(FindingFeedback::record(&mut tx, &t, &long).await.is_err());
    tx.commit().await.unwrap();
    assert_eq!(first.detector_ids, vec![det("scan")], "deduplicated");

    let mut r = store.read().await.unwrap();
    let list = FindingFeedback::list_for_finding(&mut r, &t, &fa.finding_id)
        .await
        .unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0], first);
    assert_eq!(list[1].verdict, Verdict::Unsure);
    let still = Findings::get(&mut r, &t, &fa.finding_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((still.revision, still.status), (1, FindingStatus::Open));

    let by_type = FindingFeedback::aggregate(&mut r, &t, FeedbackGroupBy::FindingType, None, None)
        .await
        .unwrap();
    assert_eq!(by_type.len(), 2);
    assert_eq!(by_type[0].key, "security.port_scan");
    assert_eq!(
        (
            by_type[0].false_positive,
            by_type[0].unsure,
            by_type[0].total
        ),
        (1, 1, 2)
    );
    assert_eq!(
        (by_type[1].true_positive, by_type[1].benign_true_positive),
        (1, 1)
    );
    let by_det = FindingFeedback::aggregate(&mut r, &t, FeedbackGroupBy::Detector, None, None)
        .await
        .unwrap();
    assert_eq!(
        by_det
            .iter()
            .map(|c| (c.key.as_str(), c.total))
            .collect::<Vec<_>>(),
        [("scan", 3), ("volume", 1)]
    );
    let by_pack_late =
        FindingFeedback::aggregate(&mut r, &t, FeedbackGroupBy::Pack, Some(at(1)), None)
            .await
            .unwrap();
    assert_eq!(by_pack_late[0].total, 3, "time range filter");
    assert!(
        FindingFeedback::list_for_finding(&mut r, &tenant("other"), &fa.finding_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        FindingFeedback::aggregate(&mut r, &tenant("other"), FeedbackGroupBy::Pack, None, None)
            .await
            .unwrap()
            .is_empty()
    );
    let audits = AuditLog::list(&mut r, &t, 0, 100).await.unwrap();
    assert_eq!(
        audits
            .iter()
            .filter(|a| a.action == "finding.feedback")
            .count(),
        4
    );
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        FindingFeedback::record(&mut tx, &t, &give(&fb, Verdict::Unsure, vec![]))
            .await
            .unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert_eq!(
        FindingFeedback::list_for_finding(&mut r, &t, &fb.finding_id)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn overview_buckets_are_bounded_and_dense() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for (id, minute, sev, pack) in [
        ("a", 0, Severity::High, "net"),
        ("b", 9, Severity::Low, "net"),
        ("c", 10, Severity::High, "net"),
        ("d", 29, Severity::Critical, "identity"),
        ("e", 30, Severity::High, "net"),
    ] {
        let mut f = finding(&t, id, &format!("k-{id}"), minute);
        f.severity = sev;
        f.pack_id = PackId::new(pack).unwrap();
        Findings::create(&mut tx, &t, &f).await.unwrap();
    }
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let range = TimeRange::new(at(0), at(30)).unwrap();
    let buckets = Overview::findings_opened(&mut r, &t, range, Duration::minutes(10), None)
        .await
        .unwrap();
    assert_eq!(buckets.len(), 3);
    assert_eq!(buckets[0].start, at(0));
    assert_eq!(buckets[2].end, at(30));
    assert_eq!((buckets[0].counts.high, buckets[0].counts.low), (1, 1));
    assert_eq!(buckets[1].counts.high, 1);
    assert_eq!(
        (buckets[2].counts.critical, buckets[2].counts.total()),
        (1, 1)
    );
    let b = Overview::findings_opened(
        &mut r,
        &t,
        TimeRange::new(at(0), at(25)).unwrap(),
        Duration::minutes(10),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        (b.len(), b[2].start, b[2].end, b[2].counts.total()),
        (3, at(20), at(25), 0)
    );
    let b = Overview::findings_opened(
        &mut r,
        &t,
        range,
        Duration::minutes(30),
        Some(&PackId::new("identity").unwrap()),
    )
    .await
    .unwrap();
    assert_eq!((b.len(), b[0].counts.total()), (1, 1));
    let huge = TimeRange::new(at(0), at(0) + Duration::days(365)).unwrap();
    assert!(
        Overview::findings_opened(&mut r, &t, huge, Duration::minutes(1), None)
            .await
            .is_err()
    );
    assert!(
        Overview::findings_opened(&mut r, &t, range, Duration::milliseconds(500), None)
            .await
            .is_err()
    );
    assert!(
        Overview::findings_opened(&mut r, &tenant("other"), range, Duration::minutes(10), None)
            .await
            .unwrap()
            .iter()
            .all(|b| b.counts.total() == 0)
    );

    let recent = Overview::recent_findings(&mut r, &t, 2).await.unwrap();
    assert_eq!(
        recent
            .iter()
            .map(|f| f.finding_id.as_str())
            .collect::<Vec<_>>(),
        ["fnd_e", "fnd_d"]
    );
    assert_eq!(
        Overview::finding_counts(&mut r, &t)
            .await
            .unwrap()
            .iter()
            .map(|c| c.count)
            .sum::<u64>(),
        5
    );
    let failures = Overview::delivery_failures(&mut r, &t).await.unwrap();
    assert_eq!(
        (
            failures.dead_total,
            failures.pending_total,
            failures.sinks.len()
        ),
        (0, 0, 0)
    );
}
