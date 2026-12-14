//! Finding listing additions: synthetic-pack exclusion, confidence filter, severity order.

mod common;

use std::collections::HashSet;

use chrono::Duration;
use common::*;
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::{ConfidenceUpdate, FindingUpdate};
use sfd_contracts::{
    Confidence, ConfidenceLevel, Finding, FindingId, FindingStatus, PackId, Severity, TenantId,
};
use sfd_state::*;

fn test_pack() -> PackId {
    PackId::new("sfd-test").unwrap()
}

async fn create(store: &Store, f: &Finding) {
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &f.tenant_id, f).await.unwrap();
    tx.commit().await.unwrap();
}

async fn get(store: &Store, t: &TenantId, id: &str) -> Finding {
    Findings::get(
        &mut store.read().await.unwrap(),
        t,
        &FindingId::new(format!("fnd_{id}")).unwrap(),
    )
    .await
    .unwrap()
    .unwrap()
}

fn ids(items: &[Finding]) -> Vec<String> {
    items.iter().map(|f| f.finding_id.to_string()).collect()
}

#[tokio::test]
async fn synthetic_pack_is_excluded_from_every_listing_and_count() {
    let (_, store) = store().await;
    let t = tenant("acme");
    for (id, minute, pack) in [("a", 1, "net"), ("syn", 2, "sfd-test"), ("b", 3, "net")] {
        let mut f = finding(&t, id, &format!("k-{id}"), minute);
        f.pack_id = PackId::new(pack).unwrap();
        create(&store, &f).await;
    }
    let exclude = vec![test_pack()];
    let extras = FindingQueryExtras {
        exclude_pack_ids: exclude.clone(),
        ..Default::default()
    };
    let mut r = store.read().await.unwrap();
    for sort in [
        FindingSort::CreatedDesc,
        FindingSort::UpdatedDesc,
        FindingSort::SeverityDesc,
    ] {
        let page = Findings::list_with(
            &mut r,
            &t,
            &FindingFilter::default(),
            &extras,
            sort,
            None,
            100,
        )
        .await
        .unwrap();
        assert_eq!(ids(&page.items).len(), 2, "{sort:?}");
        assert!(!ids(&page.items).contains(&"fnd_syn".to_owned()));
    }
    assert_eq!(
        Findings::list(
            &mut r,
            &t,
            &FindingFilter::default(),
            FindingSort::CreatedDesc,
            None,
            100
        )
        .await
        .unwrap()
        .items
        .len(),
        3
    );
    let total = |c: &[FindingCount]| c.iter().map(|x| x.count).sum::<u64>();
    assert_eq!(total(&Findings::counts(&mut r, &t).await.unwrap()), 3);
    assert_eq!(
        total(
            &Findings::counts_excluding(&mut r, &t, &exclude)
                .await
                .unwrap()
        ),
        2
    );
    assert_eq!(
        total(&Overview::finding_counts(&mut r, &t).await.unwrap()),
        3
    );
    assert_eq!(
        total(
            &Overview::finding_counts_excluding(&mut r, &t, &exclude)
                .await
                .unwrap()
        ),
        2
    );
    assert_eq!(
        Overview::recent_findings(&mut r, &t, 10)
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        ids(
            &Overview::recent_findings_excluding(&mut r, &t, 10, &exclude)
                .await
                .unwrap()
        ),
        ["fnd_b", "fnd_a"]
    );
    let range = TimeRange::new(at(0), at(10)).unwrap();
    let opened = |b: &[TimeBucket]| b.iter().map(|x| x.counts.total()).sum::<u64>();
    assert_eq!(
        opened(
            &Overview::findings_opened(&mut r, &t, range, Duration::minutes(10), None)
                .await
                .unwrap()
        ),
        3
    );
    assert_eq!(
        opened(
            &Overview::findings_opened_excluding(
                &mut r,
                &t,
                range,
                Duration::minutes(10),
                None,
                &exclude
            )
            .await
            .unwrap()
        ),
        2
    );
}

async fn confidence_of(store: &Store, t: &TenantId, id: &str) -> Vec<ConfidenceLevel> {
    let mut r = store.read().await.unwrap();
    let mut found = Vec::new();
    for level in [
        ConfidenceLevel::Low,
        ConfidenceLevel::Medium,
        ConfidenceLevel::High,
    ] {
        let extras = FindingQueryExtras {
            confidence_levels: vec![level],
            ..Default::default()
        };
        let page = Findings::list_with(
            &mut r,
            t,
            &FindingFilter::default(),
            &extras,
            FindingSort::UpdatedDesc,
            None,
            100,
        )
        .await
        .unwrap();
        if ids(&page.items).contains(&format!("fnd_{id}")) {
            found.push(level);
        }
    }
    found
}

#[tokio::test]
async fn confidence_column_follows_create_update_reopen_and_apply_update() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut f = finding(&t, "a", "k-a", 1);
    create(&store, &f).await;
    let mut low = finding(&t, "b", "k-b", 2);
    low.confidence = Confidence::uncalibrated(ConfidenceLevel::Low);
    create(&store, &low).await;
    assert_eq!(
        confidence_of(&store, &t, "a").await,
        [ConfidenceLevel::Medium]
    );
    assert_eq!(confidence_of(&store, &t, "b").await, [ConfidenceLevel::Low]);

    let rev = f
        .apply_update(
            FindingUpdate {
                confidence: Some(ConfidenceUpdate {
                    to: Confidence::uncalibrated(ConfidenceLevel::High),
                    reason: "corroborated by a second source".into(),
                    evidence_refs: vec![],
                }),
                ..Default::default()
            },
            at(5),
        )
        .unwrap()
        .expect("confidence changed");
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 1, &f, &[rev]).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        confidence_of(&store, &t, "a").await,
        [ConfidenceLevel::High]
    );

    let mut g = get(&store, &t, "a").await;
    let r1 = g.transition(FindingStatus::Resolved, at(6)).unwrap();
    let r2 = g.transition(FindingStatus::Open, at(7)).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 2, &g, &[r1, r2])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        confidence_of(&store, &t, "a").await,
        [ConfidenceLevel::High]
    );
    let mut h = get(&store, &t, "a").await;
    let rev = h
        .apply_update(
            FindingUpdate {
                confidence: Some(ConfidenceUpdate {
                    to: Confidence::uncalibrated(ConfidenceLevel::Low),
                    reason: "source retracted".into(),
                    evidence_refs: vec![],
                }),
                ..Default::default()
            },
            at(8),
        )
        .unwrap()
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 4, &h, &[rev]).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(confidence_of(&store, &t, "a").await, [ConfidenceLevel::Low]);
    let mut r = store.read().await.unwrap();
    let extras = FindingQueryExtras {
        confidence_levels: vec![ConfidenceLevel::Low],
        ..Default::default()
    };
    let filter = FindingFilter {
        statuses: vec![FindingStatus::Open],
        ..Default::default()
    };
    let page = Findings::list_with(
        &mut r,
        &t,
        &filter,
        &extras,
        FindingSort::UpdatedDesc,
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(ids(&page.items), ["fnd_a", "fnd_b"]);
}

#[tokio::test]
async fn severity_order_by_rank_with_stable_keyset_pages() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let sevs = [
        Severity::Low,
        Severity::Critical,
        Severity::Info,
        Severity::High,
        Severity::Medium,
    ];
    for n in 0..15 {
        let mut f = finding(&t, &format!("f{n:02}"), &format!("k{n}"), n);
        f.severity = sevs[n as usize % 5];
        create(&store, &f).await;
        manual.advance_by(Duration::minutes(1));
    }
    let mut r = store.read().await.unwrap();
    let all = Findings::list_with(
        &mut r,
        &t,
        &FindingFilter::default(),
        &FindingQueryExtras::default(),
        FindingSort::SeverityDesc,
        None,
        100,
    )
    .await
    .unwrap()
    .items;
    let ranks: Vec<Severity> = all.iter().map(|f| f.severity).collect();
    let mut sorted = ranks.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(ranks, sorted, "severity rank order, not alphabetical");
    for w in all.windows(2) {
        if w[0].severity == w[1].severity {
            assert!(
                w[0].updated_at.unwrap_or(w[0].created_at)
                    >= w[1].updated_at.unwrap_or(w[1].created_at)
            );
        }
    }
    drop(r);

    let mut seen = Vec::new();
    let mut touched = HashSet::new();
    let mut after: Option<FindingListCursor> = None;
    let mut round = 0;
    loop {
        let page = {
            let mut r = store.read().await.unwrap();
            Findings::list_with(
                &mut r,
                &t,
                &FindingFilter::default(),
                &FindingQueryExtras::default(),
                FindingSort::SeverityDesc,
                after.as_ref(),
                4,
            )
            .await
            .unwrap()
        };
        seen.extend(ids(&page.items));
        let victim = format!("f{:02}", (round * 4 + 1) % 15);
        let mut v = get(&store, &t, &victim).await;
        if v.status == FindingStatus::Open {
            manual.advance_by(Duration::minutes(1));
            let rev = v
                .transition(FindingStatus::Acknowledged, manual_now(&manual))
                .unwrap();
            let mut tx = store.begin_write().await.unwrap();
            Findings::update(&mut tx, &t, v.revision - 1, &v, &[rev])
                .await
                .unwrap();
            tx.commit().await.unwrap();
            touched.insert(format!("fnd_{victim}"));
        }
        round += 1;
        match page.next {
            Some(c) => {
                assert!(c.severity.is_some());
                after = Some(c);
            }
            None => break,
        }
    }
    let unique: HashSet<_> = seen.iter().cloned().collect();
    assert_eq!(unique.len(), seen.len(), "no duplicates");
    for f in &all {
        let id = f.finding_id.to_string();
        if !touched.contains(&id) {
            assert!(unique.contains(&id), "{id} missing");
        }
    }

    let mut r = store.read().await.unwrap();
    let first = Findings::list(
        &mut r,
        &t,
        &FindingFilter::default(),
        FindingSort::SeverityDesc,
        None,
        3,
    )
    .await
    .unwrap();
    assert_eq!(first.items.len(), 3);
    let err = Findings::list(
        &mut r,
        &t,
        &FindingFilter::default(),
        FindingSort::SeverityDesc,
        first.next.as_ref(),
        3,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)));
}

fn manual_now(m: &sfd_contracts::ManualClock) -> chrono::DateTime<chrono::Utc> {
    use sfd_contracts::Clock;
    m.now()
}
