//! Incidents (migration 0020): deterministic linking of open findings.

mod common;

use chrono::Duration;
use common::{at, entity, evidence, finding, store, tenant};
use serde_json::json;
use sfd_contracts::common::EntityRef;
use sfd_contracts::finding::{
    Disposition, DispositionBasis, DispositionKind, DispositionSource, DispositionState,
    FindingPriority,
};
use sfd_contracts::{
    ChangeKind, Classification, EffectiveClassification, EvidenceId, Finding, FindingStatus,
    ManualClock, PackId, Severity, SharedClock, SourceId, StageId, TenantId,
};
use sfd_state::retention::{PurgeOptions, purge_entity};
use sfd_state::{
    EvidenceStore, Findings, IncidentSettings, Incidents, LinkKind, LinkOutcome, Store,
};
use std::sync::Arc;

struct Spec<'a> {
    id: &'a str,
    pack: &'a str,
    entities: Vec<EntityRef>,
    evidence: Option<&'a str>,
    window: (i64, i64),
}

fn spec<'a>(id: &'a str, host: &str, window: (i64, i64)) -> Spec<'a> {
    Spec {
        id,
        pack: "network-security",
        entities: vec![entity("host", host)],
        evidence: None,
        window,
    }
}

fn build(t: &TenantId, s: &Spec<'_>) -> Finding {
    let mut f = finding(t, s.id, &format!("d:{}", s.id), s.window.1);
    f.pack_id = PackId::new(s.pack).unwrap();
    f.entities = s.entities.clone();
    f.first_observed_at = at(s.window.0);
    f.last_observed_at = at(s.window.1);
    f.classification = Classification::Internal;
    if s.evidence.is_some() {
        f.evidence_refs = vec![EvidenceId::new(format!("ev_{}", s.id)).unwrap()];
    }
    f
}

async fn put(store: &Store, t: &TenantId, s: &Spec<'_>) -> LinkOutcome {
    let f = build(t, s);
    let mut tx = store.begin_write().await.unwrap();
    if let Some(text) = s.evidence {
        EvidenceStore::insert(
            &mut tx,
            t,
            &evidence(t, s.id, 0, Some(json!({"log": text}))),
        )
        .await
        .unwrap();
    }
    Findings::create(&mut tx, t, &f).await.unwrap();
    let out = Incidents::on_finding_write(&mut tx, t, &f).await.unwrap();
    tx.commit().await.unwrap();
    out
}

async fn rewrite(store: &Store, t: &TenantId, f: &Finding) -> LinkOutcome {
    let mut tx = store.begin_write().await.unwrap();
    let mut f = f.clone();
    let expected = f.revision;
    let rev = f
        .apply_update(
            sfd_contracts::finding::FindingUpdate {
                last_observed_at: Some(f.last_observed_at + Duration::seconds(1)),
                ..Default::default()
            },
            at(1),
        )
        .unwrap();
    if let Some(rev) = rev {
        Findings::update(&mut tx, t, expected, &f, &[rev])
            .await
            .unwrap();
    }
    let out = Incidents::on_finding_write(&mut tx, t, &f).await.unwrap();
    tx.commit().await.unwrap();
    out
}

const DAY: i64 = 24 * 60;

#[tokio::test]
async fn findings_are_linked_by_a_shared_entity_or_indicator_inside_the_window() {
    let table: Vec<(&str, Spec<'_>, Option<LinkKind>)> = vec![
        (
            "same entity, same pack",
            spec("b", "db-01", (30, 40)),
            Some(LinkKind::SharedEntity),
        ),
        (
            "same entity, another pack",
            Spec {
                pack: "ai-operations",
                ..spec("b", "db-01", (30, 40))
            },
            Some(LinkKind::SharedEntity),
        ),
        (
            "same indicator, other entity and pack",
            Spec {
                pack: "compute-infrastructure",
                evidence: Some("connection to 203.0.113.9 refused"),
                ..spec("b", "web-07", (30, 40))
            },
            Some(LinkKind::SharedIndicator),
        ),
        (
            "starts exactly one window after the first ended",
            spec("b", "db-01", (20 + DAY, 30 + DAY)),
            Some(LinkKind::SharedEntity),
        ),
        (
            "starts one minute past the window",
            spec("b", "db-01", (21 + DAY, 30 + DAY)),
            None,
        ),
        (
            "ended more than a window before the first began",
            spec("b", "db-01", (-DAY - 30, 9 - DAY)),
            None,
        ),
        ("nothing shared", spec("b", "web-07", (30, 40)), None),
    ];
    for (name, second, want) in table {
        let (_clock, store) = store().await;
        let t = tenant("acme");
        let first = Spec {
            evidence: Some("10 MiB sent to 203.0.113.9"),
            ..spec("a", "db-01", (10, 20))
        };
        assert_eq!(
            put(&store, &t, &first).await,
            LinkOutcome::default(),
            "{name}"
        );
        let out = put(&store, &t, &second).await;
        let mut r = store.read().await.unwrap();
        match want {
            None => {
                assert_eq!(out, LinkOutcome::default(), "{name}");
                assert!(
                    Incidents::list(&mut r, &t, None, None, 10)
                        .await
                        .unwrap()
                        .items
                        .is_empty(),
                    "{name}"
                );
            }
            Some(kind) => {
                assert!(out.joined && out.created, "{name}: {out:?}");
                let id = out.incident_id.clone().unwrap();
                assert_eq!(id, "inc_a", "{name}: the lowest finding id founds it");
                let d = Incidents::get(&mut r, &t, &id, None)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(d.members.len(), 2, "{name}");
                let a = d
                    .members
                    .iter()
                    .find(|m| m.finding_id.as_str() == "fnd_a")
                    .unwrap();
                let b = d
                    .members
                    .iter()
                    .find(|m| m.finding_id.as_str() == "fnd_b")
                    .unwrap();
                let (origin, joined) = if a.first_activity <= b.first_activity {
                    (a, b)
                } else {
                    (b, a)
                };
                assert_eq!(origin.reason.kind, LinkKind::Origin, "{name}");
                assert_eq!(joined.reason.kind, kind, "{name}");
                assert!(!joined.reason.keys.is_empty(), "{name}");
                assert_eq!(
                    d.incident.packs.len(),
                    usize::from(a.pack_id != b.pack_id) + 1
                );
                assert_eq!(
                    Incidents::of_finding(&mut r, &t, &b.finding_id, None)
                        .await
                        .unwrap(),
                    Some(id)
                );
                for (fid, s) in [("fnd_a", &first), ("fnd_b", &second)] {
                    let stored =
                        Findings::get(&mut r, &t, &sfd_contracts::FindingId::new(fid).unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(stored, build(&t, s), "{name}");
                }
            }
        }
    }
}

#[tokio::test]
async fn the_result_does_not_depend_on_arrival_order_and_closed_findings_do_not_attract() {
    let t = tenant("acme");
    let specs = || {
        vec![
            spec("a", "db-01", (10, 20)),
            spec("b", "db-01", (30, 40)),
            spec("c", "db-01", (50, 60)),
        ]
    };
    let mut seen = Vec::new();
    for order in [[0usize, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let (_clock, store) = store().await;
        let s = specs();
        for i in order {
            put(&store, &t, &s[i]).await;
        }
        let mut r = store.read().await.unwrap();
        let page = Incidents::list(&mut r, &t, None, None, 10).await.unwrap();
        assert_eq!(page.items.len(), 1);
        let d = Incidents::get(&mut r, &t, &page.items[0].incident_id, None)
            .await
            .unwrap()
            .unwrap();
        // Which finding founded the incident (its id, the origin row) follows arrival; the members
        // and what the incident says about them do not.
        seen.push((
            d.incident.first_activity,
            d.incident.last_activity,
            d.incident.severity,
            d.members
                .iter()
                .map(|m| m.finding_id.to_string())
                .collect::<Vec<_>>(),
        ));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0], seen[2]);
    assert_eq!(seen[0].3, ["fnd_a", "fnd_b", "fnd_c"]);

    let (_clock, store) = store().await;
    let mut closed = build(&t, &spec("a", "db-01", (10, 20)));
    closed.status = FindingStatus::Resolved;
    closed.closed_at = Some(at(25));
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &closed).await.unwrap();
    Incidents::on_finding_write(&mut tx, &t, &closed)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        put(&store, &t, &spec("b", "db-01", (30, 40))).await,
        LinkOutcome::default()
    );
}

#[tokio::test]
async fn membership_is_bounded_and_the_setting_can_turn_linking_off() {
    let (_clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    Incidents::configure(
        &mut tx,
        &t,
        IncidentSettings {
            enabled: true,
            window_seconds: 3600,
            max_members: 3,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let ids = ["a", "b", "c", "d", "e"];
    let mut outs = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        outs.push(
            put(
                &store,
                &t,
                &spec(id, "db-01", (10 + i as i64, 12 + i as i64)),
            )
            .await,
        );
    }
    assert!(outs[1].joined && outs[2].joined);
    assert!(!outs[3].joined && outs[3].full, "{:?}", outs[3]);
    assert!(!outs[4].joined && outs[4].full);
    let mut r = store.read().await.unwrap();
    let d = Incidents::get(&mut r, &t, "inc_a", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.incident.member_count, 3);
    assert_eq!(
        Incidents::of_finding(
            &mut r,
            &t,
            &sfd_contracts::FindingId::new("fnd_e").unwrap(),
            None
        )
        .await
        .unwrap(),
        None
    );
    drop(r);

    let other = tenant("other");
    let mut tx = store.begin_write().await.unwrap();
    Incidents::configure(
        &mut tx,
        &other,
        IncidentSettings {
            enabled: false,
            ..IncidentSettings::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    put(&store, &other, &spec("a", "db-01", (10, 20))).await;
    assert_eq!(
        put(&store, &other, &spec("b", "db-01", (30, 40))).await,
        LinkOutcome::default(),
        "linking is off for this tenant"
    );
    assert_eq!(
        put(&store, &t, &spec("z", "db-01", (16 + 61, 16 + 62)))
            .await
            .incident_id,
        None
    );
}

fn benign(mut f: Finding) -> Finding {
    f.disposition = Some(Disposition {
        kind: DispositionKind::LikelyBenign,
        state: DispositionState::Active,
        basis: DispositionBasis::ChangeRecord {
            change_id: "CHG-1".into(),
            change_kind: ChangeKind::ScheduledJob.as_str().to_owned(),
            starts_at: at(0),
            ends_at: at(60),
            source_id: SourceId::new("ci").unwrap(),
        },
        recommended_by: DispositionSource {
            stage: StageId::new("triage").unwrap(),
            model: None,
            investigation_id: None,
        },
        fact_ref: "g1".into(),
        set_at: at(21),
        confirmed: None,
        cleared: None,
    });
    f.priority = FindingPriority::Low;
    f
}

#[tokio::test]
async fn severity_classification_and_clearance_follow_the_members() {
    let (_clock, store) = store().await;
    let t = tenant("acme");
    let mut a = benign(build(&t, &spec("a", "db-01", (10, 20))));
    a.severity = Severity::Critical;
    let mut b = build(&t, &spec("b", "db-01", (30, 40)));
    b.severity = Severity::Medium;
    let mut tx = store.begin_write().await.unwrap();
    for f in [&a, &b] {
        Findings::create(&mut tx, &t, f).await.unwrap();
    }
    Incidents::on_finding_write(&mut tx, &t, &a).await.unwrap();
    let out = Incidents::on_finding_write(&mut tx, &t, &b).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(out.benign_on_shared_entity, vec![a.finding_id.clone()]);
    let id = out.incident_id.unwrap();
    {
        let mut r = store.read().await.unwrap();
        let d = Incidents::get(&mut r, &t, &id, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            d.incident.severity,
            Severity::Medium,
            "benign does not pull it up"
        );
        assert_eq!(d.members.len(), 2, "but stays a member");
        assert_eq!(d.incident.classification, Classification::Internal);
        for max in [
            EffectiveClassification::Internal,
            EffectiveClassification::Restricted,
        ] {
            assert!(
                Incidents::get(&mut r, &t, &id, Some(max))
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            Incidents::get(&mut r, &t, &id, Some(EffectiveClassification::Public))
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut c = build(&t, &spec("c", "db-01", (50, 60)));
    c.severity = Severity::Low;
    c.classification = Classification::Restricted;
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &t, &c).await.unwrap();
    let out = Incidents::on_finding_write(&mut tx, &t, &c).await.unwrap();
    tx.commit().await.unwrap();
    assert!(out.joined);
    assert!(out.benign_on_shared_entity.contains(&a.finding_id));
    let mut r = store.read().await.unwrap();
    let low = Some(EffectiveClassification::Confidential);
    assert!(
        Incidents::get(&mut r, &t, &id, low)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Incidents::list(&mut r, &t, low, None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        Incidents::of_finding(&mut r, &t, &b.finding_id, low)
            .await
            .unwrap(),
        None
    );
    let full = Some(EffectiveClassification::Restricted);
    let d = Incidents::get(&mut r, &t, &id, full)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.incident.classification, Classification::Restricted);
    assert_eq!(d.incident.severity, Severity::Medium);
    assert_eq!(
        Incidents::list(&mut r, &t, full, None, 10)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    drop(r);

    let mut cleared = a.clone();
    cleared.disposition.as_mut().unwrap().state = DispositionState::Cleared;
    cleared.priority = FindingPriority::Normal;
    let mut tx = store.begin_write().await.unwrap();
    Incidents::on_finding_write(&mut tx, &t, &cleared)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let d = Incidents::get(&mut r, &t, &id, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.incident.severity, Severity::Critical);
}

#[tokio::test]
async fn incidents_survive_a_reopen_and_keep_linking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let manual = ManualClock::new(common::t0());
    let clock: SharedClock = Arc::new(manual.clone());
    let t = tenant("acme");
    {
        let store = Store::open(&path, clock.clone()).await.unwrap();
        put(&store, &t, &spec("a", "db-01", (10, 20))).await;
        assert!(put(&store, &t, &spec("b", "db-01", (30, 40))).await.created);
        store.close().await;
    }
    let store = Store::open(&path, clock).await.unwrap();
    let out = put(&store, &t, &spec("c", "db-01", (50, 60))).await;
    assert!(out.joined && !out.created);
    assert_eq!(out.incident_id.as_deref(), Some("inc_a"));
    let mut r = store.read().await.unwrap();
    let d = Incidents::get(&mut r, &t, "inc_a", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        d.members
            .iter()
            .map(|m| m.finding_id.as_str())
            .collect::<Vec<_>>(),
        ["fnd_a", "fnd_b", "fnd_c"]
    );
    assert_eq!(d.incident.first_activity, at(10));
    assert_eq!(d.incident.last_activity, at(60));
    drop(r);
    let b = build(&t, &spec("b", "db-01", (30, 40)));
    let out = rewrite(&store, &t, &b).await;
    assert_eq!(out.incident_id.as_deref(), Some("inc_a"));
    assert!(!out.joined);
}

#[tokio::test]
async fn purging_an_entity_removes_the_incidents_that_name_it() {
    let (_clock, store) = store().await;
    let t = tenant("acme");
    put(&store, &t, &spec("a", "db-01", (10, 20))).await;
    put(&store, &t, &spec("b", "db-01", (30, 40))).await;
    put(&store, &t, &spec("x", "web-07", (10, 20))).await;
    put(&store, &t, &spec("y", "web-07", (30, 40))).await;
    let report = purge_entity(&store, &t, "host", "db-01", &PurgeOptions::default())
        .await
        .unwrap();
    assert!(report.complete);
    let mut r = store.read().await.unwrap();
    let left = Incidents::list(&mut r, &t, None, None, 10).await.unwrap();
    assert_eq!(
        left.items
            .iter()
            .map(|i| i.incident_id.as_str())
            .collect::<Vec<_>>(),
        ["inc_x"]
    );
}
