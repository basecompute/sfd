//! Entities and findings repositories.

mod common;

use chrono::Duration;
use common::*;
use serde_json::json;
use sfd_contracts::canonical::canonical_eq_as_json;
use sfd_contracts::entity::{EntityAlias, EntityProvenance, EntityRelationship};
use sfd_contracts::finding::{ExternalRef, RecurrencePolicy, RevisionChange};
use sfd_contracts::{
    AnalysisState, DedupeKey, EntityType, Finding, FindingId, FindingStatus, RelationKind,
    Severity, SinkId, SourceId,
};
use sfd_state::*;

fn alias(ty: &str, value: &str, source: &str, first: i64, last: i64) -> EntityAlias {
    EntityAlias {
        alias_type: EntityType::new(ty).unwrap(),
        value: value.into(),
        source_id: SourceId::new(source).unwrap(),
        first_seen: at(first),
        last_seen: at(last),
    }
}

fn fids(items: &[Finding]) -> Vec<&str> {
    items.iter().map(|f| f.finding_id.as_str()).collect()
}

async fn create(store: &Store, f: &Finding) {
    let mut tx = store.begin_write().await.unwrap();
    Findings::create(&mut tx, &f.tenant_id, f).await.unwrap();
    tx.commit().await.unwrap();
}

async fn transition(store: &Store, f: &Finding, to: FindingStatus, at_min: i64) -> Result<Finding> {
    let mut next = f.clone();
    let rev = next
        .transition(to, at(at_min))
        .map_err(|e| StateError::InvalidRecord(e.to_string()))?;
    let mut tx = store.begin_write().await?;
    Findings::update(&mut tx, &f.tenant_id, f.revision, &next, &[rev]).await?;
    tx.commit().await?;
    Ok(next)
}

#[tokio::test]
async fn entity_upsert_merges_without_merging_identities() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut h1 = entity_profile(&t, "host", "h1", 0, 10);
    h1.aliases = vec![alias("hostname", "web-1", "dhcp", 0, 10)];
    h1.attributes.insert("os".into(), json!("linux"));
    h1.attributes.insert("cpu_cores".into(), json!(8.0));
    h1.provenance = vec![EntityProvenance {
        source_id: SourceId::new("dhcp").unwrap(),
        first_seen: at(0),
        last_seen: at(10),
    }];
    let mut h2 = entity_profile(&t, "host", "h2", 5, 6);
    h2.aliases = vec![alias("hostname", "web-1", "dns", 5, 6)];

    let mut tx = store.begin_write().await.unwrap();
    assert!(Entities::upsert(&mut tx, &t, &h1).await.unwrap().created);
    assert!(Entities::upsert(&mut tx, &t, &h2).await.unwrap().created);
    let mut again = entity_profile(&t, "host", "h1", -5, 20);
    again.aliases = vec![alias("hostname", "web-1", "dhcp", 15, 20)];
    again.attributes.insert("owner".into(), json!("team-a"));
    again.relationships = vec![EntityRelationship {
        kind: RelationKind::new("possibly_same_as").unwrap(),
        target: entity("host", "h2"),
        confidence: Some(0.4),
        source_id: Some(SourceId::new("dns").unwrap()),
        first_seen: at(15),
        last_seen: at(15),
    }];
    let merged = Entities::upsert(&mut tx, &t, &again).await.unwrap();
    assert!(!merged.created);
    tx.commit().await.unwrap();

    let e = merged.entity;
    assert_eq!((e.first_seen, e.last_seen), (at(-5), at(20)));
    assert_eq!(e.attributes.get("os"), Some(&json!("linux")));
    assert_eq!(e.attributes.get("owner"), Some(&json!("team-a")));
    assert_eq!(e.aliases.len(), 1);
    assert_eq!(
        (e.aliases[0].first_seen, e.aliases[0].last_seen),
        (at(0), at(20))
    );
    assert_eq!(e.provenance.len(), 1, "provenance kept");

    let mut r = store.read().await.unwrap();
    let stored = Entities::get(&mut r, &t, &entity("host", "h1"))
        .await
        .unwrap()
        .unwrap();
    assert!(canonical_eq_as_json(&stored, &e));
    assert!(sfd_contracts::canonical::canonical_eq(
        &stored.attributes["cpu_cores"],
        &json!(8.0)
    ));
    let candidates =
        Entities::find_by_alias(&mut r, &t, &EntityType::new("hostname").unwrap(), "web-1")
            .await
            .unwrap();
    assert_eq!(
        candidates.len(),
        2,
        "ambiguous alias returns both candidates"
    );
    assert_eq!(candidates[0].entity, entity("host", "h1"));
    assert_eq!(candidates[0].source_id.as_str(), "dhcp");
    assert_eq!(candidates[1].entity, entity("host", "h2"));
    let incoming = Entities::relationships_to(&mut r, &t, &entity("host", "h2"))
        .await
        .unwrap();
    assert_eq!(incoming.len(), 1);
    assert_eq!(incoming[0].from, entity("host", "h1"));
    assert_eq!(incoming[0].relationship.confidence, Some(0.4));
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    let mut rel = again.relationships[0].clone();
    rel.last_seen = at(30);
    rel.confidence = Some(0.9);
    let e = Entities::relate(&mut tx, &t, &entity("host", "h1"), rel.clone())
        .await
        .unwrap();
    assert_eq!(e.relationships.len(), 1);
    assert_eq!(
        (e.relationships[0].last_seen, e.relationships[0].confidence),
        (at(30), Some(0.9))
    );
    let err = Entities::relate(&mut tx, &t, &entity("host", "nope"), rel)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::NotFound { .. }));
    tx.commit().await.unwrap();

    {
        let mut tx = store.begin_write().await.unwrap();
        let mut h3 = entity_profile(&t, "host", "h3", 0, 1);
        h3.aliases = vec![alias("hostname", "web-1", "x", 0, 1)];
        Entities::upsert(&mut tx, &t, &h3).await.unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert!(
        Entities::get(&mut r, &t, &entity("host", "h3"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        Entities::find_by_alias(&mut r, &t, &EntityType::new("hostname").unwrap(), "web-1")
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn entity_listing_prefix_pagination_history_and_retention() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    for (ty, id, last) in [
        ("host", "web-1", 10),
        ("host", "web-2", 10),
        ("host", "web-10", 10),
        ("host", "db-1", 100),
        ("host", "web-", 10),
        ("user", "web-admin", 100),
        ("host", "wec", 100),
    ] {
        Entities::upsert(&mut tx, &t, &entity_profile(&t, ty, id, 0, last))
            .await
            .unwrap();
    }
    let o = observation(&t, "a", 0, 5, "net.volume", &[entity("host", "web-1")]);
    Observations::insert(&mut tx, &t, &o).await.unwrap();
    let mut f = finding(&t, "f1", "k1", 10);
    f.entities = vec![entity("host", "web-1")];
    Findings::create(&mut tx, &t, &f).await.unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let host = EntityType::new("host").unwrap();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = Entities::list(&mut r, &t, Some(&host), "web-", after.as_ref(), 2)
            .await
            .unwrap();
        seen.extend(page.items.iter().map(|e| e.id.to_string()));
        match page.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(
        seen,
        ["web-", "web-1", "web-10", "web-2"],
        "prefix, byte order, no 'wec', no users"
    );
    let all = Entities::list(&mut r, &t, None, "", None, 100)
        .await
        .unwrap();
    assert_eq!(all.items.len(), 7);
    assert_eq!(all.items.last().unwrap().entity_type.as_str(), "user");

    let obs = Entities::observations(&mut r, &t, &entity("host", "web-1"), None, 10)
        .await
        .unwrap();
    assert_eq!(obs.items.len(), 1);
    let fs = Entities::findings(&mut r, &t, &entity("host", "web-1"), None, 10)
        .await
        .unwrap();
    assert_eq!(fids(&fs.items), ["fnd_f1"]);
    assert!(
        Entities::findings(&mut r, &t, &entity("host", "web-2"), None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Entities::delete_not_seen_since(&mut tx, &t, at(50), 3)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        Entities::delete_not_seen_since(&mut tx, &t, at(50), 3)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        Entities::delete_not_seen_since(&mut tx, &t, at(50), 3)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Entities::list(&mut r, &t, None, "", None, 100)
            .await
            .unwrap()
            .items
            .len(),
        3
    );
}

#[tokio::test]
async fn finding_round_trip_revisions_and_optimistic_concurrency() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let f = finding(&t, "f1", "net:host_042:volume", 10);
    create(&store, &f).await;

    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::get(&mut r, &t, &f.finding_id).await.unwrap(),
        Some(f.clone())
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert!(matches!(
        Findings::create(&mut tx, &t, &f).await.unwrap_err(),
        StateError::FindingExists(_)
    ));
    drop(tx);

    let mut next = f.clone();
    let r2 = next
        .transition(FindingStatus::Acknowledged, at(20))
        .unwrap();
    let r3 = next
        .set_analysis_state(AnalysisState::Complete, at(20))
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 1, &next, &[r2.clone(), r3.clone()])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut stale = f.clone();
    let rev = stale.transition(FindingStatus::Resolved, at(21)).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    let err = Findings::update(&mut tx, &t, 1, &stale, &[rev])
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StateError::FindingRevisionConflict {
                expected: 1,
                actual: Some(3),
                ..
            }
        ),
        "{err:?}"
    );
    let mut skip = next.clone();
    let mut bad = skip.transition(FindingStatus::Resolved, at(22)).unwrap();
    bad.revision = 9;
    assert!(matches!(
        Findings::update(&mut tx, &t, 3, &skip, &[bad])
            .await
            .unwrap_err(),
        StateError::InvalidRecord(_)
    ));
    assert!(matches!(
        Findings::update(&mut tx, &t, 3, &next, &[])
            .await
            .unwrap_err(),
        StateError::InvalidRecord(_)
    ));
    drop(tx);

    let mut r = store.read().await.unwrap();
    let got = Findings::get(&mut r, &t, &f.finding_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, next);
    assert_eq!(got.revision, 3);
    let history = Findings::history(&mut r, &t, &f.finding_id).await.unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].change, RevisionChange::Created);
    assert_eq!(history[1], r2);
    assert_eq!(history[2], r3);
    assert_eq!(
        Findings::get_revision(&mut r, &t, &f.finding_id, 1)
            .await
            .unwrap(),
        Some(f.clone())
    );
    assert_eq!(
        Findings::get_revision(&mut r, &t, &f.finding_id, 2)
            .await
            .unwrap(),
        None,
        "no snapshot mid-write"
    );
    assert_eq!(
        Findings::get_revision(&mut r, &t, &f.finding_id, 3)
            .await
            .unwrap(),
        Some(next.clone())
    );
    drop(r);

    {
        let mut n = next.clone();
        let rev = n.transition(FindingStatus::Resolved, at(30)).unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Findings::update(&mut tx, &t, 3, &n, &[rev]).await.unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::get(&mut r, &t, &f.finding_id)
            .await
            .unwrap()
            .unwrap()
            .revision,
        3
    );
    assert_eq!(
        Findings::history(&mut r, &t, &f.finding_id)
            .await
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn one_active_finding_per_dedupe_key_is_enforced_by_the_schema() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let key = DedupeKey::new("net:host_042:volume").unwrap();
    let f1 = finding(&t, "f1", key.as_str(), 10);
    create(&store, &f1).await;

    let f2 = finding(&t, "f2", key.as_str(), 11);
    let mut tx = store.begin_write().await.unwrap();
    let err = Findings::create(&mut tx, &t, &f2).await.unwrap_err();
    assert!(
        matches!(err, StateError::ActiveFindingExists { .. }),
        "{err:?}"
    );
    drop(tx);

    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::active_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .unwrap()
            .finding_id,
        f1.finding_id
    );
    assert!(
        Findings::latest_closed_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .is_none()
    );
    drop(r);

    let f1 = transition(&store, &f1, FindingStatus::Resolved, 20)
        .await
        .unwrap();
    create(&store, &f2).await;
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::active_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .unwrap()
            .finding_id,
        f2.finding_id
    );
    assert_eq!(
        Findings::latest_closed_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .unwrap()
            .finding_id,
        f1.finding_id
    );
    drop(r);

    let mut reopened = f1.clone();
    let (action, rev) = reopened.apply_recurrence(at(25), &RecurrencePolicy::default());
    assert_eq!(action, sfd_contracts::finding::RecurrenceAction::Reopen);
    let mut tx = store.begin_write().await.unwrap();
    let err = Findings::update(&mut tx, &t, f1.revision, &reopened, &[rev.unwrap()])
        .await
        .unwrap_err();
    assert!(
        matches!(err, StateError::ActiveFindingExists { .. }),
        "{err:?}"
    );
    drop(tx);

    let f2 = transition(&store, &f2, FindingStatus::FalsePositive, 40)
        .await
        .unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Findings::active_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        Findings::latest_closed_by_dedupe_key(&mut r, &t, &key)
            .await
            .unwrap()
            .unwrap()
            .finding_id,
        f2.finding_id
    );
}

#[tokio::test]
async fn finding_list_filters_counts_and_stable_pagination() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let specs: [(&str, Severity, &str, &str); 6] = [
        (
            "a",
            Severity::High,
            "network-security",
            "Unusual outbound transfer",
        ),
        (
            "b",
            Severity::Low,
            "network-security",
            "Port scan from 10% of hosts",
        ),
        ("c", Severity::Critical, "identity", "Impossible travel"),
        ("d", Severity::High, "identity", "MFA fatigue"),
        (
            "e",
            Severity::Medium,
            "network-security",
            "DNS tunnelling suspected",
        ),
        (
            "f",
            Severity::High,
            "network-security",
            "Unusual outbound transfer again",
        ),
    ];
    for (i, (id, sev, pack, title)) in specs.iter().enumerate() {
        let mut f = finding(&t, id, &format!("k-{id}"), 10 + i as i64);
        f.severity = *sev;
        f.pack_id = sfd_contracts::PackId::new(*pack).unwrap();
        f.title = (*title).into();
        if *id == "c" {
            f.entities = vec![entity("user", "alice")];
        }
        create(&store, &f).await;
    }
    let mut r = store.read().await.unwrap();
    let d = Findings::get(&mut r, &t, &FindingId::new("fnd_d").unwrap())
        .await
        .unwrap()
        .unwrap();
    drop(r);
    transition(&store, &d, FindingStatus::Resolved, 100)
        .await
        .unwrap();

    let mut r = store.read().await.unwrap();
    let list = |filter: FindingFilter, sort: FindingSort| (filter, sort);
    let cases: Vec<((FindingFilter, FindingSort), Vec<&str>)> = vec![
        (
            list(FindingFilter::default(), FindingSort::CreatedDesc),
            vec!["fnd_f", "fnd_e", "fnd_d", "fnd_c", "fnd_b", "fnd_a"],
        ),
        (
            list(FindingFilter::default(), FindingSort::UpdatedDesc),
            vec!["fnd_d", "fnd_f", "fnd_e", "fnd_c", "fnd_b", "fnd_a"],
        ),
        (
            list(
                FindingFilter {
                    severities: vec![Severity::High, Severity::Critical],
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_f", "fnd_d", "fnd_c", "fnd_a"],
        ),
        (
            list(
                FindingFilter {
                    statuses: vec![FindingStatus::Resolved],
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_d"],
        ),
        (
            list(
                FindingFilter {
                    pack_ids: vec![sfd_contracts::PackId::new("identity").unwrap()],
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_d", "fnd_c"],
        ),
        (
            list(
                FindingFilter {
                    text: Some("unusual OUTBOUND".into()),
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_f", "fnd_a"],
        ),
        (
            list(
                FindingFilter {
                    text: Some("10%".into()),
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_b"],
        ),
        (
            list(
                FindingFilter {
                    text: Some("1%h".into()),
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec![],
        ),
        (
            list(
                FindingFilter {
                    entity: Some(entity("user", "alice")),
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_c"],
        ),
        (
            list(
                FindingFilter {
                    from: Some(at(11)),
                    to: Some(at(14)),
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_d", "fnd_c", "fnd_b"],
        ),
        (
            list(
                FindingFilter {
                    analysis_states: vec![AnalysisState::Complete],
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec![],
        ),
        (
            list(
                FindingFilter {
                    analysis_states: vec![AnalysisState::Pending],
                    severities: vec![Severity::Low],
                    ..Default::default()
                },
                FindingSort::CreatedDesc,
            ),
            vec!["fnd_b"],
        ),
    ];
    for (i, ((filter, sort), want)) in cases.into_iter().enumerate() {
        let mut got = Vec::new();
        let mut after = None;
        loop {
            let page = Findings::list(&mut r, &t, &filter, sort, after.as_ref(), 2)
                .await
                .unwrap();
            got.extend(page.items.iter().map(|f| f.finding_id.to_string()));
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!(got, want, "case {i}");
    }

    let counts = Findings::counts(&mut r, &t).await.unwrap();
    let get = |sev: Severity, st: FindingStatus| {
        counts
            .iter()
            .find(|c| c.severity == sev && c.status == st)
            .map(|c| c.count)
            .unwrap_or(0)
    };
    assert_eq!(get(Severity::High, FindingStatus::Open), 2);
    assert_eq!(get(Severity::High, FindingStatus::Resolved), 1);
    assert_eq!(get(Severity::Critical, FindingStatus::Open), 1);
    assert_eq!(counts.iter().map(|c| c.count).sum::<u64>(), 6);
}

#[tokio::test]
async fn finding_external_refs_do_not_create_revisions() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let f = finding(&t, "f1", "k1", 10);
    let other = finding(&t, "f2", "k2", 10);
    create(&store, &f).await;
    create(&store, &other).await;
    let pd = SinkId::new("pagerduty").unwrap();
    let mut tx = store.begin_write().await.unwrap();
    let r = ExternalRef {
        sink_id: pd.clone(),
        external_id: "PD-123".into(),
        url: Some("https://pd.example/PD-123".into()),
        delivered_revision: 1,
        delivered_at: Some(at(11)),
    };
    Findings::record_external_ref(&mut tx, &t, &f.finding_id, &r)
        .await
        .unwrap();
    // A stale receipt never moves delivered_revision backwards.
    Findings::record_external_ref(
        &mut tx,
        &t,
        &f.finding_id,
        &ExternalRef {
            delivered_revision: 3,
            ..r.clone()
        },
    )
    .await
    .unwrap();
    Findings::record_external_ref(
        &mut tx,
        &t,
        &f.finding_id,
        &ExternalRef {
            delivered_revision: 2,
            url: None,
            ..r.clone()
        },
    )
    .await
    .unwrap();
    // The same external object cannot belong to two findings.
    let err = Findings::record_external_ref(&mut tx, &t, &other.finding_id, &r)
        .await
        .unwrap_err();
    assert!(matches!(err, StateError::InvalidRecord(_)), "{err:?}");
    tx.commit().await.unwrap();

    let mut rd = store.read().await.unwrap();
    let got = Findings::get(&mut rd, &t, &f.finding_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.revision, 1, "receipts are not revisions");
    assert_eq!(got.external_refs.len(), 1);
    assert_eq!(got.external_refs[0].delivered_revision, 3);
    assert_eq!(
        got.external_refs[0].url.as_deref(),
        Some("https://pd.example/PD-123")
    );
    assert_eq!(
        Findings::find_by_external_ref(&mut rd, &t, &pd, "PD-123")
            .await
            .unwrap(),
        Some(f.finding_id.clone())
    );
    assert_eq!(
        Findings::find_by_external_ref(&mut rd, &t, &pd, "PD-999")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        Findings::find_by_external_ref(&mut rd, &tenant("other"), &pd, "PD-123")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn findings_are_tenant_isolated_and_retention_spares_active_ones() {
    let (manual, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    let fa = finding(&a, "f1", "shared-key", 10);
    create(&store, &fa).await;
    let fb = finding(&b, "f1", "shared-key", 10);
    create(&store, &fb).await;

    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::get(&mut r, &b, &fa.finding_id)
            .await
            .unwrap()
            .unwrap()
            .tenant_id,
        b
    );
    assert_eq!(
        Findings::counts(&mut r, &b)
            .await
            .unwrap()
            .iter()
            .map(|c| c.count)
            .sum::<u64>(),
        1
    );
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    let err = Findings::create(&mut tx, &a, &fb).await.unwrap_err();
    assert!(matches!(err, StateError::TenantMismatch { .. }));
    // B's update cannot touch A's finding (different rows).
    let mut nb = fb.clone();
    let rev = nb.transition(FindingStatus::Resolved, at(20)).unwrap();
    Findings::update(&mut tx, &b, 1, &nb, &[rev]).await.unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Findings::get(&mut r, &a, &fa.finding_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        FindingStatus::Open
    );
    assert!(
        Findings::active_by_dedupe_key(&mut r, &b, &fb.dedupe_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Findings::active_by_dedupe_key(&mut r, &a, &fa.dedupe_key)
            .await
            .unwrap()
            .is_some()
    );
    drop(r);

    manual.advance_by(Duration::days(100));
    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Findings::delete_closed_before(&mut tx, &a, at(1000), 10)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        Findings::delete_closed_before(&mut tx, &b, at(1000), 10)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Findings::get(&mut r, &b, &fb.finding_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Findings::history(&mut r, &b, &fb.finding_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        Findings::get(&mut r, &a, &fa.finding_id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn entities_are_tenant_isolated() {
    let (_, store) = store().await;
    let a = tenant("tenant-a");
    let b = tenant("tenant-b");
    let mut ea = entity_profile(&a, "host", "h1", 0, 10);
    ea.aliases = vec![alias("hostname", "web-1", "dhcp", 0, 10)];
    ea.attributes.insert("secret".into(), json!("a-only"));
    ea.relationships = vec![EntityRelationship {
        kind: RelationKind::new("talks_to").unwrap(),
        target: entity("host", "h2"),
        confidence: None,
        source_id: None,
        first_seen: at(0),
        last_seen: at(0),
    }];
    let mut tx = store.begin_write().await.unwrap();
    Entities::upsert(&mut tx, &a, &ea).await.unwrap();
    let err = Entities::upsert(&mut tx, &b, &ea).await.unwrap_err();
    assert!(matches!(err, StateError::TenantMismatch { .. }));
    let created = Entities::upsert(&mut tx, &b, &entity_profile(&b, "host", "h1", 50, 60))
        .await
        .unwrap();
    assert!(created.created);
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let hostname = EntityType::new("hostname").unwrap();
    assert!(
        Entities::find_by_alias(&mut r, &b, &hostname, "web-1")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        Entities::relationships_to(&mut r, &b, &entity("host", "h2"))
            .await
            .unwrap()
            .is_empty()
    );
    let eb = Entities::get(&mut r, &b, &entity("host", "h1"))
        .await
        .unwrap()
        .unwrap();
    assert!(eb.attributes.is_empty());
    assert_eq!(eb.first_seen, at(50));
    assert_eq!(
        Entities::list(&mut r, &b, None, "", None, 100)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        Entities::find_by_alias(&mut r, &a, &hostname, "web-1")
            .await
            .unwrap()
            .len(),
        1
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        Entities::delete_not_seen_since(&mut tx, &b, at(1000), 10)
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert!(
        Entities::get(&mut r, &a, &entity("host", "h1"))
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn finding_revisions_record_their_actor() {
    use sfd_contracts::finding::{FindingUpdate, RevisionActor};
    use sqlx::Connection;

    let (_, store) = store().await;
    let t = tenant("acme");
    let f = finding(&t, "f1", "k1", 10);
    let engine = RevisionActor::Engine {
        component: Some("finding-engine".into()),
    };
    let mut tx = store.begin_write().await.unwrap();
    Findings::create_by(&mut tx, &t, &f, Some(engine.clone()))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut n = f.clone();
    let r2 = n.transition(FindingStatus::Acknowledged, at(20)).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update(&mut tx, &t, 1, &n, std::slice::from_ref(&r2))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut m = n.clone();
    let operator = RevisionActor::Operator { id: "alice".into() };
    let r3 = m
        .apply_update_by(
            FindingUpdate {
                title: Some("Confirmed outbound transfer".into()),
                ..Default::default()
            },
            at(30),
            operator.clone(),
        )
        .unwrap()
        .expect("title changed");
    let sink = RevisionActor::SinkReconciliation {
        sink_id: SinkId::new("pagerduty").unwrap(),
    };
    let r4 = m
        .transition_by(FindingStatus::Resolved, at(31), sink.clone())
        .unwrap();
    let mut tx = store.begin_write().await.unwrap();
    Findings::update_attributed(&mut tx, &t, 2, &m, &[r3.clone(), r4.clone()])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let attributed = Findings::history_attributed(&mut r, &t, &f.finding_id)
        .await
        .unwrap();
    let actors: Vec<_> = attributed.iter().map(|a| a.actor.clone()).collect();
    assert_eq!(actors, vec![Some(engine), None, Some(operator), Some(sink)]);
    assert_eq!(attributed[2], r3);
    assert_eq!(attributed[3], r4);
    assert!(matches!(
        attributed[2].revision.change,
        RevisionChange::Updated { .. }
    ));
    let plain = Findings::history(&mut r, &t, &f.finding_id).await.unwrap();
    assert_eq!(
        plain,
        attributed
            .iter()
            .map(|a| a.revision.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(plain[1], r2);
    assert_eq!(
        Findings::get(&mut r, &t, &f.finding_id).await.unwrap(),
        Some(m)
    );
    drop(r);

    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(store.path())
            .read_only(true),
    )
    .await
    .unwrap();
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT record FROM finding_revisions WHERE finding_id = 'fnd_f1' ORDER BY revision",
    )
    .fetch_all(&mut raw)
    .await
    .unwrap();
    assert!(!records[1].contains("\"actor\""));
    assert_eq!(
        records[1],
        sfd_contracts::canonical::canonical_json(&serde_json::to_value(&r2).unwrap())
    );
    assert!(records[2].contains("\"actor\""));
    raw.close().await.unwrap();
}
