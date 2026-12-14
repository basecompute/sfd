//! Knowledge datasets, the lookup cache, environment facts and case memory (migration 0019).

mod common;

use chrono::Duration;
use common::{at, entity, evidence, finding, store, tenant};
use serde_json::json;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::indicator::Indicator;
use sfd_contracts::{
    Classification, EffectiveClassification, EvidenceId, FindingStatus, PackId, TenantId,
};
use sfd_state::retention::{PurgeOptions, purge_entity, purge_tenant};
use sfd_state::{
    CaseContribution, CaseQuery, CaseSettings, CaseVerdict, Cases, DataClass, EnvironmentFacts,
    EvidenceStore, FactDecision, FactProvenance, FactScope, FactStatus, FindingFeedback, Findings,
    KnowledgeStore, ModelConclusion, NewEnvironmentFact, NewFeedback, NewKnowledgeRecord,
    RetentionBudget, RetentionEngine, RetentionPolicies, Store, Verdict,
};

fn rec(kind: &str, key: &str, extra: &[&str], class: Classification) -> NewKnowledgeRecord {
    NewKnowledgeRecord {
        kind: kind.into(),
        key: key.into(),
        lookup_keys: extra.iter().map(|s| (*s).to_owned()).collect(),
        data: json!({"id": key}),
        classification: class,
    }
}

#[tokio::test]
async fn a_load_replaces_the_source_generation_by_generation_and_lookups_are_cleared_in_sql() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let first = vec![
        rec(
            "technique",
            "T1048",
            &["exfiltration over alternative protocol"],
            Classification::Public,
        ),
        rec("technique", "T1041", &[], Classification::Public),
        rec("asset", "host:db-01", &[], Classification::Confidential),
    ];
    let out = KnowledgeStore::load(
        &store,
        &t,
        "attack",
        "mitre_attack",
        "import",
        Some("h1"),
        &first,
        2,
    )
    .await
    .unwrap();
    assert_eq!((out.records, out.removed), (3, 0));
    KnowledgeStore::load(
        &store,
        &tenant("other"),
        "attack",
        "mitre_attack",
        "import",
        None,
        &first,
        10,
    )
    .await
    .unwrap();
    KnowledgeStore::load(
        &store,
        &t,
        "feed",
        "indicator_feed",
        "import",
        None,
        &[rec("technique", "T1048", &[], Classification::Public)],
        10,
    )
    .await
    .unwrap();

    let mut r = store.read().await.unwrap();
    let by_name = KnowledgeStore::lookup(
        &mut r,
        &t,
        "technique",
        "exfiltration over alternative protocol",
        None,
        None,
        8,
    )
    .await
    .unwrap();
    assert_eq!(by_name.len(), 1);
    assert_eq!(
        (by_name[0].key.as_str(), by_name[0].source_id.as_str()),
        ("T1048", "attack")
    );
    assert_eq!(by_name[0].loaded_at, at(0));
    let both = KnowledgeStore::lookup(&mut r, &t, "technique", "T1048", None, None, 8)
        .await
        .unwrap();
    assert_eq!(
        both.iter()
            .map(|x| x.source_id.as_str())
            .collect::<Vec<_>>(),
        ["attack", "feed"]
    );
    let only = KnowledgeStore::lookup(
        &mut r,
        &t,
        "technique",
        "T1048",
        Some(&["feed".to_owned()]),
        None,
        8,
    )
    .await
    .unwrap();
    assert_eq!(only.len(), 1);
    for (max, n) in [
        (None, 1),
        (Some(EffectiveClassification::Internal), 0),
        (Some(EffectiveClassification::Confidential), 1),
    ] {
        let found = KnowledgeStore::lookup(&mut r, &t, "asset", "host:db-01", None, max, 8)
            .await
            .unwrap();
        assert_eq!(found.len(), n, "{max:?}");
    }
    drop(r);

    clock.advance_by(Duration::hours(1));
    let second = vec![rec(
        "technique",
        "T1041",
        &["exfiltration over c2 channel"],
        Classification::Public,
    )];
    let out = KnowledgeStore::load(
        &store,
        &t,
        "attack",
        "mitre_attack",
        "file",
        Some("h2"),
        &second,
        1,
    )
    .await
    .unwrap();
    assert_eq!((out.records, out.removed), (1, 2));
    let mut r = store.read().await.unwrap();
    assert!(
        KnowledgeStore::lookup(
            &mut r,
            &t,
            "technique",
            "exfiltration over alternative protocol",
            None,
            None,
            8
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        KnowledgeStore::lookup(&mut r, &t, "technique", "T1048", None, None, 8)
            .await
            .unwrap()
            .len(),
        1,
        "the other source keeps its record"
    );
    let s = KnowledgeStore::source(&mut r, &t, "attack")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            s.records,
            s.content_hash.as_deref(),
            s.origin.as_deref(),
            s.loaded_at
        ),
        (1, Some("h2"), Some("file"), Some(at(60)))
    );
    assert_eq!(
        KnowledgeStore::lookup(
            &mut r,
            &tenant("other"),
            "technique",
            "T1048",
            None,
            None,
            8
        )
        .await
        .unwrap()
        .len(),
        1
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    KnowledgeStore::note_failure(&mut tx, &t, "attack", "mitre_attack", "boom")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let bad = vec![rec("technique", "", &[], Classification::Public)];
    assert!(
        KnowledgeStore::load(&store, &t, "attack", "mitre_attack", "file", None, &bad, 10)
            .await
            .is_err()
    );
    let mut r = store.read().await.unwrap();
    let s = KnowledgeStore::source(&mut r, &t, "attack")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((s.records, s.last_error.as_deref()), (1, Some("boom")));
    assert_eq!(KnowledgeStore::sources(&mut r, &t).await.unwrap().len(), 2);
    drop(r);
    assert_eq!(
        KnowledgeStore::remove_source(&store, &t, "attack")
            .await
            .unwrap(),
        1
    );
    let mut r = store.read().await.unwrap();
    assert!(
        KnowledgeStore::source(&mut r, &t, "attack")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_lookup_cache_expires_keeps_misses_and_is_bounded() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    KnowledgeStore::cache_put(
        &mut tx,
        &t,
        "rep",
        "ip:203.0.113.9",
        true,
        &json!({"score": 90}),
        Classification::Internal,
        at(60),
        100,
    )
    .await
    .unwrap();
    KnowledgeStore::cache_put(
        &mut tx,
        &t,
        "rep",
        "ip:203.0.113.10",
        false,
        &json!(null),
        Classification::Internal,
        at(10),
        100,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let hit = KnowledgeStore::cache_get(&mut r, &t, "rep", "ip:203.0.113.9", at(5))
        .await
        .unwrap()
        .unwrap();
    assert!(hit.hit && hit.data["score"] == 90 && hit.fetched_at == at(0));
    let miss = KnowledgeStore::cache_get(&mut r, &t, "rep", "ip:203.0.113.10", at(5))
        .await
        .unwrap()
        .unwrap();
    assert!(!miss.hit, "a negative result is cached too");
    assert!(
        KnowledgeStore::cache_get(&mut r, &t, "rep", "ip:203.0.113.10", at(10))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        KnowledgeStore::cache_get(&mut r, &t, "other", "ip:203.0.113.9", at(5))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        KnowledgeStore::cache_get(&mut r, &tenant("x"), "rep", "ip:203.0.113.9", at(5))
            .await
            .unwrap()
            .is_none()
    );
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    for i in 0..5 {
        KnowledgeStore::cache_put(
            &mut tx,
            &t,
            "rep",
            &format!("md5:{i:032x}"),
            true,
            &json!({}),
            Classification::Internal,
            at(100 + i),
            3,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(KnowledgeStore::cache_count(&mut r, &t).await.unwrap(), 3);
    assert!(
        KnowledgeStore::cache_get(&mut r, &t, "rep", "ip:203.0.113.9", at(5))
            .await
            .unwrap()
            .is_none()
    );
    drop(r);
    clock.advance_to(at(103));
    let engine =
        RetentionEngine::new(RetentionPolicies::default(), RetentionBudget::default()).unwrap();
    let report = engine.run(&store, &t).await.unwrap();
    let k = report
        .classes
        .iter()
        .find(|c| c.class == DataClass::Knowledge)
        .unwrap();
    assert_eq!(k.deleted, 2, "{report:?}");
    let mut r = store.read().await.unwrap();
    assert_eq!(KnowledgeStore::cache_count(&mut r, &t).await.unwrap(), 1);
}

fn fact(
    status: FactStatus,
    scope: FactScope,
    text: &str,
    class: Classification,
) -> NewEnvironmentFact {
    NewEnvironmentFact {
        status,
        scope,
        statement: text.into(),
        author: if status == FactStatus::Proposed {
            "model-stage".into()
        } else {
            "user:usr_1".into()
        },
        classification: class,
        expires_at: None,
        provenance: (status == FactStatus::Proposed).then(|| FactProvenance {
            investigation_id: "inv_1".into(),
            stage: "triage".into(),
            model: Some("local/small".into()),
            finding_id: Some("fnd_a".into()),
        }),
    }
}

#[tokio::test]
async fn environment_facts_lifecycle_scope_expiry_clearance_and_bounds() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let h = entity("host", "backup-01");
    let mut tx = store.begin_write().await.unwrap();
    let exact = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Confirmed,
            FactScope::exact(&h),
            "Nightly backup server.",
            Classification::Internal,
        ),
        100,
    )
    .await
    .unwrap();
    let short = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Confirmed,
            FactScope::prefix("host", "ba"),
            "Too broad.",
            Classification::Internal,
        ),
        100,
    )
    .await;
    assert!(
        matches!(&short, Err(sfd_state::StateError::InvalidRecord(m)) if m.contains("at least 3")),
        "{short:?}"
    );
    let prefix = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Confirmed,
            FactScope::prefix("host", "backup-"),
            "Backup fleet.",
            Classification::Internal,
        ),
        100,
    )
    .await
    .unwrap();
    let secret = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Confirmed,
            FactScope::exact(&h),
            "Holds payroll exports.",
            Classification::Restricted,
        ),
        100,
    )
    .await
    .unwrap();
    let mut expiring = fact(
        FactStatus::Confirmed,
        FactScope::exact(&h),
        "Migration this week.",
        Classification::Internal,
    );
    expiring.expires_at = Some(at(30));
    EnvironmentFacts::insert(&mut tx, &t, &expiring, 100)
        .await
        .unwrap();
    let proposed = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Proposed,
            FactScope::exact(&h),
            "Probably a backup host.",
            Classification::Internal,
        ),
        100,
    )
    .await
    .unwrap();
    EnvironmentFacts::insert(
        &mut tx,
        &tenant("other"),
        &fact(
            FactStatus::Confirmed,
            FactScope::exact(&h),
            "Other tenant.",
            Classification::Internal,
        ),
        100,
    )
    .await
    .unwrap();
    for bad in [
        fact(
            FactStatus::Confirmed,
            FactScope::exact(&h),
            "  ",
            Classification::Internal,
        ),
        fact(
            FactStatus::Confirmed,
            FactScope::exact(&h),
            &"x".repeat(501),
            Classification::Internal,
        ),
        NewEnvironmentFact {
            expires_at: Some(at(0)),
            ..fact(
                FactStatus::Confirmed,
                FactScope::exact(&h),
                "past",
                Classification::Internal,
            )
        },
    ] {
        assert!(
            EnvironmentFacts::insert(&mut tx, &t, &bad, 100)
                .await
                .is_err()
        );
    }
    tx.commit().await.unwrap();

    let texts = |v: &[sfd_state::EnvironmentFact]| {
        v.iter().map(|f| f.statement.clone()).collect::<Vec<_>>()
    };
    let mut r = store.read().await.unwrap();
    // Confirmed only: the proposal is never returned.
    let seen = EnvironmentFacts::for_entity(&mut r, &t, &h, at(1), None, 10)
        .await
        .unwrap();
    let mut exact_first = texts(&seen[..3]);
    exact_first.sort();
    assert_eq!(
        exact_first,
        [
            "Holds payroll exports.",
            "Migration this week.",
            "Nightly backup server."
        ]
    );
    assert_eq!(seen[3].statement, "Backup fleet.");
    let cleared = EnvironmentFacts::for_entity(
        &mut r,
        &t,
        &h,
        at(1),
        Some(EffectiveClassification::Internal),
        10,
    )
    .await
    .unwrap();
    assert!(!texts(&cleared).contains(&"Holds payroll exports.".to_owned()));
    let later = EnvironmentFacts::for_entity(&mut r, &t, &h, at(30), None, 10)
        .await
        .unwrap();
    assert!(
        !texts(&later).contains(&"Migration this week.".to_owned()),
        "expired"
    );
    let sibling =
        EnvironmentFacts::for_entity(&mut r, &t, &entity("host", "backup-02"), at(1), None, 10)
            .await
            .unwrap();
    assert_eq!(texts(&sibling), ["Backup fleet."]);
    assert!(
        EnvironmentFacts::for_entity(&mut r, &t, &entity("user", "backup-01"), at(1), None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let page = EnvironmentFacts::list(&mut r, &t, Some(FactStatus::Proposed), None, None, 10)
        .await
        .unwrap();
    assert_eq!(texts(&page.items), ["Probably a backup host."]);
    assert_eq!(
        page.items[0].provenance.as_ref().unwrap().investigation_id,
        "inv_1"
    );
    let all = EnvironmentFacts::list(
        &mut r,
        &t,
        None,
        Some(EffectiveClassification::Internal),
        None,
        2,
    )
    .await
    .unwrap();
    assert_eq!(all.items.len(), 2);
    let rest = EnvironmentFacts::list(
        &mut r,
        &t,
        None,
        Some(EffectiveClassification::Internal),
        all.next.as_ref(),
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        all.items.len() + rest.items.len(),
        4,
        "the restricted fact is not listed"
    );
    assert_eq!(
        EnvironmentFacts::proposed_by_investigation(&mut r, &t, "inv_1")
            .await
            .unwrap(),
        1
    );
    drop(r);

    clock.advance_by(Duration::minutes(2));
    let mut tx = store.begin_write().await.unwrap();
    let d = EnvironmentFacts::decide(&mut tx, &t, &proposed.fact_id, true, "user:usr_9", None)
        .await
        .unwrap();
    let FactDecision::Decided(f) = d else {
        panic!("{d:?}")
    };
    assert_eq!(
        (f.status, f.decided_by.as_deref(), f.decided_at),
        (FactStatus::Confirmed, Some("user:usr_9"), Some(at(2)))
    );
    assert!(matches!(
        EnvironmentFacts::decide(&mut tx, &t, &proposed.fact_id, false, "user:usr_9", None)
            .await
            .unwrap(),
        FactDecision::NotProposed(_)
    ));
    assert_eq!(
        EnvironmentFacts::decide(&mut tx, &t, "fct_missing", true, "u", None)
            .await
            .unwrap(),
        FactDecision::NotFound
    );
    // Another tenant cannot decide it.
    assert_eq!(
        EnvironmentFacts::decide(&mut tx, &tenant("other"), &exact.fact_id, false, "u", None)
            .await
            .unwrap(),
        FactDecision::NotFound
    );
    assert!(
        EnvironmentFacts::remove(&mut tx, &t, &prefix.fact_id, "user:usr_9")
            .await
            .unwrap()
    );
    assert!(
        !EnvironmentFacts::remove(&mut tx, &t, &prefix.fact_id, "user:usr_9")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let seen = EnvironmentFacts::for_entity(&mut r, &t, &h, at(3), None, 10)
        .await
        .unwrap();
    assert!(texts(&seen).contains(&"Probably a backup host.".to_owned()));
    assert!(!texts(&seen).contains(&"Backup fleet.".to_owned()));
    drop(r);

    // Bounded: proposals are evicted for room, confirmed facts never.
    let mut tx = store.begin_write().await.unwrap();
    let n = EnvironmentFacts::count(&mut tx, &t, FactStatus::Confirmed)
        .await
        .unwrap() as u32;
    let p = EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Proposed,
            FactScope::exact(&h),
            "p1",
            Classification::Internal,
        ),
        n + 1,
    )
    .await
    .unwrap();
    EnvironmentFacts::insert(
        &mut tx,
        &t,
        &fact(
            FactStatus::Proposed,
            FactScope::exact(&h),
            "p2",
            Classification::Internal,
        ),
        n + 1,
    )
    .await
    .unwrap();
    assert!(
        EnvironmentFacts::get(&mut tx, &t, &p.fact_id)
            .await
            .unwrap()
            .is_none(),
        "oldest proposal evicted"
    );
    assert!(
        EnvironmentFacts::insert(
            &mut tx,
            &t,
            &fact(
                FactStatus::Confirmed,
                FactScope::exact(&h),
                "no room",
                Classification::Internal
            ),
            n
        )
        .await
        .is_err()
    );
    tx.commit().await.unwrap();
    let _ = secret;

    let mut r = store.read().await.unwrap();
    let audit = sfd_state::AuditLog::list(&mut r, &t, 0, 100).await.unwrap();
    let facts: Vec<_> = audit
        .iter()
        .filter(|a| a.action.starts_with("knowledge.fact."))
        .collect();
    assert!(
        facts
            .iter()
            .any(|a| a.action == "knowledge.fact.confirmed" && a.actor == "user:usr_9")
    );
    assert!(facts.iter().any(|a| a.action == "knowledge.fact.removed"));
    assert!(
        facts
            .iter()
            .all(|a| !a.detail.to_string().contains("backup")),
        "{facts:?}"
    );
}

async fn open_finding(
    store: &Store,
    t: &TenantId,
    id: &str,
    host: &str,
    class: Classification,
) -> sfd_contracts::Finding {
    let mut f = finding(t, id, &format!("k|{id}"), 0);
    f.entities = vec![entity("host", host)];
    f.classification = class;
    f.evidence_refs = vec![EvidenceId::new(format!("ev_{id}")).unwrap()];
    let mut tx = store.begin_write().await.unwrap();
    let mut ev = evidence(
        t,
        id,
        0,
        Some(json!({"log": "beacon to 203.0.113.9 exploiting CVE-2024-3400"})),
    );
    ev.classification = class;
    EvidenceStore::insert(&mut tx, t, &ev).await.unwrap();
    Findings::create(&mut tx, t, &f).await.unwrap();
    tx.commit().await.unwrap();
    f
}

async fn feedback(store: &Store, t: &TenantId, f: &sfd_contracts::Finding, v: Verdict) {
    let mut tx = store.begin_write().await.unwrap();
    FindingFeedback::record(
        &mut tx,
        t,
        &NewFeedback {
            finding_id: f.finding_id.clone(),
            revision: 1,
            verdict: v,
            note: None,
            actor: "user:usr_1".into(),
            detector_ids: vec![],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_case_is_written_on_feedback_and_close_and_its_weight_is_the_operator_verdict() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let f = open_finding(&store, &t, "a", "backup-01", Classification::Internal).await;
    let mut r = store.read().await.unwrap();
    assert!(
        Cases::get_by_finding(&mut r, &t, &f.finding_id, None)
            .await
            .unwrap()
            .is_none(),
        "no case for a finding nobody has judged"
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    let c = Cases::refresh(
        &mut tx,
        &t,
        &f.finding_id,
        Some(&CaseContribution {
            investigation_id: Some("inv_1".into()),
            model_conclusion: Some(ModelConclusion {
                decision: "dismiss".into(),
                summary: Some("Looks like the nightly backup.".into()),
                stage: Some("triage".into()),
                model: Some("local/small".into()),
                at: at(0),
            }),
            signal_types: vec!["network.outbound.volume".into()],
            indicators: vec![Indicator::parse("evil.example.com").unwrap()],
        }),
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(c.verdict, None);
    assert_eq!(c.review_status(), "unreviewed");
    assert_eq!(c.model_conclusion.as_ref().unwrap().decision, "dismiss");
    assert_eq!(
        c.indicators,
        [
            "cve:CVE-2024-3400",
            "domain:evil.example.com",
            "ip:203.0.113.9"
        ]
    );
    assert_eq!(c.signal_types, ["network.outbound.volume"]);
    assert_eq!(c.investigation_id.as_deref(), Some("inv_1"));

    feedback(&store, &t, &f, Verdict::Unsure).await;
    let mut r = store.read().await.unwrap();
    assert_eq!(
        Cases::get_by_finding(&mut r, &t, &f.finding_id, None)
            .await
            .unwrap()
            .unwrap()
            .verdict,
        None
    );
    drop(r);
    clock.advance_by(Duration::minutes(5));
    feedback(&store, &t, &f, Verdict::BenignTruePositive).await;
    let mut r = store.read().await.unwrap();
    let c = Cases::get_by_finding(&mut r, &t, &f.finding_id, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (c.verdict, c.verdict_by.as_deref(), c.verdict_at),
        (Some(CaseVerdict::Benign), Some("user:usr_1"), Some(at(5)))
    );
    assert_eq!(c.review_status(), "operator_verdict");
    assert!(c.model_conclusion.is_some());
    drop(r);

    for (id, actor, want, by) in [
        (
            "b",
            RevisionActor::Operator {
                id: "user:usr_2".into(),
            },
            Some(CaseVerdict::FalsePositive),
            "operator",
        ),
        ("c", RevisionActor::engine(), None, "system"),
    ] {
        let mut g = open_finding(&store, &t, id, "web-01", Classification::Internal).await;
        let rev = g
            .transition_by(FindingStatus::FalsePositive, at(6), actor)
            .unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Findings::update_attributed(&mut tx, &t, 1, &g, &[rev])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut r = store.read().await.unwrap();
        let c = Cases::get_by_finding(&mut r, &t, &g.finding_id, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (c.verdict, c.closed_by.as_deref(), c.finding_status.as_str()),
            (want, Some(by), "false_positive"),
            "{id}"
        );
        assert!(c.model_conclusion.is_none());
    }

    let mut tx = store.begin_write().await.unwrap();
    Cases::configure(
        &mut tx,
        &t,
        CaseSettings {
            enabled: false,
            max_rows: 10,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let d = open_finding(&store, &t, "d", "web-02", Classification::Internal).await;
    feedback(&store, &t, &d, Verdict::TruePositive).await;
    let mut r = store.read().await.unwrap();
    assert!(
        Cases::get_by_finding(&mut r, &t, &d.finding_id, None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(Cases::count(&mut r, &t).await.unwrap(), 3);
}

#[tokio::test]
async fn similar_cases_are_scored_bounded_cleared_and_pack_isolated() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let a = open_finding(&store, &t, "a", "backup-01", Classification::Internal).await;
    feedback(&store, &t, &a, Verdict::BenignTruePositive).await;
    clock.advance_by(Duration::minutes(1));
    for (id, host, class, pack, tn) in [
        (
            "b",
            "web-01",
            Classification::Internal,
            "network-security",
            "acme",
        ),
        (
            "c",
            "backup-01",
            Classification::Restricted,
            "network-security",
            "acme",
        ),
        (
            "d",
            "backup-01",
            Classification::Internal,
            "other-pack",
            "acme",
        ),
        (
            "e",
            "backup-01",
            Classification::Internal,
            "network-security",
            "other",
        ),
    ] {
        let tn = tenant(tn);
        let mut f = finding(&tn, id, &format!("k|{id}"), 0);
        f.entities = vec![entity("host", host)];
        f.classification = class;
        f.pack_id = PackId::new(pack).unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Findings::create(&mut tx, &tn, &f).await.unwrap();
        let rev = f
            .transition_by(FindingStatus::Resolved, at(1), RevisionActor::engine())
            .unwrap();
        Findings::update_attributed(&mut tx, &tn, 1, &f, &[rev])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let q = CaseQuery {
        finding_type: Some("security.suspected_data_exfiltration".into()),
        pack_id: Some(PackId::new("network-security").unwrap()),
        signal_types: vec![],
        entities: vec![entity("host", "backup-01")],
        indicators: vec![Indicator::parse("203.0.113.9").unwrap()],
        exclude_finding: None,
        packs: Some(vec![PackId::new("network-security").unwrap()]),
        max: Some(EffectiveClassification::Internal),
        limit: 8,
    };
    let mut r = store.read().await.unwrap();
    let found = Cases::similar(&mut r, &t, &q).await.unwrap();
    let ids: Vec<(&str, u32)> = found
        .iter()
        .map(|s| (s.case.finding_id.as_str(), s.score))
        .collect();
    assert_eq!(ids, [("fnd_a", 4 + 5 + 3 + 1), ("fnd_b", 4 + 1)]);
    assert_eq!(
        found[0].shared,
        ["entity", "finding_type", "indicator", "pack"]
    );
    assert_eq!(found[0].case.review_status(), "operator_verdict");
    assert_eq!(found[1].case.review_status(), "unreviewed");
    let open = Cases::similar(
        &mut r,
        &t,
        &CaseQuery {
            packs: None,
            max: None,
            ..q.clone()
        },
    )
    .await
    .unwrap();
    assert_eq!(open.len(), 4);
    // The asking finding's own case is never returned; the limit holds; no visible pack, nothing.
    let own = Cases::similar(
        &mut r,
        &t,
        &CaseQuery {
            exclude_finding: Some(a.finding_id.clone()),
            ..q.clone()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        own.iter()
            .map(|s| s.case.finding_id.as_str())
            .collect::<Vec<_>>(),
        ["fnd_b"]
    );
    assert_eq!(
        Cases::similar(
            &mut r,
            &t,
            &CaseQuery {
                limit: 1,
                ..q.clone()
            }
        )
        .await
        .unwrap()
        .len(),
        1
    );
    assert!(
        Cases::similar(
            &mut r,
            &t,
            &CaseQuery {
                packs: Some(vec![]),
                ..q.clone()
            }
        )
        .await
        .unwrap()
        .is_empty()
    );
    let unrelated = CaseQuery {
        finding_type: Some("other.type".into()),
        entities: vec![],
        indicators: vec![],
        ..q.clone()
    };
    assert!(
        Cases::similar(&mut r, &t, &unrelated)
            .await
            .unwrap()
            .is_empty()
    );
    let page = Cases::list(&mut r, &t, Some(EffectiveClassification::Internal), None, 2)
        .await
        .unwrap();
    let rest = Cases::list(
        &mut r,
        &t,
        Some(EffectiveClassification::Internal),
        page.next.as_ref(),
        10,
    )
    .await
    .unwrap();
    assert_eq!(page.items.len() + rest.items.len(), 3);
    assert!(
        Cases::get(
            &mut r,
            &t,
            "case_c",
            Some(EffectiveClassification::Confidential)
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        Cases::get(&mut r, &t, "case_c", None)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        Cases::get(&mut r, &t, "case_e", None)
            .await
            .unwrap()
            .is_none(),
        "another tenant's case"
    );
}

#[tokio::test]
async fn cases_are_bounded_retained_and_purged_with_their_entity_and_tenant() {
    let (clock, store) = store().await;
    let t = tenant("acme");
    let mut tx = store.begin_write().await.unwrap();
    Cases::configure(
        &mut tx,
        &t,
        CaseSettings {
            enabled: true,
            max_rows: 2,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // a has a verdict; b and c do not.
    let a = open_finding(&store, &t, "a", "backup-01", Classification::Internal).await;
    feedback(&store, &t, &a, Verdict::TruePositive).await;
    for id in ["b", "c"] {
        clock.advance_by(Duration::minutes(1));
        let mut f = open_finding(&store, &t, id, "web-01", Classification::Internal).await;
        let rev = f
            .transition_by(FindingStatus::Resolved, at(9), RevisionActor::engine())
            .unwrap();
        let mut tx = store.begin_write().await.unwrap();
        Findings::update_attributed(&mut tx, &t, 1, &f, &[rev])
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let mut r = store.read().await.unwrap();
    let ids: Vec<String> = Cases::list(&mut r, &t, None, None, 10)
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|c| c.case_id)
        .collect();
    assert_eq!(ids, ["case_c", "case_a"]);
    drop(r);
    let status = store.storage_status().await.unwrap();
    let usage = status.tenants.iter().find(|u| u.tenant == "acme").unwrap();
    assert_eq!(usage.classes[&DataClass::Cases].rows, 2);

    let mut tx = store.begin_write().await.unwrap();
    for scope in [
        FactScope::exact(&entity("host", "backup-01")),
        FactScope::prefix("host", "backup-"),
    ] {
        EnvironmentFacts::insert(
            &mut tx,
            &t,
            &fact(
                FactStatus::Confirmed,
                scope,
                "Backup.",
                Classification::Internal,
            ),
            100,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let report = purge_entity(&store, &t, "host", "backup-01", &PurgeOptions::default())
        .await
        .unwrap();
    assert!(report.complete);
    assert_eq!(
        (report.deleted["cases"], report.deleted["environment_facts"]),
        (1, 1)
    );
    let mut r = store.read().await.unwrap();
    assert!(
        Cases::get(&mut r, &t, "case_a", None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Cases::get(&mut r, &t, "case_c", None)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        Cases::similar(
            &mut r,
            &t,
            &CaseQuery {
                entities: vec![entity("host", "backup-01")],
                limit: 4,
                ..CaseQuery::default()
            }
        )
        .await
        .unwrap()
        .is_empty(),
        "the index rows went with the case"
    );
    drop(r);

    let policies = RetentionPolicies {
        cases: Some(std::time::Duration::from_secs(3600)),
        ..RetentionPolicies::default()
    };
    let engine = RetentionEngine::new(policies, RetentionBudget::default()).unwrap();
    assert_eq!(
        engine
            .run(&store, &t)
            .await
            .unwrap()
            .classes
            .iter()
            .find(|c| c.class == DataClass::Cases)
            .unwrap()
            .deleted,
        0
    );
    clock.advance_by(Duration::hours(2));
    let report = engine.run(&store, &t).await.unwrap();
    assert_eq!(
        report
            .classes
            .iter()
            .find(|c| c.class == DataClass::Cases)
            .unwrap()
            .deleted,
        1
    );
    let mut old = serde_json::to_value(RetentionPolicies::default()).unwrap();
    old.as_object_mut().unwrap().remove("cases");
    let p: RetentionPolicies = serde_json::from_value(old).unwrap();
    assert_eq!(p.cases, RetentionPolicies::default().cases);

    let f = open_finding(&store, &t, "z", "db-01", Classification::Internal).await;
    feedback(&store, &t, &f, Verdict::TruePositive).await;
    KnowledgeStore::load(
        &store,
        &t,
        "kev",
        "cisa_kev",
        "import",
        None,
        &[rec("kev", "CVE-2024-3400", &[], Classification::Public)],
        10,
    )
    .await
    .unwrap();
    let report = purge_tenant(&store, &t, &PurgeOptions::default())
        .await
        .unwrap();
    assert!(report.complete);
    let mut r = store.read().await.unwrap();
    assert_eq!(Cases::count(&mut r, &t).await.unwrap(), 0);
    assert!(
        KnowledgeStore::sources(&mut r, &t)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        KnowledgeStore::lookup(&mut r, &t, "kev", "CVE-2024-3400", None, None, 4)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        Cases::settings(&mut r, &t).await.unwrap(),
        CaseSettings::default()
    );
    assert_eq!(
        EnvironmentFacts::list(&mut r, &t, None, None, None, 10)
            .await
            .unwrap()
            .items
            .len(),
        0
    );
}

#[tokio::test]
async fn everything_survives_a_reopen_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock: sfd_contracts::SharedClock =
        std::sync::Arc::new(sfd_contracts::ManualClock::new(at(0)));
    let t = tenant("acme");
    let fid;
    {
        let store = Store::open(&path, clock.clone()).await.unwrap();
        KnowledgeStore::load(
            &store,
            &t,
            "kev",
            "cisa_kev",
            "import",
            Some("h"),
            &[rec("kev", "CVE-2024-3400", &[], Classification::Public)],
            10,
        )
        .await
        .unwrap();
        let f = open_finding(&store, &t, "a", "backup-01", Classification::Internal).await;
        feedback(&store, &t, &f, Verdict::BenignTruePositive).await;
        fid = f.finding_id.clone();
        let mut tx = store.begin_write().await.unwrap();
        EnvironmentFacts::insert(
            &mut tx,
            &t,
            &fact(
                FactStatus::Proposed,
                FactScope::exact(&entity("host", "backup-01")),
                "Backup host?",
                Classification::Internal,
            ),
            100,
        )
        .await
        .unwrap();
        KnowledgeStore::cache_put(
            &mut tx,
            &t,
            "rep",
            "ip:203.0.113.9",
            true,
            &json!({"s": 1}),
            Classification::Internal,
            at(60),
            10,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        store.close().await;
    }
    let store = Store::open(&path, clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    assert_eq!(
        KnowledgeStore::lookup(&mut r, &t, "kev", "CVE-2024-3400", None, None, 4)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        KnowledgeStore::source(&mut r, &t, "kev")
            .await
            .unwrap()
            .unwrap()
            .records,
        1
    );
    assert_eq!(
        Cases::get_by_finding(&mut r, &t, &fid, None)
            .await
            .unwrap()
            .unwrap()
            .verdict,
        Some(CaseVerdict::Benign)
    );
    assert_eq!(
        EnvironmentFacts::list(&mut r, &t, Some(FactStatus::Proposed), None, None, 10)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    assert!(
        KnowledgeStore::cache_get(&mut r, &t, "rep", "ip:203.0.113.9", at(1))
            .await
            .unwrap()
            .is_some()
    );
}
