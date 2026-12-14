//! Incident linking through the finding write path: a concurrent finding on the same entity clears
//! a likely-benign disposition, and payloads carry the incident id.

mod common;

use common::*;
use sfd_contracts::common::EntityRef;
use sfd_contracts::finding::{
    Disposition, DispositionBasis, DispositionClearReason, DispositionKind, DispositionSource,
    DispositionState, FindingPriority, FindingUpdate, RevisionActor,
};
use sfd_contracts::{
    AnalysisState, EntityId, EntityType, Finding, FindingId, Observation, SourceId, StageId,
};
use sfd_findings::{FindingEngine, OutboxPayload, Outcome, UpdateOptions, apply_update_in_with};
use sfd_state::{AuditLog, Findings, Incidents, Store};

fn marked() -> Disposition {
    Disposition {
        kind: DispositionKind::LikelyBenign,
        state: DispositionState::Active,
        basis: DispositionBasis::ChangeRecord {
            change_id: "CHG-1".into(),
            change_kind: "scheduled_job".into(),
            starts_at: t0() - mins(30),
            ends_at: t0() + mins(600),
            source_id: SourceId::new("ci").unwrap(),
        },
        recommended_by: DispositionSource {
            stage: StageId::new("triage").unwrap(),
            model: Some("local/small".into()),
            investigation_id: None,
        },
        fact_ref: "g1".into(),
        set_at: t0(),
        confirmed: None,
        cleared: None,
    }
}

async fn finding(store: &Store, id: &FindingId) -> Finding {
    let mut c = store.read().await.unwrap();
    Findings::get(&mut c, &tenant(), id).await.unwrap().unwrap()
}

async fn created(
    store: &Store,
    clock: &sfd_contracts::ManualClock,
    e: &FindingEngine,
    o: Observation,
) -> FindingId {
    match &run(e, store, clock, &[o]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    }
}

fn on(mut o: Observation, entity_type: &str, id: &str) -> Observation {
    o.entities = vec![EntityRef::new(
        EntityType::new(entity_type).unwrap(),
        EntityId::new(id).unwrap(),
    )];
    o
}

#[tokio::test]
async fn a_concurrent_finding_on_the_same_entity_clears_the_mark() {
    let table: Vec<(Observation, bool, bool)> = vec![
        (obs(2, "ns:other:host_042", 30), true, true),
        (
            on(obs(2, "ns:vol:web_07", 30), "host", "web_07"),
            false,
            false,
        ),
        (obs(2, "ns:other:host_042", 2 * 24 * 60), false, false),
    ];
    for (second, linked, cleared) in table {
        let (store, clock) = store().await;
        let routing = routing(&["tracking"]);
        let e = FindingEngine::new(policies(POLICY), routing.clone());
        let a = created(&store, &clock, &e, obs(1, "ns:vol:host_042", 0)).await;
        let mut tx = store.begin_write().await.unwrap();
        apply_update_in_with(
            &mut tx,
            &tenant(),
            &routing,
            &a,
            None,
            FindingUpdate::default(),
            Some(AnalysisState::Complete),
            RevisionActor::ModelStage {
                stage: StageId::new("triage").unwrap(),
                model: None,
            },
            UpdateOptions {
                set_disposition: Some(marked()),
                ..UpdateOptions::default()
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let before = finding(&store, &a).await;
        assert_eq!(before.priority, FindingPriority::Low);

        clock.advance_by(second.window.end - t0() + mins(1));
        let b = created(&store, &clock, &e, second).await;
        let after = finding(&store, &a).await;
        let mut c = store.read().await.unwrap();
        let incident = Incidents::of_finding(&mut c, &tenant(), &b, None)
            .await
            .unwrap();
        assert_eq!(incident.is_some(), linked);
        assert_eq!(
            Incidents::of_finding(&mut c, &tenant(), &a, None)
                .await
                .unwrap(),
            incident
        );
        drop(c);
        let d = after.disposition.as_ref().unwrap();
        if cleared {
            assert_eq!(d.state, DispositionState::Cleared);
            let why = d.cleared.as_ref().unwrap();
            assert_eq!(why.reason, DispositionClearReason::ConcurrentFinding);
            assert!(why.detail.as_ref().unwrap().contains(b.as_str()));
            assert_eq!(after.priority, FindingPriority::Normal);
            assert_eq!(after.revision, before.revision + 1);
            assert_eq!(after.severity, before.severity);
            assert_eq!(after.status, before.status);
            assert_eq!(after.facts, before.facts);
            let mut c = store.read().await.unwrap();
            let audit = AuditLog::list(&mut c, &tenant(), 0, 500).await.unwrap();
            let actions: Vec<&str> = audit.iter().map(|x| x.action.as_str()).collect();
            assert!(actions.contains(&"incident.link"), "{actions:?}");
            assert!(actions.contains(&"finding.disposition"), "{actions:?}");
        } else {
            assert_eq!(d.state, DispositionState::Active);
            assert_eq!(after.revision, before.revision);
        }
        // Payloads written from now on carry the incident id; earlier ones do not.
        let payloads: Vec<(String, u32, Option<String>)> = outbox_all(&store)
            .await
            .iter()
            .map(|d| {
                let p: OutboxPayload = serde_json::from_value(d.payload.clone()).unwrap();
                (d.finding_id.to_string(), d.revision, p.incident_id)
            })
            .collect();
        assert_eq!(payloads[0], (a.to_string(), 1, None));
        let of_b = payloads.iter().find(|p| p.0 == b.as_str()).unwrap();
        assert_eq!(of_b.2, incident);
        if cleared {
            let update = payloads
                .iter()
                .find(|p| p.0 == a.as_str() && p.1 == after.revision)
                .expect("the cleared mark is delivered as an update");
            assert_eq!(update.2, incident);
        }
    }
}
