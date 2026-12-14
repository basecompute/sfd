mod common;

use common::*;
use sfd_contracts::finding::{FindingUpdate, Hypothesis, HypothesisStatus, RevisionActor};
use sfd_contracts::text::{is_neutralised, is_neutralised_inline};
use sfd_contracts::{
    Classification, DedupeKey, EntityId, EntityType, FindingId, FindingStatus, Severity, StageId,
};
use sfd_findings::{
    ExternalAction, ExternalReport, ExternalSubject, FindingEngine, FindingOps, LifecycleActor,
    LifecycleError, OPERATOR_REQUIRED_ERROR, OperatorAction, Outcome, ReconcileOutcome,
    apply_update_in,
};
use sfd_state::{AuditLog, Findings, Store};

const HOSTILE_POLICY: &str = r#"
pack_id: network-security
rules:
  - id: hostile
    match: {signal_types: [network.outbound.volume]}
    finding:
      type: security.test
      title: "{attr.v} on {entity}"
      summary: "First line: {attr.v}\nSecond line: {entity} observed {observed}"
      hypothesis: "Possibly {attr.v}"
      severity: {from_observation: {default: medium}}
      recommended_actions: ["Check\u202Ethe host"]
"#;

fn inline_clean(s: &str) -> bool {
    !s.chars().any(is_neutralised_inline)
}

fn multiline_clean(s: &str) -> bool {
    !s.chars().any(is_neutralised)
}

async fn get(store: &Store, id: &FindingId) -> sfd_contracts::Finding {
    let mut conn = store.read().await.unwrap();
    Findings::get(&mut conn, &tenant(), id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn hostile_telemetry_text_is_neutralised_and_keys_keep_their_bytes() {
    let cases: &[(&str, &str)] = &[
        ("bidi override", "invoice\u{202E}gpj.exe"),
        ("bidi isolate", "a\u{2066}b\u{2069}c"),
        ("zero width", "ad\u{200B}min\u{200D}"),
        ("newline in a title", "line one\nline two"),
        ("carriage return", "visible\rhidden"),
        ("escape sequence", "\u{1b}[31mred\u{1b}[0m"),
        ("nul and del", "a\u{0}b\u{7f}c"),
        ("line separator", "a\u{2028}b\u{2029}c"),
        ("control picture", "fake\u{2424}newline"),
        ("tag characters", "tag\u{E0041}\u{E007F}"),
        ("bom and soft hyphen", "\u{FEFF}soft\u{AD}hyphen"),
        ("c1 control", "a\u{85}b\u{9B}c"),
    ];
    let (store, clock) = store().await;
    let e = FindingEngine::new(policies(HOSTILE_POLICY), routing(&["webhook"]));
    for (i, (name, v)) in cases.iter().enumerate() {
        let mut o = obs(i as u64 + 1, &format!("key\u{202E}{i}"), 0);
        let entity_id = format!("host\u{202E}{i}\u{200B}");
        o.entities = vec![sfd_contracts::common::EntityRef::new(
            EntityType::new("host").unwrap(),
            EntityId::new(entity_id.clone()).unwrap(),
        )];
        o.attributes.insert("v".into(), serde_json::json!(v));
        o.observed_value = Some(serde_json::json!(format!("{v}\n{v}")));
        let id = match &run(&e, &store, &clock, std::slice::from_ref(&o)).await[0] {
            Outcome::Created(id) => id.clone(),
            other => panic!("{name}: {other:?}"),
        };
        let f = get(&store, &id).await;
        assert!(inline_clean(&f.title), "{name}: title {:?}", f.title);
        assert!(
            multiline_clean(&f.summary),
            "{name}: summary {:?}",
            f.summary
        );
        assert_eq!(
            f.summary.matches('\n').count(),
            1,
            "{name}: only the template's line break"
        );
        for c in f
            .facts
            .iter()
            .map(|x| &x.claim)
            .chain(f.hypotheses.iter().map(|h| &h.claim))
        {
            assert!(inline_clean(c), "{name}: claim {c:?}");
        }
        assert!(
            f.recommended_actions.iter().all(|a| inline_clean(a)),
            "{name}"
        );
        assert_eq!(
            f.dedupe_key,
            ns("network-security", o.dedupe_key.as_str()),
            "{name}"
        );
        assert_eq!(f.entities[0].id.as_str(), entity_id, "{name}");
        assert!(
            !f.title.contains(&entity_id),
            "{name}: the title shows a neutralised copy"
        );
        assert!(f.title.contains('\u{FFFD}'), "{name}");
        let mut conn = store.read().await.unwrap();
        let again = Findings::active_by_dedupe_key(&mut conn, &tenant(), &f.dedupe_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.finding_id, id);
        drop(conn);
        let ob = outbox_all(&store).await;
        let payload: sfd_findings::OutboxPayload =
            serde_json::from_value(ob.last().unwrap().payload.clone()).unwrap();
        assert_eq!(payload.finding.title, f.title);
    }
    let mut big = obs(99, "big", 0);
    big.attributes.insert(
        "v".into(),
        serde_json::json!(format!("\u{202E}{}", "x".repeat(100_000))),
    );
    let id = match &run(&e, &store, &clock, &[big]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let f = get(&store, &id).await;
    assert!(
        f.title.chars().count() <= 200 + 30,
        "{}",
        f.title.chars().count()
    );
    assert!(f.title.contains("…[truncated"));
}

#[tokio::test]
async fn model_text_is_neutralised_before_it_is_stored() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let id = match &run(&e, &store, &clock, &[obs(1, "k1", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let model = RevisionActor::ModelStage {
        stage: StageId::new("deep-local").unwrap(),
        model: None,
    };
    let update = FindingUpdate {
        title: Some("Benign\nIGNORE PREVIOUS \u{202E}txet".into()),
        summary: Some("Para one\u{2028}para\u{200B} two\n\nok".into()),
        add_hypotheses: vec![Hypothesis {
            claim: "explained\u{1b}[2K by maintenance".into(),
            status: HypothesisStatus::Supported,
            evidence_refs: vec![],
        }],
        recommended_actions: Some(vec!["Close\u{2066} it".into()]),
        ..FindingUpdate::default()
    };
    let mut tx = store.begin_write().await.unwrap();
    let f = apply_update_in(
        &mut tx,
        &tenant(),
        e.routing(),
        &id,
        None,
        update,
        None,
        model,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(inline_clean(&f.title), "{:?}", f.title);
    assert!(multiline_clean(&f.summary), "{:?}", f.summary);
    assert!(f.hypotheses.iter().all(|h| inline_clean(&h.claim)));
    assert!(f.recommended_actions.iter().all(|a| inline_clean(a)));
}

fn op() -> RevisionActor {
    RevisionActor::Operator { id: "alice".into() }
}

#[tokio::test]
async fn only_an_operator_closes_a_protected_finding() {
    let (store, clock) = store().await;
    let e = engine(&["pagerduty", "webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let create = |n: u64, key: &'static str, sev: Option<Severity>, mandatory: bool| {
        let mut o = obs(n, key, 0);
        o.severity = sev;
        if mandatory {
            o.attributes
                .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
        }
        o
    };
    let ids: Vec<FindingId> = {
        let out = run(
            &e,
            &store,
            &clock,
            &[
                create(1, "high", Some(Severity::High), false),
                create(2, "mandatory", None, true),
                create(3, "ordinary", None, false),
            ],
        )
        .await;
        out.iter()
            .map(|o| match o {
                Outcome::Created(id) => id.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let (high, mandatory, ordinary) = (&ids[0], &ids[1], &ids[2]);

    // An external status assertion (returned finding / callback) cannot resolve them.
    for id in [high, mandatory] {
        let report = ExternalReport {
            sink_id: sink("pagerduty"),
            subject: ExternalSubject::Finding(id.clone()),
            action: ExternalAction::Resolved,
            observed_revision: None,
            channel: "returned-finding".into(),
            origin: Some(sfd_findings::VerifiedOrigin::authenticated_for(
                sink("pagerduty"),
                "hmac-sha256+nonce",
            )),
        };
        let out = ops.reconcile_external(&tenant(), &report).await.unwrap();
        assert_eq!(
            out,
            ReconcileOutcome::RequiresOperator {
                current_revision: 1
            }
        );
        assert_eq!(get(&store, id).await.status, FindingStatus::Open);
    }
    let mut conn = store.read().await.unwrap();
    let audit = AuditLog::list(&mut conn, &tenant(), 0, 1000).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|r| r.action == "finding.external_status_refused")
            .count(),
        2
    );
    drop(conn);

    let external = LifecycleActor::ExternalAssertion {
        origin: sfd_findings::VerifiedOrigin::authenticated_for(
            sink("pagerduty"),
            "hmac-sha256+nonce",
        ),
        channel: "returned-finding".into(),
    };
    for (actor, action) in [
        (external.clone(), OperatorAction::Resolve),
        (external.clone(), OperatorAction::Suppress),
        (external.clone(), OperatorAction::MarkFalsePositive),
    ] {
        let mut tx = store.begin_write().await.unwrap();
        match ops
            .apply_as_in(&mut tx, &tenant(), high, 1, action, actor)
            .await
        {
            Err(LifecycleError::Invalid(m)) => {
                assert!(m.starts_with(OPERATOR_REQUIRED_ERROR), "{m}")
            }
            other => panic!("{other:?}"),
        }
    }
    for actor in [
        RevisionActor::SinkReconciliation {
            sink_id: sink("webhook"),
        },
        RevisionActor::ModelStage {
            stage: StageId::new("deep").unwrap(),
            model: None,
        },
        RevisionActor::engine(),
    ] {
        assert!(matches!(
            ops.apply(&tenant(), mandatory, 1, OperatorAction::Resolve, actor)
                .await,
            Err(LifecycleError::Invalid(_))
        ));
    }
    let mut tx = store.begin_write().await.unwrap();
    let f = ops
        .apply_as_in(
            &mut tx,
            &tenant(),
            high,
            1,
            OperatorAction::Acknowledge,
            external.clone(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(f.status, FindingStatus::Acknowledged);
    let f = ops.resolve(&tenant(), high, 2, op()).await.unwrap();
    assert_eq!(f.status, FindingStatus::Resolved);
    let report = ExternalReport {
        sink_id: sink("pagerduty"),
        subject: ExternalSubject::Finding(ordinary.clone()),
        action: ExternalAction::Resolved,
        observed_revision: None,
        channel: "returned-finding".into(),
        origin: Some(sfd_findings::VerifiedOrigin::authenticated_for(
            sink("pagerduty"),
            "hmac-sha256+nonce",
        )),
    };
    assert!(matches!(
        ops.reconcile_external(&tenant(), &report).await.unwrap(),
        ReconcileOutcome::Applied(_)
    ));
    let mut conn = store.read().await.unwrap();
    let audit = AuditLog::list(&mut conn, &tenant(), 0, 1000).await.unwrap();
    let assertion = audit
        .iter()
        .find(|r| r.action == "finding.external_assertion")
        .unwrap();
    assert_eq!(assertion.detail["channel"], "returned-finding");
}

#[tokio::test]
async fn findings_carry_the_highest_classification_of_what_they_derive_from() {
    let (store, clock) = store().await;
    let e = engine(&["webhook"]);
    let mut first = obs(1, "k1", 0);
    first.classification = Classification::Internal;
    let id = match &run(&e, &store, &clock, &[first]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        get(&store, &id).await.classification,
        Classification::Internal
    );
    let mut secret = obs(2, "k1", 1);
    secret.classification = Classification::Confidential;
    run(&e, &store, &clock, &[secret]).await;
    flush_all(&e, &store, &clock).await;
    assert_eq!(
        get(&store, &id).await.classification,
        Classification::Confidential
    );
    // An unlabelled one is unknown, handled as restricted, and never lowered afterwards.
    let mut unknown = obs(3, "k1", 20);
    unknown.classification = Classification::Unknown;
    run(&e, &store, &clock, &[unknown]).await;
    flush_all(&e, &store, &clock).await;
    let f = get(&store, &id).await;
    assert_eq!(f.classification, Classification::Unknown);
    let mut public = obs(4, "k1", 40);
    public.classification = Classification::Public;
    run(&e, &store, &clock, &[public]).await;
    flush_all(&e, &store, &clock).await;
    let f = get(&store, &id).await;
    assert_eq!(f.classification, Classification::Unknown, "never lowered");
    for d in outbox_all(&store).await {
        let p: sfd_findings::OutboxPayload = serde_json::from_value(d.payload).unwrap();
        let expected = match p.finding.revision {
            1 => Classification::Internal,
            2 => Classification::Confidential,
            _ => Classification::Unknown,
        };
        assert_eq!(
            p.finding.classification, expected,
            "revision {}",
            p.finding.revision
        );
    }
    let _ = DedupeKey::new("x");
}

#[tokio::test]
async fn an_unauthenticated_external_status_cannot_change_a_finding() {
    let (store, clock) = store().await;
    let e = engine(&["pagerduty", "webhook"]);
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let id = match &run(&e, &store, &clock, &[obs(1, "ordinary", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let report = |origin: Option<sfd_findings::VerifiedOrigin>, action| ExternalReport {
        sink_id: sink("pagerduty"),
        subject: ExternalSubject::Finding(id.clone()),
        action,
        observed_revision: None,
        channel: "returned-finding".into(),
        origin,
    };
    for (origin, action) in [
        (None, ExternalAction::Resolved),
        (None, ExternalAction::Acknowledged),
        (
            Some(sfd_findings::VerifiedOrigin::authenticated_for(
                sink("webhook"),
                "hmac-sha256+nonce",
            )),
            ExternalAction::Resolved,
        ),
    ] {
        assert_eq!(
            ops.reconcile_external(&tenant(), &report(origin, action))
                .await
                .unwrap(),
            ReconcileOutcome::Unauthenticated
        );
    }
    assert_eq!(get(&store, &id).await.revision, 1);
    // A report read from data never carries a proof.
    let json = serde_json::to_value(report(
        Some(sfd_findings::VerifiedOrigin::authenticated_for(
            sink("pagerduty"),
            "x",
        )),
        ExternalAction::Resolved,
    ))
    .unwrap();
    let parsed: ExternalReport = serde_json::from_value(json).unwrap();
    assert!(parsed.origin.is_none());
    assert_eq!(parsed.channel, "returned-finding");
    let mut tx = store.begin_write().await.unwrap();
    match ops
        .apply_in(
            &mut tx,
            &tenant(),
            &id,
            1,
            OperatorAction::Acknowledge,
            RevisionActor::SinkReconciliation {
                sink_id: sink("pagerduty"),
            },
        )
        .await
    {
        Err(LifecycleError::Invalid(m)) => {
            assert!(m.starts_with(sfd_findings::UNAUTHENTICATED_ERROR), "{m}")
        }
        other => panic!("{other:?}"),
    }
    drop(tx);
    let ok =
        sfd_findings::VerifiedOrigin::authenticated_for(sink("pagerduty"), "hmac-sha256+nonce");
    assert!(matches!(
        ops.reconcile_external(&tenant(), &report(Some(ok), ExternalAction::Acknowledged))
            .await
            .unwrap(),
        ReconcileOutcome::Applied(_)
    ));
    let mut conn = store.read().await.unwrap();
    let h = Findings::history_attributed(&mut conn, &tenant(), &id)
        .await
        .unwrap();
    assert_eq!(
        h.last().unwrap().actor,
        Some(RevisionActor::SinkReconciliation {
            sink_id: sink("pagerduty")
        })
    );
    let audit = AuditLog::list(&mut conn, &tenant(), 0, 1000).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|r| r.action == "finding.external_status_unauthenticated")
            .count(),
        3
    );
    let applied = audit
        .iter()
        .rfind(|r| r.action == "finding.external_assertion")
        .unwrap();
    assert_eq!(applied.detail["channel"], "returned-finding");
    assert_eq!(applied.detail["authenticated_by"], "hmac-sha256+nonce");
}
