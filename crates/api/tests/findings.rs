//! Findings, feedback, evidence, deliveries, pagination, idempotency, hostile content.

mod common;

use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_contracts::finding::{FindingUpdate, RevisionActor};
use sfd_contracts::{Evidence, FindingId, SinkId};
use sfd_state::{AuditLog, ChangeFeed, EvidenceStore, FeedRead, Findings, NewDelivery, Outbox};

async fn engine_update(s: &TestServer, id: &str) {
    let fid = FindingId::new(id).unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    let mut f = Findings::get(&mut tx, &tenant(), &fid)
        .await
        .unwrap()
        .unwrap();
    let expected = f.revision;
    let rev = f
        .apply_update_by(
            FindingUpdate {
                add_evidence_refs: vec![sfd_contracts::EvidenceId::new("ev_002").unwrap()],
                ..FindingUpdate::default()
            },
            s.clock.now_for_test(),
            RevisionActor::Engine {
                component: Some("findings".into()),
            },
        )
        .unwrap()
        .unwrap();
    Findings::update_attributed(&mut tx, &tenant(), expected, &f, &[rev])
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

trait Now {
    fn now_for_test(&self) -> chrono::DateTime<chrono::Utc>;
}
impl Now for sfd_contracts::ManualClock {
    fn now_for_test(&self) -> chrono::DateTime<chrono::Utc> {
        use sfd_contracts::Clock;
        self.now()
    }
}

#[tokio::test]
async fn lifecycle_with_if_match_history_and_feed() {
    let s = server().await;
    let admin = s.setup().await;
    let op = s.user(&admin, "olga", "operator").await;
    let auth = Auth::Session(op.clone());
    s.seed_finding("fnd_one", "k:one").await;

    let r = s.get("/v1/findings/fnd_one", &auth).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("etag").unwrap(), "\"1\"");
    assert_eq!(r.json()["notes"]["observations"], 0);
    assert_eq!(r.json()["finding"]["status"], "open");

    let r = s
        .send(
            Method::PATCH,
            "/v1/findings/fnd_one",
            &auth,
            Some(json!({"action": "acknowledge"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);

    engine_update(&s, "fnd_one").await;
    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &auth,
            json!({"action": "acknowledge"}),
            "\"1\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text);
    let body = r.json();
    assert_eq!(body["code"], "revision_conflict");
    assert_eq!(body["current_revision"], 2);
    assert_eq!(body["changes_since"][0]["revision"], 2);
    assert_eq!(body["changes_since"][0]["actor"], "engine");
    assert_eq!(body["changes_since"][0]["evidence_added"], 1);

    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &auth,
            json!({"action": "acknowledge"}),
            "\"2\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let etag = r.header("etag").unwrap();
    assert_eq!(r.json()["status"], "acknowledged");
    let rev = r.json()["revision"].as_u64().unwrap();
    assert!(rev >= 3);
    assert_eq!(etag, format!("\"{rev}\""));

    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &auth,
            json!({"action": "acknowledge"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "invalid_transition");
    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &auth,
            json!({"action": "delete"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &auth,
            json!({"action": "resolve", "extra": 1}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    let mut db = s.store.read().await.unwrap();
    let stored = Findings::get(&mut db, &tenant(), &FindingId::new("fnd_one").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u64::from(stored.revision), rev);
    let h = s.get("/v1/findings/fnd_one/revisions", &auth).await.json();
    let last = h["items"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["revision"], rev);
    assert_eq!(last["actor"]["kind"], "operator");
    assert_eq!(last["actor"]["id"], format!("user:{}", op.user_id));
    let feed = ChangeFeed::read_after(&mut db, &tenant(), 0, 100)
        .await
        .unwrap();
    let FeedRead::Entries { entries, .. } = feed else {
        panic!()
    };
    assert!(
        entries
            .iter()
            .any(|e| e.subject_id == "fnd_one" && e.revision == Some(rev as u32))
    );
    let snap = s
        .get(&format!("/v1/findings/fnd_one/revisions/{rev}"), &auth)
        .await;
    assert_eq!(snap.json()["status"], "acknowledged");

    // A viewer cannot triage; a token is attributed to the token, not a user.
    let viewer = s.user(&admin, "vic", "viewer").await;
    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &Auth::Session(viewer),
            json!({"action": "resolve"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let tok = s.token(&admin, &["operate"]).await;
    let r = s
        .patch(
            "/v1/findings/fnd_one",
            &Auth::Bearer(tok),
            json!({"action": "resolve"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let h = s.get("/v1/findings/fnd_one/revisions", &auth).await.json();
    let last = h["items"].as_array().unwrap().last().unwrap().clone();
    assert!(
        last["actor"]["id"]
            .as_str()
            .unwrap()
            .starts_with("token:tok_")
    );
    let audit = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    assert!(audit.iter().any(|a| a.action == "api.request"
        && a.target == "/v1/findings/fnd_one"
        && a.detail["status"] == 200));
}

#[tokio::test]
async fn feedback_round_trip() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    s.seed_finding("fnd_fb", "k:fb").await;
    let r = s
        .post(
            "/v1/findings/fnd_fb/feedback",
            &op,
            json!({"verdict": "false_positive", "note": "backup job\nauthorised"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.json()["revision"], 1);
    let r = s
        .post(
            "/v1/findings/fnd_fb/feedback",
            &op,
            json!({"verdict": "maybe"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .post(
            "/v1/findings/fnd_fb/feedback",
            &op,
            json!({"verdict": "unsure", "revision": 9}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .post(
            "/v1/findings/fnd_nope/feedback",
            &op,
            json!({"verdict": "unsure"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let l = s.get("/v1/findings/fnd_fb/feedback", &op).await.json();
    assert_eq!(l["items"][0]["note"], "backup job\nauthorised");
    assert_eq!(
        s.get("/v1/findings/fnd_fb", &op).await.json()["finding"]["status"],
        "open"
    );
}

fn evidence(id: &str, classification: &str, excerpt: bool, expires: Option<&str>) -> Evidence {
    let mut v = json!({
        "schema_version": "1.0",
        "evidence_id": id,
        "tenant_id": "tenant_a",
        "source_id": "zeek",
        "reference": {"kind": "event", "event_id": "evt_abc"},
        "retrieved_at": "2026-12-12T05:00:00Z",
        "classification": classification,
        "availability": "available",
    });
    if excerpt {
        v["excerpt"] = json!({"content": {"bytes": 123, "dst": "<script>alert(1)</script>"}});
    }
    if let Some(e) = expires {
        v["source_expires_at"] = json!(e);
    }
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn evidence_expiry_and_classification() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let adm = Auth::Session(admin.clone());
    let mut tx = s.store.begin_write().await.unwrap();
    EvidenceStore::insert(
        &mut tx,
        &tenant(),
        &evidence("ev_001", "internal", true, None),
    )
    .await
    .unwrap();
    EvidenceStore::insert(
        &mut tx,
        &tenant(),
        &evidence("ev_secret", "restricted", true, None),
    )
    .await
    .unwrap();
    EvidenceStore::insert(
        &mut tx,
        &tenant(),
        &evidence("ev_gone", "internal", false, Some("2026-12-12T05:30:00Z")),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let r = s.get("/v1/evidence/ev_001", &viewer).await.json();
    assert_eq!(r["excerpt"]["content"]["dst"], "<script>alert(1)</script>");
    assert!(r["excerpt_withheld"].is_null());

    let r = s.get("/v1/evidence/ev_secret", &viewer).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = s.get("/v1/evidence/ev_secret", &adm).await.json();
    assert_eq!(r["excerpt"]["content"]["bytes"], 123);

    let r = s.get("/v1/evidence/ev_gone", &viewer).await.json();
    assert_eq!(r["expired"], true);
    assert_eq!(r["availability"], "expired");
    assert_eq!(r["excerpt_withheld"]["reason"], "expired");
    assert_eq!(r["evidence_id"], "ev_gone");

    let r = s.get("/v1/evidence/ev_missing", &viewer).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    s.seed_finding("fnd_ev", "k:ev").await;
    let r = s.get("/v1/findings/fnd_ev/evidence", &viewer).await.json();
    assert_eq!(r["items"][0]["evidence_id"], "ev_001");
    let tok = s.token(&admin, &["read_findings"]).await;
    let r = s.get("/v1/evidence/ev_secret", &Auth::Bearer(tok)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
}

#[tokio::test]
async fn pagination_is_stable_under_concurrent_writes() {
    let s = server().await;
    let admin = Auth::Session(s.setup().await);
    for i in 0..25 {
        s.advance(chrono::Duration::seconds(1));
        let mut f = finding(&format!("fnd_p{i:02}"), &format!("k:p{i}"));
        f.created_at = t0() + chrono::Duration::seconds(i);
        let mut tx = s.store.begin_write().await.unwrap();
        Findings::create(&mut tx, &tenant(), &f).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut i = 100;
    loop {
        let path = match &cursor {
            Some(c) => format!("/v1/findings?sort=created_desc&limit=7&cursor={c}"),
            None => "/v1/findings?sort=created_desc&limit=7".into(),
        };
        let page = s.get(&path, &admin).await.json();
        for item in page["items"].as_array().unwrap() {
            seen.push(item["finding_id"].as_str().unwrap().to_owned());
        }
        let mut f = finding(&format!("fnd_new{i}"), &format!("k:new{i}"));
        f.created_at = t0() + chrono::Duration::hours(1) + chrono::Duration::seconds(i);
        let mut tx = s.store.begin_write().await.unwrap();
        Findings::create(&mut tx, &tenant(), &f).await.unwrap();
        tx.commit().await.unwrap();
        i += 1;
        match page["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let originals: Vec<_> = seen
        .iter()
        .filter(|s| s.starts_with("fnd_p"))
        .cloned()
        .collect();
    assert_eq!(originals.len(), 25, "no gaps");
    let mut dedup = seen.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(dedup.len(), seen.len(), "no duplicates");
    let r = s
        .get(
            "/v1/findings?status=open,acknowledged&severity=high&pack=network-security",
            &admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = s
        .get("/v1/findings?status=open&status=resolved", &admin)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        s.get("/v1/findings?status=bogus", &admin).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        s.get("/v1/findings?cursor=zz", &admin).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.get("/v1/findings?limit=100000", &admin).await.status,
        StatusCode::OK
    );
    let r = s.get("/v1/findings?limit=100000", &admin).await.json();
    assert!(r["items"].as_array().unwrap().len() <= 200);
    let r = s
        .get(
            "/v1/findings?q=outbound&entity_type=host&entity_id=host_042",
            &admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.json()["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn hostile_content_round_trips_as_inert_json() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "o.p+x@ample", "operator").await);
    let nasty = "<script>alert('x')</script>\u{0007}\u{001b}[31m\"};--";
    let huge = "A".repeat(200_000);
    let mut f = finding("fnd_evil", "k:evil");
    f.title = format!("{nasty}{}", &huge[..10_000]);
    f.summary = huge.clone();
    let mut tx = s.store.begin_write().await.unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    let r = s.get("/v1/findings/fnd_evil", &op).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(r.header("x-content-type-options").unwrap(), "nosniff");
    assert!(
        !r.text.contains('\u{0007}'),
        "control characters are escaped in JSON"
    );
    let v: Value = r.json();
    assert!(v["finding"]["title"].as_str().unwrap().starts_with(nasty));
    assert_eq!(v["finding"]["summary"].as_str().unwrap().len(), huge.len());
    let note = format!("{nasty}\nsecond line");
    let r = s
        .post(
            "/v1/findings/fnd_evil/feedback",
            &op,
            json!({"verdict": "unsure", "note": note}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(r.json()["note"].as_str().unwrap().contains("<script>"));
    let r = s
        .post(
            "/v1/findings/fnd_evil/feedback",
            &op,
            json!({"verdict": "unsure", "note": "x".repeat(5000)}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s
        .post(
            "/v1/users",
            &Auth::Session(admin.clone()),
            json!({"username": "<img src=x>", "password": PASSWORD, "role": "viewer"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        !r.text.contains("<img"),
        "error does not echo the hostile input: {}",
        r.text
    );
}

#[tokio::test]
async fn delivery_retry_outcomes() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    s.seed_finding("fnd_d", "k:d").await;
    let sink = SinkId::new("hook").unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    for (rev, id) in [(1u32, "fev_1"), (1, "fev_other")] {
        let _ = rev;
        Outbox::enqueue(
            &mut tx,
            &tenant(),
            &NewDelivery {
                sink_id: if id == "fev_1" {
                    sink.clone()
                } else {
                    SinkId::new("hook2").unwrap()
                },
                finding_id: FindingId::new("fnd_d").unwrap(),
                revision: 1,
                event_type: "finding.created".into(),
                event_id: id.into(),
                idempotency_key: sfd_contracts::IdempotencyKey::new(format!("k-{id}")).unwrap(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    }
    let claimed = Outbox::claim(
        &mut tx,
        &tenant(),
        "w",
        Some(&sink),
        chrono::Duration::minutes(1),
        10,
    )
    .await
    .unwrap();
    let lease = claimed[0].lease.clone().unwrap();
    Outbox::dead_letter(&mut tx, &tenant(), "fev_1", &lease, "permanent: 400")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let list = s.get("/v1/deliveries?state=dead", &op).await.json();
    assert_eq!(list["items"][0]["event_id"], "fev_1");
    assert!(list["items"][0].get("payload").is_none());
    let r = s
        .send(Method::POST, "/v1/deliveries/fev_1/retry", &op, None, &[])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["result"], "requeued");
    let r = s
        .send(
            Method::POST,
            "/v1/deliveries/fev_other/retry",
            &op,
            None,
            &[],
        )
        .await;
    assert_eq!(r.json()["result"], "not_dead");
    assert_eq!(r.json()["state"], "pending");
    let r = s
        .send(
            Method::POST,
            "/v1/deliveries/fev_missing/retry",
            &op,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = s.get("/v1/findings/fnd_d/deliveries", &op).await.json();
    assert_eq!(r["items"].as_array().unwrap().len(), 2);
    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list(&mut db, &tenant(), 0, 1000).await.unwrap();
    assert!(audit.iter().any(|a| a.action == "delivery.retry"));
}

#[tokio::test]
async fn idempotency_keys() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    s.seed_finding("fnd_i", "k:i").await;
    let send = |body: Value, key: &'static str| {
        let s = &s;
        let auth = auth.clone();
        async move {
            s.send(
                Method::POST,
                "/v1/findings/fnd_i/feedback",
                &auth,
                Some(body),
                &[("idempotency-key", key)],
            )
            .await
        }
    };
    let a = send(json!({"verdict": "true_positive"}), "key-1").await;
    assert_eq!(a.status, StatusCode::CREATED);
    let b = send(json!({"verdict": "true_positive"}), "key-1").await;
    assert_eq!(b.status, StatusCode::CREATED);
    assert_eq!(b.header("idempotent-replayed").as_deref(), Some("true"));
    assert_eq!(a.json()["feedback_id"], b.json()["feedback_id"]);
    let c = send(json!({"verdict": "false_positive"}), "key-1").await;
    assert_eq!(c.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(c.json()["code"], "idempotency_key_reused");
    let l = s.get("/v1/findings/fnd_i/feedback", &auth).await.json();
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    // Token creation records the key but never stores the secret for replay.
    let r = s
        .send(
            Method::POST,
            "/v1/tokens",
            &auth,
            Some(json!({"name": "n", "scopes": ["read_all"]})),
            &[("idempotency-key", "tok-1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let secret = r.json()["secret"].as_str().unwrap().to_owned();
    let r = s
        .send(
            Method::POST,
            "/v1/tokens",
            &auth,
            Some(json!({"name": "n", "scopes": ["read_all"]})),
            &[("idempotency-key", "tok-1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["code"], "idempotency_replay_unavailable");
    let db = std::fs::read(s.store.path()).unwrap();
    assert!(!db.windows(secret.len()).any(|w| w == secret.as_bytes()));
}

#[tokio::test]
async fn entities_and_observations() {
    let s = server().await;
    let admin = Auth::Session(s.setup().await);
    let entity: sfd_contracts::Entity = serde_json::from_value(json!({
        "schema_version": "1.0", "tenant_id": "tenant_a", "type": "host", "id": "host/042",
        "first_seen": "2026-12-12T05:00:00Z", "last_seen": "2026-12-12T05:10:00Z",
        "attributes": {"hostname": "<b>db</b>"}
    }))
    .unwrap();
    let mut tx = s.store.begin_write().await.unwrap();
    sfd_state::Entities::upsert(&mut tx, &tenant(), &entity)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let r = s.get("/v1/entities?type=host", &admin).await.json();
    assert_eq!(r["items"][0]["id"], "host/042");
    let r = s.get("/v1/entities/host/host%2F042", &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["entity"]["attributes"]["hostname"], "<b>db</b>");
    assert_eq!(
        s.get("/v1/entities/host/nope", &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let r = s.get("/v1/observations", &admin).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = s
        .get(
            "/v1/observations?from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
            &admin,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = s.get("/v1/overview", &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = s
        .get("/v1/overview?from=2026-01-01T00:00:00Z", &admin)
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "range bounded");
}

async fn seed_marked(s: &TestServer, id: &str, dedupe: &str, classification: &str) {
    use sfd_contracts::finding::{
        Disposition, DispositionBasis, DispositionKind, DispositionSource, DispositionState,
    };
    let mut f = finding(id, dedupe);
    f.classification = serde_json::from_value(json!(classification)).unwrap();
    f.entities = vec![sfd_contracts::common::EntityRef::new(
        sfd_contracts::EntityType::new("host").unwrap(),
        sfd_contracts::EntityId::new(id).unwrap(),
    )];
    f.set_disposition(
        Disposition {
            kind: DispositionKind::LikelyBenign,
            state: DispositionState::Active,
            basis: DispositionBasis::Recurrence {
                signal_type: sfd_contracts::SignalType::new("network.outbound.volume").unwrap(),
                prior_occurrences: 14,
                distinct_days: 14,
                days_at_same_time_of_day: 14,
                minute_of_day: 120,
                time_of_day_tolerance_minutes: 60,
                peer: Some("destination:203.0.113.200".into()),
                magnitude_median_milli: Some(4_200_000_000_000),
                magnitude_factor_milli: 2000,
                first_prior_at: None,
                last_prior_at: None,
            },
            recommended_by: DispositionSource {
                stage: sfd_contracts::StageId::new("triage").unwrap(),
                model: Some("local/small".into()),
                investigation_id: None,
            },
            fact_ref: "k1".into(),
            set_at: s.clock.now_for_test(),
            confirmed: None,
            cleared: None,
        },
        s.clock.now_for_test(),
    )
    .expect("a revision");
    f.revision = 1;
    f.updated_at = None;
    let mut tx = s.store.begin_write().await.unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_likely_benign_disposition_is_visible_confirmable_clearable_and_cleared_by_clearance() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    seed_marked(&s, "fnd_marked", "k:marked", "internal").await;

    let r = s.get("/v1/findings/fnd_marked", &viewer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let f = &r.json()["finding"];
    assert_eq!(f["status"], "open");
    assert_eq!(f["severity"], "high");
    assert_eq!(f["priority"], "low");
    assert_eq!(f["disposition"]["kind"], "likely_benign");
    assert_eq!(f["disposition"]["state"], "active");
    assert_eq!(f["disposition"]["basis"]["kind"], "recurrence");
    assert_eq!(f["disposition"]["basis"]["prior_occurrences"], 14);
    assert_eq!(f["disposition"]["recommended_by"]["stage"], "triage");
    assert_eq!(f["disposition"]["fact_ref"], "k1");
    let r = s.get("/v1/findings", &viewer).await;
    let listed = r.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_id"] == "fnd_marked")
        .cloned()
        .unwrap();
    assert_eq!(listed["priority"], "low");
    assert_eq!(listed["disposition"]["state"], "active");

    // A viewer cannot act on it; an operator confirms it (no status change).
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &viewer,
            json!({"action": "clear_disposition"}),
            "\"1\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &op,
            json!({"action": "confirm_disposition"}),
            "\"1\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let etag = r.header("etag").unwrap();
    assert_eq!(r.json()["status"], "open");
    assert_eq!(r.json()["disposition"]["state"], "confirmed");
    assert!(
        r.json()["disposition"]["confirmed"]["by"]
            .as_str()
            .unwrap()
            .starts_with("user:")
    );
    assert_eq!(r.json()["priority"], "low");
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &op,
            json!({"action": "confirm_disposition"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.json()["code"], "conflict");
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &op,
            json!({"action": "clear_disposition"}),
            "\"1\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &op,
            json!({"action": "clear_disposition"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = r.json();
    assert_eq!(body["status"], "open");
    assert_eq!(body["severity"], "high");
    assert_eq!(body["disposition"]["state"], "cleared");
    assert_eq!(body["disposition"]["cleared"]["reason"], "operator");
    assert_eq!(body["disposition"]["cleared"]["by"]["kind"], "operator");
    assert!(body.get("priority").is_none(), "normal is omitted: {body}");
    let etag = r.header("etag").unwrap();
    let r = s
        .patch(
            "/v1/findings/fnd_marked",
            &op,
            json!({"action": "clear_disposition"}),
            &etag,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let mut db = s.store.read().await.unwrap();
    let audit = AuditLog::list_desc(
        &mut db,
        &tenant(),
        &sfd_state::AuditFilter {
            action_prefix: Some("finding.disposition".into()),
            ..Default::default()
        },
        None,
        10,
    )
    .await
    .unwrap();
    assert_eq!(audit.items.len(), 2);
    assert!(
        audit
            .items
            .iter()
            .all(|a| a.actor.starts_with("operator:user:"))
    );
    drop(db);

    seed_marked(&s, "fnd_marked_restricted", "k:marked:r", "restricted").await;
    let r = s.get("/v1/findings/fnd_marked_restricted", &viewer).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let r = s.get("/v1/findings", &viewer).await;
    assert!(!r.text.contains("fnd_marked_restricted"));
    assert!(!r.text.contains("203.0.113.200") || r.text.contains("fnd_marked"));
    let r = s
        .patch(
            "/v1/findings/fnd_marked_restricted",
            &op,
            json!({"action": "clear_disposition"}),
            "\"1\"",
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::NOT_FOUND,
        "an operator below its clearance cannot act"
    );
    let r = s
        .get(
            "/v1/findings/fnd_marked_restricted",
            &Auth::Session(admin.clone()),
        )
        .await;
    assert_eq!(
        r.json()["finding"]["disposition"]["basis"]["peer"],
        "destination:203.0.113.200"
    );
}

#[tokio::test]
async fn confirming_a_disposition_a_finding_does_not_have_is_a_state_conflict() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    let f = finding("fnd_plain", "k:plain");
    let mut tx = s.store.begin_write().await.unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    for action in ["confirm_disposition", "clear_disposition"] {
        let r = s
            .patch(
                "/v1/findings/fnd_plain",
                &op,
                json!({"action": action}),
                "\"1\"",
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{action}: {}", r.text);
        assert_eq!(r.json()["code"], "conflict");
    }
}

#[tokio::test]
async fn the_list_filters_by_disposition_and_priority_within_clearance() {
    let s = server().await;
    let admin = s.setup().await;
    let op = Auth::Session(s.user(&admin, "olga", "operator").await);
    let viewer = Auth::Session(s.user(&admin, "vic", "viewer").await);
    let a = Auth::Session(admin.clone());
    let f = finding("fnd_plain", "k:plain");
    let mut tx = s.store.begin_write().await.unwrap();
    Findings::create(&mut tx, &tenant(), &f).await.unwrap();
    tx.commit().await.unwrap();
    seed_marked(&s, "fnd_active", "k:active", "internal").await;
    seed_marked(&s, "fnd_confirmed", "k:confirmed", "internal").await;
    seed_marked(&s, "fnd_cleared", "k:cleared", "internal").await;
    seed_marked(&s, "fnd_secret", "k:secret", "restricted").await;
    for (id, action) in [
        ("fnd_confirmed", "confirm_disposition"),
        ("fnd_cleared", "clear_disposition"),
    ] {
        let r = s
            .patch(
                &format!("/v1/findings/{id}"),
                &op,
                json!({"action": action}),
                "\"1\"",
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    let ids = |r: &Resp| {
        let mut v: Vec<String> = r.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["finding_id"].as_str().unwrap().to_owned())
            .collect();
        v.sort();
        v
    };
    for (query, want) in [
        ("disposition=none", vec!["fnd_plain"]),
        ("disposition=active", vec!["fnd_active"]),
        ("disposition=confirmed", vec!["fnd_confirmed"]),
        ("disposition=cleared", vec!["fnd_cleared"]),
        (
            "disposition=active,confirmed",
            vec!["fnd_active", "fnd_confirmed"],
        ),
        ("priority=low", vec!["fnd_active", "fnd_confirmed"]),
        ("priority=normal", vec!["fnd_cleared", "fnd_plain"]),
        ("priority=low&disposition=cleared", vec![]),
    ] {
        let r = s.get(&format!("/v1/findings?{query}"), &viewer).await;
        assert_eq!(r.status, StatusCode::OK, "{query}: {}", r.text);
        assert_eq!(ids(&r), want, "{query}");
    }
    // A finding above the caller's clearance never matches; a cleared reader sees it.
    let r = s.get("/v1/findings?disposition=active", &a).await;
    assert_eq!(ids(&r), ["fnd_active", "fnd_secret"]);
    let r = s.get("/v1/findings?priority=low&limit=1", &viewer).await;
    let first = ids(&r);
    let cursor = r.json()["next_cursor"].as_str().unwrap().to_owned();
    let r = s
        .get(
            &format!("/v1/findings?priority=low&limit=1&cursor={cursor}"),
            &viewer,
        )
        .await;
    let mut both = [first, ids(&r)].concat();
    both.sort();
    assert_eq!(both, ["fnd_active", "fnd_confirmed"]);
    assert!(r.json()["next_cursor"].is_null());
    for bad in ["disposition=benign", "priority=urgent"] {
        let r = s.get(&format!("/v1/findings?{bad}"), &viewer).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}
