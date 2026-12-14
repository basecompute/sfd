//! Spec 11.2 end to end, plus growth, context, batching, ordering and lateness on the same fixture.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::Severity;
use sfd_correlation::testing::observation;

#[tokio::test]
async fn four_linked_observations_make_one_composite() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let out = h.ingest(s.all()).await.unwrap();
    assert_eq!(out.len(), 1, "{out:#?}");
    let c = &out[0];
    assert_eq!(
        c.signal_type.as_str(),
        "security.suspected_account_compromise"
    );
    assert_eq!(
        refs(c),
        ["obs_login", "obs_process", "obs_docs", "obs_outbound"]
    );
    assert_eq!(c.detector_id.as_str(), "account-compromise");
    let mut shuffled = c.observation_refs.clone();
    shuffled.reverse();
    shuffled.push(shuffled[0].clone());
    assert_eq!(
        c.observation_id,
        sfd_contracts::ObservationId::derive_composite(
            &c.tenant_id,
            &c.detector_id,
            &c.detector_version,
            &c.dedupe_key,
            &c.window,
            &shuffled,
        )
        .unwrap()
    );
    assert_eq!(
        c.dedupe_key.as_str(),
        "account-compromise:account:alice:2026-12-12T06:00:00Z"
    );
    assert_eq!(c.join_confidence, Some(0.6));
    assert_eq!(c.window.start, m(0));
    assert_eq!(c.window.end, m(60));
    let ents: Vec<String> = c
        .entities
        .iter()
        .map(|e| format!("{}:{}", e.entity_type, e.id))
        .collect();
    assert_eq!(ents, ["account:alice", "host:ws-17"]);
    assert_eq!(c.score, 0.7);
    assert_eq!(c.severity, Some(Severity::High));
    let a = corr(c);
    assert_eq!(a["complete"], json!(true));
    assert_eq!(a["incident"]["reason"], json!("first"));
    assert_eq!(a["join_confidence"]["identity"], json!(0.8));
    assert_eq!(a["join_confidence"]["temporal"], json!(0.75));
    assert_eq!(a["steps"][1]["match"], json!("relationship"));
    assert_eq!(a["steps"][2]["match"], json!("exact"));
    assert_eq!(a["links"][0]["via"], json!(["obs_login"]));
    assert_eq!(a["context"]["explained"], json!(false));
    assert!(a.get("late_input").is_none() && a.get("bounds").is_none());
    let stats = h.stats("account-compromise");
    assert_eq!(stats.composites, 1);
}

#[tokio::test]
async fn missing_optional_step_still_matches() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let out = h
        .ingest(vec![s.login, s.process, s.outbound])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    let c = &out[0];
    assert_eq!(refs(c), ["obs_login", "obs_process", "obs_outbound"]);
    assert_eq!(corr(c)["missing_steps"], json!(["document_access"]));
    assert_eq!(corr(c)["complete"], json!(true));
    assert_eq!(c.score, 0.525);
    assert_eq!(c.join_confidence, Some(0.6));
}

#[tokio::test]
async fn missing_required_step_does_not_match() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let out = h.ingest(vec![s.login, s.docs, s.outbound]).await.unwrap();
    assert!(out.is_empty());
}

#[tokio::test]
async fn spread_beyond_the_time_bound_does_not_match() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 29, 60, 110);
    let mut outbound = s.outbound.clone();
    outbound.window.end = m(125);
    let out = h
        .ingest(vec![s.login, s.process, s.docs, outbound])
        .await
        .unwrap();
    assert!(out.is_empty(), "{out:#?}");
}

#[tokio::test]
async fn step_gap_boundary_is_inclusive() {
    let mut d = def(ACCOUNT_COMPROMISE);
    d.confidence.min_join_confidence = 0.0;
    let mut h = harness(d.clone());
    let s = scenario(0, 30, 40, 60);
    let out = h.ingest(s.all()).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].join_confidence, Some(0.4));
    let mut h = harness(d);
    let mut s = scenario(0, 30, 40, 60);
    s.process.window.start += chrono::Duration::seconds(1);
    s.process.window.end = s.process.window.start;
    assert!(h.ingest(s.all()).await.unwrap().is_empty());
}

#[tokio::test]
async fn overall_bound_is_inclusive_and_loose_matches_score_low_confidence() {
    let s = scenario(0, 30, 40, 75);
    let mut o = s.outbound.clone();
    o.window.end = m(120);

    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let out = h
        .ingest(vec![s.login.clone(), s.process.clone(), o.clone()])
        .await
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(h.stats("account-compromise").below_confidence, 1);

    let mut d = def(ACCOUNT_COMPROMISE);
    d.confidence.min_join_confidence = 0.0;
    let mut h = harness(d.clone());
    let out = h
        .ingest(vec![s.login.clone(), s.process.clone(), o.clone()])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].join_confidence, Some(0.4));

    let mut h = harness(d);
    let mut o2 = o.clone();
    o2.window.end += chrono::Duration::seconds(1);
    let out = h.ingest(vec![s.login, s.process, o2]).await.unwrap();
    assert!(out.is_empty());
    assert_eq!(h.stats("account-compromise").below_confidence, 0);
}

#[tokio::test]
async fn sequence_order_is_required() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(10, 0, 30, 50);
    assert!(h.ingest(s.all()).await.unwrap().is_empty());
}

#[tokio::test]
async fn unlinked_host_does_not_join() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let mut p = s.process.clone();
    p.entities[0].id = sfd_contracts::EntityId::new("ws-99").unwrap();
    let mut o = s.outbound.clone();
    o.entities[0].id = sfd_contracts::EntityId::new("ws-99").unwrap();
    assert!(
        h.ingest(vec![s.login, p, s.docs, o])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn growing_sequence_keeps_one_dedupe_key_in_partial_mode() {
    let mut d = def(ACCOUNT_COMPROMISE);
    d.emit.mode = sfd_correlation::EmitMode::Partial;
    d.emit.min_steps = Some(2);
    let mut h = harness(d);
    let s = scenario(0, 15, 30, 50);
    let a = h.ingest(vec![s.login.clone()]).await.unwrap();
    assert!(a.is_empty(), "one step is below min_steps");
    let b = h.ingest(vec![s.process.clone()]).await.unwrap();
    let c = h.ingest(vec![s.docs.clone()]).await.unwrap();
    let e = h.ingest(vec![s.outbound.clone()]).await.unwrap();
    assert_eq!((b.len(), c.len(), e.len()), (1, 1, 1));
    let key = &b[0].dedupe_key;
    assert_eq!(&c[0].dedupe_key, key);
    assert_eq!(&e[0].dedupe_key, key);
    assert_eq!(corr(&b[0])["complete"], json!(false));
    assert_eq!(corr(&c[0])["complete"], json!(false));
    assert_eq!(corr(&e[0])["complete"], json!(true));
    assert_eq!(corr(&c[0])["incident"]["reason"], json!("grew"));
    assert_eq!(refs(&b[0]).len(), 2);
    assert_eq!(refs(&c[0]).len(), 3);
    assert_eq!(refs(&e[0]).len(), 4);
    assert!(b[0].score < c[0].score && c[0].score < e[0].score);
    assert_eq!(b[0].severity, Some(Severity::Low));
    assert_eq!(e[0].severity, Some(Severity::High));
    assert!(b[0].window.end < e[0].window.end);
    assert_ne!(b[0].observation_id, e[0].observation_id);
    let again = h.ingest(vec![s.outbound.clone()]).await.unwrap();
    assert!(again.is_empty());
}

#[tokio::test]
async fn late_optional_step_grows_the_same_incident() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let first = h
        .ingest(vec![s.login.clone(), s.process.clone(), s.outbound.clone()])
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    let late = h.ingest(vec![s.docs.clone()]).await.unwrap();
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].dedupe_key, first[0].dedupe_key);
    assert_eq!(corr(&late[0])["incident"]["reason"], json!("grew"));
    assert!(corr(&late[0]).get("late_input").is_none());
    assert_eq!(refs(&late[0]).len(), 4);
    let stats = h.stats("account-compromise");
    assert_eq!(stats.late_inputs, 1);
}

#[tokio::test]
async fn input_later_than_max_lookback_is_dropped_and_counted() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let far = observation("obs_far")
        .signal("endpoint.process.unusual")
        .entity("host", "ws-1")
        .at(m(24 * 60))
        .build();
    h.ingest(vec![far]).await.unwrap();
    let s = scenario(0, 15, 30, 50);
    let out = h.ingest(s.all()).await.unwrap();
    assert!(out.is_empty());
    let stats = h.stats("account-compromise");
    assert_eq!(stats.late_dropped, 4);
}

#[tokio::test]
async fn maintenance_context_marks_the_composite_instead_of_dropping_it() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let maint = observation("obs_maint")
        .detector("change-calendar")
        .signal("ops.maintenance_window")
        .entity("host", "ws-17")
        .window(m(-10), m(50))
        .build();
    let mut batch = s.all();
    batch.push(maint);
    let out = h.ingest(batch).await.unwrap();
    assert_eq!(out.len(), 1);
    let c = &out[0];
    assert_eq!(corr(c)["context"]["explained"], json!(true));
    assert_eq!(
        corr(c)["context"]["matches"][0]["observation_id"],
        json!("obs_maint")
    );
    assert_eq!(c.score, 0.175);
    assert_eq!(c.severity, Some(Severity::Info));
    assert_eq!(
        refs(c),
        [
            "obs_login",
            "obs_process",
            "obs_docs",
            "obs_outbound",
            "obs_maint"
        ]
    );
    assert_eq!(h.stats("account-compromise").composites_explained, 1);
}

#[tokio::test]
async fn context_arriving_later_updates_the_same_incident() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let first = h.ingest(s.all()).await.unwrap();
    assert_eq!(corr(&first[0])["context"]["explained"], json!(false));
    let deploy = observation("obs_deploy")
        .detector("ci")
        .signal("ops.deployment")
        .entity("account", "alice")
        .window(m(-30), m(70))
        .build();
    let second = h.ingest(vec![deploy]).await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].dedupe_key, first[0].dedupe_key);
    assert_eq!(
        corr(&second[0])["incident"]["reason"],
        json!("context_changed")
    );
    assert_eq!(corr(&second[0])["context"]["explained"], json!(true));
    assert_eq!(second[0].window, first[0].window);
    assert_ne!(second[0].observation_id, first[0].observation_id);
}

#[tokio::test]
async fn partial_context_coverage_does_not_explain() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let s = scenario(0, 15, 30, 50);
    let maint = observation("obs_maint")
        .signal("ops.maintenance_window")
        .entity("host", "ws-17")
        .window(m(-60), m(20))
        .build();
    let mut batch = s.all();
    batch.push(maint);
    let out = h.ingest(batch).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(corr(&out[0])["context"]["explained"], json!(false));
    assert_eq!(out[0].score, 0.7);
}

async fn run_batches(batches: Vec<Vec<sfd_contracts::Observation>>) -> (Vec<String>, String) {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    let mut all = Vec::new();
    for b in batches {
        all.extend(h.ingest(b).await.unwrap());
    }
    let summary = all
        .iter()
        .map(|o| {
            serde_json::to_string(&(
                &o.observation_id,
                &o.dedupe_key,
                &o.observation_refs,
                &o.attributes,
                o.score,
                o.join_confidence,
            ))
            .unwrap()
        })
        .collect();
    (summary, h.state("account-compromise").dump())
}

#[tokio::test]
async fn results_do_not_depend_on_batch_boundaries_or_arrival_order() {
    let s = scenario(0, 15, 30, 50);
    let extra = observation("obs_session")
        .signal("identity.session")
        .entity("account", "alice")
        .entity("host", "ws-17")
        .at(m(5))
        .build();
    let maint = observation("obs_maint")
        .signal("ops.deployment")
        .entity("host", "ws-17")
        .window(m(55), m(56))
        .build();
    let mut all = s.all();
    all.push(extra);
    all.push(maint);
    all.sort_by(|a, b| {
        (a.window.start, &a.observation_id).cmp(&(b.window.start, &b.observation_id))
    });

    let whole = run_batches(vec![all.clone()]).await;
    assert_eq!(whole.0.len(), 1);
    let singles = run_batches(all.iter().map(|o| vec![o.clone()]).collect()).await;
    let halves = run_batches(vec![all[..3].to_vec(), all[3..].to_vec()]).await;
    let mut shuffled = all.clone();
    shuffled.reverse();
    let reversed_within_batch = run_batches(vec![shuffled]).await;
    assert_eq!(whole, singles);
    assert_eq!(whole, halves);
    assert_eq!(whole, reversed_within_batch);
}

#[tokio::test]
async fn partial_mode_is_batch_independent_too() {
    let s = scenario(0, 15, 30, 50);
    let all = s.all();
    let run = |batches: Vec<Vec<sfd_contracts::Observation>>| async move {
        let mut d = def(ACCOUNT_COMPROMISE);
        d.emit.mode = sfd_correlation::EmitMode::Partial;
        let mut h = harness(d);
        let mut ids = Vec::new();
        for b in batches {
            for o in h.ingest(b).await.unwrap() {
                ids.push((o.observation_id.to_string(), o.dedupe_key.to_string()));
            }
        }
        (ids, h.state("account-compromise").dump())
    };
    let whole = run(vec![all.clone()]).await;
    let singles = run(all.iter().map(|o| vec![o.clone()]).collect()).await;
    assert_eq!(whole.0.len(), 3, "2, 3 and 4 steps");
    assert_eq!(whole, singles);
}

#[tokio::test]
async fn context_coverage_uses_half_open_windows() {
    let run = |end_min: i64| {
        let s = scenario(0, 15, 30, 50);
        async move {
            let mut h = harness(def(ACCOUNT_COMPROMISE));
            let maint = observation("obs_maint")
                .signal("ops.maintenance_window")
                .entity("host", "ws-17")
                .window(m(-15), m(end_min))
                .build();
            let mut batch = s.all();
            batch.push(maint);
            let out = h.ingest(batch).await.unwrap();
            corr(&out[0])["context"]["explained"].clone()
        }
    };
    assert_eq!(run(45).await, json!(true));
    assert_eq!(run(44).await, json!(false));
}
