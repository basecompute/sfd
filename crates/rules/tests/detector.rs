//! RuleDetector: drafts, dispatch, stateful modifiers, lateness and determinism.

mod common;

use chrono::TimeDelta;
use common::*;
use serde_json::{Value as Json, json};
use sfd_contracts::{Classification, Severity};
use sfd_plugins::{Detector, ObservationDraft};
use sfd_rules::{RuleDetector, build_rule_detector, create_detector};

fn base_rule(id: &str) -> Json {
    json!({
        "id": id,
        "version": "1",
        "kinds": ["auth.login"],
        "condition": "attributes.outcome == 'failure'",
        "severity": "high",
        "signal": "security.auth.failure",
    })
}

fn with(mut r: Json, extra: Json) -> Json {
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn det_cfg(rules: Vec<Json>, extra: Json) -> RuleDetector {
    let mut cfg = json!({ "id": "auth-rules", "version": "7", "rules": rules });
    for (k, v) in extra.as_object().unwrap() {
        cfg[k] = v.clone();
    }
    build_rule_detector(&cfg).unwrap_or_else(|e| panic!("{e}"))
}

fn fail(id: &str, secs: i64, account: &str) -> Ev {
    ev(id, "auth.login", secs)
        .attrs(json!({"outcome": "failure", "src_ip": "10.0.0.9", "password_hint": "secret"}))
        .entity("account", account)
        .entity("host", "h1")
}

fn ok_login(id: &str, secs: i64, account: &str) -> Ev {
    ev(id, "auth.login", secs)
        .attrs(json!({"outcome": "success"}))
        .entity("account", account)
}

fn key(d: &ObservationDraft) -> (String, i64, i64) {
    (
        d.dedupe_key.to_string(),
        d.window.start.timestamp(),
        d.window.end.timestamp(),
    )
}

fn sorted(mut v: Vec<ObservationDraft>) -> Vec<ObservationDraft> {
    v.sort_by_key(key);
    v
}

#[tokio::test]
async fn match_produces_a_complete_minimal_draft() {
    let det = det_cfg(
        vec![with(
            base_rule("ssh-fail"),
            json!({
                "mandatory": true,
                "dedupe_key": "{rule_id}:{entity.account}",
                "evidence": {"entities": ["account"], "fields": ["attributes.src_ip", "attributes.absent"]},
                "attack": ["T1110", "T1110.001"],
            }),
        )],
        json!({}),
    );
    let mut st = MemState::default();
    let e = fail("1", 30, "alice").class(Classification::Confidential);
    let drafts = run(&det, &mut st, &events(vec![e, ok_login("2", 31, "alice")])).await;
    assert_eq!(drafts.len(), 1);
    let d = &drafts[0];
    assert_eq!(d.window.start, at(30));
    assert_eq!(d.window.end, at(30));
    assert_eq!(d.entities.len(), 1);
    assert_eq!(d.entities[0].entity_type.as_str(), "account");
    assert_eq!(d.entities[0].id.as_str(), "alice");
    assert_eq!(d.signal_type.as_str(), "security.auth.failure");
    assert_eq!(d.score, 1.0);
    assert!(!d.score_calibrated);
    assert_eq!(d.severity, Some(Severity::High));
    assert_eq!(d.dedupe_key.as_str(), "auth-rules:ssh-fail:alice");
    assert_eq!(d.classification, Classification::Confidential);
    assert_eq!(d.observed_value, None);
    assert_eq!(d.evidence.len(), 1);
    let ev0 = &d.evidence[0];
    assert_eq!(ev0.event_id.as_ref().unwrap().as_str(), "evt_1");
    assert_eq!(ev0.source_id.as_str(), "src-a");
    assert_eq!(ev0.classification, Classification::Confidential);
    assert_eq!(
        ev0.excerpt,
        Some(json!({
            "kind": "auth.login",
            "event_time": "2026-12-12T06:00:30Z",
            "attributes.src_ip": "10.0.0.9",
        })),
        "only configured fields; no password_hint, no missing field"
    );
    assert_eq!(attr(d, "rule_id"), &json!("ssh-fail"));
    assert_eq!(attr(d, "rule_version"), &json!("1"));
    assert_eq!(attr(d, "mandatory"), &json!(true));
    assert_eq!(attr(d, "detection_tier"), &json!("L0"));
    assert_eq!(attr(d, "rule_origin"), &json!("native"));
    assert_eq!(attr(d, "attack_techniques"), &json!(["T1110", "T1110.001"]));
    assert_eq!(attr(d, "late"), &json!(false));
    assert!(d.attributes.get("correction_of").is_none());
    // Stateless rule sets never touch state.
    assert!(st.map.is_empty());
}

#[tokio::test]
async fn default_dedupe_key_and_entities() {
    let det = det_cfg(vec![base_rule("r")], json!({}));
    let mut st = MemState::default();
    let e = fail("1", 0, "alice")
        .entity("account", "bob")
        .entity("account", "alice");
    let d = &run(&det, &mut st, &events(vec![e])).await[0];
    assert_eq!(
        d.dedupe_key.as_str(),
        "auth-rules:r:account=alice,account=bob,host=h1"
    );
    let ents: Vec<String> = d
        .entities
        .iter()
        .map(|e| format!("{}={}", e.entity_type, e.id))
        .collect();
    assert_eq!(ents, vec!["account=alice", "host=h1", "account=bob"]);
    assert_eq!(attr(d, "mandatory"), &json!(false));
}

#[tokio::test]
async fn hostile_values_make_valid_dedupe_keys_and_bounded_excerpts() {
    let det = det_cfg(
        vec![with(
            base_rule("r"),
            json!({"dedupe_key": "{rule_id}:{attributes.user}:{attributes.missing}",
                   "evidence": {"fields": ["attributes.user", "attributes.blob"]}}),
        )],
        json!({}),
    );
    let mut st = MemState::default();
    let e = ev("1", "auth.login", 0).attrs(json!({
        "outcome": "failure",
        "user": "evil\nname\u{0}",
        "blob": "z".repeat(10_000),
    }));
    let d = &run(&det, &mut st, &events(vec![e])).await[0];
    let k = d.dedupe_key.as_str();
    assert!(
        k.starts_with("auth-rules:r:#") && k.ends_with(":<missing>"),
        "{k}"
    );
    let x = d.evidence[0].excerpt.as_ref().unwrap();
    assert_eq!(x["attributes.blob"]["truncated"], json!(true));
    assert_eq!(x["attributes.blob"]["bytes"], json!(10_002));
    assert_eq!(x["attributes.user"], json!("evil\nname\u{0}"));
}

#[tokio::test]
async fn dispatch_by_kind() {
    let mut other = base_rule("dns-rule");
    other["kinds"] = json!(["dns.query"]);
    let det = det_cfg(vec![base_rule("auth-rule"), other], json!({}));
    let mut st = MemState::default();
    let evs: Vec<_> = (0..50).map(|i| fail(&i.to_string(), i, "a")).collect();
    run(&det, &mut st, &events(evs)).await;
    let snap = det.diagnostics().snapshot();
    assert_eq!(snap.rules["auth-rule"].evaluations, 50);
    assert!(!snap.rules.contains_key("dns-rule"));
    let desc = det.descriptor();
    assert_eq!(desc.id.as_str(), "auth-rules");
    assert!(desc.version.starts_with("7+rules."), "{}", desc.version);
    let kinds: Vec<&str> = desc.required_kinds.iter().map(|k| k.as_str()).collect();
    assert_eq!(kinds, vec!["auth.login", "dns.query"]);
    assert_eq!(desc.signals.len(), 1);
}

#[tokio::test]
async fn late_events_and_corrections_still_match() {
    let det = det_cfg(vec![base_rule("r")], json!({}));
    let mut st = MemState::default();
    let drafts = run(
        &det,
        &mut st,
        &events(vec![
            fail("1", 0, "a").late(600),
            fail("2", 10, "a").corrects("1"),
        ]),
    )
    .await;
    assert_eq!(drafts.len(), 2);
    assert_eq!(attr(&drafts[0], "late"), &json!(true));
    assert_eq!(attr(&drafts[1], "late"), &json!(false));
    assert_eq!(attr(&drafts[1], "correction_of"), &json!("evt_1"));
}

fn threshold_rule() -> Json {
    with(
        base_rule("brute"),
        json!({
            "mandatory": true,
            "evidence": {"fields": ["attributes.src_ip"]},
            "threshold": {"count": 5, "window": "10m", "group_by": ["entity.account"]},
        }),
    )
}

#[tokio::test]
async fn count_in_window() {
    let det = det_cfg(vec![threshold_rule()], json!({}));
    let mut st = MemState::default();
    let mut evs = Vec::new();
    for i in 0..6 {
        evs.push(fail(&format!("a{i}"), i * 60, "alice"));
    }
    for i in 0..4 {
        evs.push(fail(&format!("b{i}"), i * 60 + 5, "bob"));
    }
    evs.push(ok_login("ok", 100, "alice"));
    let drafts = run(&det, &mut st, &events(evs)).await;
    assert_eq!(drafts.len(), 1);
    let d = &drafts[0];
    assert_eq!(d.dedupe_key.as_str(), "auth-rules:brute:alice");
    // The window ends at the latest counted event (the fifth, at 240 s), never in the future.
    assert_eq!(d.window.start, at(0));
    assert_eq!(d.window.end, at(240));
    assert_eq!(d.observed_value, Some(json!(5)));
    assert_eq!(d.threshold, Some(json!(5)));
    assert_eq!(d.severity, Some(Severity::High));
    assert_eq!(d.entities.len(), 1);
    assert_eq!(d.entities[0].id.as_str(), "alice");
    let ids: Vec<&str> = d
        .evidence
        .iter()
        .map(|e| e.event_id.as_ref().unwrap().as_str())
        .collect();
    assert_eq!(ids, vec!["evt_a0", "evt_a1", "evt_a2", "evt_a3", "evt_a4"]);
    assert_eq!(attr(d, "mandatory"), &json!(true));
    assert_eq!(
        attr(d, "threshold")["group"],
        json!({"entity.account": "alice"})
    );
    assert_eq!(attr(d, "threshold")["window_seconds"], json!(600));

    let mut evs = vec![fail("b4", 650, "bob")];
    for i in 0..4 {
        evs.push(fail(&format!("b{}", 5 + i), 660 + i * 10, "bob"));
    }
    let drafts = run(&det, &mut st, &events(evs)).await;
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].dedupe_key.as_str(), "auth-rules:brute:bob");
    assert_eq!(drafts[0].window.start, at(600));

    let e = ev("nokey", "auth.login", 700).attrs(json!({"outcome": "failure"}));
    assert!(run(&det, &mut st, &events(vec![e])).await.is_empty());
    let snap = det.diagnostics().snapshot();
    assert_eq!(snap.rules["brute"].missing_group_key, 1);
    assert_eq!(snap.rules["brute"].emitted, 2);
}

#[tokio::test]
async fn distinct_threshold_counts_different_values() {
    let rule = with(
        base_rule("spray"),
        json!({"threshold": {"count": 3, "window": "10m", "group_by": ["entity.host"], "distinct": "entity.account"}}),
    );
    let det = det_cfg(vec![rule], json!({}));
    let mut st = MemState::default();
    let mut evs = Vec::new();
    for i in 0..8 {
        evs.push(fail(
            &format!("r{i}"),
            i * 10,
            ["alice", "bob"][i as usize % 2],
        ));
    }
    assert!(run(&det, &mut st, &events(evs)).await.is_empty());
    let drafts = run(
        &det,
        &mut st,
        &events(vec![fail("c", 200, "carol"), fail("d", 210, "dave")]),
    )
    .await;
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].observed_value, Some(json!(3)));
    assert_eq!(
        attr(&drafts[0], "threshold")["distinct"],
        json!("entity.account")
    );
}

#[test]
fn distinct_threshold_is_validated() {
    let bad = |distinct: &str, count: u32| {
        let rule = with(
            base_rule("x"),
            json!({"threshold": {"count": count, "window": "10m", "distinct": distinct}}),
        );
        build_rule_detector(&json!({"id": "d", "version": "1", "rules": [rule]})).is_err()
    };
    assert!(bad("event_id", 3));
    assert!(bad("entity.account", 10_001));
    assert!(!bad("entity.account", 10_000));
}

#[tokio::test]
async fn threshold_classification_is_the_join_of_counted_events() {
    let det = det_cfg(vec![threshold_rule()], json!({}));
    let mut st = MemState::default();
    let mut evs: Vec<Ev> = (0..5).map(|i| fail(&format!("a{i}"), i, "alice")).collect();
    evs[2] = evs[2].clone().class(Classification::Restricted);
    let d = &run(&det, &mut st, &events(evs)).await[0];
    assert_eq!(d.classification, Classification::Restricted);
    assert_eq!(d.evidence[2].classification, Classification::Restricted);
    assert_eq!(d.evidence[0].classification, Classification::Internal);
}

#[tokio::test]
async fn late_event_does_not_fire_a_closed_window_and_corrections_are_not_counted() {
    let det = det_cfg(vec![threshold_rule()], json!({}));
    let mut st = MemState::default();
    let mut evs: Vec<Ev> = (0..4).map(|i| fail(&format!("a{i}"), i, "alice")).collect();
    evs.push(fail("a4", 4, "alice").late(900));
    assert!(run(&det, &mut st, &events(evs)).await.is_empty());
    let snap = det.diagnostics().snapshot();
    assert_eq!(snap.rules["brute"].late_closed_window, 1);

    let mut st = MemState::default();
    let mut evs: Vec<Ev> = (0..4).map(|i| fail(&format!("a{i}"), i, "alice")).collect();
    evs.push(fail("a4", 4, "alice").late(300));
    assert_eq!(run(&det, &mut st, &events(evs)).await.len(), 1);

    let mut st = MemState::default();
    let mut evs: Vec<Ev> = (0..4).map(|i| fail(&format!("a{i}"), i, "alice")).collect();
    evs.push(fail("c1", 5, "alice").corrects("a0"));
    assert!(run(&det, &mut st, &events(evs)).await.is_empty());
    assert!(det.diagnostics().snapshot().rules["brute"].corrections_not_counted >= 1);
}

fn mixed_rules() -> Vec<Json> {
    vec![
        base_rule("plain"),
        threshold_rule(),
        with(
            base_rule("cool"),
            json!({"dedupe_key": "{rule_id}:{entity.account}", "suppress_for": "15m"}),
        ),
        with(
            base_rule("both"),
            json!({
                "threshold": {"count": 2, "window": "5m", "group_by": ["entity.account"]},
                "suppress_for": "1h",
            }),
        ),
    ]
}

fn workload() -> Vec<Ev> {
    let mut evs = Vec::new();
    for i in 0..40i64 {
        let acct = ["alice", "bob", "carol"][(i % 3) as usize];
        evs.push(fail(&format!("e{i}"), i * 47, acct));
        if i % 4 == 0 {
            evs.push(ok_login(&format!("o{i}"), i * 47 + 1, acct));
        }
    }
    evs
}

#[tokio::test]
async fn batch_splits_give_identical_drafts_and_state() {
    let all = events(workload());
    let mut reference: Option<(Vec<ObservationDraft>, Vec<u8>)> = None;
    for sizes in [vec![], vec![1; 60], vec![2, 3, 5, 7, 11], vec![17, 1, 1, 9]] {
        let det = det_cfg(mixed_rules(), json!({}));
        let mut st = MemState::default();
        let drafts = run_split(&det, &mut st, &all, &sizes).await;
        assert!(!drafts.is_empty());
        let bytes = st.bytes();
        match &reference {
            None => reference = Some((drafts, bytes)),
            Some((d0, b0)) => {
                assert_eq!(&drafts, d0, "drafts differ for split {sizes:?}");
                assert_eq!(&bytes, b0, "state differs for split {sizes:?}");
            }
        }
    }
}

#[tokio::test]
async fn out_of_order_arrival_gives_the_same_observations() {
    // Each threshold window receives exactly `count` events and the cooldown rule fires once per
    // period, so whole drafts (not only their identity) must agree.
    let rules = vec![
        threshold_rule(),
        with(
            base_rule("cool"),
            json!({"dedupe_key": "{rule_id}:{entity.account}", "suppress_for": "15m",
                   "evidence": {"entities": ["account"]}}),
        ),
    ];
    let mut evs = Vec::new();
    for (j, acct) in ["alice", "bob"].iter().enumerate() {
        for i in 0..5i64 {
            evs.push(fail(&format!("{acct}{i}"), j as i64 * 1000 + i * 30, acct));
        }
    }
    let forward = events(evs.clone());
    let mut reversed = forward.clone();
    reversed.reverse();
    let mut shuffled = forward.clone();
    shuffled.swap(0, 7);
    shuffled.swap(3, 9);
    shuffled.swap(1, 5);

    let mut results = Vec::new();
    for order in [&forward, &reversed, &shuffled] {
        let det = det_cfg(rules.clone(), json!({}));
        let mut st = MemState::default();
        let drafts = run_split(&det, &mut st, order, &[3, 3]).await;
        results.push(sorted(drafts));
    }
    let threshold_keys: Vec<_> = results[0]
        .iter()
        .filter(|d| d.dedupe_key.as_str().starts_with("auth-rules:brute"))
        .map(key)
        .collect();
    assert_eq!(threshold_keys.len(), 2);
    // A cooldown draft is the first matching event processed in its period: its evidence and window
    // (that event's time) depend on order; its dedupe key and count do not.
    let strip = |v: &Vec<ObservationDraft>| -> Vec<ObservationDraft> {
        sorted(
            v.iter()
                .map(|d| {
                    let mut d = d.clone();
                    if d.dedupe_key.as_str().starts_with("auth-rules:cool") {
                        d.evidence.clear();
                        d.window = sfd_contracts::common::TimeRange {
                            start: at(0),
                            end: at(0),
                        };
                    }
                    d
                })
                .collect(),
        )
    };
    for r in &results[1..] {
        assert_eq!(strip(r), strip(&results[0]));
    }
}

#[tokio::test]
async fn cooldown_suppresses_per_dedupe_key_and_period() {
    let det = det_cfg(
        vec![with(
            base_rule("cool"),
            json!({"dedupe_key": "{rule_id}:{entity.account}", "suppress_for": "1h"}),
        )],
        json!({}),
    );
    let mut st = MemState::default();
    let evs = vec![
        fail("1", 0, "alice"),
        fail("2", 60, "alice"),
        fail("3", 120, "bob"),
        fail("4", 3_599, "alice"),
        fail("5", 3_600, "alice"),
    ];
    let drafts = run(&det, &mut st, &events(evs)).await;
    let ks: Vec<_> = drafts.iter().map(key).collect();
    let h = at(0).timestamp();
    assert_eq!(
        ks,
        vec![
            ("auth-rules:cool:alice".to_owned(), h, h),
            ("auth-rules:cool:bob".to_owned(), h + 120, h + 120),
            ("auth-rules:cool:alice".to_owned(), h + 3600, h + 3600),
        ]
    );
    assert_eq!(
        drafts[0].evidence[0].event_id.as_ref().unwrap().as_str(),
        "evt_1"
    );
    assert_eq!(det.diagnostics().snapshot().rules["cool"].suppressed, 2);
}

#[tokio::test]
async fn threshold_with_cooldown() {
    let det = det_cfg(vec![mixed_rules().remove(3)], json!({}));
    let mut st = MemState::default();
    let evs: Vec<Ev> = (0..6)
        .map(|i| fail(&i.to_string(), i * 150, "alice"))
        .collect();
    let drafts = run(&det, &mut st, &events(evs)).await;
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].window.start, at(0));
    assert_eq!(drafts[0].window.end, at(150));
    assert_eq!(det.diagnostics().snapshot().rules["both"].suppressed, 2);
}

#[tokio::test]
async fn state_is_evicted_by_event_time_and_old_matches_are_reported() {
    let det = det_cfg(vec![threshold_rule()], json!({"state_retention": "1h"}));
    let mut st = MemState::default();
    run(
        &det,
        &mut st,
        &events(vec![fail("1", 0, "alice"), fail("2", 1, "bob")]),
    )
    .await;
    let populated = st.map.len();
    assert!(populated > 1, "{:?}", st.map.keys().collect::<Vec<_>>());
    run(&det, &mut st, &events(vec![fail("3", 3 * 3600, "carol")])).await;
    let keys: Vec<&String> = st.map.keys().collect();
    assert!(
        keys.iter()
            .all(|k| !k.contains(&format!("/{}", at(0).timestamp_millis()))),
        "{keys:?}"
    );
    let drafts = run_at(
        &det,
        &mut st,
        &events(
            (0..5)
                .map(|i| fail(&format!("old{i}"), i, "dave"))
                .collect(),
        ),
        at(3 * 3600),
    )
    .await;
    assert!(drafts.is_empty());
    assert_eq!(
        det.diagnostics().snapshot().rules["brute"].beyond_retention,
        5
    );
}

#[tokio::test]
async fn registry_entry_point() {
    let cfg = json!({
        "id": "reg-rules",
        "rules": [base_rule("r")],
        "limits": {"max_iterations": 500},
        "state_retention": "2h",
    });
    let det = create_detector("cel-rules", &cfg).unwrap();
    assert_eq!(det.descriptor().id.as_str(), "reg-rules");
    let mut st = MemState::default();
    assert_eq!(
        run(det.as_ref(), &mut st, &events(vec![fail("1", 0, "a")]))
            .await
            .len(),
        1
    );

    assert!(matches!(
        create_detector("nope", &cfg),
        Err(sfd_rules::RegistryError::UnknownType(_))
    ));
    for bad in [
        json!({"id": "x", "rules": [base_rule("r")], "bogus": 1}),
        json!({"id": "Bad Id", "rules": [base_rule("r")]}),
        json!({"id": "x", "rules": [base_rule("r")], "state_retention": "forever"}),
        json!({"id": "x", "rules": [base_rule("r")], "limits": {"max_nesting": 1000}}),
        json!({"id": "x", "rules": []}),
        json!({"id": "x", "rules": [{"id": "r"}]}),
    ] {
        assert!(create_detector("cel-rules", &bad).is_err(), "{bad}");
    }
    let e = create_detector(
        "cel-rules",
        &json!({"id": "x", "rules": [with(base_rule("r"), json!({"condition": "foo == 1"}))]}),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(
        e.contains("rule `r`") && e.contains("unknown variable `foo`"),
        "{e}"
    );
}

#[tokio::test]
async fn a_rule_change_changes_the_detector_version() {
    let a = det_cfg(vec![base_rule("r")], json!({}));
    let b = det_cfg(
        vec![with(base_rule("r"), json!({"severity": "critical"}))],
        json!({}),
    );
    let a2 = det_cfg(vec![base_rule("r")], json!({}));
    assert_ne!(a.descriptor().version, b.descriptor().version);
    assert_eq!(a.descriptor().version, a2.descriptor().version);
    let _ = TimeDelta::zero();
}

#[tokio::test]
async fn thousands_of_rules_dispatch_by_kind() {
    let rules: Vec<Json> = (0..3000)
        .map(|i| {
            json!({
                "id": format!("r{i}"),
                "version": 1,
                "kinds": [format!("k.kind{}", i % 300)],
                "condition": format!("attributes.n == {i} || icontains(attributes.s, 'x{i}y')"),
                "severity": "low",
                "signal": "test.scale",
            })
        })
        .collect();
    let started = std::time::Instant::now();
    let det = det_cfg(rules, json!({}));
    let load = started.elapsed();
    let evs: Vec<Ev> = (0..1000)
        .map(|i| {
            ev(&format!("e{i}"), &format!("k.kind{}", i % 300), i)
                .attrs(json!({"n": i, "s": "nothing here"}))
        })
        .collect();
    let mut st = MemState::default();
    let started = std::time::Instant::now();
    let drafts = run(&det, &mut st, &events(evs)).await;
    let eval = started.elapsed();
    assert_eq!(drafts.len(), 1000);
    let total: u64 = det
        .diagnostics()
        .snapshot()
        .rules
        .values()
        .map(|c| c.evaluations)
        .sum();
    assert_eq!(total, 1000 * 10);
    eprintln!("load of 3000 rules: {load:?}; 10000 evaluations: {eval:?}");
}
