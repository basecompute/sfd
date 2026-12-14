//! Dedupe keys are namespaced by detector id; diagnostics are bounded.

mod common;

use common::*;
use serde_json::{Value as Json, json};
use sfd_contracts::canonical::canonical_json;
use sfd_plugins::{Detector, ObservationDraft};
use sfd_rules::{RuleDetector, build_rule_detector};

const SIGMA: &str = r#"
title: Whoami
id: 8a4c2d1e-1111-4a5b-9c3d-000000000001
level: high
logsource: {product: windows, category: process_creation}
detection:
  sel: {Image|endswith: '\whoami.exe'}
  condition: sel
"#;

fn mapping() -> Json {
    json!({"logsources": [{
        "product": "windows", "category": "process_creation",
        "kinds": ["endpoint.process_start"],
        "fields": {"Image": "attributes.image"},
    }]})
}

fn rule(id: &str, extra: Json) -> Json {
    let mut r = json!({
        "id": id, "version": 1, "kinds": ["auth.login"],
        "condition": "attributes.outcome == 'failure'",
        "severity": "high", "signal": "security.auth.failure",
    });
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn det(id: &str, rules: Vec<Json>) -> RuleDetector {
    build_rule_detector(&json!({
        "id": id,
        "rules": rules,
        "sigma": {"rules": [SIGMA], "mapping": mapping(), "require_all": true},
    }))
    .unwrap_or_else(|e| panic!("{e}"))
}

fn login(id: &str, secs: i64, acct: &str) -> Ev {
    ev(id, "auth.login", secs)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", acct)
}

fn proc_ev(id: &str) -> Ev {
    ev(id, "endpoint.process_start", 0)
        .attrs(json!({"image": r"C:\Windows\System32\whoami.exe"}))
        .entity("host", "h1")
}

async fn keys(d: &dyn Detector, st: &mut MemState, evs: Vec<Ev>) -> Vec<(String, String)> {
    run(d, st, &events(evs))
        .await
        .iter()
        .map(|o: &ObservationDraft| {
            (
                attr(o, "rule_id").as_str().unwrap().to_owned(),
                o.dedupe_key.to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn same_rule_in_two_detectors_gets_different_keys() {
    let rules = || {
        vec![
            rule("r", json!({})),
            rule("t", json!({"dedupe_key": "{rule_id}:{entity.account}"})),
        ]
    };
    let a = det("pack-a--rules", rules());
    let b = det("pack-b--rules", rules());
    let evs = || vec![login("1", 0, "alice"), proc_ev("2")];
    let ka = keys(&a, &mut MemState::default(), evs()).await;
    let kb = keys(&b, &mut MemState::default(), evs()).await;
    assert_eq!(
        ka,
        vec![
            ("r".to_owned(), "pack-a--rules:r:account=alice".to_owned()),
            ("t".to_owned(), "pack-a--rules:t:alice".to_owned()),
            (
                "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000001".to_owned(),
                "pack-a--rules:sigma-8a4c2d1e-1111-4a5b-9c3d-000000000001:host=h1".to_owned()
            ),
        ]
    );
    for ((ra, a), (rb, b)) in ka.iter().zip(&kb) {
        assert_eq!(ra, rb);
        assert_ne!(a, b);
        assert!(b.starts_with("pack-b--rules:"), "{b}");
    }
}

#[tokio::test]
async fn already_namespaced_templates_are_not_prefixed_twice() {
    let d = det(
        "pack-a--rules",
        vec![
            rule(
                "lit",
                json!({"dedupe_key": "pack-a--rules:{rule_id}:{entity.account}"}),
            ),
            rule(
                "ph",
                json!({"dedupe_key": "{detector_id}/{rule_id}/{entity.account}"}),
            ),
            rule("late-ph", json!({"dedupe_key": "{rule_id}:{detector_id}"})),
            rule(
                "other-lit",
                json!({"dedupe_key": "pack-b--rules:{rule_id}"}),
            ),
        ],
    );
    let ks = keys(&d, &mut MemState::default(), vec![login("1", 0, "alice")]).await;
    let ks: Vec<&str> = ks.iter().map(|(_, k)| k.as_str()).collect();
    assert_eq!(
        ks,
        vec![
            "pack-a--rules:lit:alice",
            "pack-a--rules/ph/alice",
            "pack-a--rules:late-ph:pack-a--rules",
            "pack-a--rules:pack-b--rules:other-lit",
        ]
    );
}

#[tokio::test]
async fn keys_are_stable_across_batches_and_unrelated_config_changes() {
    let rules_v1 = vec![
        rule("r", json!({})),
        rule(
            "brute",
            json!({"threshold": {"count": 2, "window": "10m", "group_by": ["entity.account"]}}),
        ),
        rule(
            "cool",
            json!({"suppress_for": "1h", "evidence": {"entities": ["account"]}}),
        ),
        rule(
            "unrelated",
            json!({"condition": "attributes.outcome == 'x'"}),
        ),
    ];
    let mut rules_v2 = rules_v1.clone();
    rules_v2[3] = rule(
        "unrelated",
        json!({"condition": "attributes.outcome == 'y'", "severity": "low"}),
    );
    let v1 = det("pack-a--rules", rules_v1);
    let v2 = det("pack-a--rules", rules_v2);
    assert_ne!(v1.descriptor().version, v2.descriptor().version);

    let mut st = MemState::default();
    let k1 = keys(
        &v1,
        &mut st,
        vec![login("1", 0, "alice"), login("2", 10, "alice")],
    )
    .await;
    let k2 = keys(
        &v2,
        &mut st,
        vec![login("3", 20, "alice"), login("4", 30, "alice")],
    )
    .await;
    let k1: Vec<&str> = k1.iter().map(|(_, k)| k.as_str()).collect();
    let k2: Vec<&str> = k2.iter().map(|(_, k)| k.as_str()).collect();
    assert_eq!(
        k1,
        vec![
            "pack-a--rules:r:account=alice",
            "pack-a--rules:cool:account=alice",
            "pack-a--rules:r:account=alice",
            "pack-a--rules:brute:alice",
        ]
    );
    assert_eq!(
        k2,
        vec![
            "pack-a--rules:r:account=alice",
            "pack-a--rules:r:account=alice"
        ]
    );
    assert_eq!(v2.diagnostics().snapshot().rules["cool"].suppressed, 2);
}

#[tokio::test]
async fn batch_split_invariance_with_namespaced_keys() {
    let rules = vec![
        rule("r", json!({})),
        rule(
            "brute",
            json!({"threshold": {"count": 3, "window": "5m", "group_by": ["entity.account"]}}),
        ),
        rule("cool", json!({"suppress_for": "15m"})),
    ];
    let all: Vec<Ev> = (0..30i64)
        .flat_map(|i| {
            let acct = ["alice", "bob"][(i % 2) as usize];
            vec![
                login(&format!("l{i}"), i * 53, acct),
                proc_ev(&format!("p{i}")),
            ]
        })
        .collect();
    let all = events(all);
    let mut reference = None;
    for sizes in [vec![], vec![1; 60], vec![7, 2, 9, 4]] {
        let d = det("pack-a--rules", rules.clone());
        let mut st = MemState::default();
        let drafts = run_split(&d, &mut st, &all, &sizes).await;
        assert!(
            drafts
                .iter()
                .all(|o| o.dedupe_key.as_str().starts_with("pack-a--rules:"))
        );
        let got = (drafts, st.bytes());
        match &reference {
            None => reference = Some(got),
            Some(r) => assert_eq!(&got, r, "split {sizes:?}"),
        }
    }
}

#[tokio::test]
async fn diagnostics_hook_is_bounded() {
    let d = det(
        "pack-a--rules",
        vec![rule("bad", json!({"condition": "attributes.nope == 1"}))],
    );
    run(
        &d,
        &mut MemState::default(),
        &events(vec![login("1", 0, "a")]),
    )
    .await;
    let diag = Detector::diagnostics(&d).unwrap();
    assert_eq!(diag["rules"], json!(2));
    assert_eq!(diag["errors_by_kind"], json!({"missing_field": 1}));
    assert_eq!(diag["failing_rules_total"], json!(1));
    assert_eq!(diag["failing_rules"][0]["id"], json!("bad"));
    assert_eq!(diag["sigma"]["accepted"], json!(1));
    assert_eq!(diag["sigma"]["rejected"], json!(0));

    let rules: Vec<Json> = (0..3000)
        .map(|i| {
            rule(
                &format!("bad-rule-with-a-long-name-{i:05}"),
                json!({"condition": "attributes.nope == 1"}),
            )
        })
        .collect();
    let bad_sigma: Vec<String> = (0..2000)
        .map(|i| {
            format!(
                "title: Rejected rule number {i} with a long title to fill space\nid: 00000000-0000-0000-0000-{i:012}\nlevel: low\nlogsource: {{product: windows, category: process_creation}}\ndetection:\n  sel: {{Image|re: 'x'}}\n  condition: sel\n"
            )
        })
        .collect();
    let mut sigma: Vec<&str> = bad_sigma.iter().map(String::as_str).collect();
    sigma.push(SIGMA);
    let d = build_rule_detector(&json!({
        "id": "big", "rules": rules,
        "sigma": {"rules": sigma, "mapping": mapping()},
    }))
    .unwrap();
    run(
        &d,
        &mut MemState::default(),
        &events(vec![login("1", 0, "a")]),
    )
    .await;
    let diag = Detector::diagnostics(&d).unwrap();
    let size = canonical_json(&diag).len();
    assert!(size <= 16 * 1024, "{size}");
    assert_eq!(diag["failing_rules_total"], json!(3000));
    assert_eq!(diag["errors_by_kind"]["missing_field"], json!(3000));
    assert_eq!(diag["sigma"]["rejected"], json!(2000));
    assert_eq!(
        diag["sigma"]["rejected_by_reason"]["unsupported_modifier"],
        json!(2000)
    );
    assert!(!diag["failing_rules"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn dedupe_key_components_cannot_collide_through_separators() {
    let d = det(
        "pack-a--rules",
        vec![
            rule("r", json!({})),
            rule(
                "t",
                json!({"dedupe_key": "{rule_id}:{entity.account}:{entity.host}"}),
            ),
        ],
    );
    let mut st = MemState::default();
    let forged = ev("1", "auth.login", 0)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", "a,host=b");
    let real = ev("2", "auth.login", 0)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", "a")
        .entity("host", "b");
    let kf = keys(&d, &mut st, vec![forged]).await;
    let kr = keys(&d, &mut st, vec![real]).await;
    assert_ne!(kf[0].1, kr[0].1, "default keys collide: {kf:?} {kr:?}");
    // Explicit templates: ("a:b", missing) must differ from ("a", "b").
    let colon = ev("3", "auth.login", 0)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", "a:b");
    let kc = keys(&d, &mut st, vec![colon]).await;
    let explicit = |k: &Vec<(String, String)>| k.iter().find(|(r, _)| r == "t").unwrap().1.clone();
    assert_ne!(explicit(&kc), explicit(&kr));
    let marker = ev("4", "auth.login", 0)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", "a")
        .entity("host", "<missing>");
    let no_host = ev("5", "auth.login", 0)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", "a");
    let km = keys(&d, &mut st, vec![marker]).await;
    let kn = keys(&d, &mut st, vec![no_host]).await;
    assert_ne!(explicit(&km), explicit(&kn));
    assert_eq!(kr[0].1, "pack-a--rules:r:account=a,host=b");
    assert_eq!(explicit(&kr), "pack-a--rules:t:a:b");
}
