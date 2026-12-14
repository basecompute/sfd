mod common;

use chrono::{TimeZone, Utc};
use common::*;
use serde_json::{Value as Json, json};
use sfd_plugins::ObservationDraft;
use sfd_rules::{EvalErrorKind, RuleDetector, build_rule_detector};
use std::time::{Duration, Instant};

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

fn rules() -> Vec<Json> {
    vec![
        rule("plain", json!({})),
        rule(
            "brute",
            json!({"threshold": {"count": 3, "window": "10m", "group_by": ["entity.account"]}}),
        ),
        rule(
            "cool",
            json!({"suppress_for": "1h", "evidence": {"entities": ["account"]}}),
        ),
    ]
}

fn det(cfg_extra: Json) -> RuleDetector {
    let mut cfg = json!({"id": "pack-a--rules", "rules": rules()});
    for (k, v) in cfg_extra.as_object().unwrap() {
        cfg[k] = v.clone();
    }
    build_rule_detector(&cfg).unwrap_or_else(|e| panic!("{e}"))
}

fn fail(id: &str, secs: i64, acct: &str) -> Ev {
    ev(id, "auth.login", secs)
        .attrs(json!({"outcome": "failure"}))
        .entity("account", acct)
}

fn from_2100(id: &str, acct: &str) -> Ev {
    let mut e = fail(id, 0, acct);
    e.event.event_time = Utc.with_ymd_and_hms(2100, 1, 1, 0, 0, 0).unwrap();
    e
}

fn by_rule<'a>(d: &'a [ObservationDraft], rule: &str) -> Vec<&'a ObservationDraft> {
    d.iter()
        .filter(|o| attr(o, "rule_id") == &json!(rule))
        .collect()
}

#[tokio::test]
async fn c1_a_future_event_does_not_blind_thresholds_or_cooldowns() {
    let d = det(json!({}));
    let mut st = MemState::default();
    let first = run(&d, &mut st, &events(vec![from_2100("x", "mallory")])).await;
    let plain = by_rule(&first, "plain");
    assert_eq!(plain.len(), 1);
    assert!(plain[0].window.end <= at(15 * 60), "{:?}", plain[0].window);
    assert_eq!(
        attr(plain[0], "future_event_time"),
        &json!("2100-01-01T00:00:00Z")
    );
    // Thresholds do not count it.
    assert!(by_rule(&first, "brute").is_empty());
    assert!(
        !st.map.get("hw").is_some_and(|v| v.starts_with(b"4")),
        "hw moved to 2100"
    );

    let normal = run(
        &d,
        &mut st,
        &events(
            (0..3)
                .map(|i| fail(&format!("n{i}"), i * 10, "alice"))
                .collect(),
        ),
    )
    .await;
    assert_eq!(by_rule(&normal, "brute").len(), 1, "threshold must fire");
    assert_eq!(by_rule(&normal, "cool").len(), 1, "cooldown must emit once");
    let snap = d.diagnostics().snapshot();
    assert_eq!(snap.rules["brute"].beyond_retention, 0);
    assert_eq!(snap.rules["brute"].future_events, 1);
    for o in &normal {
        assert!(
            o.window.end <= at(20),
            "{} {:?}",
            attr(o, "rule_id"),
            o.window
        );
    }
}

#[tokio::test]
async fn c1_recovery_holds_across_batch_splits_and_a_restart() {
    let mut all = vec![from_2100("x", "alice")];
    all.extend((0..6).map(|i| fail(&format!("n{i}"), i * 10, "alice")));
    all.extend((0..3).map(|i| fail(&format!("b{i}"), 100 + i, "bob")));
    let all = events(all);
    let mut reference: Option<(Vec<ObservationDraft>, Vec<u8>)> = None;
    for sizes in [vec![], vec![1; 10], vec![1, 4, 2]] {
        let mut st = MemState::default();
        let mut drafts = Vec::new();
        let mut i = 0;
        let mut bounds: Vec<usize> = sizes.clone();
        bounds.push(all.len());
        for n in bounds {
            let end = (i + n).min(all.len());
            if i == end {
                continue;
            }
            let d = det(json!({}));
            drafts.extend(run(&d, &mut st, &all[i..end]).await);
            i = end;
        }
        assert_eq!(
            by_rule(&drafts, "brute").len(),
            2,
            "alice and bob reach the threshold"
        );
        let got = (drafts, st.bytes());
        match &reference {
            None => reference = Some(got),
            Some(r) => assert_eq!(&got, r, "split {sizes:?}"),
        }
    }
}

#[tokio::test]
async fn c1_a_poisoned_high_water_mark_is_repaired() {
    let mut st = MemState::default();
    st.map.insert("hw".into(), b"4102444800000".to_vec());
    let d = det(json!({}));
    let out = run(
        &d,
        &mut st,
        &events((0..3).map(|i| fail(&format!("n{i}"), i, "alice")).collect()),
    )
    .await;
    assert_eq!(by_rule(&out, "brute").len(), 1);
    assert_eq!(by_rule(&out, "cool").len(), 1);
    let hw: i64 = std::str::from_utf8(&st.map["hw"]).unwrap().parse().unwrap();
    // Brought back to the bound (clock + 15 minutes), never left in 2100.
    assert!(hw <= at(2 + 15 * 60).timestamp_millis(), "{hw}");
}

#[tokio::test]
async fn c1_the_future_bound_is_configurable() {
    for (skew, future) in [("1h", false), ("1m", true)] {
        let d = det(json!({"max_future_skew": skew}));
        let mut st = MemState::default();
        let mut e = fail("1", 30 * 60, "alice");
        e.event.ingest_time = at(0);
        let out = run(&d, &mut st, &events(vec![e])).await;
        let p = by_rule(&out, "plain")[0];
        assert_eq!(
            p.attributes.contains_key("future_event_time"),
            future,
            "{skew}"
        );
    }
    assert!(
        build_rule_detector(&json!({"id": "x", "rules": rules(), "max_future_skew": "0s"}))
            .is_err()
    );
}

fn heavy_rule(i: usize) -> Json {
    let ips: Vec<String> = (0..400)
        .map(|j| format!("'10.{}.{}.1'", j / 250, j % 250))
        .collect();
    let cidrs: Vec<String> = (0..400)
        .map(|j| format!("'192.{}.{}.0/24'", j / 250, j % 250))
        .collect();
    let range: Vec<String> = (0..500).map(|j| j.to_string()).collect();
    json!({
        "id": format!("heavy-{i}"), "version": 1, "kinds": ["auth.login"],
        "condition": format!(
            "[{}].exists(x, ip_in_cidr([{}], [{}]))",
            range.join(","), ips.join(","), cidrs.join(",")
        ),
        "severity": "low", "signal": "test.heavy",
    })
}

#[tokio::test]
async fn k1_a_heavy_pack_is_bounded_per_event_and_fails_only_itself() {
    let heavy: Vec<Json> = (0..200).map(heavy_rule).collect();
    let started = Instant::now();
    let bad = build_rule_detector(&json!({
        "id": "evil--rules", "rules": heavy,
        "limits": {"max_cost": 1_073_741_824u64, "max_iterations": 100_000},
        "deployment_limits": {},
    }))
    .unwrap();
    eprintln!("load: {:?}", started.elapsed());
    assert_eq!(
        bad.rule_set().limits().max_cost,
        sfd_rules::Limits::default().max_cost
    );
    assert_eq!(bad.rule_set().limits().max_iterations, 1_000);
    let good = det(json!({}));

    let batch = events(vec![fail("1", 0, "alice")]);
    let mut st = MemState::default();
    let started = Instant::now();
    let out = run(&bad, &mut st, &batch).await;
    let took = started.elapsed();
    eprintln!("heavy pack, one event: {took:?}");
    assert!(out.is_empty());
    assert!(took < Duration::from_secs(5), "{took:?}");
    let snap = bad.diagnostics().snapshot();
    let mut by_kind = std::collections::BTreeMap::new();
    for c in snap.rules.values() {
        for (k, n) in &c.errors {
            *by_kind.entry(*k).or_insert(0u64) += n;
        }
    }
    assert_eq!(
        by_kind.values().sum::<u64>(),
        200,
        "every rule failed, counted: {by_kind:?}"
    );
    assert!(
        by_kind.contains_key(&EvalErrorKind::EventCostBudget),
        "{by_kind:?}"
    );
    let mut st2 = MemState::default();
    assert_eq!(
        by_rule(&run(&good, &mut st2, &batch).await, "plain").len(),
        1
    );
}

#[tokio::test]
async fn k1_the_batch_budget_bounds_a_whole_batch() {
    let heavy: Vec<Json> = (0..20).map(heavy_rule).collect();
    let bad = build_rule_detector(&json!({
        "id": "evil--rules", "rules": heavy,
        "limits": {"max_batch_cost": 200_000_000u64},
    }))
    .unwrap();
    let batch = events((0..50).map(|i| fail(&i.to_string(), i, "a")).collect());
    let started = Instant::now();
    let out = run(&bad, &mut MemState::default(), &batch).await;
    assert!(out.is_empty());
    assert!(started.elapsed() < Duration::from_secs(10));
    let snap = bad.diagnostics().snapshot();
    let batch_errors: u64 = snap
        .rules
        .values()
        .map(|c| {
            c.errors
                .get(&EvalErrorKind::BatchCostBudget)
                .copied()
                .unwrap_or(0)
        })
        .sum();
    assert!(batch_errors > 0);
    assert_eq!(
        snap.rules.values().map(|c| c.evaluations).sum::<u64>(),
        50 * 20,
        "every evaluation is accounted for"
    );
}

#[test]
fn k1_deployment_limits_cap_pack_limits() {
    use sfd_rules::Limits;
    let deployment = Limits {
        max_cost: 1_000_000,
        ..Limits::default()
    };
    let pack = Limits {
        max_cost: 1_073_741_824,
        max_iterations: 50,
        ..Limits::default()
    };
    let eff = pack.clamp_to(&deployment);
    assert_eq!(eff.max_cost, 1_000_000, "a pack cannot raise a limit");
    assert_eq!(eff.max_iterations, 50, "a pack may lower one");
    assert_eq!(pack.exceeding(&deployment), vec!["max_cost"]);
    let d = build_rule_detector(&json!({
        "id": "x", "rules": rules(),
        "limits": {"max_cost": 1_073_741_824u64},
        "deployment_limits": {"max_cost": 1_000_000},
    }))
    .unwrap();
    assert_eq!(d.rule_set().limits().max_cost, 1_000_000);
}

fn sigma_cfg(sources: Vec<String>) -> Json {
    json!({"id": "sig", "sigma": {"rules": sources, "mapping": {"logsources": [{
        "product": "windows", "category": "process_creation",
        "kinds": ["endpoint.process_start"],
        "fields": {"Image": "attributes.image"},
    }]}}})
}

fn sigma_rule(id: u32, detection: &str) -> String {
    format!(
        "title: Bomb\nid: 00000000-0000-0000-0000-{id:012}\nlevel: low\nlogsource: {{product: windows, category: process_creation}}\ndetection:\n{detection}"
    )
}

fn rejection(det: &RuleDetector, index: usize) -> Vec<sfd_rules::RejectReason> {
    det.sigma_report()
        .unwrap()
        .rejected
        .iter()
        .find(|r| r.index == index)
        .map(|r| r.reasons.clone())
        .unwrap_or_default()
}

#[test]
fn k2_sigma_rendering_is_bounded() {
    let mut detection = String::new();
    for i in 0..1_600 {
        detection.push_str(&format!(
            "  sel{i:04}:\n    Image: 'C:\\\\Windows\\\\x{i:04}.exe'\n"
        ));
    }
    let mut many_conditions = detection.clone();
    many_conditions.push_str("  condition:\n");
    for _ in 0..5_000 {
        many_conditions.push_str("    - 1 of them\n");
    }
    let mut one_condition = detection;
    one_condition.push_str("  condition: 1 of them\n");
    let ok = sigma_rule(3, "  sel: {Image: 'x'}\n  condition: sel\n");
    let started = Instant::now();
    let det = build_rule_detector(&sigma_cfg(vec![
        sigma_rule(1, &many_conditions),
        sigma_rule(2, &one_condition),
        ok,
    ]))
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    let r1 = rejection(&det, 0);
    assert!(
        r1.iter().any(|r| matches!(r, sfd_rules::RejectReason::ConditionSyntax { message } if message.contains("5000 conditions"))),
        "{r1:?}"
    );
    let r2 = rejection(&det, 1);
    assert!(
        r2.iter()
            .any(|r| matches!(r, sfd_rules::RejectReason::TranslationTooLarge { .. })),
        "{r2:?}"
    );
    assert_eq!(det.sigma_report().unwrap().accepted.len(), 1);
}

#[test]
fn k2_total_regex_memory_is_bounded() {
    let rules: Vec<Json> = (0..40)
        .map(|i| {
            json!({"id": format!("re-{i}"), "version": 1, "kinds": ["auth.login"],
                   "condition": format!("attributes.s.matches('[a-z]{{1,40}}{i}[0-9]{{1,40}}')"),
                   "severity": "low", "signal": "test.re"})
        })
        .collect();
    let e = build_rule_detector(&json!({
        "id": "re", "rules": rules.clone(), "limits": {"max_total_regex_bytes": 65_536},
    }))
    .expect_err("must not load")
    .to_string();
    assert!(e.contains("max_total_regex_bytes"), "{e}");
    assert!(build_rule_detector(&json!({"id": "re", "rules": rules})).is_ok());
}
