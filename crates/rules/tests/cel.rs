//! CEL engine: helpers, error semantics, hostile inputs and compile-time validation.

mod common;

use common::*;
use serde_json::{Value as Json, json};
use sfd_rules::{EvalErrorKind, LoadError, Location, RuleSet};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Match,
    NoMatch,
    Error(EvalErrorKind),
}

fn rule_json(id: &str, condition: &str) -> Json {
    json!({
        "id": id,
        "version": 1,
        "kinds": ["test.event"],
        "condition": condition,
        "severity": "medium",
        "signal": "test.signal",
    })
}

async fn check(condition: &str, e: Ev) -> Outcome {
    let det = detector(vec![rule_json("r", condition)]);
    let mut st = MemState::default();
    let drafts = run(&det, &mut st, &events(vec![e])).await;
    let snap = det.diagnostics().snapshot();
    let c = &snap.rules["r"];
    assert_eq!(c.evaluations, 1);
    if let Some((k, _)) = c.errors.iter().next() {
        assert!(drafts.is_empty());
        return Outcome::Error(*k);
    }
    if drafts.len() == 1 {
        Outcome::Match
    } else {
        assert!(drafts.is_empty());
        Outcome::NoMatch
    }
}

fn base() -> Ev {
    ev("1", "test.event", 0)
        .attrs(json!({
            "name": "Alice",
            "count": 7,
            "big": 18446744073709551615u64,
            "ratio": 0.5,
            "src_ip": "10.1.2.3",
            "dst_ip": "2001:db8::1",
            "ips": ["192.168.1.5", "8.8.8.8"],
            "tags": ["Admin", "ops"],
            "process": {"name": "CMD.EXE", "parent": {"name": "explorer.exe"}},
            "process.executable": "C:\\Windows\\System32\\cmd.exe",
            "cmd": "powershell -enc AAAA",
            "dash": "-",
            "flag": true,
            "nothing": null,
        }))
        .entity("host", "host_042")
        .entity("account", "bob")
        .entity("account", "alice")
}

async fn all_match(conds: &[&str]) {
    for c in conds {
        assert_eq!(
            check(c, base()).await,
            Outcome::Match,
            "expected match: {c}"
        );
    }
}

async fn none_match(conds: &[&str]) {
    for c in conds {
        assert_eq!(
            check(c, base()).await,
            Outcome::NoMatch,
            "expected no match: {c}"
        );
    }
}

#[tokio::test]
async fn variables() {
    all_match(&[
        "kind == 'test.event'",
        "source_id == 'src-a'",
        "event_id == 'evt_1'",
        "classification == 'internal'",
        "event_time == timestamp('2026-12-12T06:00:00Z')",
        "event_time.getHours() == 6",
        "event_time - duration('1h') < timestamp('2026-12-12T06:00:00Z')",
        "entities.exists(e, e.type == 'host' && e.id == 'host_042')",
        "'host' in entity_ids && entity_ids.account == ['alice', 'bob']",
        "size(entities) == 3",
        "!is_late && !is_correction",
        "attributes.count == 7 && attributes.count == 7.0 && attributes.count > 6u",
        "attributes.big > 0 && type(attributes.big) == uint",
        "attributes.ratio < 1.0",
        "attributes.process.parent.name == 'explorer.exe'",
        "attributes['process.executable'].endsWith('cmd.exe')",
        "attributes.nothing == null",
    ])
    .await;
}

#[tokio::test]
async fn lookup_and_has_path() {
    all_match(&[
        "lookup(attributes, 'process.parent.name') == 'explorer.exe'",
        "lookup(attributes, ['process.executable']).endsWith('cmd.exe')",
        "lookup(attributes, 'process.nope') == null",
        "lookup(attributes, 'name.first') == null",
        "lookup(attributes, 'process.nope', 'dflt') == 'dflt'",
        "lookup(attributes, 'count', 0) == 7",
        "has_path(attributes, 'process.parent.name')",
        "!has_path(attributes, 'process.parent.pid')",
        "has_path(attributes, ['process.executable'])",
        "has_path(entity_ids, 'host')",
        "attributes.lookup('count') == 7",
    ])
    .await;
    assert_eq!(
        check("lookup(attributes, 7) == 1", base()).await,
        Outcome::Error(EvalErrorKind::TypeMismatch)
    );
}

#[tokio::test]
async fn cidr_helpers() {
    all_match(&[
        "ip_in_cidr(attributes.src_ip, '10.0.0.0/8')",
        "ip_in_cidr(attributes.src_ip, ['192.168.0.0/16', '10.1.0.0/16'])",
        "!ip_in_cidr(attributes.src_ip, '192.168.0.0/16')",
        "ip_in_cidr(attributes.dst_ip, '2001:db8::/32')",
        "!ip_in_cidr(attributes.dst_ip, '10.0.0.0/8')",
        "ip_in_cidr(attributes.ips, '8.8.8.0/24')",
        "!ip_in_cidr(attributes.dash, '0.0.0.0/0')",
        "!ip_in_cidr(attributes.count, '0.0.0.0/0')",
        "!ip_in_cidr(lookup(attributes, 'missing'), '0.0.0.0/0')",
        "is_ip(attributes.src_ip) && is_ip(attributes.dst_ip) && !is_ip(attributes.name)",
        "!is_ip(attributes.count)",
    ])
    .await;
    assert_eq!(
        check("ip_in_cidr(attributes.src_ip, attributes.name)", base()).await,
        Outcome::Error(EvalErrorKind::Other)
    );
}

#[tokio::test]
async fn string_helpers() {
    all_match(&[
        "lower(attributes.name) == 'alice' && upper(attributes.name) == 'ALICE'",
        "icontains(attributes.cmd, 'POWERSHELL')",
        "istarts_with(attributes.cmd, 'PowerShell')",
        "iends_with(attributes.process.name, '.exe')",
        "iequals(attributes.name, 'ALICE')",
        "wildcard(attributes['process.executable'], '*\\\\cmd.exe')",
        "!wildcard(attributes['process.executable'], '*\\\\CMD.EXE')",
        "iwildcard(attributes['process.executable'], '*\\\\CMD.EXE')",
        "iwildcard(attributes.cmd, 'power?hell *')",
        "wildcard('a*b', 'a\\\\*b') && !wildcard('axb', 'a\\\\*b')",
        "iin(attributes.name, ['bob', 'ALICE'])",
        "!iin(attributes.name, ['bob', 1, null])",
        "any_in(attributes.tags, ['ops', 'dev'])",
        "!any_in(attributes.tags, ['admin'])",
        "any_in([1, 2], [2.0])",
        "attributes.name.startsWith('Al') && attributes.name.contains('lic')",
    ])
    .await;
    for c in [
        "lower(attributes.count) == '7'",
        "icontains(attributes.count, 'x')",
        "iin(attributes.name, 'Alice')",
        "any_in(attributes.name, [])",
    ] {
        assert_eq!(
            check(c, base()).await,
            Outcome::Error(EvalErrorKind::TypeMismatch),
            "{c}"
        );
    }
}

#[tokio::test]
async fn sigma_helpers() {
    all_match(&[
        "sigma_match(attributes.process.name, '*cmd.exe', false)",
        "!sigma_match(attributes.process.name, '*cmd.exe', true)",
        "sigma_match(attributes.count, '7', false)",
        "sigma_match(attributes.flag, 'TRUE', false)",
        "sigma_match(attributes.tags, 'admin', false)",
        "!sigma_match(attributes.nothing, '*', false)",
        "!sigma_match(attributes.ratio, '*', false)",
        "!sigma_match(attributes.process, '*', false)",
        "sigma_cmp(attributes.count, 'gt', 5) && sigma_cmp(attributes.count, 'lte', 7)",
        "!sigma_cmp(attributes.count, 'lt', 7) && sigma_cmp(attributes.count, 'gte', 7.0)",
        "sigma_cmp('12', 'gt', 5) && !sigma_cmp(attributes.name, 'gt', 5)",
        "sigma_cmp(attributes.big, 'gt', 1)",
    ])
    .await;
}

#[tokio::test]
async fn regex_is_literal_bounded_and_linear() {
    all_match(&[
        "attributes.cmd.matches('^power[a-z]+ -enc [A-Z]+$')",
        "matches(attributes.name, '(?i)^alice$')",
    ])
    .await;
    let long = format!("{}b", "a".repeat(30_000));
    let e = ev("1", "test.event", 0).attrs(json!({ "s": long }));
    let started = std::time::Instant::now();
    assert_eq!(
        check("attributes.s.matches('^(a+)+$')", e).await,
        Outcome::NoMatch
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    for (cond, needle) in [
        ("attributes.cmd.matches(attributes.name)", "string literal"),
        ("attributes.cmd.matches('(')", "invalid regular expression"),
        (
            "attributes.cmd.matches('(a{100}){100}')",
            "invalid regular expression",
        ),
        (
            "attributes.cmd.matches('(?:x)(a){1000}(b){1000}(c){1000}')",
            "invalid regular expression",
        ),
    ] {
        let err = load_err(cond);
        assert!(err.contains(needle), "{cond}: {err}");
    }
    let long_pattern = format!("attributes.cmd.matches('{}')", "a".repeat(600));
    assert!(load_err(&long_pattern).contains("longer than"));
}

#[tokio::test]
async fn missing_fields_and_type_mismatches_are_counted_non_matches() {
    assert_eq!(
        check("attributes.nope == 1", base()).await,
        Outcome::Error(EvalErrorKind::MissingField)
    );
    assert_eq!(
        check("attributes.process.nope.deeper == 1", base()).await,
        Outcome::Error(EvalErrorKind::MissingField)
    );
    assert_eq!(
        check("attributes.tags[5] == 'x'", base()).await,
        Outcome::Error(EvalErrorKind::MissingField)
    );
    none_match(&[
        "has(attributes.nope) && attributes.nope == 1",
        "lookup(attributes, 'nope') == 1",
        "false && attributes.nope == 1",
    ])
    .await;
    all_match(&["attributes.nope == 1 || true"]).await;
    assert_eq!(
        check("attributes.name > 5", base()).await,
        Outcome::Error(EvalErrorKind::TypeMismatch)
    );
    assert_eq!(
        check("attributes.name + 1 == 2", base()).await,
        Outcome::Error(EvalErrorKind::TypeMismatch)
    );
    assert_eq!(
        check("lookup(attributes, 'count')", base()).await,
        Outcome::Error(EvalErrorKind::NonBoolean)
    );
    assert_eq!(
        check("attributes.count / 0 == 1", base()).await,
        Outcome::Error(EvalErrorKind::Other)
    );
    let det = detector(vec![rule_json("r", "attributes.nope == 1")]);
    let mut st = MemState::default();
    run(&det, &mut st, &events(vec![base(), base()])).await;
    let snap = det.diagnostics().snapshot();
    assert_eq!(snap.rules["r"].errors[&EvalErrorKind::MissingField], 2);
    assert!(
        snap.rules["r"]
            .last_error
            .as_deref()
            .unwrap()
            .contains("nope")
    );
    assert_eq!(snap.failing_rules(), vec![("r", 2)]);
}

#[tokio::test]
async fn one_failing_rule_does_not_hide_another() {
    let det = detector(vec![
        rule_json("broken", "attributes.missing.deeper == 'x'"),
        rule_json(
            "budget",
            "attributes.items.all(x, attributes.items.all(y, true))",
        ),
        rule_json("works", "attributes.name == 'Alice'"),
        rule_json("also-works", "attributes.count == 7"),
    ]);
    let mut st = MemState::default();
    let items: Vec<i64> = (0..200).collect();
    let e = base().attrs(json!({"name": "Alice", "count": 7, "items": items}));
    let drafts = run(&det, &mut st, &events(vec![e])).await;
    let ids: Vec<&str> = drafts
        .iter()
        .map(|d| attr(d, "rule_id").as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["works", "also-works"]);
    let snap = det.diagnostics().snapshot();
    assert_eq!(snap.rules["broken"].errors[&EvalErrorKind::MissingField], 1);
    assert_eq!(
        snap.rules["budget"].errors[&EvalErrorKind::IterationBudget],
        1
    );
    assert_eq!(snap.rules["works"].matches, 1);
}

#[tokio::test]
async fn hostile_inputs_are_bounded() {
    let mut deep = json!(1);
    for _ in 0..500 {
        deep = json!({ "a": deep });
    }
    let e = ev("1", "test.event", 0).attrs(json!({ "deep": deep, "name": "x" }));
    assert_eq!(
        check("attributes.name == 'x'", e).await,
        Outcome::Error(EvalErrorKind::InputLimit)
    );

    let e = ev("1", "test.event", 0).attrs(json!({ "s": "x".repeat(200_000) }));
    assert_eq!(
        check("attributes.s.contains('y')", e).await,
        Outcome::Error(EvalErrorKind::InputLimit)
    );
    let many: Vec<i64> = (0..20_000).collect();
    let e = ev("1", "test.event", 0).attrs(json!({ "l": many }));
    assert_eq!(
        check("size(attributes.l) > 0", e).await,
        Outcome::Error(EvalErrorKind::InputLimit)
    );
    let e = ev("1", "test.event", 0).attrs(json!({ "s": format!("{}needle", "x".repeat(60_000)) }));
    assert_eq!(
        check("icontains(attributes.s, 'NEEDLE')", e).await,
        Outcome::Match
    );

    let items: Vec<i64> = (0..2_000).collect();
    let e = ev("1", "test.event", 0).attrs(json!({ "items": items }));
    let started = std::time::Instant::now();
    assert_eq!(
        check(
            "attributes.items.exists(x, size(attributes.items + attributes.items) < 0)",
            e.clone()
        )
        .await,
        Outcome::Error(EvalErrorKind::CostBudget)
    );
    assert_eq!(
        check(
            "attributes.items.exists(x, attributes.items.exists(y, x + y < 0))",
            e
        )
        .await,
        Outcome::Error(EvalErrorKind::IterationBudget)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

fn load_err(condition: &str) -> String {
    match RuleSet::from_values(vec![rule_json("r", condition)], Default::default()) {
        Ok(_) => panic!("condition must not load: {condition:?}"),
        Err(e) => e.to_string(),
    }
}

fn load_errors(rules: Vec<Json>) -> LoadError {
    RuleSet::from_values(rules, Default::default()).expect_err("must not load")
}

#[test]
fn compile_errors_name_the_rule_and_location() {
    let e = load_errors(vec![
        rule_json("good", "attributes.x == 1"),
        rule_json("bad-var", "kind == 'x' &&\n  foo.bar == 1"),
        rule_json("bad-fn", "now() > event_time"),
    ]);
    assert_eq!(e.errors.len(), 2, "{e}");
    let v = &e.errors[0];
    assert_eq!(v.rule_id.as_deref(), Some("bad-var"));
    assert_eq!(v.index, Some(1));
    assert!(v.message.contains("unknown variable `foo`"), "{v}");
    assert_eq!(v.location, Location::Condition { line: 2, column: 3 });
    let f = &e.errors[1];
    assert_eq!(f.rule_id.as_deref(), Some("bad-fn"));
    assert!(f.message.contains("unknown function `now`"), "{f}");
    assert!(matches!(f.location, Location::Condition { line: 1, .. }));
    assert!(e.to_string().contains("rule `bad-var` (#1)"));
}

#[test]
fn compile_errors_cover_shape_and_limits() {
    let cases: Vec<(&str, &str)> = vec![
        ("", "empty"),
        ("1 + 1", "bool"),
        ("'x'", "bool"),
        ("[true]", "bool"),
        ("attributes.x ==", "line 1"),
        ("attributes.?x == 1", "condition"),
        ("google.Foo{a: 1} == 1", "struct"),
        ("math.abs(1) == 1", "abs"),
        (
            "attributes.l.map(x, [x, x]).size() > 0",
            "`map` with a transform",
        ),
        (
            "attributes.l.map(x, x > 1, x * 2).size() > 0",
            "`map` with a transform",
        ),
        ("attributes.x.frobnicate()", "unknown method `frobnicate`"),
        ("lookup(attributes) == 1", "takes 2 or 3"),
        ("lookup(attributes, 'a..b') == 1", "invalid path"),
        ("ip_in_cidr(attributes.ip, '10.0.0.0/33')", "invalid CIDR"),
        (
            "ip_in_cidr(attributes.ip, ['10.0.0.0/8', 'nope'])",
            "invalid CIDR",
        ),
        ("sigma_cmp(attributes.x, 'eq', 1)", "unknown comparison"),
        ("optional.of(1).hasValue()", "unknown"),
        (
            "[1].all(a, [1].all(b, [1].all(c, true)))",
            "comprehensions nested deeper",
        ),
    ];
    for (cond, needle) in cases {
        let err = load_err(cond);
        assert!(err.contains(needle), "{cond:?}: {err}");
    }
    // Nesting: rejected before or by the parser, never a crash.
    for depth in [30usize, 1_000, 10_000] {
        let cond = format!("{}true{}", "(".repeat(depth), ")".repeat(depth));
        let cond = if cond.len() > 16_000 {
            cond[..16_000].to_owned()
        } else {
            cond
        };
        assert!(load_err(&cond).contains("condition"), "depth {depth}");
        let calls = format!(
            "{}1{} == 1",
            "size(".repeat(depth.min(2_000)),
            ")".repeat(depth.min(2_000))
        );
        assert!(!load_err(&calls).is_empty());
    }
    let chain = vec!["attributes.a"; 40].join(" + ") + " == 1";
    assert!(
        load_err(&chain).contains("ecursion"),
        "{}",
        load_err(&chain)
    );
    let ors = (0..300)
        .map(|i| format!("attributes.a == {i}"))
        .collect::<Vec<_>>()
        .join(" || ");
    assert!(RuleSet::from_values(vec![rule_json("r", &ors)], Default::default()).is_ok());
    let big = format!("attributes.a == '{}'", "x".repeat(20_000));
    assert!(load_err(&big).contains("bytes"));
    let nodes = format!("size([{}]) > 0", vec!["1"; 6_000].join(","));
    assert!(
        load_err(&nodes).contains("AST nodes"),
        "{}",
        load_err(&nodes)
    );
    let huge = format!("{}x", " ".repeat(70_000));
    assert!(load_err(&huge).contains("bytes"));
}

#[test]
fn rule_definition_errors_are_located() {
    let e = load_errors(vec![json!({
        "id": "Bad Id",
        "version": "",
        "kinds": ["Not A Kind"],
        "condition": "true",
        "severity": "high",
        "signal": "x",
        "attack": ["T1"],
        "dedupe_key": "{nope}",
        "evidence": {"fields": ["payload.x"], "entities": ["BAD"]},
        "threshold": {"count": 0, "window": "10x", "group_by": ["event_time"]},
        "suppress_for": "0s",
    })]);
    let fields: Vec<String> = e
        .errors
        .iter()
        .map(|r| match &r.location {
            Location::Field(f) => f.clone(),
            other => other.to_string(),
        })
        .collect();
    for f in [
        "id",
        "version",
        "kinds[0]",
        "attack[0]",
        "evidence.entities[0]",
        "evidence.fields[0]",
        "threshold.count",
        "threshold.window",
        "threshold.group_by[0]",
        "suppress_for",
        "dedupe_key",
    ] {
        assert!(fields.iter().any(|x| x == f), "missing {f} in {fields:?}");
    }
    let e = load_errors(vec![json!({
        "id": "r1", "version": 1, "kinds": ["a.b"], "condition": "true",
        "severity": "urgent", "signal": "s",
    })]);
    assert_eq!(e.errors[0].rule_id.as_deref(), Some("r1"));
    assert!(e.errors[0].message.contains("urgent"));
    let e = load_errors(vec![json!({
        "id": "r2", "version": 1, "kinds": ["a.b"], "condition": "true",
        "severity": "low", "signal": "s", "condtion": "typo",
    })]);
    assert!(e.errors[0].message.contains("condtion"));
    let e = load_errors(vec![rule_json("dup", "true"), rule_json("dup", "true")]);
    assert!(e.errors[0].message.contains("duplicate"));
    let e = load_errors(vec![json!({
        "id": "t", "version": 1, "kinds": ["a.b"], "condition": "true",
        "severity": "low", "signal": "s", "dedupe_key": "{rule_id}:{attributes.ip}",
        "threshold": {"count": 3, "window": "1m", "group_by": ["entity.account"]},
    })]);
    assert!(e.errors[0].message.contains("not in threshold.group_by"));
}

#[tokio::test]
async fn map_comprehensions_are_deterministic() {
    let mut m = serde_json::Map::new();
    for k in ["k9", "k1", "k5", "k3", "k7", "k0", "k8", "k2", "k6", "k4"] {
        m.insert(k.to_owned(), json!(1));
    }
    let e = ev("1", "test.event", 0).attrs(json!({ "m": m }));
    for _ in 0..20 {
        assert_eq!(
            check(
                "attributes.m.map(k, k) == ['k0','k1','k2','k3','k4','k5','k6','k7','k8','k9']",
                e.clone()
            )
            .await,
            Outcome::Match
        );
        assert_eq!(
            check("attributes.m.filter(k, k > 'k6')[0] == 'k7'", e.clone()).await,
            Outcome::Match
        );
    }
}

#[test]
fn rules_load_from_yaml() {
    let yaml = r#"
rules:
  - id: yaml-rule
    version: 2
    kinds: [auth.login]
    condition: >-
      attributes.outcome == 'failure'
    severity: high
    signal: security.auth.failure
"#;
    let set = RuleSet::from_yaml(yaml, Default::default()).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(set.rules()[0].version, "2");
    assert!(RuleSet::from_yaml("rules: 5", Default::default()).is_err());
    assert!(RuleSet::from_yaml("[: bad", Default::default()).is_err());
}

#[test]
fn limits_are_validated() {
    let l = sfd_rules::Limits {
        max_nesting: 100,
        ..Default::default()
    };
    assert!(l.validate().is_err());
    let l = sfd_rules::Limits {
        max_iterations: 0,
        ..Default::default()
    };
    assert!(l.validate().is_err());
    assert!(sfd_rules::Limits::default().validate().is_ok());
}

#[tokio::test]
async fn cel_spec_semantics() {
    all_match(&[
        "1 == 1u && 1 == 1.0 && 2u > 1 && 1.5 > 1",
        "true || (1 / 0 == 1)",
        "(1 / 0 == 1) || true",
        "!(false && (1 / 0 == 1)) && !((1 / 0 == 1) && false)",
        // has() on a missing key is false, not an error.
        "!has(attributes.nope) && has(attributes.name)",
        "size('héllo') == 5 && 'a' + 'b' == 'ab' && 'a' < 'b'",
        "int('12') == 12 && string(12) == '12' && double('1.5') == 1.5",
        "[1, 2] == [1, 2] && 2 in [1, 2] && 'name' in attributes && size(attributes.tags) == 2",
        "[1, 2, 3].exists_one(x, x == 2) && [1, 2, 3].all(x, x > 0) && [1, 2, 3].filter(x, x > 1) == [2, 3]",
        "(attributes.count > 5 ? 'big' : 'small') == 'big'",
        "duration('90m') == duration('1h30m') && timestamp('2026-12-12T06:00:00Z') + duration('1h') > event_time",
    ])
    .await;
    for (c, k) in [
        ("uint(-1) == 1u", EvalErrorKind::Other),
        ("9223372036854775807 + 1 == 0", EvalErrorKind::Other),
        ("{'a': 1}.b == 1", EvalErrorKind::MissingField),
    ] {
        assert_eq!(check(c, base()).await, Outcome::Error(k), "{c}");
    }
}
