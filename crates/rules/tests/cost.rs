//! Evaluation cost bounds: amplification is rejected at load, and a deterministic cost meter stops
//! whatever remains, as a counted rule error.

mod common;

use common::*;
use serde_json::{Value as Json, json};
use sfd_rules::{EvalErrorKind, RuleDetector, build_rule_detector};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn rule(cond: &str) -> Json {
    json!({"id": "r", "version": 1, "kinds": ["test.event"], "condition": cond,
           "severity": "medium", "signal": "test.signal"})
}

fn build(cond: &str, limits: Json) -> Result<RuleDetector, String> {
    build_rule_detector(&json!({"id": "t", "rules": [rule(cond)], "limits": limits}))
        .map_err(|e| e.to_string())
}

fn big_event() -> Ev {
    let l: Vec<i64> = (0..999).collect();
    let big: Vec<String> = (0..900).map(|i| format!("{i:0>1000}")).collect();
    let mut m = serde_json::Map::new();
    for i in 0..1_500 {
        m.insert(format!("k{i:04}"), json!(i));
    }
    ev("1", "test.event", 0).attrs(json!({
        "s": "a".repeat(60_000),
        "p": format!("{}b", "*a".repeat(1_000)),
        "l": l,
        "big": big,
        "m": m,
    }))
}

fn tree(depth: u32) -> String {
    if depth == 0 {
        "attributes.s".into()
    } else {
        let t = tree(depth - 1);
        format!("({t}+{t})")
    }
}

struct Outcome {
    errors: Vec<(EvalErrorKind, u64)>,
    matched: bool,
    max_cost: u64,
    elapsed: Duration,
}

async fn eval(det: &RuleDetector, e: Ev) -> Outcome {
    let mut st = MemState::default();
    let started = Instant::now();
    let drafts = run(det, &mut st, &events(vec![e])).await;
    let elapsed = started.elapsed();
    let snap = det.diagnostics().snapshot();
    let c = &snap.rules["r"];
    Outcome {
        errors: c.errors.iter().map(|(k, n)| (*k, *n)).collect(),
        matched: !drafts.is_empty(),
        max_cost: c.max_cost,
        elapsed,
    }
}

#[tokio::test]
async fn reviewer_rule_is_rejected_at_load() {
    let cond = format!("attributes.l.exists(x, size({}) < 0)", tree(10));
    assert!(cond.len() < 16 * 1024, "within the source limit");
    let e = build(&cond, json!({})).expect_err("must not load");
    assert!(e.contains("input-sized parts"), "{e}");
}

#[tokio::test]
async fn reviewer_rule_stops_within_the_budget_when_the_static_check_is_relaxed() {
    let cond = format!("attributes.l.exists(x, size({}) < 0)", tree(10));
    let limits = json!({"max_amplification": 4096});
    let mut costs = Vec::new();
    for _ in 0..2 {
        let det = build(&cond, limits.clone()).unwrap();
        let o = eval(&det, big_event()).await;
        assert_eq!(o.errors, vec![(EvalErrorKind::CostBudget, 1)]);
        assert!(!o.matched);
        assert!(o.elapsed < Duration::from_secs(5), "{:?}", o.elapsed);
        costs.push(o.max_cost);
    }
    assert_eq!(costs[0], costs[1]);
    assert!(costs[0] > 32 * 1024 * 1024);
}

#[tokio::test]
async fn amplification_patterns() {
    let cases: Vec<(&str, String, Expect)> = vec![
        (
            "concatenation tree",
            format!("size({}) < 0", tree(6)),
            Expect::Load("input-sized parts"),
        ),
        (
            "list literal repetition",
            format!("size([{}]) < 0", vec!["attributes.s"; 20].join(", ")),
            Expect::Load("input-sized parts"),
        ),
        (
            "map transform",
            "size(attributes.l.map(x, attributes.s)) < 0".into(),
            Expect::Load("`map` with a transform"),
        ),
        (
            "concatenation in a loop",
            "attributes.l.exists(x, size(attributes.s + attributes.s + attributes.s) < 0)".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
        (
            "case folding in a loop",
            "attributes.l.exists(x, lower(attributes.s) == 'q')".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
        (
            "regex scan in a loop",
            "attributes.l.exists(x, attributes.s.matches('a+b'))".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
        (
            "deep equality in a loop",
            "attributes.l.exists(x, attributes == {'a': 1})".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
        (
            "wildcard backtracking with a telemetry pattern",
            "wildcard(attributes.s, attributes.p)".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
        (
            "nested comprehensions",
            "attributes.l.exists(x, attributes.l.exists(y, x + y < 0))".into(),
            Expect::Run(EvalErrorKind::IterationBudget),
        ),
        (
            "large map iteration",
            "attributes.m.exists(k, k == 'none')".into(),
            Expect::Run(EvalErrorKind::IterationBudget),
        ),
        (
            "contains in a loop over large elements",
            "attributes.big.exists(x, attributes.s.contains(x))".into(),
            Expect::Run(EvalErrorKind::CostBudget),
        ),
    ];
    for (name, cond, expect) in cases {
        match expect {
            Expect::Load(needle) => {
                let e = build(&cond, json!({}))
                    .err()
                    .unwrap_or_else(|| panic!("{name}: loaded"));
                assert!(e.contains(needle), "{name}: {e}");
            }
            Expect::Run(kind) => {
                let det = build(&cond, json!({})).unwrap_or_else(|e| panic!("{name}: {e}"));
                let a = eval(&det, big_event()).await;
                let det = build(&cond, json!({})).unwrap();
                let b = eval(&det, big_event()).await;
                assert_eq!(a.errors, vec![(kind, 1)], "{name}");
                assert!(!a.matched, "{name}");
                assert_eq!(
                    (a.errors, a.max_cost),
                    (b.errors, b.max_cost),
                    "{name}: not deterministic"
                );
                assert!(
                    a.elapsed < Duration::from_secs(5),
                    "{name}: {:?}",
                    a.elapsed
                );
            }
        }
    }
}

enum Expect {
    Load(&'static str),
    Run(EvalErrorKind),
}

#[tokio::test]
async fn bounded_work_that_fits_still_evaluates() {
    for cond in [
        "size(attributes.s + attributes.s) == 120000",
        "icontains(attributes.s, 'A') && !attributes.s.contains('b')",
        "attributes.l.exists(x, x == 998)",
        "size(attributes.big.filter(x, x.endsWith('7'))) == 90",
        "attributes.m.k0899 == 899",
        "iwildcard(attributes.s, '*AAA*')",
    ] {
        let det = build(cond, json!({})).unwrap_or_else(|e| panic!("{cond}: {e}"));
        let o = eval(&det, big_event()).await;
        assert!(o.errors.is_empty(), "{cond}: {:?}", o.errors);
        assert!(o.matched, "{cond}");
        assert!(
            o.max_cost < 32 * 1024 * 1024 / 4,
            "{cond}: cost {}",
            o.max_cost
        );
    }
}

fn packs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

fn shipped_detectors() -> Vec<(String, Json)> {
    let mut out = Vec::new();
    let Ok(packs) = std::fs::read_dir(packs_dir()) else {
        return out;
    };
    let mut packs: Vec<_> = packs.flatten().map(|e| e.path()).collect();
    packs.sort();
    for pack in packs {
        let dir = pack.join("detectors");
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<_> = files.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if f.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let doc: Json = yaml_serde::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
            let name = f.file_stem().unwrap().to_string_lossy().into_owned();
            match doc["kind"].as_str() {
                Some("cel-rules") => {
                    out.push((name, json!({"id": "shipped", "rules": doc["rules"]})));
                }
                Some("sigma-rules") => {
                    let sources: Vec<String> = doc["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| std::fs::read_to_string(dir.join(p.as_str().unwrap())).unwrap())
                        .collect();
                    out.push((
                        name,
                        json!({"id": "shipped", "sigma": {
                            "rules": sources, "mapping": doc["mapping"], "require_all": true,
                        }}),
                    ));
                }
                _ => {}
            }
        }
    }
    out
}

fn worst_case_event(kind: &str, n: usize) -> Ev {
    let s = "x".repeat(64 * 1024 - 100);
    let mut e = ev(&format!("w{n}"), kind, n as i64).attrs(json!({
        // Different per event: the DNS tunnelling rule counts distinct names.
        "query": format!("{s}{n}.duckdns.org"),
        "temperature_c": 95.0,
        "memory_used_ratio": 0.99,
        "status": {"code": "error"},
        "gen_ai.tool.name": "shell_exec",
        "gen_ai.tool.type": s,
        "gen_ai.request.model": s,
        "error.type": s,
        // ids-rules (network-security): a top-severity Suricata alert and a Zeek notice.
        "severity": 1,
        "signature_id": 9000001,
        "signature": s,
        "category": s,
        "action": "allowed",
        "note": "SSH::Password_Guessing",
        "msg": s,
        "sub": s,
    }));
    for t in ["host", "inference_node", "gpu", "agent", "model", "tool"] {
        e = e.entity(t, &format!("{t}_1"));
    }
    e
}

#[tokio::test]
async fn shipped_pack_rules_fit_the_default_budget_with_margin() {
    let dets = shipped_detectors();
    if dets.is_empty() {
        eprintln!("packs directory not found; skipping");
        return;
    }
    let budget = sfd_rules::Limits::default().max_cost;
    for (name, cfg) in dets {
        let det = build_rule_detector(&cfg).unwrap_or_else(|e| panic!("{name}: {e}"));
        let kinds: Vec<String> = det
            .rule_set()
            .kinds()
            .iter()
            .map(|k| k.to_string())
            .collect();
        let evs: Vec<Ev> = kinds
            .iter()
            .enumerate()
            .flat_map(|(i, k)| (0..25).map(move |j| worst_case_event(k, i * 100 + j)))
            .collect();
        let mut st = MemState::default();
        let drafts = run(&det, &mut st, &events(evs)).await;
        assert!(
            !drafts.is_empty(),
            "{name}: the worst-case events should match"
        );
        for (rule, c) in det.diagnostics().snapshot().rules {
            assert_eq!(c.error_total(), 0, "{name}/{rule}: {:?}", c.errors);
            eprintln!(
                "shipped rule {name}/{rule}: max cost {} units (budget {budget})",
                c.max_cost
            );
            assert!(
                c.max_cost * 100 < budget,
                "{name}/{rule}: cost {}",
                c.max_cost
            );
        }
    }
}
