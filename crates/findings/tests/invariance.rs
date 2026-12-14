mod common;

use std::collections::BTreeSet;

use common::*;
use sfd_contracts::canonical::canonical_eq_as_json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{Finding, Observation, ObservationId, Severity};
use sfd_findings::{
    FindingEngine, FindingLedger, FindingOps, RoutingPolicy, bucket_of, read_ledger,
};
use sfd_state::{Findings, Store};

const POLICY: &str = r#"
pack_id: infra
rules:
  - id: composite
    match: {composite: true}
    finding:
      type: infra.host_degradation
      title: "Host degradation on {entity}"
      summary: "{inputs} correlated observations."
      severity: {from_observation: {default: medium}}
      confidence: high
  - id: mandatory
    match: {mandatory: true}
    finding:
      type: infra.mandatory
      title: "Mandatory rule fired on {entity}"
      summary: "x"
      severity: {fixed: high}
  - id: single
    match: {composite: false, min_score: 0.5}
    finding:
      type: infra.signal
      title: "{signal_type} on {entity}"
      summary: "Observed {observed}."
      severity: {from_observation: {default: low}}
      hypothesis: "Possible problem on {entity}"
"#;

const ROUTES: &str = r#"
- sink: everything
- sink: pager
  min_severity: high
"#;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn mk(n: u64, key: &str, start: i64, end: i64) -> Observation {
    let mut o = obs(n, key, 0);
    o.window = TimeRange::new(t0() + mins(start), t0() + mins(end)).unwrap();
    o.observed_value = Some(serde_json::json!(n * 10));
    o
}

fn composite(n: u64, key: &str, start: i64, end: i64, refs: &[&Observation]) -> Observation {
    let mut o = mk(n, key, start, end);
    o.signal_type = sfd_contracts::SignalType::new("infra.degradation").unwrap();
    o.observation_refs = refs.iter().map(|r| r.observation_id.clone()).collect();
    o.join_confidence = Some(0.9);
    o.evidence_refs = refs
        .iter()
        .flat_map(|r| r.evidence_refs.clone())
        .chain(o.evidence_refs.clone())
        .collect();
    o
}

#[derive(Clone)]
enum Step {
    Obs(Box<Observation>),
    Resolve(&'static str),
}

fn scenario() -> Vec<Step> {
    let mut steps = Vec::new();
    let push = |steps: &mut Vec<Step>, o: Observation| steps.push(Step::Obs(Box::new(o)));
    push(&mut steps, mk(1, "single-a", 0, 1));
    push(&mut steps, mk(2, "rec", 0, 1));
    for i in 1..=12u64 {
        let mut o = mk(100 + i, "run", 0, i as i64);
        if i == 7 {
            o.severity = Some(Severity::High);
        }
        if i == 9 {
            o.entities.push(host("host_077"));
        }
        if i == 4 {
            o.evidence_refs = vec![sfd_contracts::EvidenceId::new("ev_00000103").unwrap()];
        }
        push(&mut steps, o);
        if i == 2 {
            push(&mut steps, mk(3, "rec", 2, 3));
        }
        if i == 5 {
            for (k, m) in [(4u64, 5i64), (5, 6), (6, 7)] {
                let mut o = mk(k, "mand", m, m + 1);
                o.signal_type = sfd_contracts::SignalType::new("infra.rule").unwrap();
                o.attributes
                    .insert(sfd_plugins::ATTR_MANDATORY.into(), serde_json::json!(true));
                push(&mut steps, o);
            }
        }
    }
    let input = mk(10, "thermal", 10, 11);
    let c1 = composite(20, "degradation", 0, 11, &[&input]);
    push(&mut steps, input.clone());
    push(&mut steps, c1);
    push(&mut steps, mk(11, "single-b", 12, 13));
    let input2 = mk(12, "thermal-2", 19, 20);
    let c2 = composite(21, "degradation", 0, 20, &[&input, &input2]);
    push(&mut steps, input2);
    push(&mut steps, c2);
    steps.push(Step::Resolve("rec"));
    push(&mut steps, mk(13, "rec", 30, 31));
    push(&mut steps, mk(14, "single-c", 40, 41));
    steps
}

fn watermark(rest: &[Step]) -> chrono::DateTime<chrono::Utc> {
    let interval = chrono::Duration::minutes(5);
    rest.iter()
        .filter_map(|s| match s {
            Step::Obs(o) => {
                let b = bucket_of(o, interval);
                Some(
                    chrono::DateTime::from_timestamp_micros(
                        (b + 1) * interval.num_microseconds().unwrap() - 1,
                    )
                    .unwrap(),
                )
            }
            Step::Resolve(_) => None,
        })
        .min()
        .unwrap_or(t0() + chrono::Duration::days(1))
}

struct Run {
    findings: Vec<serde_json::Value>,
    ledgers: Vec<FindingLedger>,
    histories: Vec<serde_json::Value>,
    deliveries: BTreeSet<(String, u32, String, String)>,
    hook_rows: Vec<(String, Vec<u8>)>,
}

fn hash_key(seed: u64, id: &ObservationId) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for b in id.as_str().bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

async fn deliver(seed: Option<u64>) -> Run {
    deliver_at(seed, clock_start()).await
}

async fn deliver_at(seed: Option<u64>, start: chrono::DateTime<chrono::Utc>) -> Run {
    let (store, clock) = store_at(start).await;
    let e = FindingEngine::new(policies(POLICY), RoutingPolicy::from_yaml(ROUTES).unwrap())
        .with_hook(std::sync::Arc::new(RecordingHook { fail: false }));
    let ops = FindingOps::new(store.clone(), e.routing().clone());
    let mut rng = Rng(seed.unwrap_or(0));
    let steps = scenario();
    let mut i = 0;
    while i < steps.len() {
        if let Step::Resolve(key) = &steps[i] {
            let mut conn = store.read().await.unwrap();
            let f = Findings::active_by_dedupe_key(&mut conn, &tenant(), &ns("infra", key))
                .await
                .unwrap()
                .unwrap();
            drop(conn);
            ops.resolve(
                &tenant(),
                &f.finding_id,
                f.revision,
                RevisionActor::Operator { id: "op".into() },
            )
            .await
            .unwrap();
            i += 1;
            continue;
        }
        let mut chunk = Vec::new();
        while i < steps.len() {
            let Step::Obs(o) = &steps[i] else { break };
            chunk.push((**o).clone());
            i += 1;
            if seed.is_some() && rng.chance(35) {
                break;
            }
        }
        let hashed = seed.is_some() && rng.chance(50);
        if hashed {
            let s = rng.next();
            chunk.sort_by_key(|o| hash_key(s, &o.observation_id));
        } else {
            chunk.sort_by(|a, b| {
                (a.window.start, a.window.end, &a.observation_id).cmp(&(
                    b.window.start,
                    b.window.end,
                    &b.observation_id,
                ))
            });
        }
        let w = (seed.is_some() && rng.chance(50)).then(|| watermark(&steps[i..]));
        let mut tx = store.begin_write().await.unwrap();
        e.process_with_watermark(&mut tx, &tenant(), &clock, &chunk, w)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if seed.is_some() && rng.chance(30) {
            let w = watermark(&steps[i..]);
            let mut tx = store.begin_write().await.unwrap();
            e.process_with_watermark(&mut tx, &tenant(), &clock, &[], Some(w))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    }
    let mut tx = store.begin_write().await.unwrap();
    e.process_with_watermark(
        &mut tx,
        &tenant(),
        &clock,
        &[],
        Some(t0() + chrono::Duration::days(1)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    collect(&store).await
}

async fn collect(store: &Store) -> Run {
    let mut conn = store.read().await.unwrap();
    let mut items: Vec<Finding> = Findings::list(
        &mut conn,
        &tenant(),
        &Default::default(),
        Default::default(),
        None,
        1000,
    )
    .await
    .unwrap()
    .items;
    items.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
    let mut ledgers = Vec::new();
    let mut histories = Vec::new();
    for f in &items {
        ledgers.push(
            read_ledger(&mut conn, &tenant(), &f.finding_id)
                .await
                .unwrap()
                .unwrap(),
        );
        let h = Findings::history_attributed(&mut conn, &tenant(), &f.finding_id)
            .await
            .unwrap();
        let mut v = serde_json::to_value(&h).unwrap();
        for r in v.as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("revised_at");
        }
        histories.push(v);
    }
    drop(conn);
    let deliveries = outbox_all(store)
        .await
        .into_iter()
        .map(|d| {
            (
                d.finding_id.to_string(),
                d.revision,
                d.event_type,
                d.sink_id.to_string(),
            )
        })
        .collect();
    let findings = items
        .into_iter()
        .map(|f| {
            let mut v = serde_json::to_value(&f).unwrap();
            for k in ["created_at", "updated_at", "closed_at"] {
                v.as_object_mut().unwrap().remove(k);
            }
            v
        })
        .collect();
    Run {
        findings,
        ledgers,
        histories,
        deliveries,
        hook_rows: hook_rows(store).await,
    }
}

#[tokio::test]
async fn findings_do_not_depend_on_splits_order_or_ticks() {
    let reference = deliver(None).await;
    assert_eq!(reference.findings.len(), 9, "{:#?}", reference.findings);
    let degradation = reference
        .findings
        .iter()
        .find(|f| f["type"] == "infra.host_degradation")
        .unwrap();
    let links = degradation["facts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["claim"]
                .as_str()
                .unwrap()
                .starts_with("Includes observations")
        })
        .count();
    assert_eq!(links, 2, "both inputs' findings are linked");
    let rec: Vec<_> = reference
        .findings
        .iter()
        .filter(|f| f["dedupe_key"] == "infra|rec")
        .collect();
    assert_eq!((rec.len(), rec[0]["status"].as_str()), (1, Some("open")));
    let mand = reference
        .ledgers
        .iter()
        .find(|l| l.rule == "infra/mandatory")
        .unwrap();
    assert_eq!(mand.mandatory_observations, 3);
    assert!(reference.deliveries.iter().any(|d| d.3 == "pager"));
    let kinds = |p: &str| {
        reference
            .hook_rows
            .iter()
            .filter(|(k, _)| k.starts_with(p))
            .count()
    };
    assert_eq!(
        (kinds("created/"), kinds("reopened/"), kinds("mandatory/")),
        (9, 1, 2)
    );

    for seed in 1..=64u64 {
        let run = deliver(Some(seed)).await;
        assert_eq!(run.findings.len(), reference.findings.len(), "seed {seed}");
        for (a, b) in reference.findings.iter().zip(&run.findings) {
            assert!(
                canonical_eq_as_json(a, b),
                "seed {seed}: finding differs:\n{a:#}\n{b:#}"
            );
        }
        assert_eq!(run.ledgers, reference.ledgers, "seed {seed}: ledgers");
        for (a, b) in reference.histories.iter().zip(&run.histories) {
            assert!(
                canonical_eq_as_json(a, b),
                "seed {seed}: history:\n{a:#}\n{b:#}"
            );
        }
        assert_eq!(
            run.deliveries, reference.deliveries,
            "seed {seed}: deliveries"
        );
    }
}

#[tokio::test]
async fn findings_do_not_depend_on_splits_order_or_ticks_with_a_live_clock() {
    let start = t0() + mins(45);
    let reference = deliver_at(None, start).await;
    assert_eq!(reference.findings.len(), 9);
    for seed in 1..=64u64 {
        let run = deliver_at(Some(seed), start).await;
        assert_eq!(run.findings.len(), reference.findings.len(), "seed {seed}");
        for (a, b) in reference.findings.iter().zip(&run.findings) {
            assert!(
                canonical_eq_as_json(a, b),
                "seed {seed}: finding differs:\n{a:#}\n{b:#}"
            );
        }
        assert_eq!(run.ledgers, reference.ledgers, "seed {seed}: ledgers");
        for (a, b) in reference.histories.iter().zip(&run.histories) {
            assert!(
                canonical_eq_as_json(a, b),
                "seed {seed}: history:\n{a:#}\n{b:#}"
            );
        }
        assert_eq!(
            run.deliveries, reference.deliveries,
            "seed {seed}: deliveries"
        );
        assert_eq!(run.hook_rows, reference.hook_rows, "seed {seed}: hook rows");
    }
}

#[tokio::test]
async fn a_late_observation_still_converges_on_set_valued_content() {
    let (a, ca) = store().await;
    let (b, cb) = store().await;
    let e = engine(&["webhook"]);
    let early = mk(1, "k", 0, 1);
    let late = mk(2, "k", 1, 2);
    let more = mk(3, "k", 20, 21);
    let mut tx = a.begin_write().await.unwrap();
    e.process_with_watermark(
        &mut tx,
        &tenant(),
        &ca,
        &[early.clone(), late.clone(), more.clone()],
        Some(t0() + chrono::Duration::days(1)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for (batch, w) in [
        (vec![early], Some(t0() + mins(5))),
        (vec![more], None),
        (vec![late], Some(t0() + chrono::Duration::days(1))),
    ] {
        let mut tx = b.begin_write().await.unwrap();
        e.process_with_watermark(&mut tx, &tenant(), &cb, &batch, w)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let ra = collect(&a).await;
    let rb = collect(&b).await;
    let set = |v: &serde_json::Value, k: &str| {
        let mut x: Vec<String> = v[k]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.to_string())
            .collect();
        x.sort();
        x
    };
    for k in ["evidence_refs", "entities", "facts"] {
        assert_eq!(set(&ra.findings[0], k), set(&rb.findings[0], k), "{k}");
    }
    for k in [
        "first_observed_at",
        "last_observed_at",
        "severity",
        "confidence",
        "dedupe_key",
    ] {
        assert_eq!(ra.findings[0][k], rb.findings[0][k], "{k}");
    }
}
