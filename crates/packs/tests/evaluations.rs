mod support;

use sfd_packs::fixture::Label;
use sfd_packs::{EvalOptions, FixtureRun, evaluate_pack, run_fixture};
use support::*;

async fn evaluate(id: &str) {
    let pack = must_load(id);
    let results = evaluate_pack(&pack, &EvalOptions::default()).await.unwrap();
    assert_eq!(results.len(), pack.evaluations().len());
    assert!(results.len() >= 5);
    let mut failed = Vec::new();
    for r in &results {
        println!(
            "{id}/{}: {} ({:?}), {} finding(s)",
            r.evaluation,
            if r.passed { "PASS" } else { "FAIL" },
            r.label,
            r.findings.len()
        );
        for f in &r.findings {
            println!(
                "    {} {} first={} rev={} sinks={:?} key={} {}",
                f.finding_type,
                f.severity,
                f.first_observed_at,
                f.revision,
                f.delivered_to,
                f.dedupe_key,
                f.title
            );
        }
        for t in &r.triage {
            println!(
                "    [investigation] {} by {:?}: same id {}, analysis {:?}, status {:?}, severity {:?} -> {:?}, confidence {:?}, calls small={} stronger={}, escalations {:?}, assessments {:?}, deliveries (rev, sink, event, analysis) {:?}",
                t.finding_type,
                t.investigator,
                t.same_finding_id,
                t.analysis_state,
                t.status,
                t.severity_before,
                t.severity_after,
                t.confidence,
                t.small_calls,
                t.stronger_calls,
                t.escalations,
                t.assessments,
                t.deliveries
            );
            for a in &t.investigations {
                println!(
                    "        investigation {} ({}, mandatory {}): small={} stronger={} first escalation {:?} assessments {:?} -> {:?}; why: {}",
                    a.investigation_id,
                    a.priority,
                    a.mandatory,
                    a.small_calls,
                    a.stronger_calls,
                    a.first_escalation,
                    a.assessments,
                    a.analysis_state,
                    a.reason
                );
            }
        }
        if !r.passed {
            failed.push(format!("{}: {:#?}", r.evaluation, r.failures));
        }
        if r.label == Label::Benign {
            assert!(
                r.findings.is_empty(),
                "benign fixture {} produced findings",
                r.fixture
            );
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(results.iter().any(|r| r.label == Label::Benign));
    assert!(results.iter().filter(|r| r.label == Label::Anomaly).count() >= 2);
}

#[tokio::test]
async fn network_security_fixtures_pass_their_evaluations() {
    evaluate("network-security").await;
}

#[tokio::test]
async fn ai_operations_fixtures_pass_their_evaluations() {
    evaluate("ai-operations").await;
}

#[tokio::test]
async fn compute_infrastructure_fixtures_pass_their_evaluations() {
    evaluate("compute-infrastructure").await;
}

fn outcomes(r: &FixtureRun) -> Vec<(String, String)> {
    r.monitor_outcomes
        .iter()
        .map(|o| (o.key.clone(), o.outcome.clone()))
        .collect()
}

#[tokio::test]
async fn monitor_outcomes_through_the_real_stack() {
    let pack = must_load("compute-infrastructure");
    let o = EvalOptions::default();
    let r = run_fixture(&pack, "throughput-degradation", &o)
        .await
        .unwrap();
    let got = outcomes(&r);
    assert!(!got.is_empty());
    assert!(
        got.iter()
            .all(|(k, out)| k == "inference_node:node-2" && out == "fired"),
        "{got:?}"
    );
    // Condition violated: the drop is explained by load, recorded but never a finding.
    let r = run_fixture(&pack, "benign-load-drop", &o).await.unwrap();
    let got = outcomes(&r);
    assert!(!got.is_empty(), "the trigger must have fired for node-4");
    assert!(
        got.iter()
            .all(|(k, out)| k == "inference_node:node-4" && out == "suppressed"),
        "{got:?}"
    );
    assert!(r.findings.is_empty());
    let r = run_fixture(&pack, "request-rate-missing", &o)
        .await
        .unwrap();
    let got = outcomes(&r);
    assert!(!got.is_empty());
    assert!(
        got.iter()
            .all(|(k, out)| k == "inference_node:node-3" && out == "condition_unverified"),
        "{got:?}"
    );
    assert!(
        r.observations_by_signal["compute-infrastructure.inference-throughput-degradation.trigger"]
            > 0
    );
    assert!(
        r.observations_by_signal["compute-infrastructure.inference-throughput-degradation.condition.request-load-stable"]
            > 0
    );
    assert_eq!(r.findings.len(), 1);

    let ai = must_load("ai-operations");
    let r = run_fixture(&ai, "benign-high-variance", &o).await.unwrap();
    let got = outcomes(&r);
    assert!(
        !got.is_empty(),
        "the token trigger must have fired for agent-3"
    );
    assert!(
        got.iter()
            .all(|(k, out)| k == "agent:agent-3" && out == "suppressed"),
        "{got:?}"
    );
    assert!(r.findings.is_empty());
}

#[tokio::test]
async fn optional_content_is_classified_and_never_needed() {
    let ai = must_load("ai-operations");
    let r = run_fixture(&ai, "unexpected-tool-access", &EvalOptions::default())
        .await
        .unwrap();
    let f = r
        .finding_documents
        .iter()
        .find(|f| f.finding_type.as_str() == "ai.privileged_tool_call")
        .unwrap();
    assert_eq!(
        f.classification,
        sfd_contracts::Classification::Confidential
    );
    let text = serde_json::to_string(f).unwrap();
    assert!(!text.contains("/etc/shadow"), "{text}");
    for (path, text) in ai
        .files()
        .iter()
        .filter(|(p, _)| p.ends_with(".jsonl") && !p.ends_with(".otlp.jsonl"))
    {
        assert!(text.contains("\"gen_ai.agent.id\":"), "{path}");
        assert!(
            !text.contains("\"gen_ai\":{"),
            "{path} nests attribute names"
        );
    }
    for p in ai.plan().detectors.iter().chain(&ai.plan().correlators) {
        let cfg = serde_json::to_string(&p.effective_config).unwrap();
        for content in ["arguments", "result", "messages", "system_instructions"] {
            assert!(!cfg.contains(content), "{} reads {content}", p.id);
        }
    }
}

fn without_clock(f: &sfd_contracts::Finding) -> serde_json::Value {
    let mut v = serde_json::to_value(f).unwrap();
    let m = v.as_object_mut().unwrap();
    for k in ["created_at", "updated_at", "closed_at"] {
        m.remove(k);
    }
    if let Some(refs) = m.get_mut("external_refs").and_then(|r| r.as_array_mut()) {
        for r in refs {
            if let Some(o) = r.as_object_mut() {
                o.remove("delivered_at");
            }
        }
    }
    v
}

fn assert_same(label: &str, a: &FixtureRun, b: &FixtureRun) {
    assert_eq!(
        a.finding_documents.len(),
        b.finding_documents.len(),
        "{label}: finding count"
    );
    for (x, y) in a.finding_documents.iter().zip(&b.finding_documents) {
        let (x, y) = (without_clock(x), without_clock(y));
        assert!(
            sfd_contracts::canonical::canonical_eq_as_json(&x, &y),
            "{label}: finding documents differ:\n{x:#}\n{y:#}"
        );
    }
    assert_eq!(a.deliveries, b.deliveries, "{label}: deliveries");
    assert_eq!(
        a.monitor_outcomes, b.monitor_outcomes,
        "{label}: monitor outcomes"
    );
    assert_eq!(
        a.observations_by_signal, b.observations_by_signal,
        "{label}: observations"
    );
    if let Some((x, y)) = a
        .observation_windows
        .iter()
        .zip(&b.observation_windows)
        .find(|(x, y)| x != y)
    {
        panic!("{label}: observation windows differ:\n{x:?}\n{y:?}");
    }
    assert_eq!(
        a.observation_windows.len(),
        b.observation_windows.len(),
        "{label}: observation windows"
    );
}

#[tokio::test]
async fn findings_do_not_depend_on_batch_boundaries() {
    let sizes = [(1, 1), (37, 7), (256, 256)];
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        let evaluated: std::collections::BTreeSet<&String> =
            p.evaluations().iter().map(|e| &e.fixture).collect();
        for fixture in p.fixtures().keys().filter(|f| evaluated.contains(f)) {
            let mut runs = Vec::new();
            for (publish_batch, max_batch) in sizes {
                let r = run_fixture(
                    &p,
                    fixture,
                    &EvalOptions {
                        publish_batch,
                        max_batch,
                        deliver: true,
                        investigation: None,
                        ..EvalOptions::default()
                    },
                )
                .await
                .unwrap();
                assert!(
                    r.plugin_failures.is_empty(),
                    "{pack}/{fixture}: {:?}",
                    r.plugin_failures
                );
                runs.push(r);
            }
            for (i, r) in runs.iter().enumerate().skip(1) {
                assert_same(
                    &format!("{pack}/{fixture} batch {:?} vs {:?}", sizes[0], sizes[i]),
                    &runs[0],
                    r,
                );
            }
        }
    }
}

#[tokio::test]
async fn cascade_comparison_runs_for_every_pack() {
    use sfd_packs::cascade::{CascadeConfiguration, PLUMBING_NOTE, compare_pack};
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        let reports = compare_pack(&p, &EvalOptions::default()).await.unwrap();
        assert_eq!(reports.len(), 1, "{pack}: one cascade fixture");
        let r = &reports[0];
        println!("{}", r.render());
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({"pack": pack, "report": r})).unwrap()
        );
        assert_eq!(r.note, PLUMBING_NOTE);
        let by = |c: CascadeConfiguration| {
            r.configurations
                .iter()
                .find(|x| x.configuration == c)
                .unwrap()
        };
        let small = by(CascadeConfiguration::SmallModelOnly);
        let strong = by(CascadeConfiguration::AlwaysStrong);
        let adaptive = by(CascadeConfiguration::Adaptive);
        let ids = |c: &sfd_packs::cascade::ConfigurationReport| {
            c.findings
                .iter()
                .map(|f| f.finding_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(small), ids(strong), "{pack}");
        assert_eq!(ids(small), ids(adaptive), "{pack}");
        assert_eq!(small.stages["stronger"].calls, 0, "{pack}");
        assert_eq!(small.escalations.approved, 0, "{pack}");
        assert_eq!(
            small.escalations.denied, small.escalations.requested,
            "{pack}"
        );
        assert_eq!(strong.stages["small"].calls, 0, "{pack}");
        assert!(strong.stages["stronger"].calls > 0, "{pack}");
        assert!(strong.escalations.approved > 0, "{pack}");
        assert!(
            strong
                .escalations
                .by_origin
                .keys()
                .all(|o| o == "host_policy"),
            "{pack}"
        );
        assert!(adaptive.stages["small"].calls > 0, "{pack}");
        assert!(adaptive.stages["stronger"].calls > 0, "{pack}");
        assert!(adaptive.escalations.approved > 0, "{pack}");
        for c in &r.configurations {
            assert!(
                c.stages
                    .values()
                    .all(|s| s.calls == 0 || s.input_tokens > 0)
            );
            for f in &c.findings {
                assert!(
                    f.severity_before.is_none_or(|b| f.severity_after >= b),
                    "{pack}: severity lowered"
                );
            }
        }
    }
}

#[tokio::test]
async fn investigated_findings_do_not_depend_on_batch_boundaries() {
    use sfd_packs::cascade::CascadeConfiguration;
    let sizes = [(1, 1), (37, 7), (256, 256)];
    let mut violations = Vec::new();
    let mut cases: Vec<(&str, String, sfd_packs::triage::ScriptedResponses)> = Vec::new();
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        let ev = p
            .evaluations()
            .iter()
            .find(|e| e.cascade.is_some())
            .unwrap();
        cases.push((
            pack,
            ev.fixture.clone(),
            ev.cascade.as_ref().unwrap().responses(),
        ));
    }
    {
        let p = must_load("compute-infrastructure");
        let ev = p
            .evaluations()
            .iter()
            .find(|e| e.fixture == "benign-rollout-drain")
            .unwrap();
        let inv = ev.investigation.as_ref().unwrap();
        cases.push((
            "compute-infrastructure",
            ev.fixture.clone(),
            inv.cases[0].setup(inv.escalation).responses,
        ));
    }
    for (pack, fixture, responses) in cases {
        let p = must_load(pack);
        let mut runs = Vec::new();
        for (publish_batch, max_batch) in sizes {
            let r = run_fixture(
                &p,
                &fixture,
                &EvalOptions {
                    publish_batch,
                    max_batch,
                    deliver: true,
                    investigation: Some(sfd_packs::triage::InvestigationSetup {
                        escalation: CascadeConfiguration::Adaptive.escalation(),
                        responses: responses.clone(),
                        settle: None,
                        inference: None,
                    }),
                    ..EvalOptions::default()
                },
            )
            .await
            .unwrap();
            assert!(r.plugin_failures.is_empty(), "{:?}", r.plugin_failures);
            runs.push(r);
        }
        for (i, r) in runs.iter().enumerate().skip(1) {
            let label = format!("{pack}/{fixture} batch {:?} vs {:?}", sizes[0], sizes[i]);
            let a = &runs[0];
            let ia = a.investigation.as_ref().unwrap();
            let ib = r.investigation.as_ref().unwrap();
            // (aspect, equal, must be invariant)
            let aspects: Vec<(&str, bool, bool)> = vec![
                (
                    "finding documents (timestamps removed)",
                    docs(a, false) == docs(r, false),
                    true,
                ),
                (
                    "finding documents (timestamps removed, facts and hypotheses as sets)",
                    docs(a, true) == docs(r, true),
                    true,
                ),
                (
                    "final analysis state, severity, status per finding",
                    finals(a) == finals(r),
                    true,
                ),
                (
                    "delivery set (sink, finding, event, revision)",
                    a.deliveries == r.deliveries,
                    true,
                ),
                (
                    "delivered findings per sink",
                    delivered(a) == delivered(r),
                    true,
                ),
                (
                    "preliminary finding.created before model-stage updates",
                    preliminary_first(a) && preliminary_first(r),
                    true,
                ),
                (
                    "revision histories (revision, severity, analysis)",
                    revs(ia) == revs(ib),
                    true,
                ),
                (
                    "model calls (script, model) as a multiset",
                    calls(ia) == calls(ib),
                    true,
                ),
                ("model call order", order(ia) == order(ib), true),
                (
                    "investigation ids (a re-investigation's incarnation names the mandatory observation that opened it)",
                    ia.investigations
                        .iter()
                        .map(|v| v["investigation_id"].clone())
                        .collect::<Vec<_>>()
                        == ib
                            .investigations
                            .iter()
                            .map(|v| v["investigation_id"].clone())
                            .collect::<Vec<_>>(),
                    true,
                ),
                (
                    "investigations (finding, outcome, calls, steps, stages, assessments; times and ids removed)",
                    untimed_all(ia) == untimed_all(ib),
                    true,
                ),
                (
                    "revision timestamps (virtual time)",
                    times(ia) == times(ib),
                    true,
                ),
                (
                    "investigations exactly (virtual times and ids included)",
                    ia.investigations == ib.investigations,
                    true,
                ),
                (
                    "monitor outcomes and observations",
                    a.monitor_outcomes == r.monitor_outcomes
                        && a.observations_by_signal == r.observations_by_signal,
                    true,
                ),
                (
                    "observation windows (window ends included)",
                    a.observation_windows == r.observation_windows,
                    true,
                ),
            ];
            let (ua, ub) = (untimed_all(ia), untimed_all(ib));
            if ua != ub {
                println!(
                    "[invariance-detail] {label}: investigations\n  A: {}\n  B: {}",
                    serde_json::to_string(&ua).unwrap(),
                    serde_json::to_string(&ub).unwrap()
                );
                println!(
                    "[invariance-detail] {label}: revisions\n  A: {:?}\n  B: {:?}",
                    revs(ia),
                    revs(ib)
                );
                println!(
                    "[invariance-detail] {label}: deliveries\n  A: {:?}\n  B: {:?}",
                    a.deliveries, r.deliveries
                );
            }
            for f in &a.finding_documents {
                let class = investigation_class(ia, &f.finding_id);
                let equal = packets(a, f) == packets(r, f);
                println!(
                    "[invariance] {label}: model-bound content for {} ({class}): {}",
                    f.finding_type,
                    if equal { "invariant" } else { "DIFFERS" }
                );
                if !equal {
                    let (pa, pb) = (packets(a, f), packets(r, f));
                    println!(
                        "[invariance-detail] {label}: {} packets: {} vs {} calls; first differing call {:?}",
                        f.finding_type,
                        pa.len(),
                        pb.len(),
                        pa.iter().zip(&pb).position(|(x, y)| x != y)
                    );
                    if let Some((x, y)) = pa.iter().zip(&pb).find(|(x, y)| x != y) {
                        println!("[invariance-detail]   A: {}", first_difference(x, y));
                        println!("[invariance-detail]   B: {}", first_difference(y, x));
                    }
                    violations.push(format!(
                        "{label}: model-bound content for {} ({class})",
                        f.finding_type
                    ));
                }
            }
            for (aspect, equal, must) in aspects {
                println!(
                    "[invariance] {label}: {aspect}: {}",
                    if equal { "invariant" } else { "DIFFERS" }
                );
                if must && !equal {
                    violations.push(format!("{label}: {aspect}"));
                }
            }
        }
    }
    assert!(violations.is_empty(), "{violations:#?}");
}

fn docs(r: &FixtureRun, unordered: bool) -> Vec<serde_json::Value> {
    r.finding_documents
        .iter()
        .map(|f| {
            let mut v = without_clock(f);
            if unordered {
                for k in ["facts", "hypotheses"] {
                    if let Some(a) = v.get_mut(k).and_then(|x| x.as_array_mut()) {
                        a.sort_by_key(|x| x.to_string());
                    }
                }
            }
            v
        })
        .collect()
}

fn finals(r: &FixtureRun) -> Vec<String> {
    r.finding_documents
        .iter()
        .map(|f| {
            format!(
                "{} {:?} {} {:?}",
                f.finding_id, f.analysis_state, f.severity, f.status
            )
        })
        .collect()
}

fn delivered(r: &FixtureRun) -> std::collections::BTreeSet<(String, String)> {
    r.deliveries
        .iter()
        .map(|d| (d.sink.to_string(), d.finding_id.to_string()))
        .collect()
}

fn preliminary_first(r: &FixtureRun) -> bool {
    let inv = r.investigation.as_ref().unwrap();
    delivered(r).iter().all(|(sink, fid)| {
        let ds: Vec<_> = r
            .deliveries
            .iter()
            .filter(|d| d.sink.as_str() == sink && d.finding_id.as_str() == fid)
            .collect();
        let hist = &inv.revisions[&ds[0].finding_id];
        let state = |rev: u32| {
            hist.iter()
                .find(|h| h.revision == rev)
                .map(|h| h.analysis_state)
        };
        let first_ok = ds[0].event_type == "finding.created";
        let pending_first = matches!(
            state(ds[0].revision),
            Some(
                sfd_contracts::AnalysisState::Pending | sfd_contracts::AnalysisState::NotRequested
            )
        );
        first_ok && pending_first && ds[1..].iter().all(|d| d.event_type != "finding.created")
    })
}

fn order(x: &sfd_packs::triage::InvestigationRun) -> Vec<(Option<usize>, String)> {
    x.calls
        .iter()
        .map(|c| (c.script, c.model.clone()))
        .collect()
}

fn packets(r: &FixtureRun, f: &sfd_contracts::Finding) -> Vec<String> {
    let ty = format!("\"type\":\"{}\"", f.finding_type);
    let id = f
        .entities
        .first()
        .map(|e| format!("\"id\":\"{}\"", e.id))
        .unwrap_or_default();
    r.investigation
        .as_ref()
        .unwrap()
        .calls
        .iter()
        .map(|c| c.text.clone())
        .filter(|t| {
            let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
            compact.contains(&ty) && compact.contains(&id)
        })
        .collect()
}

fn investigation_class(
    x: &sfd_packs::triage::InvestigationRun,
    fid: &sfd_contracts::FindingId,
) -> String {
    let Some(v) = x
        .investigations
        .iter()
        .find(|v| v["finding_id"] == serde_json::json!(fid))
    else {
        return "not investigated".into();
    };
    if v["mandatory"] == true {
        "mandatory".into()
    } else {
        v["priority"].as_str().unwrap_or("?").to_string()
    }
}

fn first_difference(a: &str, b: &str) -> String {
    let i = a
        .bytes()
        .zip(b.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    let start = a[..i].char_indices().rev().nth(120).map_or(0, |(j, _)| j);
    let end = a[i..]
        .char_indices()
        .nth(240)
        .map_or(a.len(), |(j, _)| i + j);
    a[start..end].replace('\n', " ")
}

fn revs(x: &sfd_packs::triage::InvestigationRun) -> Vec<(String, Vec<String>)> {
    x.revisions
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                v.iter()
                    .map(|r| format!("{} {} {:?}", r.revision, r.severity, r.analysis_state))
                    .collect(),
            )
        })
        .collect()
}

fn calls(x: &sfd_packs::triage::InvestigationRun) -> Vec<(Option<usize>, String)> {
    let mut c: Vec<_> = x
        .calls
        .iter()
        .map(|c| (c.script, c.model.clone()))
        .collect();
    c.sort();
    c
}

fn times(x: &sfd_packs::triage::InvestigationRun) -> Vec<Option<chrono::DateTime<chrono::Utc>>> {
    x.revisions
        .values()
        .flat_map(|v| v.iter().map(|r| r.revised_at))
        .collect()
}

fn untimed_all(x: &sfd_packs::triage::InvestigationRun) -> Vec<serde_json::Value> {
    let mut v: Vec<serde_json::Value> = x.investigations.iter().map(untimed).collect();
    v.sort_by_key(|x| x.to_string());
    v
}

fn untimed(v: &serde_json::Value) -> serde_json::Value {
    let mut v = v.clone();
    let m = v.as_object_mut().unwrap();
    for k in [
        "created_at",
        "completed_at",
        "outcome_at",
        "investigation_id",
    ] {
        m.remove(k);
    }
    if let Some(steps) = m.get_mut("steps").and_then(|s| s.as_array_mut()) {
        for s in steps {
            s.as_object_mut().unwrap().remove("finished_at");
        }
    }
    v
}

#[tokio::test]
async fn a_rollout_is_triage_context_and_a_host_fact_for_the_stronger_stage_only() {
    let p = must_load("compute-infrastructure");
    let ev = p
        .evaluations()
        .iter()
        .find(|e| e.fixture == "benign-rollout-drain")
        .unwrap();
    let inv = ev.investigation.as_ref().unwrap();
    let case = &inv.cases[0];
    let run = run_fixture(
        &p,
        "benign-rollout-drain",
        &EvalOptions {
            investigation: Some(case.setup(inv.escalation)),
            ..EvalOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        run.observations_by_signal
            .get("compute-infrastructure.model-rollout")
            .copied(),
        Some(1),
        "{:?}",
        run.observations_by_signal
    );
    assert!(
        run.findings
            .iter()
            .all(|f| !f.finding_type.contains("rollout")),
        "the rollout is context, not a finding"
    );
    let i = run.investigation.as_ref().unwrap();
    let compact = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let small: Vec<String> = i
        .calls
        .iter()
        .filter(|c| c.script.is_some() && c.model == "small")
        .map(|c| compact(&c.text))
        .collect();
    let strong: Vec<String> = i
        .calls
        .iter()
        .filter(|c| c.script.is_some() && c.model == "reasoning")
        .map(|c| compact(&c.text))
        .collect();
    assert_eq!((small.len(), strong.len()), (1, 1));
    assert!(small[0].contains("\"signal\":\"compute-infrastructure.model-rollout\""));
    assert!(!small[0].contains("\"kind\":\"host_context\""));
    assert!(strong[0].contains("\"kind\":\"host_context\""));
    let at = strong[0].find("\"kind\":\"host_context\"").unwrap();
    let start = strong[0][..at].rfind("{\"data\"").unwrap_or(0);
    let part = &strong[0][start..at];
    println!("HOST_CONTEXT {part}");
    assert!(
        part.contains("model-rollout") || part.contains("rollout"),
        "{part}"
    );
    let v = &i.trace["investigations"].as_array().unwrap()[0];
    let stage = &v["stages"].as_array().unwrap()[0];
    assert_eq!(stage["origin"], "host_policy", "{stage}");
    assert_eq!(stage["decision"], "approved", "{stage}");
    assert!(
        v["steps"].as_array().unwrap().iter().any(|s| s["detail"]
            .as_str()
            .unwrap_or("")
            .contains("pack context trigger: related_signal_within matched 1")),
        "{v:#}"
    );
    let r = sfd_packs::triage::check_case(case, &run);
    assert!(r.passed, "{:#?}", r.failures);
}
