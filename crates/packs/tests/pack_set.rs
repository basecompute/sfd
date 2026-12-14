//! Several packs together: namespacing (no cross-capture), conflicts, policy precedence and the
//! administrator routing seam.

mod support;

use std::collections::BTreeSet;

use sfd_contracts::{PackId, Severity, SinkId};
use sfd_findings::policy::FindingPolicy;
use sfd_findings::routing::SinkRoute;
use sfd_packs::{
    DeploymentPolicy, ErrorKind, EvalOptions, LoadLimits, LoadedPack, PackFiles, PackRouteMode,
    PackSet, RouteOutcome, run_fixture_in,
};
use support::*;

fn ids(v: &[&str]) -> BTreeSet<PackId> {
    v.iter().map(|s| s.parse().unwrap()).collect()
}

fn sinks(v: &[&str]) -> BTreeSet<SinkId> {
    v.iter().map(|s| s.parse().unwrap()).collect()
}

fn both() -> PackSet {
    let mut set = PackSet::new();
    set.insert(must_load("network-security")).unwrap();
    set.insert(must_load("compute-infrastructure")).unwrap();
    set
}

fn admin_webhook() -> DeploymentPolicy {
    let mut d = DeploymentPolicy::permissive(sinks(&["webhook", "slack"]));
    d.routes = vec![SinkRoute {
        sink: "webhook".parse().unwrap(),
        min_severity: Severity::Low,
        packs: Vec::new(),
        types: Vec::new(),
        events: vec![
            sfd_plugins::FindingEventType::Created,
            sfd_plugins::FindingEventType::Updated,
            sfd_plugins::FindingEventType::Resolved,
        ],
        deliver_preliminary: true,
        deliver_likely_benign: false,
    }];
    d
}

fn all_kinds(set: &PackSet) -> BTreeSet<sfd_contracts::EventKind> {
    set.iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect()
}

#[test]
fn different_pack_thresholds_for_one_sink_coexist_and_the_administrator_supersedes() {
    let set = both();
    let enabled = ids(&["network-security", "compute-infrastructure"]);
    // network-security recommends webhook >= low, compute-infrastructure webhook >= medium: both
    // apply, each to its own pack's findings.
    let c = set
        .compile(
            &enabled,
            &DeploymentPolicy::permissive(sinks(&["webhook", "slack"])),
            &all_kinds(&set),
        )
        .unwrap();
    let wh: SinkId = "webhook".parse().unwrap();
    let webhook: Vec<&SinkRoute> = c.routing.routes_for(&wh).collect();
    assert!(webhook.len() >= 2, "{webhook:?}");
    for r in &webhook {
        assert_eq!(
            r.packs.len(),
            1,
            "every pack route is restricted to its own pack: {r:?}"
        );
    }
    let net = webhook
        .iter()
        .find(|r| r.packs[0].as_str() == "network-security")
        .unwrap();
    assert_eq!(net.min_severity, Severity::Low);
    assert!(
        webhook
            .iter()
            .filter(|r| r.packs[0].as_str() == "compute-infrastructure")
            .all(|r| r.min_severity == Severity::Medium)
    );
    assert!(
        c.route_decisions
            .iter()
            .all(|d| d.outcome == RouteOutcome::Applied)
    );

    let c = set
        .compile(&enabled, &admin_webhook(), &all_kinds(&set))
        .unwrap();
    let webhook: Vec<_> = c
        .route_decisions
        .iter()
        .filter(|d| d.sink.as_str() == "webhook")
        .collect();
    assert!(webhook.len() >= 2);
    assert!(
        webhook
            .iter()
            .all(|d| d.outcome == RouteOutcome::SupersededByAdministrator)
    );
    let routes: Vec<&SinkRoute> = c.routing.routes_for(&wh).collect();
    assert_eq!(routes, vec![&admin_webhook().routes[0]]);
    let slack = c
        .route_decisions
        .iter()
        .find(|d| d.sink.as_str() == "slack")
        .unwrap();
    assert_eq!(slack.outcome, RouteOutcome::Applied);

    assert!(
        c.plugins
            .iter()
            .any(|p| p.pack_id.as_str() == "network-security")
    );
    assert!(
        c.plugins
            .iter()
            .any(|p| p.pack_id.as_str() == "compute-infrastructure")
    );
    assert_eq!(c.expected_kinds.required.len(), 4);
    assert_eq!(c.coverage.packs.len(), 2);
    assert!(c.cross_pack_signals.is_empty());
    let stage = c
        .register(sfd_intel::IntelStage::builder(Default::default()))
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        stage.detector_ids().len(),
        c.plugins
            .iter()
            .filter(|p| p.role == sfd_packs::plan::PluginRole::Detector)
            .count()
    );
}

#[tokio::test]
async fn an_administrator_route_restricts_what_a_pack_route_would_send() {
    let set = both();
    let enabled = ids(&["network-security"]);
    let open = run_fixture_in(
        &set,
        &enabled,
        &DeploymentPolicy::permissive(sinks(&["webhook"])),
        "network-security",
        "exfil-burst",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    let low = open
        .findings
        .iter()
        .find(|f| f.severity == Severity::Low)
        .unwrap();
    assert_eq!(low.delivered_to, vec!["webhook".parse::<SinkId>().unwrap()]);
    let mut d = admin_webhook();
    d.routes[0].min_severity = Severity::High;
    let restricted = run_fixture_in(
        &set,
        &enabled,
        &d,
        "network-security",
        "exfil-burst",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    for f in &restricted.findings {
        if f.severity >= Severity::High {
            assert_eq!(
                f.delivered_to,
                vec!["webhook".parse::<SinkId>().unwrap()],
                "{f:?}"
            );
        } else {
            assert!(f.delivered_to.is_empty(), "{f:?}");
        }
    }
    assert!(
        restricted
            .findings
            .iter()
            .any(|f| f.severity == Severity::Low)
    );
}

#[test]
fn the_administrator_restricts_pack_routes() {
    let set = both();
    let enabled = ids(&["compute-infrastructure"]);
    let k = all_kinds(&set);
    let c = set
        .compile(
            &enabled,
            &DeploymentPolicy::permissive(sinks(&["webhook"])),
            &k,
        )
        .unwrap();
    let slack = c
        .route_decisions
        .iter()
        .find(|d| d.sink.as_str() == "slack")
        .unwrap();
    assert_eq!(slack.outcome, RouteOutcome::SinkNotConfigured);
    assert!(c.routing.route(&"slack".parse().unwrap()).is_none());
    let mut d = DeploymentPolicy::permissive(sinks(&["webhook", "slack"]));
    d.pack_routes = PackRouteMode::Ignore;
    let c = set.compile(&enabled, &d, &k).unwrap();
    assert!(c.routing.routes().is_empty());
    assert!(
        c.route_decisions
            .iter()
            .all(|d| d.outcome == RouteOutcome::NotPermitted)
    );
    d.pack_routes = PackRouteMode::Allow {
        sinks: Some(sinks(&["webhook"])),
        min_severity_floor: Severity::High,
    };
    let c = set.compile(&enabled, &d, &k).unwrap();
    let w = c
        .route_decisions
        .iter()
        .find(|d| d.sink.as_str() == "webhook")
        .unwrap();
    assert_eq!(w.outcome, RouteOutcome::Restricted);
    assert_eq!(
        c.routing
            .route(&"webhook".parse().unwrap())
            .unwrap()
            .min_severity,
        Severity::High
    );
    assert_eq!(
        c.route_decisions
            .iter()
            .find(|d| d.sink.as_str() == "slack")
            .unwrap()
            .outcome,
        RouteOutcome::NotPermitted
    );
}

#[test]
fn a_duplicate_pack_id_is_a_conflict_not_last_writer_wins() {
    let mut set = PackSet::new();
    set.insert(must_load("compute-infrastructure")).unwrap();
    let e = set.insert(must_load("compute-infrastructure")).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Conflict);

    let tmp = tempfile::tempdir().unwrap();
    copy_tree(
        &pack_dir("compute-infrastructure"),
        &tmp.path().join("a-compute"),
    );
    copy_tree(
        &pack_dir("compute-infrastructure"),
        &tmp.path().join("b-compute"),
    );
    copy_tree(&pack_dir("network-security"), &tmp.path().join("network"));
    let load = PackSet::load_dir(tmp.path()).unwrap();
    assert_eq!(
        load.set.ids(),
        vec!["network-security".parse::<PackId>().unwrap()]
    );
    assert_eq!(load.failures.len(), 2);
    for (_, e) in &load.failures {
        assert!(e.has(ErrorKind::Conflict), "{e}");
    }
}

#[test]
fn the_repository_packs_directory_loads() {
    let load = PackSet::load_dir(packs_dir()).unwrap();
    assert!(load.failures.is_empty(), "{:?}", load.failures);
    assert_eq!(load.set.ids().len(), 3);
}

fn shared_pack(
    id: &str,
    finding_type: &str,
    with_fixture: bool,
    with_correlation: bool,
) -> LoadedPack {
    let files: Vec<(String, String)> =
        shared_pack_files(id, finding_type, with_fixture, with_correlation)
            .into_iter()
            .map(|(k, v)| (k, v.replace("shared.", &format!("{id}."))))
            .collect();
    let f = PackFiles::from_memory(format!("mem/{id}"), files, &LoadLimits::default()).unwrap();
    match LoadedPack::from_files(f) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    }
}

fn shared_pack_files(
    id: &str,
    finding_type: &str,
    with_fixture: bool,
    with_correlation: bool,
) -> Vec<(String, String)> {
    let mut files = vec![
        (
            "manifest.yaml".to_string(),
            format!(
                "id: {id}
version: 1.0.0
runtime_contract: '1.x'
description: Test pack {id}.
requires: {{event_kinds: [test.metric]}}
capabilities: [finding.emit]
components:
  detectors: [hot]
  correlations: [{corr}]
  policies: [findings]
entities: [{{type: node}}]
",
                corr = if with_correlation { "pair" } else { "" }
            )
            .replace("correlations: []\n", "correlations: []\n"),
        ),
        ("README.md".into(), "Test.\n".into()),
        (
            "detectors/hot.yaml".into(),
            "kind: detector\nid: hot\ntype: threshold\nconfig: {signal: test.metric, key: {entity: node}, field: value, aggregate: max, above: 10, window: 1m, emit_signal: shared.hot}\n".into(),
        ),
        (
            "policies/findings.yaml".into(),
            format!("pack_id: {id}\nrules:\n  - id: hot\n    match: {{signal_types: [shared.hot]}}\n    finding: {{type: {finding_type}, title: 'Hot {{entity}}', summary: Hot, severity: {{fixed: low}}}}\n"),
        ),
    ];
    if with_correlation {
        files.push((
            "correlations/pair.yaml".into(),
            "id: pair\nversion: '1'\noutput_signal: shared.pair\nsubject: {entity_type: node}\npattern: {type: co_occurrence, within: 1h, min_matches: 1, slots: [{name: a, signals: [shared.hot]}]}\n".into(),
        ));
    }
    if with_fixture {
        let mut lines = String::new();
        for m in 0..12 {
            lines.push_str(&format!(
                "{{\"schema_version\":\"1.0\",\"event_id\":\"evt_{m:03}\",\"tenant_id\":\"fixture\",\"source_id\":\"metrics\",\"kind\":\"test.metric\",\"event_time\":\"2026-12-01T00:{m:02}:10Z\",\"ingest_time\":\"2026-12-01T00:{m:02}:11Z\",\"entities\":[{{\"type\":\"node\",\"id\":\"n1\"}}],\"attributes\":{{\"value\":{}}},\"classification\":\"internal\"}}\n",
                if m < 3 { 5 } else { 20 }
            ));
        }
        files.push(("fixtures/hot.jsonl".into(), lines));
        files.push((
            "fixtures/hot.yaml".into(),
            "id: hot\ndescription: Normalised events; node n1 runs hot from minute 3.\ndata: synthetic\nformat: events\ninputs: [{file: hot.jsonl}]\nlateness: {default: {allowed_lateness_ms: 1000, idle_timeout_ms: null}}\n".into(),
        ));
    }
    if with_correlation {
        files
    } else {
        files
            .into_iter()
            .map(|(k, v)| (k, v.replace("  correlations: []\n", "")))
            .collect()
    }
}

#[tokio::test]
async fn two_packs_never_capture_each_others_observations() {
    let mut set = PackSet::new();
    set.insert(shared_pack("pack-a", "a.hot", true, false))
        .unwrap();
    set.insert(shared_pack("pack-b", "b.hot", false, false))
        .unwrap();
    let enabled = ids(&["pack-a", "pack-b"]);
    // Each observation must still become a finding of its own pack only.
    let run = run_fixture_in(
        &set,
        &enabled,
        &DeploymentPolicy::permissive([]),
        "pack-a",
        "hot",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    assert!(run.plugin_failures.is_empty(), "{:?}", run.plugin_failures);
    let summary: Vec<(String, String, String)> = run
        .findings
        .iter()
        .map(|f| {
            (
                f.finding_type.clone(),
                f.pack_id.clone(),
                f.dedupe_key.clone(),
            )
        })
        .collect();
    assert_eq!(summary.len(), 2, "{summary:?}");
    assert!(
        summary.contains(&(
            "a.hot".into(),
            "pack-a".into(),
            "pack-a--hot:node:n1:rise".into()
        )),
        "{summary:?}"
    );
    assert!(
        summary.contains(&(
            "b.hot".into(),
            "pack-b".into(),
            "pack-b--hot:node:n1:rise".into()
        )),
        "{summary:?}"
    );
}

#[test]
fn a_signal_outside_the_packs_namespace_is_refused() {
    for with_correlation in [false, true] {
        let files = shared_pack_files("pack-b", "b.hot", false, with_correlation);
        let f = PackFiles::from_memory("mem/pack-b", files, &LoadLimits::default()).unwrap();
        let e = LoadedPack::from_files(f).unwrap_err();
        assert!(
            e.iter().any(|x| x.message.contains("shared.hot")
                && x.message.contains("outside this pack's namespace")),
            "{e}"
        );
    }
    let f = PackFiles::from_memory(
        "mem/pack-b",
        shared_pack_files("pack-b", "b.hot", false, true)
            .into_iter()
            .map(|(k, v)| (k, v.replace("shared.hot", "pack-b.hot")))
            .collect::<Vec<(String, String)>>(),
        &LoadLimits::default(),
    )
    .unwrap();
    let e = LoadedPack::from_files(f).unwrap_err();
    assert!(
        e.iter().any(|x| x.message.contains("shared.pair")
            && x.message.contains("outside this pack's namespace")),
        "{e}"
    );
}

#[tokio::test]
async fn administrator_policies_take_precedence_over_pack_policies() {
    let set = both();
    let enabled = ids(&["network-security", "compute-infrastructure"]);
    let mut d = admin_webhook();
    let admin: FindingPolicy = serde_json::from_value(serde_json::json!({
        "pack_id": "admin",
        "rules": [{
            "id": "silence-volume",
            "match": {"detector_ids": ["network-security--outbound-volume"]},
            "record_only": true
        }]
    }))
    .unwrap();
    d.finding_policies = vec![admin];
    let run = run_fixture_in(
        &set,
        &enabled,
        &d,
        "network-security",
        "exfil-burst",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    let types: BTreeSet<&str> = run
        .findings
        .iter()
        .map(|f| f.finding_type.as_str())
        .collect();
    assert!(
        !types.contains("security.unusual_outbound_volume"),
        "{types:?}"
    );
    assert!(
        types.contains("security.suspected_data_exfiltration"),
        "{types:?}"
    );
    assert!(types.contains("network.new_destination"), "{types:?}");

    let alone = sfd_packs::run_fixture(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    let together = run_fixture_in(
        &set,
        &enabled,
        &admin_webhook(),
        "network-security",
        "exfil-burst",
        &EvalOptions::default(),
    )
    .await
    .unwrap();
    let key = |r: &sfd_packs::FixtureRun| -> Vec<(String, String, Severity)> {
        r.findings
            .iter()
            .map(|f| (f.finding_type.clone(), f.dedupe_key.clone(), f.severity))
            .collect()
    };
    assert_eq!(key(&alone), key(&together));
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

#[tokio::test]
async fn three_packs_run_concurrently_on_one_stack_without_cross_capture() {
    let mut set = both();
    set.insert(must_load("ai-operations")).unwrap();
    let all = ids(&[
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ]);
    let d = DeploymentPolicy::permissive(sinks(&["webhook", "slack"]));
    let c = set.compile(&all, &d, &all_kinds(&set)).unwrap();
    assert_eq!(c.enabled.len(), 3);
    assert!(c.cross_pack_signals.is_empty());
    assert_eq!(c.coverage.packs.len(), 3);
    assert!(
        c.mandatory_rules.iter().all(|m| m.becomes_finding),
        "{:?}",
        c.mandatory_rules
    );
    assert!(
        c.mandatory_rules
            .iter()
            .any(|m| m.pack_id.as_str() == "ai-operations")
    );

    let fixtures = [
        ("network-security", "exfil-burst"),
        ("compute-infrastructure", "thermal-throttle"),
        ("ai-operations", "tool-call-loop"),
    ];
    let together = sfd_packs::run_fixtures_in(&set, &all, &d, &fixtures, &EvalOptions::default())
        .await
        .unwrap();
    assert!(
        together.plugin_failures.is_empty(),
        "{:?}",
        together.plugin_failures
    );
    for (pack, fixture) in fixtures {
        let alone = run_fixture_in(
            &set,
            &ids(&[pack]),
            &d,
            pack,
            fixture,
            &EvalOptions::default(),
        )
        .await
        .unwrap();
        assert!(!alone.finding_documents.is_empty(), "{pack}/{fixture}");
        let mine: Vec<&sfd_contracts::Finding> = together
            .finding_documents
            .iter()
            .filter(|f| f.pack_id.as_str() == pack)
            .collect();
        assert_eq!(
            mine.len(),
            alone.finding_documents.len(),
            "{pack}/{fixture}"
        );
        for (x, y) in mine.iter().zip(&alone.finding_documents) {
            assert!(
                sfd_contracts::canonical::canonical_eq_as_json(
                    &without_clock(x),
                    &without_clock(y)
                ),
                "{pack}/{fixture}: {:#}\n{:#}",
                without_clock(x),
                without_clock(y)
            );
        }
        let p = set.get(pack).unwrap();
        for ev in p.evaluations().iter().filter(|e| e.fixture == fixture) {
            let mut filtered = together.clone();
            filtered.findings.retain(|f| f.pack_id == pack);
            let r = sfd_packs::check(ev, &filtered);
            assert!(r.passed, "{pack}/{}: {:?}", ev.id, r.failures);
        }
    }
    let packs: BTreeSet<&str> = together
        .findings
        .iter()
        .map(|f| f.pack_id.as_str())
        .collect();
    assert_eq!(packs.len(), 3);
}

#[test]
fn the_deployments_future_skew_reaches_windowed_detectors_and_packs_may_only_tighten_it() {
    use sfd_detection::config::DurationSpec;
    use sfd_packs::{CompileOptions, FutureSkewPolicy};
    let compile = |net: LoadedPack, policy: FutureSkewPolicy| {
        let mut set = PackSet::new();
        set.insert(net).unwrap();
        let k = all_kinds(&set);
        set.compile_with(
            &ids(&["network-security"]),
            &DeploymentPolicy::permissive([]),
            &k,
            &CompileOptions {
                future_skew: policy,
                ..CompileOptions::default()
            },
        )
    };
    let spec = |c: &sfd_packs::CompiledSet, id: &str| {
        c.plugins
            .iter()
            .find(|p| p.id.as_str() == id)
            .unwrap()
            .clone()
    };
    let vol = "network-security--outbound-volume";
    let net = must_load("network-security");
    let base = spec(
        &compile(net.clone(), FutureSkewPolicy::default()).unwrap(),
        vol,
    );
    let same = spec(
        &compile(
            net.clone(),
            FutureSkewPolicy {
                default: Some(DurationSpec::mins(15)),
                ..FutureSkewPolicy::default()
            },
        )
        .unwrap(),
        vol,
    );
    assert_eq!(same.version, base.version);
    let five = FutureSkewPolicy {
        default: Some(DurationSpec::mins(5)),
        ..FutureSkewPolicy::default()
    };
    let tight = spec(&compile(net.clone(), five.clone()).unwrap(), vol);
    assert_ne!(tight.version, base.version);
    assert_eq!(tight.effective_config["max_future_skew"], "5m");
    let per_kind = compile(
        net.clone(),
        FutureSkewPolicy {
            default: None,
            per_kind: [("network.flow".parse().unwrap(), DurationSpec::mins(2))]
                .into_iter()
                .collect(),
        },
    )
    .unwrap();
    assert_eq!(
        spec(&per_kind, vol).effective_config["max_future_skew"],
        "2m"
    );
    // A pack may tighten, never loosen.
    let with_pack_value = |v: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("network-security");
        copy_tree(&pack_dir("network-security"), &root);
        let p = root.join("detectors/outbound-volume.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(
            &p,
            t.replace(
                "  window: 15m\n",
                &format!("  window: 15m\n  max_future_skew: {v}\n"),
            ),
        )
        .unwrap();
        (LoadedPack::load(&root).unwrap(), dir)
    };
    let (stricter, _d1) = with_pack_value("2m");
    assert_eq!(
        spec(&compile(stricter, five.clone()).unwrap(), vol).effective_config["max_future_skew"],
        "2m"
    );
    let (looser, _d2) = with_pack_value("30m");
    assert_eq!(
        spec(&compile(looser, five).unwrap(), vol).effective_config["max_future_skew"],
        "5m"
    );
    let e = compile(
        net,
        FutureSkewPolicy {
            default: Some(DurationSpec::hours(2)),
            ..FutureSkewPolicy::default()
        },
    )
    .unwrap_err();
    assert!(
        e.iter()
            .any(|x| x.message.contains(vol) && x.message.contains("source_skew")),
        "{e}"
    );
}

#[test]
fn two_installed_packs_cannot_share_an_id() {
    let dir = tempfile::tempdir().unwrap();
    copy_tree(
        &pack_dir("network-security"),
        &dir.path().join("network-security"),
    );
    copy_tree(&pack_dir("network-security"), &dir.path().join("copy"));
    let full = PackSet::load_dir(dir.path()).unwrap();
    assert!(full.set.get("network-security").is_none());
    let mut names: Vec<&str> = full.failures.iter().map(|(n, _)| n.as_str()).collect();
    names.sort();
    assert_eq!(names, ["copy", "network-security"]);
    assert!(full.failures.iter().all(|(_, e)| {
        e.iter()
            .any(|x| x.kind == ErrorKind::Conflict && x.message.contains("several directories"))
    }));
    let enabled = ids(&["network-security"]);
    let run = PackSet::load_enabled_runtime(dir.path(), &enabled).unwrap();
    assert!(run.failures.is_empty(), "{:?}", run.failures);
    assert_eq!(
        run.set.ids(),
        ids(&["network-security"]).into_iter().collect::<Vec<_>>()
    );
    let dir2 = tempfile::tempdir().unwrap();
    copy_tree(
        &pack_dir("compute-infrastructure"),
        &dir2.path().join("network-security"),
    );
    let run = PackSet::load_enabled_runtime(dir2.path(), &enabled).unwrap();
    assert!(run.set.ids().is_empty());
    assert!(
        run.failures[0]
            .1
            .to_string()
            .contains("must be named after its id"),
        "{:?}",
        run.failures
    );
}
