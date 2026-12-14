mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::receiver::{Received, Receiver};
use common::*;
use sfd_contracts::{Finding, ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_packs::{LoadedPack, PackSet};
use sfd_state::{EvidenceStore, FindingFilter, FindingSort, Findings, Store};

const SECRET: &[u8] = b"e2e-signing-secret-0123456789";

struct RoundResult {
    findings: Vec<Finding>,
    received: BTreeMap<String, Vec<Received>>,
    bad_signatures: u32,
    deployment_id: String,
    ledger_observations: BTreeMap<String, u64>,
    unresolved_evidence: Vec<String>,
    health: sfd_daemon::HealthSnapshot,
}

async fn run_round(set: &PackSet, network: &str, compute: &str) -> RoundResult {
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let slack = Receiver::start(SECRET).await;

    let mut inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        network,
        &inputs_dir,
        None,
    );
    inputs.extend(fixtures::inputs_for(
        set.get("compute-infrastructure").unwrap(),
        compute,
        &inputs_dir,
        None,
    ));
    let sources = fixtures::sources_yaml(&inputs);
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
  - id: slack
    type: webhook
    endpoint: {slack_url}
    signing_secrets: [secret://webhook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{port}], class: loopback}}
    - {{host: 127.0.0.1, ports: [{slack_port}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook, output:slack], destinations: [http://127.0.0.1:{port}, http://127.0.0.1:{slack_port}]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 1s, max_backoff: 5s}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}, {{id: compute-infrastructure}}]
"#,
            url = receiver.url(),
            port = receiver.addr.port(),
            slack_url = slack.url(),
            slack_port = slack.addr.port(),
            packs = fixtures::packs_dir().display(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).expect("round config loads");

    let first = fixtures::first_time(&inputs);
    let t = first - chrono::Duration::minutes(1);
    let mclock = ManualClock::new(t);
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(
        &loaded,
        DaemonOptions {
            clock: shared,
            stream_override: None,
            demo: false,
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            demo_note: None,
            free_space_probe: None,
        },
    )
    .await
    .expect("daemon starts with both packs");

    fixtures::feed_in_event_time(&inputs, &mclock, || daemon.health()).await;
    let hs = daemon.health_state();
    wait_for(Duration::from_secs(60), "the outbox to drain", || async {
        hs.refresh().await;
        let h = hs.snapshot();
        let d = h.delivery.as_ref()?;
        d.sinks
            .iter()
            .all(|s| s.pending == 0 && s.leased == 0)
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let report = daemon.stop().await.expect("clean stop");
    let health = report.health;

    let store = Store::open(&loaded.config.state.path, clock())
        .await
        .unwrap();
    let t_ = tenant();
    let deployment_id = sfd_daemon::wiring::stored_deployment_id(&store, &t_, &loaded.config)
        .await
        .unwrap()
        .expect("deployment id stored");
    let mut conn = store.read().await.unwrap();
    let findings = Findings::list(
        &mut conn,
        &t_,
        &FindingFilter::default(),
        FindingSort::CreatedDesc,
        None,
        1000,
    )
    .await
    .unwrap()
    .items;
    let mut ledger_observations = BTreeMap::new();
    for f in &findings {
        let l = sfd_findings::read_ledger(&mut conn, &t_, &f.finding_id)
            .await
            .unwrap()
            .unwrap_or_default();
        ledger_observations.insert(f.finding_id.to_string(), l.observations);
    }
    let received: BTreeMap<String, Vec<Received>> = [
        ("webhook".to_owned(), receiver.received()),
        ("slack".to_owned(), slack.received()),
    ]
    .into_iter()
    .collect();
    let mut unresolved_evidence = Vec::new();
    for r in received.values().flatten() {
        let refs: Vec<sfd_contracts::EvidenceId> =
            serde_json::from_value(r.finding()["evidence_refs"].clone()).unwrap_or_default();
        let set = EvidenceStore::get_many(&mut conn, &t_, &refs)
            .await
            .unwrap();
        for e in &set.missing {
            unresolved_evidence.push(format!("{} rev {}: {e}", r.finding_id(), r.revision()));
        }
        if set.records.len() + set.missing.len() != refs.len() {
            unresolved_evidence.push(format!("{}: evidence lookup incomplete", r.finding_id()));
        }
    }
    drop(conn);
    store.close().await;
    RoundResult {
        findings,
        received,
        bad_signatures: receiver.bad_signatures() + slack.bad_signatures(),
        deployment_id,
        ledger_observations,
        unresolved_evidence,
        health,
    }
}

fn check_fixture(pack: &LoadedPack, fixture: &str, r: &RoundResult) -> Vec<String> {
    let pack_id = pack.id().as_str();
    let ev = pack
        .evaluations()
        .iter()
        .find(|e| e.fixture == fixture)
        .expect("evaluation");
    let findings: Vec<sfd_packs::evaluate::FindingSummary> = r
        .findings
        .iter()
        .filter(|f| f.pack_id.as_str() == pack_id)
        .map(|f| sfd_packs::evaluate::FindingSummary {
            finding_id: f.finding_id.clone(),
            finding_type: f.finding_type.to_string(),
            pack_id: f.pack_id.to_string(),
            title: f.title.clone(),
            severity: f.severity,
            entities: f.entities.clone(),
            first_observed_at: f.first_observed_at,
            last_observed_at: f.last_observed_at,
            dedupe_key: f.dedupe_key.to_string(),
            revision: f.revision,
            delivered_to: r
                .received
                .iter()
                .filter(|(_, ds)| ds.iter().any(|d| d.finding_id() == f.finding_id.as_str()))
                .filter_map(|(sink, _)| sfd_contracts::SinkId::new(sink.clone()).ok())
                .collect(),
        })
        .collect();
    let run = sfd_packs::FixtureRun {
        fixture: fixture.to_owned(),
        events: 0,
        findings,
        plugin_failures: Vec::new(),
        monitor_outcomes: Vec::new(),
        observations_by_signal: BTreeMap::new(),
        observation_windows: Vec::new(),
        plugin_diagnostics: BTreeMap::new(),
        foreign_observations_dropped: 0,
        finding_documents: r
            .findings
            .iter()
            .filter(|f| f.pack_id.as_str() == pack_id)
            .cloned()
            .collect(),
        deliveries: r
            .received
            .iter()
            .flat_map(|(sink, ds)| {
                ds.iter().filter_map(move |d| {
                    Some(sfd_packs::evaluate::Delivered {
                        sink: sfd_contracts::SinkId::new(sink.clone()).ok()?,
                        finding_id: sfd_contracts::FindingId::new(d.finding_id()).ok()?,
                        event_type: d.event_type.clone(),
                        revision: u32::try_from(d.revision()).ok()?,
                    })
                })
            })
            .collect(),
        evaluation: Default::default(),
        investigation: None,
    };
    let result = sfd_packs::check(ev, &run);
    result
        .failures
        .into_iter()
        .map(|f| format!("{pack_id}/{fixture} ({:?}): {f}", ev.label))
        .collect()
}

fn check_deliveries(r: &RoundResult) -> Vec<String> {
    let mut failures = Vec::new();
    if r.bad_signatures != 0 {
        failures.push(format!(
            "{} deliveries failed signature verification",
            r.bad_signatures
        ));
    }
    let stored: BTreeMap<String, &Finding> = r
        .findings
        .iter()
        .map(|f| (f.finding_id.to_string(), f))
        .collect();
    for (sink, received) in &r.received {
        failures.extend(
            check_sink(r, &stored, received)
                .into_iter()
                .map(|f| format!("sink {sink}: {f}")),
        );
    }
    for u in &r.unresolved_evidence {
        failures.push(format!("evidence reference does not resolve: {u}"));
    }
    failures
}

fn check_sink(
    r: &RoundResult,
    stored: &BTreeMap<String, &Finding>,
    received: &[Received],
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut per_finding: BTreeMap<String, Vec<&Received>> = BTreeMap::new();
    for d in received {
        per_finding.entry(d.finding_id()).or_default().push(d);
        let o = d.origin();
        if o["deployment_id"] != r.deployment_id.as_str() {
            failures.push(format!(
                "origin deployment id {} != {}",
                o["deployment_id"], r.deployment_id
            ));
        }
        if o["finding_id"] != d.finding()["finding_id"] || o["revision"] != d.finding()["revision"]
        {
            failures.push(format!(
                "origin marker {o} does not match the delivered finding"
            ));
        }
        if d.finding()["schema_version"] != "1.0" {
            failures.push(format!("finding schema {}", d.finding()["schema_version"]));
        }
        match stored.get(&d.finding_id()) {
            None => failures.push(format!(
                "delivered finding {} is not in the store",
                d.finding_id()
            )),
            Some(f) => {
                if d.finding()["pack_id"] != f.pack_id.as_str() {
                    failures.push(format!("{}: pack id mismatch", d.finding_id()));
                }
            }
        }
    }
    for id in stored.keys() {
        if !per_finding.contains_key(id) {
            failures.push(format!("finding {id} was never delivered"));
        }
    }
    let mut by_incident: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (id, ds) in &per_finding {
        let ty = stored
            .get(id)
            .map(|f| f.finding_type.to_string())
            .unwrap_or_default();
        by_incident
            .entry((ty, ds[0].finding()["entities"].to_string()))
            .or_default()
            .insert(id.clone());
        let mut last = 0;
        let mut keys: BTreeMap<u64, String> = BTreeMap::new();
        for d in ds {
            if d.revision() < last {
                failures.push(format!(
                    "{id}: revision went back {last} -> {}",
                    d.revision()
                ));
            }
            last = d.revision();
            if let Some(k) = keys.insert(d.revision(), d.idempotency_key.clone())
                && k != d.idempotency_key
            {
                failures.push(format!(
                    "{id}: revision {} sent with two idempotency keys",
                    d.revision()
                ));
            }
        }
    }
    for ((ty, ents), ids) in &by_incident {
        if ids.len() != 1 {
            failures.push(format!(
                "incident {ty} {ents} reached the webhook as {} findings",
                ids.len()
            ));
        }
    }
    failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn labelled_anomalies_become_deduplicated_findings_at_a_webhook() {
    let set = fixtures::load_packs();
    // (network-security fixture, compute-infrastructure fixture), run concurrently.
    let rounds = [
        ("exfil-burst", "thermal-throttle"),
        ("beaconing", "throughput-degradation"),
        ("dns-tunnel", "request-rate-missing"),
        ("benign-high-variance", "benign-load-drop"),
        ("benign-data-gap", "benign-data-gap"),
    ];
    let mut all_failures = Vec::new();
    let mut totals = (0usize, 0usize, 0u64);
    for (net, comp) in rounds {
        let r = run_round(&set, net, comp).await;
        let mut failures = check_fixture(set.get("network-security").unwrap(), net, &r);
        failures.extend(check_fixture(
            set.get("compute-infrastructure").unwrap(),
            comp,
            &r,
        ));
        failures.extend(check_deliveries(&r));
        let enabled: Vec<&str> = r
            .health
            .packs
            .iter()
            .filter(|p| p.enabled)
            .map(|p| p.id.as_str())
            .collect();
        if enabled != ["compute-infrastructure", "network-security"] {
            failures.push(format!("health lists enabled packs {enabled:?}"));
        }
        let intel = r.health.intel.as_ref().expect("intel health");
        for p in &intel.plugins {
            for b in &p.breakers {
                failures.push(format!(
                    "plugin {} failed: breaker {:?}, {} consecutive failures, last error {:?}",
                    p.id, b.state, b.consecutive_failures, b.last_error
                ));
            }
        }
        let packs_with_findings: BTreeSet<&str> =
            r.findings.iter().map(|f| f.pack_id.as_str()).collect();
        let observations: u64 = r.ledger_observations.values().sum();
        let deliveries: Vec<&Received> = r.received.values().flatten().collect();
        let updates = deliveries
            .iter()
            .filter(|d| d.event_type == "finding.updated")
            .count();
        loud(&format!(
            "round {net} + {comp}: {} findings ({:?}), {} deliveries ({} updates), {} observations absorbed by findings, plugins {}",
            r.findings.len(),
            packs_with_findings,
            deliveries.len(),
            updates,
            observations,
            intel.plugins.len(),
        ));
        for f in &r.findings {
            loud(&format!(
                "    {} {} {:?} rev {} sev {:?} entities {:?}",
                f.pack_id, f.finding_type, f.title, f.revision, f.severity, f.entities
            ));
        }
        if !net.starts_with("benign")
            && !comp.starts_with("benign")
            && packs_with_findings.len() != 2
        {
            failures.push(format!(
                "both packs should have produced findings, got {packs_with_findings:?}"
            ));
        }
        totals.0 += r.findings.len();
        totals.1 += deliveries.len();
        totals.2 += observations;
        for f in &failures {
            loud(&format!("  FAIL: {f}"));
        }
        all_failures.extend(failures);
    }
    loud(&format!(
        "pipeline: {} findings, {} signed deliveries, {} observations absorbed",
        totals.0, totals.1, totals.2
    ));
    assert!(
        totals.2 > totals.0 as u64,
        "deduplication not exercised: {} observations for {} findings",
        totals.2,
        totals.0
    );
    assert!(
        all_failures.is_empty(),
        "{} failures:\n{}",
        all_failures.len(),
        all_failures.join("\n")
    );
}
