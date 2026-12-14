//! UI-test fixtures: a deterministic seed scenario for the dashboard's end-to-end tests.

use serde_json::{Value, json};
use sfd_contracts::{Entity, Evidence, Finding, IdempotencyKey, Observation, SinkId, TenantId};
use sfd_state::{
    Entities, EvidenceStore, Findings, NewDelivery, NewUser, Observations, Outbox, Role, Store,
    Users,
};

use crate::auth::password::{PasswordHasher, PasswordParams};
use crate::control::{ComponentState, SourceMode, SourceView};
use crate::testing::FakeControlPlane;

/// One user to create.
#[derive(Debug, Clone)]
pub struct SeedUser {
    pub username: String,
    pub password: String,
    pub role: Role,
}

/// What [`seed_scenario`] created.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SeedSummary {
    pub findings: Vec<String>,
    pub evidence: Vec<String>,
    pub dead_delivery: String,
    pub stale_source: String,
    pub classified: ClassifiedSummary,
}

pub const RESTRICTED_MARKER: &str = "hr-payroll-01";
pub const CONFIDENTIAL_MARKER: &str = "vpn-finance-12";
pub const RESTRICTED_ASSOCIATION_MARKER: &str = "jump-host-02";

/// The records seeded above a viewer's (and an operator's) clearance.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClassifiedSummary {
    pub restricted_finding: String,
    pub restricted_observation: String,
    pub restricted_entity: String,
    pub restricted_evidence: String,
    pub confidential_finding: String,
    pub markers: std::collections::BTreeMap<&'static str, &'static str>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn finding(tenant: &TenantId, v: Value) -> Result<Finding, String> {
    let mut v = v;
    v["schema_version"] = json!("1.0");
    v["tenant_id"] = json!(tenant.as_str());
    v["revision"] = json!(1);
    v["status"] = json!("open");
    v["analysis_state"] = v
        .get("analysis_state")
        .cloned()
        .unwrap_or(json!("not_requested"));
    serde_json::from_value(v).map_err(err)
}

pub async fn seed_scenario(
    store: &Store,
    fake: &FakeControlPlane,
    tenant: &TenantId,
    users: &[SeedUser],
) -> Result<SeedSummary, String> {
    let now = store.clock().now();
    let at = |mins: i64| now - chrono::Duration::minutes(mins);
    let hasher = PasswordHasher::new(PasswordParams::insecure_for_tests());

    {
        use crate::control::{ExternalLink, LinkPurpose};
        let link = |purpose, label: &str, url: &str| ExternalLink {
            purpose,
            label: label.into(),
            url_template: url.into(),
        };
        fake.set_external_links(vec![
            link(
                LinkPurpose::Logs,
                "Logs in Kibana",
                "https://kibana.example.internal/app/discover#/?_g=(time:(from:'{from}',to:'{to}'))&_a=(query:(query:'host:{entity_id}'))",
            ),
            link(
                LinkPurpose::Traces,
                "Traces in Jaeger",
                "http://127.0.0.1:16686/search?service={source_id}&start={from_ms}000&end={to_ms}000",
            ),
            link(
                LinkPurpose::Metrics,
                "Metrics in Grafana",
                "https://grafana.example.internal/d/hosts?var-host={entity_id}&from={from_ms}&to={to_ms}",
            ),
            link(
                LinkPurpose::Logs,
                "Invalid (plain http)",
                "http://logs.example.org/?q={entity_id}",
            ),
        ]);
    }

    fake.add_external_assertion(
        "fnd_fixture_net_1",
        crate::control::ExternalAssertion {
            at: at(8),
            channel: "returned_event".into(),
            output: "local-workflow".into(),
            asserted_status: "resolved".into(),
            revision: 1,
            applied: false,
            reason: Some("protected finding (high severity): needs operator confirmation".into()),
        },
    );

    for (i, u) in users.iter().enumerate() {
        let hash = hasher
            .hash(&u.password)
            .await
            .map_err(|e| e.message.clone())?;
        let mut tx = store.begin_write_as("fixtures").await.map_err(err)?;
        if i == 0 {
            Users::create_initial_administrator(&mut tx, tenant, &u.username, &hash)
                .await
                .map_err(err)?;
        } else {
            Users::create(
                &mut tx,
                tenant,
                &NewUser {
                    username: u.username.clone(),
                    password_hash: hash,
                    role: u.role,
                },
                "fixture",
            )
            .await
            .map_err(err)?;
        }
        tx.commit().await.map_err(err)?;
    }

    fake.seed_document(
        json!({
            "sources": [{"id": "zeek-office", "type": "jsonl", "path": "/var/log/zeek/conn.log", "enabled": true}],
            "outputs": [{"id": "local-workflow", "type": "webhook", "url": "https://hooks.example.internal/sfd",
                          "signing_key": "secret://vault/sfd/webhook", "enabled": true}],
            "monitors": [],
            "packs": {"network-security": {"enabled": true, "config": {}}}
        }),
        "fixture",
    )
    .await
    .map_err(|e| e.to_string())?;
    fake.add_source_view(SourceView {
        id: "node-metrics".into(),
        source_type: "prometheus".into(),
        mode: SourceMode::Federated,
        enabled: true,
        state: ComponentState::Degraded,
        last_event_at: Some(at(180)),
        events_per_second: Some(0.0),
        lag_seconds: Some(10_800.0),
        events_accepted: 1200,
        records_rejected: 3,
        restarts: 2,
        failing: true,
        last_error: Some("connection refused (prometheus.internal:9090)".into()),
        kinds: vec!["metrics.node".into()],
        classification: "internal".into(),
        idle: false,
        idle_since: None,
        config: json!({"id": "node-metrics", "type": "prometheus", "endpoint": "http://prometheus.internal:9090"}),
    });
    fake.add_source_view(SourceView {
        id: "branch-office-syslog".into(),
        source_type: "syslog".into(),
        mode: SourceMode::Live,
        enabled: true,
        state: ComponentState::Running,
        last_event_at: Some(at(95)),
        events_per_second: Some(0.0),
        lag_seconds: None,
        events_accepted: 48_210,
        records_rejected: 0,
        restarts: 0,
        failing: false,
        last_error: None,
        kinds: vec!["log.syslog".into()],
        classification: "internal".into(),
        idle: true,
        idle_since: Some(at(90)),
        config: json!({"id": "branch-office-syslog", "type": "syslog", "listen": "0.0.0.0:6514"}),
    });

    let entities: Vec<Entity> = vec![
        serde_json::from_value(json!({"schema_version": "1.0", "tenant_id": tenant.as_str(), "type": "host", "id": "host_042",
            "first_seen": at(600), "last_seen": at(5), "attributes": {"hostname": "db-01"}})).map_err(err)?,
        serde_json::from_value(json!({"schema_version": "1.0", "tenant_id": tenant.as_str(), "type": "node", "id": "gpu-node-7",
            "first_seen": at(600), "last_seen": at(5), "attributes": {"rack": "r3"}})).map_err(err)?,
    ];
    let observation: Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_fixture_001", "tenant_id": tenant.as_str(),
        "detector_id": "outbound-volume", "detector_version": "1", "window": {"start": at(70), "end": at(60)},
        "entities": [{"type": "host", "id": "host_042"}], "signal_type": "baseline.deviation", "score": 0.97,
        "evidence_refs": ["ev_fixture_001"], "dedupe_key": "fixture:obs:1", "created_at": at(59),
        "observed_value": 52_000_000, "expected_value": 4_000_000, "pack_id": "network-security"
    })).map_err(err)?;
    let evidence: Vec<Evidence> = vec![
        serde_json::from_value(json!({"schema_version": "1.0", "evidence_id": "ev_fixture_001", "tenant_id": tenant.as_str(),
            "source_id": "zeek-office", "reference": {"kind": "observation", "observation_id": "obs_fixture_001"},
            "retrieved_at": at(59), "classification": "internal", "availability": "available",
            "excerpt": {"content": {"dst": "203.0.113.50", "bytes_out": 52_000_000, "note": "<script>alert(1)</script>"}}})).map_err(err)?,
        serde_json::from_value(json!({"schema_version": "1.0", "evidence_id": "ev_fixture_002", "tenant_id": tenant.as_str(),
            "source_id": "zeek-office", "reference": {"kind": "event", "event_id": "evt_fixture_secret"},
            "retrieved_at": at(58), "classification": "restricted", "availability": "available",
            "excerpt": {"content": {"user": "alice", "payload": "restricted excerpt"}}})).map_err(err)?,
        serde_json::from_value(json!({"schema_version": "1.0", "evidence_id": "ev_fixture_003", "tenant_id": tenant.as_str(),
            "source_id": "node-metrics", "reference": {"kind": "event", "event_id": "evt_fixture_old"},
            "retrieved_at": at(300), "classification": "internal", "availability": "available",
            "source_expires_at": at(10)})).map_err(err)?,
    ];

    let findings = vec![
        finding(
            tenant,
            json!({"finding_id": "fnd_fixture_net_1", "pack_id": "network-security",
            "type": "security.suspected_data_exfiltration", "title": "Unusual outbound data transfer from db-01",
            "summary": "Outbound volume is 13x the host's baseline.", "severity": "high",
            "confidence": {"level": "medium", "calibrated": false}, "entities": [{"type": "host", "id": "host_042"}],
            "first_observed_at": at(70), "last_observed_at": at(60), "facts": [{"claim": "Outbound volume exceeded the baseline.", "evidence_refs": ["ev_fixture_001"]}],
            "hypotheses": [{"claim": "Possible unauthorised transfer", "status": "unconfirmed", "evidence_refs": ["ev_fixture_002"]}],
            "recommended_actions": ["Review destination ownership."], "evidence_refs": ["ev_fixture_001", "ev_fixture_002"],
            "dedupe_key": "fixture:net:1", "classification": "internal", "created_at": at(59), "analysis_state": "complete"}),
        )?,
        finding(
            tenant,
            json!({"finding_id": "fnd_fixture_net_2", "pack_id": "network-security",
            "type": "security.new_destination", "title": "New external destination contacted",
            "summary": "First contact with 198.51.100.23.", "severity": "low",
            "confidence": {"level": "high", "calibrated": false}, "entities": [{"type": "host", "id": "host_042"}],
            "first_observed_at": at(40), "last_observed_at": at(40), "evidence_refs": [],
            "dedupe_key": "fixture:net:2", "classification": "internal", "created_at": at(39), "analysis_state": "incomplete"}),
        )?,
        finding(
            tenant,
            json!({"finding_id": "fnd_fixture_infra_1", "pack_id": "compute-infrastructure",
            "type": "infrastructure.degraded_node", "title": "GPU node throughput degraded",
            "summary": "Inference throughput on gpu-node-7 dropped 60% below baseline.", "severity": "critical",
            "confidence": {"level": "high", "calibrated": false}, "entities": [{"type": "node", "id": "gpu-node-7"}],
            "first_observed_at": at(30), "last_observed_at": at(20), "evidence_refs": ["ev_fixture_003"],
            "dedupe_key": "fixture:infra:1", "classification": "internal", "created_at": at(19), "analysis_state": "pending"}),
        )?,
        finding(
            tenant,
            json!({"finding_id": "fnd_fixture_infra_2", "pack_id": "compute-infrastructure",
            "type": "infrastructure.resource_contention", "title": "Memory contention on gpu-node-7",
            "summary": "Sustained memory pressure.", "severity": "medium",
            "confidence": {"level": "low", "calibrated": false}, "entities": [{"type": "node", "id": "gpu-node-7"}],
            "first_observed_at": at(15), "last_observed_at": at(12), "evidence_refs": [],
            "dedupe_key": "fixture:infra:2", "classification": "internal", "created_at": at(11), "analysis_state": "denied"}),
        )?,
    ];

    let mut tx = store.begin_write_as("fixtures").await.map_err(err)?;
    for e in &entities {
        Entities::upsert(&mut tx, tenant, e).await.map_err(err)?;
    }
    Observations::insert(&mut tx, tenant, &observation)
        .await
        .map_err(err)?;
    for e in &evidence {
        EvidenceStore::insert(&mut tx, tenant, e)
            .await
            .map_err(err)?;
    }
    for f in &findings {
        Findings::create(&mut tx, tenant, f).await.map_err(err)?;
    }
    let sink = SinkId::new("local-workflow").map_err(err)?;
    Outbox::enqueue(
        &mut tx,
        tenant,
        &NewDelivery {
            sink_id: sink.clone(),
            finding_id: findings[0].finding_id.clone(),
            revision: 1,
            event_type: "finding.created".into(),
            event_id: "fev_fixture_dead".into(),
            idempotency_key: IdempotencyKey::new("fixture:delivery:1").map_err(err)?,
            payload: json!({}),
        },
    )
    .await
    .map_err(err)?;
    let claimed = Outbox::claim(
        &mut tx,
        tenant,
        "fixture",
        Some(&sink),
        chrono::Duration::minutes(1),
        1,
    )
    .await
    .map_err(err)?;
    if let Some(lease) = claimed.first().and_then(|d| d.lease.clone()) {
        Outbox::dead_letter(
            &mut tx,
            tenant,
            "fev_fixture_dead",
            &lease,
            "permanent: HTTP 400 from destination",
        )
        .await
        .map_err(err)?;
    }
    tx.commit().await.map_err(err)?;
    let classified = seed_classified(store, tenant, &at).await?;

    Ok(SeedSummary {
        findings: findings.iter().map(|f| f.finding_id.to_string()).collect(),
        evidence: evidence.iter().map(|e| e.evidence_id.to_string()).collect(),
        dead_delivery: "fev_fixture_dead".into(),
        stale_source: "node-metrics".into(),
        classified,
    })
}

async fn seed_classified(
    store: &Store,
    tenant: &TenantId,
    at: &dyn Fn(i64) -> chrono::DateTime<chrono::Utc>,
) -> Result<ClassifiedSummary, String> {
    use sfd_contracts::Classification;
    use sfd_state::{ChangeFeed, NewChange, Role};
    let entity: Entity = serde_json::from_value(
        json!({"schema_version": "1.0", "tenant_id": tenant.as_str(),
        "type": "host", "id": "hr-payroll-01", "first_seen": at(400), "last_seen": at(3),
        "classification": "restricted", "attributes": {"department": "payroll", "owner": "j.doe"}}),
    )
    .map_err(err)?;
    let observation: Observation = serde_json::from_value(json!({
        "schema_version": "1.0", "observation_id": "obs_fixture_restricted", "tenant_id": tenant.as_str(),
        "detector_id": "outbound-volume", "detector_version": "1", "window": {"start": at(50), "end": at(45)},
        "entities": [{"type": "host", "id": "hr-payroll-01"}], "signal_type": "baseline.deviation", "score": 0.99,
        "evidence_refs": ["ev_fixture_restricted"], "dedupe_key": "fixture:obs:restricted", "created_at": at(44),
        "observed_value": 9_100_000_000u64, "expected_value": 30_000_000, "pack_id": "network-security",
        "classification": "restricted"
    }))
    .map_err(err)?;
    let evidence: Evidence = serde_json::from_value(json!({"schema_version": "1.0", "evidence_id": "ev_fixture_restricted",
        "tenant_id": tenant.as_str(), "source_id": "zeek-office",
        "reference": {"kind": "observation", "observation_id": "obs_fixture_restricted"},
        "retrieved_at": at(44), "classification": "restricted", "availability": "available",
        "excerpt": {"content": {"src": "hr-payroll-01", "dst": "198.51.100.77", "file": "payroll-2026-12.xlsx"}}}))
    .map_err(err)?;
    let restricted = finding(
        tenant,
        json!({"finding_id": "fnd_fixture_restricted_1", "pack_id": "network-security",
        "type": "security.suspected_data_exfiltration", "title": "Payroll export sent to an unknown host",
        "summary": "hr-payroll-01 sent 9.1 GB, including payroll-2026-12.xlsx, to 198.51.100.77.",
        "severity": "critical", "confidence": {"level": "medium", "calibrated": false},
        "entities": [{"type": "host", "id": "hr-payroll-01"}, {"type": "host", "id": "jump-host-02"}],
        "first_observed_at": at(50), "last_observed_at": at(45), "evidence_refs": ["ev_fixture_restricted"],
        "facts": [{"claim": "hr-payroll-01 sent 9.1 GB to 198.51.100.77.", "evidence_refs": ["ev_fixture_restricted"]}],
        "dedupe_key": "fixture:net:restricted", "classification": "restricted", "created_at": at(44),
        "analysis_state": "complete"}),
    )?;
    let confidential = finding(
        tenant,
        json!({"finding_id": "fnd_fixture_confidential_1", "pack_id": "network-security",
        "type": "security.suspected_data_exfiltration", "title": "Unusual upload from the finance VPN pool",
        "summary": "A finance VPN client uploaded 2 GB to a file-sharing service.",
        "severity": "high", "confidence": {"level": "low", "calibrated": false},
        "entities": [{"type": "host", "id": "vpn-finance-12"}],
        "first_observed_at": at(35), "last_observed_at": at(33), "evidence_refs": [],
        "dedupe_key": "fixture:net:confidential", "classification": "confidential", "created_at": at(32),
        "analysis_state": "not_requested"}),
    )?;
    let jump: Entity = serde_json::from_value(
        json!({"schema_version": "1.0", "tenant_id": tenant.as_str(),
        "type": "host", "id": "jump-host-02", "first_seen": at(900), "last_seen": at(2),
        "classification": "internal", "attributes": {"role": "bastion"}}),
    )
    .map_err(err)?;
    let mut tx = store.begin_write_as("fixtures").await.map_err(err)?;
    Entities::upsert(&mut tx, tenant, &entity)
        .await
        .map_err(err)?;
    Entities::upsert(&mut tx, tenant, &jump)
        .await
        .map_err(err)?;
    Observations::insert(&mut tx, tenant, &observation)
        .await
        .map_err(err)?;
    EvidenceStore::insert(&mut tx, tenant, &evidence)
        .await
        .map_err(err)?;
    for (f, c) in [
        (&restricted, Classification::Restricted),
        (&confidential, Classification::Confidential),
    ] {
        Findings::create(&mut tx, tenant, f).await.map_err(err)?;
        ChangeFeed::append_classified(
            &mut tx,
            tenant,
            &NewChange {
                kind: "finding.created".into(),
                subject_type: "finding".into(),
                subject_id: f.finding_id.to_string(),
                revision: Some(1),
                pack_id: Some(f.pack_id.clone()),
                severity: Some(f.severity),
                status: Some("open".into()),
                entities: f.entities.clone(),
                min_role: Role::Viewer,
                detail: json!({}),
            },
            c,
        )
        .await
        .map_err(err)?;
    }
    ChangeFeed::append_classified(
        &mut tx,
        tenant,
        &NewChange {
            kind: "entity.updated".into(),
            subject_type: "entity".into(),
            subject_id: "hr-payroll-01".into(),
            revision: None,
            pack_id: None,
            severity: None,
            status: None,
            entities: vec![entity.entity_ref()],
            min_role: Role::Viewer,
            detail: json!({}),
        },
        Classification::Restricted,
    )
    .await
    .map_err(err)?;
    tx.commit().await.map_err(err)?;
    Ok(ClassifiedSummary {
        restricted_finding: "fnd_fixture_restricted_1".into(),
        restricted_observation: "obs_fixture_restricted".into(),
        restricted_entity: "host/hr-payroll-01".into(),
        restricted_evidence: "ev_fixture_restricted".into(),
        confidential_finding: "fnd_fixture_confidential_1".into(),
        markers: [
            ("restricted", RESTRICTED_MARKER),
            ("confidential", CONFIDENTIAL_MARKER),
            ("restricted_association", RESTRICTED_ASSOCIATION_MARKER),
        ]
        .into_iter()
        .collect(),
    })
}

/// What [`seed_analysis`] created.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnalysisSummary {
    pub completed: String,
    pub waiting_for_approval: String,
    pub incomplete: String,
    pub denied: String,
    pub pending_approval: String,
    pub restricted: String,
}

pub async fn seed_analysis(
    store: &Store,
    plane: &crate::testing::FakeAnalysisPlane,
    tenant: &TenantId,
) -> Result<AnalysisSummary, String> {
    use sfd_contracts::escalation::EscalationDecisionKind as K;
    use sfd_contracts::{Classification, InvestigationStatus as S};
    let e = |e: crate::ControlError| e.to_string();
    let completed = plane
        .seed(Some("fnd_fixture_net_1"), S::Completed, "complete", None)
        .await
        .map_err(e)?;
    plane
        .seed_escalation(
            &completed,
            "model",
            K::Approved,
            "Cross-source correlation needed: flows and DNS disagree.",
            Classification::Internal,
        )
        .await
        .map_err(e)?;
    plane.add_assessment(
        &completed,
        "Volume matches the nightly backup window; recorded as an unconfirmed assessment.",
        Some(Classification::Internal),
    );
    let contribution: sfd_investigation::model::Contribution = serde_json::from_value(json!({
        "at": store.clock().now(),
        "stage": "triage",
        "call": 1,
        "model": "dc/large",
        "classification": "internal",
        "model_written": true,
        "facts_kept": [
            {"claim": "host_42 sent 4.2 GB to 203.0.113.7 between 02:10 and 02:40 UTC.",
             "evidence_refs": ["ev_fixture_001"]}
        ],
        "facts_demoted": [
            {"claim": "The destination belongs to a known file-sharing service.",
             "status": "unconfirmed", "reason": "the citation did not resolve to evidence"}
        ],
        "hypotheses_added": [
            {"claim": "The transfer is the nightly backup sent to a new provider.", "status": "unconfirmed"},
            {"claim": "Data is being staged for exfiltration.", "status": "supported",
             "evidence_refs": ["ev_fixture_001"]}
        ],
        "severity_proposed": "high",
        "severity_applied": "medium",
        "uncertainty": "No DNS evidence for the destination; backup schedule not confirmed.",
        "confidence_applied": "medium",
        "summary_applied": true,
        "recommended_actions_kept": ["Confirm the backup destination with the storage team."],
        "dropped": ["recommended_actions[1] (not operator-facing)"],
        "adjustments": ["hypothesis status `confirmed` capped at `supported` (model output is unverified)"]
    }))
    .map_err(|e| e.to_string())?;
    plane.add_contribution(&completed, contribution);
    let restricted = plane
        .seed(
            Some("fnd_fixture_restricted_1"),
            S::Completed,
            "complete",
            None,
        )
        .await
        .map_err(e)?;
    let restricted_contribution: sfd_investigation::model::Contribution =
        serde_json::from_value(json!({
            "at": store.clock().now(), "stage": "triage", "call": 1, "model": "dc/large",
            "classification": "restricted", "model_written": true,
            "facts_kept": [{"claim": "hr-payroll-01 sent 9.1 GB to 198.51.100.77.",
                            "evidence_refs": ["ev_fixture_restricted"]}],
            "facts_demoted": [],
            "hypotheses_added": [{"claim": "Payroll data is being exfiltrated by j.doe's workstation.",
                                  "status": "supported", "evidence_refs": ["ev_fixture_restricted"]}],
            "severity_proposed": "critical", "severity_applied": "critical",
            "uncertainty": "The destination owner is unknown.", "summary_applied": true,
            "recommended_actions_kept": ["Isolate hr-payroll-01 and contact j.doe's manager."],
            "dropped": [],
            "adjustments": ["hypothesis status `confirmed` capped at `supported` (model output is unverified)"]
        }))
        .map_err(|e| e.to_string())?;
    plane.add_contribution(&restricted, restricted_contribution);
    plane.add_note(&restricted, "Investigated the payroll export (restricted).");
    let waiting = plane
        .seed(Some("fnd_fixture_infra_1"), S::Waiting, "pending", None)
        .await
        .map_err(e)?;
    let approval = plane
        .seed_escalation(
            &waiting,
            "model",
            K::ApprovalRequired,
            "The local model cannot explain the throughput drop; the hosted model is requested.",
            Classification::Internal,
        )
        .await
        .map_err(e)?;
    let incomplete = plane
        .seed(
            Some("fnd_fixture_net_2"),
            S::Completed,
            "incomplete",
            Some("model_abstained"),
        )
        .await
        .map_err(e)?;
    let denied = plane
        .seed(
            Some("fnd_fixture_infra_2"),
            S::Completed,
            "denied",
            Some("escalation_denied"),
        )
        .await
        .map_err(e)?;
    plane
        .seed_escalation(
            &denied,
            "model",
            K::Denied,
            "Hosted analysis requested for restricted telemetry.",
            Classification::Restricted,
        )
        .await
        .map_err(e)?;

    let now = store.clock().now();
    let mut tx = store.begin_write_as("fixtures").await.map_err(err)?;
    let mut n = 0u32;
    for (provider, zone, model, role) in [
        ("local", "local", "small", "classifier"),
        ("dc", "private_datacentre", "large", "investigator"),
    ] {
        for h in 0..12i64 {
            n += 1;
            let outcome = if h % 5 == 4 { "failed" } else { "succeeded" };
            let input = 1200 + h as u64 * 10;
            let output = if outcome == "failed" { 0 } else { 90 };
            // The local model is not priced: no estimate (`null`), never a made-up 0.
            let cost = (provider == "dc").then(|| input * 3 + output * 15);
            let row: sfd_state::UsageRow = serde_json::from_value(json!({
                "attempt_id": format!("att_fixture{n:04}"),
                "at": now - chrono::Duration::minutes(h * 20 + 5),
                "provider_id": provider, "model": model, "trust_zone": zone, "role": role,
                "call_kind": "generate", "pack_id": "network-security", "priority": "routine",
                "outcome": outcome, "error_kind": if outcome == "failed" { Some("timeout") } else { None },
                "input_tokens": input, "output_tokens": output, "estimated_cost": cost,
                "latency_ms": 300 + h as u64 * 40, "queue_ms": 15, "config_revision": "1",
                "scope": completed, "record": {"note": "fixture"}
            }))
            .map_err(err)?;
            sfd_state::InferenceUsage::insert(&mut tx, tenant, &row)
                .await
                .map_err(err)?;
        }
    }
    tx.commit().await.map_err(err)?;
    Ok(AnalysisSummary {
        completed,
        waiting_for_approval: waiting,
        incomplete,
        denied,
        pending_approval: approval,
        restricted,
    })
}
