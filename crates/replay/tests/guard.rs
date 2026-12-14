//! The loop guard in replay equals the live JSONL source with the same guard: same events (apart
//! from `ingest_time`), same `sfd.origin` flags, same returned findings.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};
use sfd_contracts::{EventKind, FindingId, SourceId, TenantId};
use sfd_core::source::{SharedEventSink, Source, SourceContext};
use sfd_core::{EntityActivity, EventProcessor};
use sfd_ingest::loop_guard::ExternalRefMatch;
use sfd_ingest::{
    ExternalRefLookup, JsonlConfig, JsonlMode, JsonlSource, LoopGuard, MappingConfig,
    OtlpMappingConfig, ReconcileError, ReconciliationSink, RecordFormat, ReturnedFinding,
};
use sfd_replay::{
    EventRecorder, LoopGuardSpec, OtlpJsonInput, PinnedFile, ProcessorPin, RawFixtureInput,
    RecordedRefMatch, ReplayInput, ReplayManifest, ReplayOptions, RunEnd, start_replay,
};
use support::*;
use tokio_util::sync::CancellationToken;

const DEP: &str = "dep-a";

fn ts(secs: i64) -> String {
    (t0() + chrono::Duration::seconds(secs)).to_rfc3339()
}

fn json_mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "kind", "default": "webhook.event"},
        "event_time": {"field": "time"},
        "entities": [{"type": "host", "field": "host"}],
        "identity": {"basis": "offset"},
        "external_ref_field": "ticket"
    }))
    .unwrap()
}

fn cloud_event(
    id: &str,
    dep: &str,
    finding: &str,
    rev: u64,
    secs: i64,
    kind: Option<&str>,
) -> Value {
    let mut v = json!({
        "specversion": "1.0", "id": id, "type": "finding.updated",
        "source": format!("/sfd/deployments/{dep}/tenants/tenant_a"),
        "subject": finding, "sfdrevision": rev, "sfdtenant": "tenant_a", "time": ts(secs),
        "data": {"event_type": "finding.updated", "tenant_id": "tenant_a",
                 "origin": {"deployment_id": dep, "finding_id": finding, "revision": rev}}
    });
    if let Some(k) = kind {
        v["kind"] = json!(k);
    }
    v
}

fn json_lines() -> Vec<String> {
    let mut forged = cloud_event("ce-4", DEP, "fnd_004", 1, 40, None);
    forged["subject"] = json!("fnd_999");
    [
        json!({"id": "t-1", "kind": "auth.login", "time": ts(10), "host": "h01"}),
        cloud_event("ce-2", DEP, "fnd_002", 3, 20, None),
        cloud_event("ce-3", "dep-b", "fnd_003", 1, 30, None),
        forged,
        cloud_event("ce-5", DEP, "fnd_005", 2, 50, Some("security.alert")),
        json!({"id": "t-6", "kind": "ticket.update", "time": ts(60), "ticket": "INC-7", "host": "h02"}),
        json!({"id": "t-7", "kind": "ticket.update", "time": ts(70), "ticket": "INC-8", "host": "h02"}),
        json!({"id": "t-8", "kind": "auth.login", "time": ts(80), "host": "h01"}),
    ]
    .iter()
    .map(|v| v.to_string())
    .collect()
}

fn ns(secs: i64) -> String {
    ((t0().timestamp() + secs) * 1_000_000_000).to_string()
}

fn otlp_lines() -> Vec<String> {
    let kv = |k: &str, v: Value| json!({"key": k, "value": v});
    let s = |x: &str| json!({"stringValue": x});
    let i = |x: i64| json!({"intValue": x.to_string()});
    let own = json!({"resourceLogs": [{
        "resource": {"attributes": [kv("sfd.deployment.id", s(DEP)), kv("sfd.tenant.id", s("tenant_a"))]},
        "scopeLogs": [{"scope": {"name": "sfd.findings"}, "logRecords": [
            {"timeUnixNano": ns(15), "eventName": "sfd.finding.updated",
             "body": s("finding updated"),
             "attributes": [kv("sfd.origin.deployment_id", s(DEP)), kv("sfd.origin.finding_id", s("fnd_010")),
                            kv("sfd.origin.revision", i(4)), kv("sfd.finding.id", s("fnd_010")),
                            kv("sfd.finding.revision", i(4)), kv("sfd.event.type", s("finding.updated"))]}
        ]}]
    }]});
    let ordinary = json!({"resourceLogs": [{
        "resource": {"attributes": [kv("host.name", s("node-1"))]},
        "scopeLogs": [{"logRecords": [
            {"timeUnixNano": ns(25), "body": s("disk almost full"), "attributes": [kv("log.record.uid", s("u-1"))]},
            {"body": s("no time at all"), "attributes": [kv("log.record.uid", s("u-3"))]},
            {"timeUnixNano": ns(26), "body": s("forged"), "attributes": [
                kv("log.record.uid", s("u-2")), kv("sfd.origin.deployment_id", s(DEP)),
                kv("sfd.origin.finding_id", s("fnd_011")), kv("sfd.origin.revision", i(1))]}
        ]}]
    }]});
    vec![own.to_string(), ordinary.to_string()]
}

#[derive(Default)]
struct LiveReturned(Mutex<Vec<ReturnedFinding>>);

#[async_trait]
impl ReconciliationSink for LiveReturned {
    async fn reconcile(&self, r: ReturnedFinding) -> Result<(), ReconcileError> {
        self.0.lock().unwrap().push(r);
        Ok(())
    }
}

struct LiveLookup;

#[async_trait]
impl ExternalRefLookup for LiveLookup {
    async fn find_by_external_ref(
        &self,
        _tenant: &TenantId,
        r: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        Ok((r == "INC-7").then(|| ExternalRefMatch {
            finding_id: FindingId::new("fnd_007").unwrap(),
            revision: Some(1),
        }))
    }
}

fn protected() -> EventKind {
    EventKind::new("security.alert").unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guarded_replay_equals_the_guarded_live_jsonl_source() {
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("webhook.jsonl");
    let otlp_path = dir.path().join("collector.jsonl");
    std::fs::write(&json_path, json_lines().join("\n") + "\n").unwrap();
    std::fs::write(&otlp_path, otlp_lines().join("\n") + "\n").unwrap();
    let json_source = SourceId::new("webhook-in").unwrap();
    let otlp_source = SourceId::new("otel-in").unwrap();

    let live = Live::start(
        None,
        t0() + chrono::Duration::hours(2),
        dir.path().join("live.archive.jsonl"),
    )
    .await;
    let returned = Arc::new(LiveReturned::default());
    let guard = LoopGuard::new(DEP)
        .protect_kinds([protected()])
        .with_external_refs(Arc::new(LiveLookup))
        .with_reconciliation(returned.clone());
    let mut accepted = 0;
    let mut live_rejections = Vec::new();
    for (source, path, format) in [
        (
            json_source.clone(),
            &json_path,
            RecordFormat::Json(Box::new(json_mapping())),
        ),
        (
            otlp_source.clone(),
            &otlp_path,
            RecordFormat::OtlpJson(OtlpMappingConfig::default()),
        ),
    ] {
        let src = JsonlSource::new(
            source,
            JsonlConfig {
                path: path.clone(),
                mode: JsonlMode::Bounded,
                poll_interval_ms: 250,
                format,
                limits: Default::default(),
                retry: Default::default(),
                lines: Default::default(),
                log_type_field: None,
            },
        )
        .unwrap()
        .with_loop_guard(guard.clone());
        let metrics = src.metrics();
        let ctx = SourceContext {
            tenant_id: tenant(),
            clock: live.shared_clock.clone(),
            default_classification: default_classification(),
            resume: Vec::new(),
            shutdown: CancellationToken::new(),
        };
        let sink: SharedEventSink = live.sink.clone();
        Box::new(src).run(ctx, sink).await.unwrap();
        accepted += metrics.snapshot().events_accepted;
        live_rejections.extend(
            metrics
                .recent_rejections()
                .into_iter()
                .map(|r| (r.location.to_string(), r.reason)),
        );
    }
    let live = live.finish_sources(accepted, 0, 2).await;

    let mut spec = LoopGuardSpec::new(DEP);
    spec.protect_kinds.insert(protected());
    spec.external_refs.insert(
        "INC-7".into(),
        Some(RecordedRefMatch {
            finding_id: FindingId::new("fnd_007").unwrap(),
            revision: Some(1),
        }),
    );
    spec.external_refs.insert("INC-8".into(), None);
    let mut otlp = OtlpJsonInput::new(
        otlp_source.clone(),
        PinnedFile::pin(&otlp_path).unwrap(),
        OtlpMappingConfig::default(),
    );
    otlp.default_classification = default_classification();
    let mut m = ReplayManifest::new(
        tenant(),
        vec![
            ReplayInput::RawFixture(Box::new(RawFixtureInput {
                source_id: json_source.clone(),
                fixture: PinnedFile::pin(&json_path).unwrap(),
                mapping: json_mapping(),
                default_classification: default_classification(),
                ingest_delay_ms: None,
                max_line_bytes: 1024 * 1024,
            })),
            ReplayInput::OtlpJson(Box::new(otlp)),
        ],
    );
    m.lateness = watermark_config();
    m.clock.end = RunEnd::AllIdle;
    m.loop_guard = Some(spec);
    m.processors = vec![
        ProcessorPin::new("entity_activity", "1"),
        ProcessorPin::new("recorder:r", "1"),
    ];
    m.digest_namespaces = vec![EntityActivity::NAMESPACE.into()];
    let reparsed = ReplayManifest::from_json(&serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(reparsed.hash(), m.hash());
    let recorder = Arc::new(EventRecorder::new("r").unwrap());
    let processors: Vec<Arc<dyn EventProcessor>> =
        vec![Arc::new(EntityActivity::new()), recorder.clone()];
    let run = start_replay(&m, processors, ReplayOptions::default())
        .await
        .unwrap();
    let rec = recorder
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let report = run.close().await.unwrap();

    let by_id = |events: Vec<sfd_contracts::Event>| -> BTreeMap<String, sfd_contracts::Event> {
        events
            .iter()
            .map(|e| (e.event_id.to_string(), without_ingest(e)))
            .collect()
    };
    let live_events = by_id(
        live.recording
            .events
            .iter()
            .map(|c| c.event.clone())
            .collect(),
    );
    let replay_events = by_id(rec.events.iter().map(|c| c.event.clone()).collect());
    assert_eq!(live_events, replay_events);
    assert_eq!(
        live.entity_digest,
        report.state_digests[EntityActivity::NAMESPACE]
    );
    let flags = |events: &BTreeMap<String, sfd_contracts::Event>| -> BTreeMap<String, String> {
        events
            .iter()
            .filter_map(|(id, e)| {
                e.attributes
                    .get("sfd.origin")
                    .and_then(|f| f.get("status"))
                    .and_then(Value::as_str)
                    .map(|s| (id.clone(), s.to_owned()))
            })
            .collect()
    };
    let replay_flags = flags(&replay_events);
    assert_eq!(flags(&live_events), replay_flags);
    let mut statuses: Vec<&str> = replay_flags.values().map(String::as_str).collect();
    statuses.sort_unstable();
    statuses.dedup();
    assert_eq!(statuses, ["foreign", "own_protected_kind", "unverified"]);

    let mut live_returned: Vec<(String, Option<u64>, bool, Option<String>)> = returned
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r.finding_id.to_string(),
                r.revision,
                r.suppressed,
                r.external_ref.clone(),
            )
        })
        .collect();
    live_returned.sort();
    let g = report.loop_guard.as_ref().unwrap();
    let mut replay_returned: Vec<(String, Option<u64>, bool, Option<String>)> = g
        .findings
        .iter()
        .map(|r| {
            (
                r.finding_id.to_string(),
                r.revision,
                r.suppressed,
                r.external_ref.clone(),
            )
        })
        .collect();
    replay_returned.sort();
    assert_eq!(live_returned, replay_returned);
    assert_eq!(
        replay_returned,
        [
            ("fnd_002".into(), Some(3), true, None),
            ("fnd_005".into(), Some(2), false, None),
            ("fnd_007".into(), Some(1), true, Some("INC-7".into())),
            ("fnd_010".into(), Some(4), true, None),
        ]
    );
    let shapes: Vec<&str> = g.findings.iter().map(|f| f.shape.as_str()).collect();
    assert!(shapes.contains(&"cloud_event") && shapes.contains(&"otlp_log"));
    assert!(shapes.contains(&"external_ref"));
    assert_eq!((g.returned, g.suppressed, g.protected), (4, 3, 1));
    assert!(g.foreign >= 1 && g.unverified >= 2);
    assert_eq!(replay_events.len() as u64, report.counts.events_accepted);
    assert_eq!(report.counts.records_rejected, 1);
    let replay_rejections: Vec<(String, String)> = report
        .rejections
        .iter()
        .map(|r| (r.item.clone().unwrap(), r.reason.clone()))
        .collect();
    assert_eq!(replay_rejections, live_rejections);
    assert!(
        replay_rejections[0].0.starts_with("line@"),
        "{replay_rejections:?}"
    );

    let mut am = ReplayManifest::new(
        tenant(),
        vec![ReplayInput::RecordedEvents(
            sfd_replay::RecordedEventsInput {
                archive: PinnedFile::pin(&live.archive_path).unwrap(),
            },
        )],
    );
    am.lateness = watermark_config();
    am.loop_guard = m.loop_guard.clone();
    am.processors = vec![ProcessorPin::new("recorder:a", "1")];
    let arec = Arc::new(EventRecorder::new("a").unwrap());
    let run = start_replay(&am, vec![arec.clone()], ReplayOptions::default())
        .await
        .unwrap();
    let archived = arec
        .committed(run.sandbox().store(), &tenant())
        .await
        .unwrap();
    let areport = run.close().await.unwrap();
    assert_eq!(
        archived.events.iter().map(|c| &c.event).collect::<Vec<_>>(),
        live.recording
            .events
            .iter()
            .map(|c| &c.event)
            .collect::<Vec<_>>()
    );
    let ag = areport.loop_guard.unwrap();
    assert_eq!((ag.returned, ag.foreign, ag.unverified), (0, 0, 0));
    // And a guard cannot name an archive's source.
    let mut bad = am.clone();
    bad.loop_guard.as_mut().unwrap().sources.insert(json_source);
    assert!(bad.validate().is_err());
}
