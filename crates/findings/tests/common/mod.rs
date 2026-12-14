#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::{
    Classification, DedupeKey, DetectorId, EntityId, EntityType, EvidenceId, ManualClock,
    Observation, ObservationId, SchemaVersion, Severity, SharedClock, SignalType, SinkId, TenantId,
};
use sfd_findings::{FindingEngine, FindingPolicy, PolicySet, RoutingPolicy, SinkRoute, Timer};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use sfd_state::{Outbox, OutboxFilter, Store};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub fn tenant() -> TenantId {
    TenantId::new("tenant-a").unwrap()
}

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn mins(m: i64) -> chrono::Duration {
    chrono::Duration::minutes(m)
}

pub async fn store_at(start: DateTime<Utc>) -> (Store, ManualClock) {
    let clock = ManualClock::new(start);
    let shared: SharedClock = Arc::new(clock.clone());
    (Store::open_temporary(shared).await.unwrap(), clock)
}

pub async fn store() -> (Store, ManualClock) {
    store_at(clock_start()).await
}

pub fn clock_start() -> DateTime<Utc> {
    t0() + chrono::Duration::days(1)
}

pub fn ns(pack: &str, key: &str) -> sfd_contracts::DedupeKey {
    sfd_contracts::DedupeKey::new(format!("{pack}|{key}")).unwrap()
}

pub fn sink(id: &str) -> SinkId {
    SinkId::new(id).unwrap()
}

pub fn host(id: &str) -> EntityRef {
    EntityRef::new(EntityType::new("host").unwrap(), EntityId::new(id).unwrap())
}

pub fn obs(n: u64, key: &str, start_min: i64) -> Observation {
    Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: ObservationId::new(format!("obs_{n:08}")).unwrap(),
        tenant_id: tenant(),
        detector_id: DetectorId::new("outbound-volume").unwrap(),
        detector_version: "1.0.0".into(),
        window: TimeRange::new(t0() + mins(start_min), t0() + mins(start_min + 1)).unwrap(),
        entities: vec![host("host_042")],
        signal_type: SignalType::new("network.outbound.volume").unwrap(),
        score: 0.9,
        score_calibrated: false,
        evidence_refs: vec![EvidenceId::new(format!("ev_{n:08}")).unwrap()],
        dedupe_key: DedupeKey::new(key).unwrap(),
        created_at: t0(),
        observation_refs: Vec::new(),
        join_confidence: None,
        expected_value: Some(serde_json::json!(1000)),
        observed_value: Some(serde_json::json!(10_485_760)),
        threshold: Some(serde_json::json!(5000)),
        severity: None,
        pack_id: None,
        classification: Classification::Internal,
        attributes: Default::default(),
    }
}

pub fn with_severity(mut o: Observation, s: Severity) -> Observation {
    o.severity = Some(s);
    o
}

pub const POLICY: &str = r#"
pack_id: network-security
rules:
  - id: outbound-volume
    match:
      signal_types: [network.outbound.volume]
      min_score: 0.5
    finding:
      type: security.suspected_data_exfiltration
      title: "Unusual outbound data transfer from {entity}"
      summary: "Outbound volume {observed} exceeds the expected {expected} (threshold {threshold})."
      severity: {from_observation: {default: medium}}
      confidence: high
      hypothesis: "Possible unauthorised data transfer from {entity}"
      recommended_actions:
        - Review destination ownership and authorised backup activity.
  - id: noise
    match: {signal_types: [network.noise]}
    record_only: true
"#;

pub fn policies(yaml: &str) -> PolicySet {
    PolicySet::new(vec![FindingPolicy::from_yaml(yaml).unwrap()]).unwrap()
}

pub fn routing(sinks: &[&str]) -> RoutingPolicy {
    RoutingPolicy::new(sinks.iter().map(|s| SinkRoute::all(sink(s))).collect()).unwrap()
}

pub fn engine(sinks: &[&str]) -> FindingEngine {
    FindingEngine::new(policies(POLICY), routing(sinks))
}

pub async fn run(
    engine: &FindingEngine,
    store: &Store,
    clock: &ManualClock,
    observations: &[Observation],
) -> Vec<sfd_findings::Outcome> {
    let mut tx = store.begin_write().await.unwrap();
    let out = engine
        .process(&mut tx, &tenant(), clock, observations)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    out
}

pub async fn outbox_all(store: &Store) -> Vec<sfd_state::Delivery> {
    let mut conn = store.read().await.unwrap();
    let mut items = Outbox::list(&mut conn, &tenant(), &OutboxFilter::default(), None, 1000)
        .await
        .unwrap()
        .items;
    items.reverse();
    items
}

#[derive(Debug, Clone)]
pub enum Step {
    Ok,
    Retry(Option<Duration>),
    Permanent,
    Block,
    Panic,
}

pub struct FakeSink {
    pub id: SinkId,
    script: Mutex<VecDeque<Step>>,
    default: Step,
    pub calls: Mutex<Vec<DeliveryRequest>>,
    pub called: Notify,
    pub gate: Notify,
    pub in_flight: std::sync::atomic::AtomicUsize,
    pub max_in_flight: std::sync::atomic::AtomicUsize,
}

impl FakeSink {
    pub fn new(id: &str) -> Arc<Self> {
        Self::scripted(id, vec![], Step::Ok)
    }

    pub fn scripted(id: &str, script: Vec<Step>, default: Step) -> Arc<Self> {
        Arc::new(Self {
            id: sink(id),
            script: Mutex::new(script.into()),
            default,
            calls: Mutex::new(Vec::new()),
            called: Notify::new(),
            gate: Notify::new(),
            in_flight: Default::default(),
            max_in_flight: Default::default(),
        })
    }

    pub fn calls(&self) -> Vec<DeliveryRequest> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Sink for FakeSink {
    fn id(&self) -> &SinkId {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "fake"
    }

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.in_flight.fetch_add(1, SeqCst) + 1;
        self.max_in_flight.fetch_max(now, SeqCst);
        self.calls.lock().unwrap().push(request.clone());
        self.called.notify_waiters();
        let step = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(self.default.clone());
        tokio::task::yield_now().await;
        let r = match step {
            Step::Ok => Ok(receipt(request)),
            Step::Retry(retry_after) => Err(SinkError::Retryable {
                message: "503 from destination\n\u{1b}[31m".into(),
                retry_after,
            }),
            Step::Permanent => Err(SinkError::Permanent("400 rejected".into())),
            Step::Block => {
                self.gate.notified().await;
                Ok(receipt(request))
            }
            Step::Panic => {
                self.in_flight.fetch_sub(1, SeqCst);
                panic!("fake sink exploded");
            }
        };
        self.in_flight.fetch_sub(1, SeqCst);
        r
    }
}

fn receipt(request: &DeliveryRequest) -> DeliveryReceipt {
    DeliveryReceipt {
        external_id: Some(
            request
                .external_id
                .clone()
                .unwrap_or_else(|| format!("ext-{}", request.finding.finding_id.body())),
        ),
        external_url: None,
        detail: Some("202 accepted".into()),
    }
}

pub struct TestTimer {
    pub block_from: Duration,
    pub release: CancellationToken,
}

impl TestTimer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            block_from: Duration::from_secs(10),
            release: CancellationToken::new(),
        })
    }
}

#[async_trait]
impl Timer for TestTimer {
    async fn sleep(&self, d: Duration) {
        if d >= self.block_from {
            self.release.cancelled().await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

/// Every sleep returns at once: sink calls that do not complete on their first polls time out.
pub struct InstantTimer;

#[async_trait]
impl Timer for InstantTimer {
    async fn sleep(&self, _: Duration) {
        tokio::task::yield_now().await;
    }
}

pub async fn flush_all(engine: &FindingEngine, store: &Store, clock: &ManualClock) {
    let mut tx = store.begin_write().await.unwrap();
    engine
        .process_with_watermark(
            &mut tx,
            &tenant(),
            clock,
            &[],
            Some(t0() + chrono::Duration::days(365)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

pub struct RecordingHook {
    pub fail: bool,
}

pub const HOOK_NS: &str = "test.hook";

#[async_trait]
impl sfd_findings::FindingHook for RecordingHook {
    async fn on_finding(
        &self,
        tx: &mut sfd_state::WriteTx,
        event: sfd_findings::FindingEvent<'_>,
    ) -> Result<Option<sfd_contracts::AnalysisState>, sfd_plugins::PluginError> {
        if self.fail {
            return Err(sfd_plugins::PluginError::Failed("enqueue failed".into()));
        }
        let key = match event.kind {
            sfd_findings::FindingEventKind::Created => {
                format!("created/{}", event.finding.finding_id)
            }
            sfd_findings::FindingEventKind::Reopened => format!(
                "reopened/{}/{}",
                event.finding.finding_id, event.observation.observation_id
            ),
            sfd_findings::FindingEventKind::MandatoryObservation => format!(
                "mandatory/{}/{}",
                event.finding.finding_id, event.observation.observation_id
            ),
        };
        sfd_state::KvState::put(
            tx,
            event.tenant,
            HOOK_NS,
            &key,
            event.finding.revision.to_string().as_bytes(),
            sfd_state::KvExpect::Absent,
        )
        .await
        .map_err(|e| sfd_plugins::PluginError::State(e.to_string()))?;
        Ok(match event.kind {
            sfd_findings::FindingEventKind::Created => Some(sfd_contracts::AnalysisState::Pending),
            _ => None,
        })
    }
}

pub async fn hook_rows(store: &Store) -> Vec<(String, Vec<u8>)> {
    let mut conn = store.read().await.unwrap();
    sfd_state::KvState::scan(&mut conn, &tenant(), HOOK_NS, "", None, 1000)
        .await
        .unwrap()
        .entries
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect()
}
