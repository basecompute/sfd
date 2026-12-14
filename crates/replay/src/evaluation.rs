use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{
    AnalysisState, EntityRef, Finding, FindingId, FindingStatus, Observation, Severity, SinkId,
    TenantId,
};
use sfd_state::{FindingFilter, FindingSort, Findings, Observations, StateError, Store};

/// Evaluation data attached to a report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EvaluationSection {
    pub findings: Vec<FindingRecord>,
    pub deliveries: Vec<RecordedDelivery>,
    pub observations_by_detector: BTreeMap<String, u64>,
    pub latency: BTreeMap<String, DetectorLatency>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub worker_summaries: BTreeMap<String, serde_json::Value>,
}

/// One finding, latest revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub finding_id: FindingId,
    pub finding_type: String,
    pub pack_id: String,
    pub severity: Severity,
    pub status: FindingStatus,
    pub entities: Vec<EntityRef>,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revisions: u32,
    pub analysis_state: AnalysisState,
    pub dedupe_key: String,
}

impl FindingRecord {
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            finding_id: f.finding_id.clone(),
            finding_type: f.finding_type.to_string(),
            pack_id: f.pack_id.to_string(),
            severity: f.severity,
            status: f.status,
            entities: f.entities.clone(),
            first_observed_at: f.first_observed_at,
            last_observed_at: f.last_observed_at,
            created_at: f.created_at,
            revisions: f.revision,
            analysis_state: f.analysis_state,
            dedupe_key: f.dedupe_key.to_string(),
        }
    }
}

/// One delivery a [`crate::RecordingSink`] received.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RecordedDelivery {
    pub finding_id: FindingId,
    pub revision: u32,
    pub sink_id: SinkId,
    pub event_type: String,
    pub event_id: String,
    pub severity: Severity,
    pub attempt: u32,
}

/// Latency of one detector (module docs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorLatency {
    pub event_to_observation: LatencyStats,
    pub event_to_finding: Option<LatencyStats>,
}

/// Summary of latency samples in milliseconds (nearest-rank percentiles).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: u64,
    pub min_ms: i64,
    pub p50_ms: i64,
    pub p95_ms: i64,
    pub p99_ms: i64,
    pub max_ms: i64,
}

impl LatencyStats {
    /// `None` for no samples.
    pub fn from_samples(mut samples: Vec<i64>) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        samples.sort_unstable();
        let n = samples.len();
        let rank = |p: usize| samples[(p * n).div_ceil(100).clamp(1, n) - 1];
        Some(Self {
            count: n as u64,
            min_ms: samples[0],
            p50_ms: rank(50),
            p95_ms: rank(95),
            p99_ms: rank(99),
            max_ms: samples[n - 1],
        })
    }
}

fn ms(d: chrono::Duration) -> i64 {
    d.num_milliseconds()
}

impl EvaluationSection {
    /// Builds the section from findings, observations and deliveries (any order).
    pub fn build(
        findings: &[Finding],
        observations: &[Observation],
        mut deliveries: Vec<RecordedDelivery>,
    ) -> Self {
        deliveries.sort();
        let mut records: Vec<FindingRecord> =
            findings.iter().map(FindingRecord::from_finding).collect();
        records.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));

        let mut by_detector: BTreeMap<String, u64> = BTreeMap::new();
        let mut to_obs: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for o in observations {
            let d = o.detector_id.to_string();
            *by_detector.entry(d.clone()).or_default() += 1;
            to_obs
                .entry(d)
                .or_default()
                .push(ms(o.created_at - o.window.end));
        }
        let mut to_finding: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for f in findings {
            let refs: BTreeSet<&str> = f.evidence_refs.iter().map(|e| e.as_str()).collect();
            let mut earliest: BTreeMap<String, DateTime<Utc>> = BTreeMap::new();
            for o in observations {
                if o.evidence_refs.iter().any(|e| refs.contains(e.as_str())) {
                    let e = earliest
                        .entry(o.detector_id.to_string())
                        .or_insert(o.window.end);
                    *e = (*e).min(o.window.end);
                }
            }
            for (d, end) in earliest {
                to_finding
                    .entry(d)
                    .or_default()
                    .push(ms(f.created_at - end));
            }
        }
        let latency = to_obs
            .into_iter()
            .map(|(d, samples)| {
                let lat = DetectorLatency {
                    event_to_observation: LatencyStats::from_samples(samples).unwrap_or_default(),
                    event_to_finding: to_finding.remove(&d).and_then(LatencyStats::from_samples),
                };
                (d, lat)
            })
            .collect();
        Self {
            findings: records,
            deliveries,
            observations_by_detector: by_detector,
            latency,
            worker_summaries: BTreeMap::new(),
        }
    }

    /// Reads every finding and observation of `tenant` from `store` and builds the section.
    pub async fn collect(
        store: &Store,
        tenant: &TenantId,
        deliveries: Vec<RecordedDelivery>,
    ) -> Result<Self, StateError> {
        let mut conn = store.read().await?;
        let mut findings = Vec::new();
        let mut after = None;
        loop {
            let page = Findings::list(
                &mut conn,
                tenant,
                &FindingFilter::default(),
                FindingSort::CreatedDesc,
                after.as_ref(),
                500,
            )
            .await?;
            findings.extend(page.items);
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        let mut observations = Vec::new();
        let from = DateTime::<Utc>::UNIX_EPOCH;
        let to = DateTime::parse_from_rfc3339("9999-12-31T00:00:00Z")
            .map(|t| t.with_timezone(&Utc))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let mut before = None;
        loop {
            let page =
                Observations::list(&mut conn, tenant, from, to, before.as_ref(), 500).await?;
            observations.extend(page.items);
            match page.next {
                Some(n) => before = Some(n),
                None => break,
            }
        }
        Ok(Self::build(&findings, &observations, deliveries))
    }
}
