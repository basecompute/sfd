//! The replay report.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_core::PipelineMetricsSnapshot;

use crate::evaluation::EvaluationSection;
use crate::recorder::HoldoutBoundary;

/// Current [`ReplayReport::report_version`].
pub const REPORT_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub report_version: u32,
    pub manifest_hash: String,
    pub tenant: String,
    pub consumer: String,
    pub inputs: Vec<InputReport>,
    pub counts: Counts,
    pub rejections: Vec<RejectionReport>,
    pub periods: Option<PeriodSplit>,
    pub pipeline_metrics: PipelineMetricsSnapshot,
    pub virtual_time: VirtualTimeSpan,
    pub watermark_namespace: String,
    pub watermark_digest: String,
    pub state_digests: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_guard: Option<LoopGuardReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<Vec<crate::host::WorkerReport>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<EvaluationSection>,
    #[serde(default)]
    pub nondeterministic: RunInfo,
}

impl ReplayReport {
    pub fn deterministic_json(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(m) = v.as_object_mut() {
            m.remove("nondeterministic");
        }
        serde_json::to_string_pretty(&v).unwrap_or_default()
    }

    /// The full report as pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputReport {
    pub mode: String,
    pub source_id: Option<String>,
    pub path: String,
    pub sha256: String,
    pub records_read: u64,
    pub records_rejected: u64,
    pub events_emitted: u64,
    pub idle_checks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectionReport {
    pub input: usize,
    pub line: u64,
    pub offset: u64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub records_read: u64,
    pub records_rejected: u64,
    pub events_emitted: u64,
    pub events_published: u64,
    pub duplicates_at_sink: u64,
    pub duplicates_in_pipeline: u64,
    pub duplicates_total: u64,
    pub events_accepted: u64,
    pub late: u64,
    pub corrections: u64,
    pub data_gaps_opened: u64,
    pub data_gaps_closed: u64,
    pub dead_lettered: u64,
    pub idle_checks_replayed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodSplit {
    pub boundary: HoldoutBoundary,
    pub calibration: PeriodCounts,
    pub holdout: PeriodCounts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodCounts {
    pub events_accepted: u64,
    pub late: u64,
    pub corrections: u64,
    pub data_gaps_opened: u64,
    pub data_gaps_closed: u64,
    pub duplicates_at_sink: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTimeSpan {
    pub clock_start: DateTime<Utc>,
    pub clock_end: DateTime<Utc>,
    pub first_event_time: Option<DateTime<Utc>>,
    pub last_event_time: Option<DateTime<Utc>>,
    pub first_ingest_time: Option<DateTime<Utc>>,
    pub last_ingest_time: Option<DateTime<Utc>>,
}

/// How the run was paced: wall-clock only, never changes a result.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Pace {
    #[default]
    AsFastAsPossible,
    Speed {
        speed: f64,
    },
}

/// What the loop guard did on guarded inputs ([`crate::guard`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopGuardReport {
    pub returned: u64,
    pub suppressed: u64,
    pub protected: u64,
    pub foreign: u64,
    pub unverified: u64,
    pub findings: Vec<ReturnedReport>,
}

/// One returned finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnedReport {
    pub input: usize,
    pub line: u64,
    pub shape: String,
    pub finding_id: sfd_contracts::FindingId,
    pub revision: Option<u64>,
    pub external_ref: Option<String>,
    pub suppressed: bool,
}

/// The non-deterministic part of a report.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct RunInfo {
    pub wall_clock_ms: u64,
    pub pace: Pace,
}

pub type MetricsReport = PipelineMetricsSnapshot;
