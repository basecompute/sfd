//! Counters of the intelligence stage.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sfd_contracts::{DetectorId, EffectiveClassification, PackId};

const LEVELS: [EffectiveClassification; 4] = [
    EffectiveClassification::Public,
    EffectiveClassification::Internal,
    EffectiveClassification::Confidential,
    EffectiveClassification::Restricted,
];

fn level_index(c: EffectiveClassification) -> usize {
    match c {
        EffectiveClassification::Public => 0,
        EffectiveClassification::Internal => 1,
        EffectiveClassification::Confidential => 2,
        EffectiveClassification::Restricted => 3,
    }
}

/// Counters of one detector or correlator.
#[derive(Debug, Default)]
pub struct PluginCounters {
    pub pack_id: Option<PackId>,
    pub batches_run: AtomicU64,
    pub inputs_seen: AtomicU64,
    pub drafts: AtomicU64,
    pub observations_new: AtomicU64,
    pub observations_existing: AtomicU64,
    pub invalid_drafts: AtomicU64,
    pub future_drafts_rejected: AtomicU64,
    /// Valid drafts dropped because the plugin's draft or output budget was spent (C4).
    pub drafts_dropped: AtomicU64,
    pub timeouts: AtomicU64,
    pub future_events_withheld: AtomicU64,
    pub state_discarded: AtomicU64,
    /// Batches skipped because the processor deadline was near (K1).
    pub deadline_skips: AtomicU64,
    pub dedupe_keys_scoped: AtomicU64,
    pub slow_calls: AtomicU64,
    pub classification_raised: AtomicU64,
    pub failures: AtomicU64,
    /// Batches skipped because the breaker was open.
    pub skipped_batches: AtomicU64,
    pub empty_calls: AtomicU64,
    pub foreign_observations_dropped: AtomicU64,
    pub missed_inputs: AtomicU64,
    pub state_writes: AtomicU64,
    pub scans_truncated: AtomicU64,
    pub busy_micros: AtomicU64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCountersSnapshot {
    pub pack_id: Option<PackId>,
    pub batches_run: u64,
    pub inputs_seen: u64,
    pub drafts: u64,
    pub observations_new: u64,
    pub observations_existing: u64,
    pub invalid_drafts: u64,
    pub future_drafts_rejected: u64,
    pub drafts_dropped: u64,
    pub timeouts: u64,
    pub future_events_withheld: u64,
    pub state_discarded: u64,
    pub deadline_skips: u64,
    pub dedupe_keys_scoped: u64,
    pub slow_calls: u64,
    pub classification_raised: u64,
    pub failures: u64,
    pub skipped_batches: u64,
    pub empty_calls: u64,
    pub foreign_observations_dropped: u64,
    pub missed_inputs: u64,
    pub state_writes: u64,
    pub scans_truncated: u64,
    pub busy_micros: u64,
}

impl PluginCounters {
    pub fn snapshot(&self) -> PluginCountersSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        PluginCountersSnapshot {
            pack_id: self.pack_id.clone(),
            batches_run: g(&self.batches_run),
            inputs_seen: g(&self.inputs_seen),
            drafts: g(&self.drafts),
            observations_new: g(&self.observations_new),
            observations_existing: g(&self.observations_existing),
            invalid_drafts: g(&self.invalid_drafts),
            future_drafts_rejected: g(&self.future_drafts_rejected),
            drafts_dropped: g(&self.drafts_dropped),
            timeouts: g(&self.timeouts),
            future_events_withheld: g(&self.future_events_withheld),
            state_discarded: g(&self.state_discarded),
            deadline_skips: g(&self.deadline_skips),
            dedupe_keys_scoped: g(&self.dedupe_keys_scoped),
            slow_calls: g(&self.slow_calls),
            classification_raised: g(&self.classification_raised),
            failures: g(&self.failures),
            skipped_batches: g(&self.skipped_batches),
            empty_calls: g(&self.empty_calls),
            foreign_observations_dropped: g(&self.foreign_observations_dropped),
            missed_inputs: g(&self.missed_inputs),
            state_writes: g(&self.state_writes),
            scans_truncated: g(&self.scans_truncated),
            busy_micros: g(&self.busy_micros),
        }
    }
}

/// Evidence records newly stored at one classification level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCounts {
    pub snapshotted: u64,
    pub reference_only: u64,
}

/// All counters of an [`crate::IntelStage`].
#[derive(Debug, Default)]
pub struct IntelMetrics {
    pub batches: AtomicU64,
    pub offloaded_batches: AtomicU64,
    pub busy_micros: AtomicU64,
    pub detectors: BTreeMap<DetectorId, Arc<PluginCounters>>,
    pub correlators: BTreeMap<DetectorId, Arc<PluginCounters>>,
    evidence_snapshotted: [AtomicU64; 4],
    evidence_reference_only: [AtomicU64; 4],
    pub evidence_existing: AtomicU64,
    pub entities_created: AtomicU64,
    pub entities_updated: AtomicU64,
    pub lookup_calls: AtomicU64,
    pub lookup_rows: AtomicU64,
    pub lookup_window_clamped: AtomicU64,
    pub lookup_limit_clamped: AtomicU64,
    pub lookup_rows_capped: AtomicU64,
    pub observations_delivered: AtomicU64,
    pub consumer_ticks: AtomicU64,
    pub consumer_failures: AtomicU64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelMetricsSnapshot {
    pub batches: u64,
    pub offloaded_batches: u64,
    pub busy_micros: u64,
    pub detectors: BTreeMap<DetectorId, PluginCountersSnapshot>,
    pub correlators: BTreeMap<DetectorId, PluginCountersSnapshot>,
    pub evidence: BTreeMap<EffectiveClassification, EvidenceCounts>,
    pub evidence_existing: u64,
    pub entities_created: u64,
    pub entities_updated: u64,
    pub lookup_calls: u64,
    pub lookup_rows: u64,
    pub lookup_window_clamped: u64,
    pub lookup_limit_clamped: u64,
    pub lookup_rows_capped: u64,
    pub observations_delivered: u64,
    pub consumer_ticks: u64,
    pub consumer_failures: u64,
}

impl IntelMetrics {
    pub(crate) fn new<'a>(
        detectors: impl IntoIterator<Item = (&'a DetectorId, Option<PackId>)>,
        correlators: impl IntoIterator<Item = (&'a DetectorId, Option<PackId>)>,
    ) -> Self {
        let counters = |(id, pack_id): (&DetectorId, Option<PackId>)| {
            (
                id.clone(),
                Arc::new(PluginCounters {
                    pack_id,
                    ..PluginCounters::default()
                }),
            )
        };
        Self {
            detectors: detectors.into_iter().map(counters).collect(),
            correlators: correlators.into_iter().map(counters).collect(),
            ..Self::default()
        }
    }

    pub(crate) fn evidence_stored(&self, level: EffectiveClassification, snapshotted: bool) {
        let slot = if snapshotted {
            &self.evidence_snapshotted
        } else {
            &self.evidence_reference_only
        };
        slot[level_index(level)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> IntelMetricsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        IntelMetricsSnapshot {
            batches: g(&self.batches),
            offloaded_batches: g(&self.offloaded_batches),
            busy_micros: g(&self.busy_micros),
            detectors: self
                .detectors
                .iter()
                .map(|(k, v)| (k.clone(), v.snapshot()))
                .collect(),
            correlators: self
                .correlators
                .iter()
                .map(|(k, v)| (k.clone(), v.snapshot()))
                .collect(),
            evidence: LEVELS
                .iter()
                .map(|&l| {
                    let i = level_index(l);
                    (
                        l,
                        EvidenceCounts {
                            snapshotted: g(&self.evidence_snapshotted[i]),
                            reference_only: g(&self.evidence_reference_only[i]),
                        },
                    )
                })
                .collect(),
            evidence_existing: g(&self.evidence_existing),
            entities_created: g(&self.entities_created),
            entities_updated: g(&self.entities_updated),
            lookup_calls: g(&self.lookup_calls),
            lookup_rows: g(&self.lookup_rows),
            lookup_window_clamped: g(&self.lookup_window_clamped),
            lookup_limit_clamped: g(&self.lookup_limit_clamped),
            lookup_rows_capped: g(&self.lookup_rows_capped),
            observations_delivered: g(&self.observations_delivered),
            consumer_ticks: g(&self.consumer_ticks),
            consumer_failures: g(&self.consumer_failures),
        }
    }
}

pub(crate) fn inc(a: &AtomicU64, n: u64) {
    a.fetch_add(n, Ordering::Relaxed);
}
