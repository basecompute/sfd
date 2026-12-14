use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{DetectorId, EventKind, PackId, SignalType, SourceId, TenantId};
use sfd_core::ClassifiedEvent;
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

use crate::breaker::BreakerState;

/// The stage's own key-value namespace.
pub const COVERAGE_NAMESPACE: &str = "sfd.intel.coverage";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct KindRecord {
    events: u64,
    last_event_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct MissedRecord {
    inputs: u64,
    first_time: DateTime<Utc>,
    last_time: DateTime<Utc>,
}

/// Which kind of plugin a ledger entry is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Detector,
    Correlator,
}

impl PluginKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PluginKind::Detector => "detector",
            PluginKind::Correlator => "correlator",
        }
    }
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8], key: &str) -> Result<T, StateError> {
    serde_json::from_slice(bytes)
        .map_err(|e| StateError::Corrupt(format!("coverage ledger entry {key:?}: {e}")))
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    // Plain structs of integers and timestamps: serialisation cannot fail, and the field order is
    // fixed, so equal values always encode to equal bytes.
    serde_json::to_vec(value).unwrap_or_default()
}

/// Adds this batch's events to the per-kind ledger.
pub(crate) async fn record_kinds(
    tx: &mut WriteTx,
    tenant: &TenantId,
    events: &[ClassifiedEvent],
) -> Result<(), StateError> {
    let mut batch: BTreeMap<&EventKind, KindRecord> = BTreeMap::new();
    for e in events {
        let t = e.event.event_time;
        batch
            .entry(&e.event.kind)
            .and_modify(|r| {
                r.events += 1;
                r.last_event_time = r.last_event_time.max(t);
            })
            .or_insert(KindRecord {
                events: 1,
                last_event_time: t,
            });
    }
    for (kind, add) in batch {
        let key = format!("kind/{kind}");
        let merged = match KvState::get(tx, tenant, COVERAGE_NAMESPACE, &key).await? {
            Some(entry) => {
                let old: KindRecord = decode(&entry.value, &key)?;
                KindRecord {
                    events: old.events.saturating_add(add.events),
                    last_event_time: old.last_event_time.max(add.last_event_time),
                }
            }
            None => add,
        };
        KvState::put(
            tx,
            tenant,
            COVERAGE_NAMESPACE,
            &key,
            &encode(&merged),
            KvExpect::Any,
        )
        .await?;
    }
    Ok(())
}

/// Records inputs a plugin permanently missed in this batch.
pub(crate) async fn record_missed(
    tx: &mut WriteTx,
    tenant: &TenantId,
    kind: PluginKind,
    id: &DetectorId,
    inputs: u64,
    span: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> Result<(), StateError> {
    let Some((first, last)) = span else {
        return Ok(());
    };
    if inputs == 0 {
        return Ok(());
    }
    let key = format!("missed/{}/{id}", kind.as_str());
    let merged = match KvState::get(tx, tenant, COVERAGE_NAMESPACE, &key).await? {
        Some(entry) => {
            let old: MissedRecord = decode(&entry.value, &key)?;
            MissedRecord {
                inputs: old.inputs.saturating_add(inputs),
                first_time: old.first_time.min(first),
                last_time: old.last_time.max(last),
            }
        }
        None => MissedRecord {
            inputs,
            first_time: first,
            last_time: last,
        },
    };
    KvState::put(
        tx,
        tenant,
        COVERAGE_NAMESPACE,
        &key,
        &encode(&merged),
        KvExpect::Any,
    )
    .await?;
    Ok(())
}

#[derive(Debug, Default)]
pub(crate) struct Ledger {
    kinds: BTreeMap<String, KindRecord>,
    missed: BTreeMap<String, MissedRecord>,
    gaps: BTreeMap<String, Vec<CoverageGap>>,
}

/// Gap rows kept per plugin (the oldest are deleted beyond this).
pub const MAX_GAPS_PER_PLUGIN: usize = 256;
/// Gaps listed per plugin in the coverage report (the most recent).
pub const GAPS_REPORTED: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub reason: String,
    pub first_time: DateTime<Utc>,
    pub last_time: DateTime<Utc>,
    pub inputs: u64,
    pub first_input: String,
    pub last_input: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceId>,
}

/// Records a gap for a plugin (and keeps at most [`MAX_GAPS_PER_PLUGIN`] of its gaps).
pub(crate) async fn record_gap(
    tx: &mut WriteTx,
    tenant: &TenantId,
    kind: PluginKind,
    id: &DetectorId,
    gap: &CoverageGap,
) -> Result<(), StateError> {
    let prefix = format!("gap/{}/{id}/", kind.as_str());
    let key = format!(
        "{prefix}{}/{}",
        crate::classes::time_key(gap.first_time),
        gap.first_input
    );
    KvState::put(
        tx,
        tenant,
        COVERAGE_NAMESPACE,
        &key,
        &encode(gap),
        KvExpect::Any,
    )
    .await?;
    let page = KvState::scan(
        tx,
        tenant,
        COVERAGE_NAMESPACE,
        &prefix,
        None,
        (MAX_GAPS_PER_PLUGIN + 64) as u32,
    )
    .await?;
    let excess = page.entries.len().saturating_sub(MAX_GAPS_PER_PLUGIN);
    for e in page.entries.iter().take(excess) {
        KvState::delete(tx, tenant, COVERAGE_NAMESPACE, &e.key, KvExpect::Any).await?;
    }
    Ok(())
}

pub(crate) async fn read_ledger<D: Db>(
    db: &mut D,
    tenant: &TenantId,
) -> Result<Ledger, StateError> {
    let mut ledger = Ledger::default();
    let mut after: Option<String> = None;
    loop {
        let page =
            KvState::scan(db, tenant, COVERAGE_NAMESPACE, "", after.as_deref(), 1000).await?;
        for e in &page.entries {
            if let Some(kind) = e.key.strip_prefix("kind/") {
                ledger
                    .kinds
                    .insert(kind.to_owned(), decode(&e.value, &e.key)?);
            } else if let Some(plugin) = e.key.strip_prefix("missed/") {
                ledger
                    .missed
                    .insert(plugin.to_owned(), decode(&e.value, &e.key)?);
            } else if let Some(rest) = e.key.strip_prefix("gap/") {
                let mut parts = rest.splitn(3, '/');
                if let (Some(kind), Some(id)) = (parts.next(), parts.next()) {
                    ledger
                        .gaps
                        .entry(format!("{kind}/{id}"))
                        .or_default()
                        .push(decode(&e.value, &e.key)?);
                }
            }
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(ledger),
        }
    }
}

/// Whether events of a kind are arriving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KindState {
    Receiving,
    Stale,
    /// Never seen.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindCoverage {
    pub kind: EventKind,
    pub state: KindState,
    pub last_event_time: Option<DateTime<Utc>>,
    pub events: u64,
}

/// Overall coverage of one detector or correlator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Full,
    Degraded,
    /// A required input is missing or stale: the plugin cannot see what it is for.
    Blind,
    Disabled,
}

/// Inputs a plugin never processed (failed or skipped batches).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedCoverage {
    pub inputs: u64,
    pub first_time: DateTime<Utc>,
    pub last_time: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorCoverage {
    pub id: DetectorId,
    pub version: String,
    pub pack_id: Option<PackId>,
    pub status: CoverageStatus,
    pub breaker: BreakerState,
    pub required: Vec<KindCoverage>,
    pub optional: Vec<KindCoverage>,
    pub missing_required: Vec<EventKind>,
    pub missing_optional: Vec<EventKind>,
    /// Events this detector permanently missed; `None` if it never missed any.
    pub missed: Option<MissedCoverage>,
    pub gaps: Vec<CoverageGap>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalCoverage {
    pub signal: SignalType,
    pub producers: Vec<DetectorId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatorCoverage {
    pub id: DetectorId,
    pub version: String,
    pub pack_id: Option<PackId>,
    pub status: CoverageStatus,
    pub breaker: BreakerState,
    pub inputs: Vec<SignalCoverage>,
    pub unproduced_signals: Vec<SignalType>,
    pub missed: Option<MissedCoverage>,
    pub foreign_observations_dropped: u64,
    pub gaps: Vec<CoverageGap>,
}

/// Coverage of every registered detector and correlator, for the API and dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageReport {
    pub tenant: TenantId,
    pub as_of: DateTime<Utc>,
    pub stale_after_seconds: i64,
    pub kinds: Vec<KindCoverage>,
    pub detectors: Vec<DetectorCoverage>,
    pub correlators: Vec<CorrelatorCoverage>,
}

pub(crate) struct DetectorView<'a> {
    pub id: &'a DetectorId,
    pub version: &'a str,
    pub pack_id: Option<&'a PackId>,
    pub required: &'a [EventKind],
    pub optional: &'a [EventKind],
    pub signals: &'a [SignalType],
    pub breaker: BreakerState,
}

pub(crate) struct CorrelatorView<'a> {
    pub id: &'a DetectorId,
    pub version: &'a str,
    pub pack_id: Option<&'a PackId>,
    pub foreign_observations_dropped: u64,
    pub inputs: &'a [SignalType],
    pub outputs: &'a [SignalType],
    pub breaker: BreakerState,
}

fn gaps(ledger: &Ledger, kind: PluginKind, id: &DetectorId) -> Vec<CoverageGap> {
    let all = ledger
        .gaps
        .get(&format!("{}/{id}", kind.as_str()))
        .map(Vec::as_slice)
        .unwrap_or_default();
    all[all.len().saturating_sub(GAPS_REPORTED)..].to_vec()
}

fn missed(ledger: &Ledger, kind: PluginKind, id: &DetectorId) -> Option<MissedCoverage> {
    ledger
        .missed
        .get(&format!("{}/{id}", kind.as_str()))
        .map(|m| MissedCoverage {
            inputs: m.inputs,
            first_time: m.first_time,
            last_time: m.last_time,
        })
}

pub(crate) fn build_report(
    tenant: &TenantId,
    as_of: DateTime<Utc>,
    stale_after: Duration,
    ledger: &Ledger,
    detectors: &[DetectorView<'_>],
    correlators: &[CorrelatorView<'_>],
) -> CoverageReport {
    let fresh_from = as_of.checked_sub_signed(stale_after).unwrap_or(as_of);
    let kind_coverage = |kind: &EventKind| -> KindCoverage {
        match ledger.kinds.get(kind.as_str()) {
            Some(r) => KindCoverage {
                kind: kind.clone(),
                state: if r.last_event_time >= fresh_from {
                    KindState::Receiving
                } else {
                    KindState::Stale
                },
                last_event_time: Some(r.last_event_time),
                events: r.events,
            },
            None => KindCoverage {
                kind: kind.clone(),
                state: KindState::Missing,
                last_event_time: None,
                events: 0,
            },
        }
    };

    let mut all_kinds: BTreeSet<EventKind> = ledger
        .kinds
        .keys()
        .filter_map(|k| EventKind::new(k.as_str()).ok())
        .collect();
    for d in detectors {
        all_kinds.extend(d.required.iter().cloned());
        all_kinds.extend(d.optional.iter().cloned());
    }

    let mut status_of: BTreeMap<&DetectorId, CoverageStatus> = BTreeMap::new();
    let mut detector_reports = Vec::with_capacity(detectors.len());
    for d in detectors {
        let required: Vec<KindCoverage> = d.required.iter().map(kind_coverage).collect();
        let optional: Vec<KindCoverage> = d.optional.iter().map(kind_coverage).collect();
        let not_receiving = |list: &[KindCoverage]| -> Vec<EventKind> {
            list.iter()
                .filter(|k| k.state != KindState::Receiving)
                .map(|k| k.kind.clone())
                .collect()
        };
        let missing_required = not_receiving(&required);
        let missing_optional = not_receiving(&optional);
        let status = if d.breaker == BreakerState::Open {
            CoverageStatus::Disabled
        } else if !missing_required.is_empty() {
            CoverageStatus::Blind
        } else if !missing_optional.is_empty() {
            CoverageStatus::Degraded
        } else {
            CoverageStatus::Full
        };
        status_of.insert(d.id, status);
        detector_reports.push(DetectorCoverage {
            id: d.id.clone(),
            version: d.version.to_owned(),
            pack_id: d.pack_id.cloned(),
            status,
            breaker: d.breaker,
            required,
            optional,
            missing_required,
            missing_optional,
            missed: missed(ledger, PluginKind::Detector, d.id),
            gaps: gaps(ledger, PluginKind::Detector, d.id),
        });
    }

    let mut correlator_reports = Vec::with_capacity(correlators.len());
    for c in correlators {
        let mut inputs = Vec::with_capacity(c.inputs.len());
        let mut unproduced = Vec::new();
        let mut any_full = false;
        let mut all_full = true;
        for s in c.inputs {
            let producers: Vec<DetectorId> = detectors
                .iter()
                .filter(|d| d.signals.contains(s))
                .map(|d| d.id.clone())
                .chain(
                    correlators
                        .iter()
                        .filter(|o| o.outputs.contains(s))
                        .map(|o| o.id.clone()),
                )
                .collect();
            if producers.is_empty() {
                unproduced.push(s.clone());
                all_full = false;
            }
            for p in &producers {
                match status_of.get(p) {
                    Some(CoverageStatus::Full) => any_full = true,
                    Some(CoverageStatus::Degraded) => {
                        any_full = true;
                        all_full = false;
                    }
                    _ => all_full = false,
                }
            }
            inputs.push(SignalCoverage {
                signal: s.clone(),
                producers,
            });
        }
        let status = if c.breaker == BreakerState::Open {
            CoverageStatus::Disabled
        } else if !any_full {
            CoverageStatus::Blind
        } else if !all_full {
            CoverageStatus::Degraded
        } else {
            CoverageStatus::Full
        };
        status_of.insert(c.id, status);
        correlator_reports.push(CorrelatorCoverage {
            id: c.id.clone(),
            version: c.version.to_owned(),
            pack_id: c.pack_id.cloned(),
            status,
            breaker: c.breaker,
            inputs,
            unproduced_signals: unproduced,
            missed: missed(ledger, PluginKind::Correlator, c.id),
            foreign_observations_dropped: c.foreign_observations_dropped,
            gaps: gaps(ledger, PluginKind::Correlator, c.id),
        });
    }

    CoverageReport {
        tenant: tenant.clone(),
        as_of,
        stale_after_seconds: stale_after.num_seconds(),
        kinds: all_kinds.iter().map(kind_coverage).collect(),
        detectors: detector_reports,
        correlators: correlator_reports,
    }
}
