//! Correlator state in [`ScopedState`]: compact JSON records with a fixed field order (so the same
//! logical state always encodes to the same bytes), retained by event time.

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sfd_contracts::{EntityRef, Observation, ObservationId};
use sfd_plugins::{PluginError, ScopedState};

use crate::error::state_err;

pub(crate) const META_KEY: &str = "m";
const INDEX_PREFIX: &str = "x/";
/// Fully expired records deleted per input observation, at most.
pub(crate) const PRUNE_PER_OBSERVATION: usize = 16;

/// Counters of capped, skipped, late and forced work, so nothing is dropped silently.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatorDiagnostics {
    pub observations: u64,
    pub late_inputs: u64,
    pub forced_releases: u64,
    pub pending: u64,
    pub future_refused: u64,
    pub future_repaired: u64,
    pub evaluations: u64,
    pub evaluations_skipped: u64,
    pub composites: u64,
    pub composites_partial: u64,
    pub composites_explained: u64,
    /// Matches not emitted because their join confidence was below the minimum.
    pub below_confidence: u64,
    pub late_dropped: u64,
    /// Subjects not evaluated for an observation because of `max_subjects_per_observation`.
    pub subjects_capped: u64,
    /// Linked entities ignored because of `max_links_per_entity`.
    pub links_capped: u64,
    pub candidates_capped: u64,
    pub queries_truncated: u64,
    pub incidents_evicted: u64,
    pub attribute_entities_capped: u64,
    /// Attribute values ignored because they are not usable strings.
    pub attribute_values_ignored: u64,
}

impl CorrelatorDiagnostics {
    pub(crate) fn merge(&mut self, o: &CorrelatorDiagnostics) {
        self.observations += o.observations;
        self.late_inputs += o.late_inputs;
        self.forced_releases += o.forced_releases;
        self.pending = o.pending;
        self.future_refused += o.future_refused;
        self.future_repaired += o.future_repaired;
        self.evaluations += o.evaluations;
        self.evaluations_skipped += o.evaluations_skipped;
        self.composites += o.composites;
        self.composites_partial += o.composites_partial;
        self.composites_explained += o.composites_explained;
        self.below_confidence += o.below_confidence;
        self.late_dropped += o.late_dropped;
        self.subjects_capped += o.subjects_capped;
        self.links_capped += o.links_capped;
        self.candidates_capped += o.candidates_capped;
        self.queries_truncated += o.queries_truncated;
        self.incidents_evicted += o.incidents_evicted;
        self.attribute_entities_capped += o.attribute_entities_capped;
        self.attribute_values_ignored += o.attribute_values_ignored;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub frontier: Option<DateTime<Utc>>,
    pub min_expiry: Option<i64>,
    pub high_water: Option<String>,
    pub pending: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Incident {
    pub anchor: DateTime<Utc>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub rank: (bool, usize, usize),
    pub explained: bool,
    pub emitted_end: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct LinkFact {
    pub partner: EntityRef,
    pub rule: String,
    pub strength: f64,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub via: ObservationId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct AttrEntry {
    pub entity: EntityRef,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub via: ObservationId,
}

pub(crate) trait Timed {
    fn end(&self) -> DateTime<Utc>;
}
impl Timed for Incident {
    fn end(&self) -> DateTime<Utc> {
        self.end
    }
}
impl Timed for LinkFact {
    fn end(&self) -> DateTime<Utc> {
        self.end
    }
}
impl Timed for AttrEntry {
    fn end(&self) -> DateTime<Utc> {
        self.end
    }
}

/// A list of timed items under one key, with the expiry it is indexed under.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Record<T> {
    pub exp: i64,
    pub items: Vec<T>,
}

pub(crate) fn incident_key(e: &EntityRef) -> String {
    format!("i/{}/{}", e.entity_type, e.id)
}
pub(crate) fn link_key(e: &EntityRef) -> String {
    format!("l/{}/{}", e.entity_type, e.id)
}
pub(crate) fn attr_key(rule: &str, value: &str) -> String {
    format!("a/{rule}/{value}")
}

fn micros(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

fn index_key(exp: i64, key: &str) -> String {
    let biased = (i128::from(exp) - i128::from(i64::MIN)) as u128;
    format!("{INDEX_PREFIX}{biased:020}/{key}")
}

fn parse_index_key(k: &str) -> Option<(i64, &str)> {
    let rest = k.strip_prefix(INDEX_PREFIX)?;
    let (num, key) = rest.split_at_checked(20)?;
    let key = key.strip_prefix('/')?;
    let biased: u128 = num.parse().ok()?;
    let exp = i64::try_from(biased as i128 + i128::from(i64::MIN)).ok()?;
    Some((exp, key))
}

pub(crate) fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, PluginError> {
    serde_json::to_vec(v).map_err(|e| state_err("encode", e))
}

pub(crate) fn decode<T: DeserializeOwned>(key: &str, bytes: &[u8]) -> Result<T, PluginError> {
    serde_json::from_slice(bytes).map_err(|e| state_err(&format!("decode `{key}`"), e))
}

pub(crate) async fn load_meta(state: &mut dyn ScopedState) -> Result<Meta, PluginError> {
    match state.get(META_KEY).await? {
        Some(b) => decode(META_KEY, &b),
        None => Ok(Meta::default()),
    }
}

/// Prefix of the pending buffer: `p/<canonical key>` -> the input observation (JSON).
pub(crate) const PENDING_PREFIX: &str = "p/";

pub(crate) fn pending_key(canon: &str) -> String {
    format!("{PENDING_PREFIX}{canon}")
}

fn nanos_key(t: DateTime<Utc>) -> String {
    let n = t
        .timestamp_nanos_opt()
        .map(i128::from)
        .unwrap_or_else(|| i128::from(t.timestamp_micros()) * 1000);
    let biased = (n - i128::from(i64::MIN)).clamp(0, i128::from(u64::MAX));
    format!("{biased:020}")
}

pub(crate) fn canon_key_ceiling(t: DateTime<Utc>) -> String {
    format!("{}/99999999999999999999/~", nanos_key(t))
}

pub(crate) fn canon_key(o: &Observation) -> String {
    format!(
        "{}/{}/{}",
        nanos_key(o.window.end),
        nanos_key(o.window.start),
        o.observation_id
    )
}

/// Live items of a record, with the record's current expiry (for re-indexing).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Live {
    pub horizon: DateTime<Utc>,
    pub limit: DateTime<Utc>,
}

impl Live {
    pub fn keeps(&self, end: DateTime<Utc>) -> bool {
        end >= self.horizon && end <= self.limit
    }
}

pub(crate) async fn load_record<T: DeserializeOwned + Timed>(
    state: &mut dyn ScopedState,
    key: &str,
    live: Live,
) -> Result<(Option<i64>, Vec<T>), PluginError> {
    match state.get(key).await? {
        None => Ok((None, Vec::new())),
        Some(b) => {
            let r: Record<T> = decode(key, &b)?;
            let items = r
                .items
                .into_iter()
                .filter(|i| live.keeps(i.end()))
                .collect();
            Ok((Some(r.exp), items))
        }
    }
}

/// Writes (or deletes, when empty) a record and keeps the expiry index in step.
pub(crate) async fn store_record<T: Serialize + Timed>(
    state: &mut dyn ScopedState,
    meta: &mut Meta,
    key: &str,
    old_exp: Option<i64>,
    items: Vec<T>,
    retention: chrono::Duration,
) -> Result<(), PluginError> {
    let new_exp = items.iter().map(|i| micros(i.end() + retention)).max();
    if old_exp != new_exp
        && let Some(old) = old_exp
    {
        state.delete(&index_key(old, key)).await?;
    }
    match new_exp {
        None => {
            if old_exp.is_some() {
                state.delete(key).await?;
            }
        }
        Some(exp) => {
            state.put(key, &encode(&Record { exp, items })?).await?;
            if old_exp != Some(exp) {
                state.put(&index_key(exp, key), &[]).await?;
                meta.min_expiry = Some(meta.min_expiry.map_or(exp, |m| m.min(exp)));
            }
        }
    }
    Ok(())
}

/// Index entries scanned per call by [`repair_future_records`].
pub(crate) const REPAIR_PER_CALL: usize = 64;

pub(crate) async fn repair_future_records(
    state: &mut dyn ScopedState,
    meta: &mut Meta,
    live: Live,
    retention: chrono::Duration,
) -> Result<u64, PluginError> {
    let after = index_key(micros(live.limit + retention), "~");
    let entries = state
        .scan(INDEX_PREFIX, Some(&after), REPAIR_PER_CALL)
        .await?;
    let mut repaired = 0;
    for (k, _) in entries {
        let Some((exp, key)) = parse_index_key(&k) else {
            return Err(state_err("repair", format!("malformed index key `{k}`")));
        };
        let key = key.to_string();
        if key.starts_with("i/") {
            let (_, items) = load_record::<Incident>(state, &key, live).await?;
            store_record(state, meta, &key, Some(exp), items, retention).await?;
        } else if key.starts_with("l/") {
            let (_, items) = load_record::<LinkFact>(state, &key, live).await?;
            store_record(state, meta, &key, Some(exp), items, retention).await?;
        } else if key.starts_with("a/") {
            let (_, items) = load_record::<AttrEntry>(state, &key, live).await?;
            store_record(state, meta, &key, Some(exp), items, retention).await?;
        } else {
            state.delete(&k).await?;
        }
        repaired += 1;
    }
    Ok(repaired)
}

/// Deletes up to [`PRUNE_PER_OBSERVATION`] records whose expiry is before `now` (the frontier).
pub(crate) async fn prune(
    state: &mut dyn ScopedState,
    meta: &mut Meta,
    now: DateTime<Utc>,
) -> Result<(), PluginError> {
    let now_us = micros(now);
    let Some(min) = meta.min_expiry else {
        return Ok(());
    };
    if min >= now_us {
        return Ok(());
    }
    let entries = state
        .scan(INDEX_PREFIX, None, PRUNE_PER_OBSERVATION)
        .await?;
    let full = entries.len() == PRUNE_PER_OBSERVATION;
    for (k, _) in &entries {
        let Some((exp, key)) = parse_index_key(k) else {
            return Err(state_err("prune", format!("malformed index key `{k}`")));
        };
        if exp >= now_us {
            meta.min_expiry = Some(exp);
            return Ok(());
        }
        state.delete(key).await?;
        state.delete(k).await?;
    }
    if !full {
        meta.min_expiry = None;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_keys_sort_by_time_and_round_trip() {
        let a = index_key(-5, "i/host/a");
        let b = index_key(3, "i/host/a");
        let c = index_key(1_800_000_000_000_000, "i/host/a");
        assert!(a < b && b < c);
        assert_eq!(
            parse_index_key(&c),
            Some((1_800_000_000_000_000, "i/host/a"))
        );
        assert_eq!(parse_index_key(&a), Some((-5, "i/host/a")));
    }
}
