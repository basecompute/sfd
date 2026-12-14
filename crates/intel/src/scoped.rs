//! The handles a plugin gets: buffered namespaced state and a bounded observation lookup.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;

use async_trait::async_trait;
use sfd_contracts::{Observation, TenantId, TimeRange};
use sfd_plugins::{ObservationLookup, ObservationQuery, PluginError, ScopedState};
use sfd_state::{KvExpect, KvState, Observations, StateError, WriteTx};
use tokio::sync::Mutex;

use crate::config::PluginLimits;
use crate::isolation::ProducerRule;
use crate::metrics::{IntelMetrics, PluginCounters, inc};

pub(crate) type TxCell<'t> = Mutex<&'t mut WriteTx>;

/// Something the host must act on after the plugin returns, whatever the plugin returned.
#[derive(Debug, Default)]
pub(crate) struct Verdict {
    pub storage_error: Option<StateError>,
    /// The plugin exceeded a budget: fail the plugin's batch even if it swallowed the error.
    pub budget_exceeded: Option<String>,
}

impl Verdict {
    fn storage(&mut self, e: StateError) -> PluginError {
        let msg = e.to_string();
        if self.storage_error.is_none() {
            self.storage_error = Some(e);
        }
        PluginError::State(msg)
    }

    fn budget(&mut self, msg: String) -> PluginError {
        if self.budget_exceeded.is_none() {
            self.budget_exceeded = Some(msg.clone());
        }
        PluginError::State(msg)
    }
}

/// True for state errors caused by the plugin's own arguments rather than by the store.
fn is_caller_error(e: &StateError) -> bool {
    matches!(
        e,
        StateError::InvalidKvName(_) | StateError::KvValueTooLarge { .. }
    )
}

/// Buffered [`ScopedState`] for one plugin, one tenant, one batch.
pub(crate) struct BufferedState<'c, 't> {
    cell: &'c TxCell<'t>,
    tenant: &'c TenantId,
    namespace: &'c str,
    limits: &'c PluginLimits,
    counters: &'c PluginCounters,
    overlay: BTreeMap<String, Option<Vec<u8>>>,
    writes: usize,
    buffered_bytes: usize,
    pub(crate) verdict: Verdict,
}

impl<'c, 't> BufferedState<'c, 't> {
    pub(crate) fn new(
        cell: &'c TxCell<'t>,
        tenant: &'c TenantId,
        namespace: &'c str,
        limits: &'c PluginLimits,
        counters: &'c PluginCounters,
    ) -> Self {
        Self {
            cell,
            tenant,
            namespace,
            limits,
            counters,
            overlay: BTreeMap::new(),
            writes: 0,
            buffered_bytes: 0,
            verdict: Verdict::default(),
        }
    }

    /// Applies the buffered writes to the transaction in key order.
    pub(crate) async fn apply(self) -> Result<u64, StateError> {
        let mut tx = self.cell.lock().await;
        let mut n = 0;
        for (key, value) in &self.overlay {
            match value {
                Some(v) => {
                    KvState::put(*tx, self.tenant, self.namespace, key, v, KvExpect::Any).await?;
                }
                None => {
                    KvState::delete(*tx, self.tenant, self.namespace, key, KvExpect::Any).await?;
                }
            }
            n += 1;
        }
        Ok(n)
    }

    fn check_key(&self, key: &str) -> Result<(), PluginError> {
        sfd_state::validate_key(key).map_err(|e| PluginError::State(e.to_string()))
    }

    fn count_write(&mut self) -> Result<(), PluginError> {
        self.writes += 1;
        if self.writes > self.limits.max_writes_per_batch {
            let msg = format!(
                "state write budget exceeded: more than {} writes in one batch",
                self.limits.max_writes_per_batch
            );
            return Err(self.verdict.budget(msg));
        }
        Ok(())
    }

    async fn stored_get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        let result = {
            let mut tx = self.cell.lock().await;
            KvState::get(*tx, self.tenant, self.namespace, key).await
        };
        match result {
            Ok(entry) => Ok(entry.map(|e| e.value)),
            Err(e) if is_caller_error(&e) => Err(PluginError::State(e.to_string())),
            Err(e) => Err(self.verdict.storage(e)),
        }
    }
}

#[async_trait]
impl ScopedState for BufferedState<'_, '_> {
    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        self.check_key(key)?;
        if let Some(v) = self.overlay.get(key) {
            return Ok(v.clone());
        }
        self.stored_get(key).await
    }

    async fn put(&mut self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        self.check_key(key)?;
        self.count_write()?;
        if value.len() > self.limits.max_value_bytes {
            let msg = format!(
                "state value of {} bytes exceeds the maximum of {}",
                value.len(),
                self.limits.max_value_bytes
            );
            return Err(self.verdict.budget(msg));
        }
        let replaced = self
            .overlay
            .get(key)
            .and_then(|v| v.as_ref().map(Vec::len))
            .unwrap_or(0);
        let bytes = self.buffered_bytes - replaced + value.len();
        if bytes > self.limits.max_state_bytes_per_batch {
            let msg = format!(
                "state byte budget exceeded: more than {} bytes buffered in one batch",
                self.limits.max_state_bytes_per_batch
            );
            return Err(self.verdict.budget(msg));
        }
        self.buffered_bytes = bytes;
        self.overlay.insert(key.to_owned(), Some(value.to_vec()));
        Ok(())
    }

    async fn delete(&mut self, key: &str) -> Result<bool, PluginError> {
        self.check_key(key)?;
        self.count_write()?;
        let existed = match self.overlay.get(key) {
            Some(v) => v.is_some(),
            None => self.stored_get(key).await?.is_some(),
        };
        let replaced = self
            .overlay
            .get(key)
            .and_then(|v| v.as_ref().map(Vec::len))
            .unwrap_or(0);
        self.buffered_bytes -= replaced;
        self.overlay.insert(key.to_owned(), None);
        Ok(existed)
    }

    async fn scan(
        &mut self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
        if !prefix.is_empty() {
            self.check_key(prefix)?;
        }
        if let Some(a) = after {
            self.check_key(a)?;
        }
        let cap = self.limits.max_scan_results.max(1);
        if limit > cap {
            inc(&self.counters.scans_truncated, 1);
        }
        let limit = limit.min(cap);
        if limit == 0 {
            return Ok(Vec::new());
        }

        let lower = match after {
            Some(a) if a >= prefix => Bound::Excluded(a),
            _ => Bound::Included(prefix),
        };
        let mut pending: VecDeque<(String, Option<Vec<u8>>)> = VecDeque::new();
        for (k, v) in self.overlay.range::<str, _>((lower, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            pending.push_back((k.clone(), v.clone()));
        }
        let mut overlay = pending;
        let page = u32::try_from(limit.min(1000)).unwrap_or(1000);
        let mut stored: VecDeque<(String, Vec<u8>)> = VecDeque::new();
        let mut stored_after: Option<String> = after.map(str::to_owned);
        let mut stored_done = false;
        let mut out = Vec::new();
        let mut storage_error = None;
        while out.len() < limit {
            if stored.is_empty() && !stored_done {
                let result = {
                    let mut tx = self.cell.lock().await;
                    KvState::scan(
                        *tx,
                        self.tenant,
                        self.namespace,
                        prefix,
                        stored_after.as_deref(),
                        page,
                    )
                    .await
                };
                match result {
                    Ok(p) => {
                        stored_done = p.next_after.is_none();
                        stored_after = p.entries.last().map(|e| e.key.clone());
                        if p.entries.is_empty() {
                            stored_done = true;
                        }
                        stored.extend(p.entries.into_iter().map(|e| (e.key, e.value)));
                    }
                    Err(e) => {
                        storage_error = Some(e);
                        break;
                    }
                }
            }
            let next_stored = stored.front().map(|(k, _)| k.as_str());
            let next_overlay = overlay.front().map(|(k, _)| k.as_str());
            match (next_stored, next_overlay) {
                (None, None) => break,
                (Some(s), Some(o)) if s == o => {
                    stored.pop_front();
                    let (k, v) = overlay.pop_front().expect("peeked");
                    if let Some(v) = v {
                        out.push((k, v));
                    }
                }
                (Some(s), Some(o)) if o < s => {
                    let (k, v) = overlay.pop_front().expect("peeked");
                    if let Some(v) = v {
                        out.push((k, v));
                    }
                }
                (Some(_), _) => {
                    let (k, v) = stored.pop_front().expect("peeked");
                    if !self.overlay.contains_key(&k) {
                        out.push((k, v));
                    }
                }
                (None, Some(_)) => {
                    let (k, v) = overlay.pop_front().expect("peeked");
                    if let Some(v) = v {
                        out.push((k, v));
                    }
                }
            }
        }
        match storage_error {
            Some(e) if is_caller_error(&e) => Err(PluginError::State(e.to_string())),
            Some(e) => Err(self.verdict.storage(e)),
            None => Ok(out),
        }
    }
}

/// Bounded, tenant-scoped [`ObservationLookup`] over the transaction.
pub(crate) struct BoundedLookup<'c, 't> {
    cell: &'c TxCell<'t>,
    tenant: &'c TenantId,
    region: Option<TimeRange>,
    limits: &'c PluginLimits,
    metrics: &'c IntelMetrics,
    producers: Option<&'c ProducerRule>,
    counters: &'c PluginCounters,
    calls: usize,
    pub(crate) verdict: Verdict,
}

impl<'c, 't> BoundedLookup<'c, 't> {
    pub(crate) fn new(
        cell: &'c TxCell<'t>,
        tenant: &'c TenantId,
        region: Option<TimeRange>,
        limits: &'c PluginLimits,
        metrics: &'c IntelMetrics,
        producers: Option<&'c ProducerRule>,
        counters: &'c PluginCounters,
    ) -> Self {
        Self {
            cell,
            tenant,
            region,
            limits,
            metrics,
            producers,
            counters,
            calls: 0,
            verdict: Verdict::default(),
        }
    }
}

#[async_trait]
impl ObservationLookup for BoundedLookup<'_, '_> {
    async fn find(&mut self, query: &ObservationQuery) -> Result<Vec<Observation>, PluginError> {
        self.calls += 1;
        inc(&self.metrics.lookup_calls, 1);
        if self.calls > self.limits.max_lookup_calls_per_batch {
            let msg = format!(
                "lookup budget exceeded: more than {} lookups in one batch",
                self.limits.max_lookup_calls_per_batch
            );
            return Err(self.verdict.budget(msg));
        }
        query
            .window
            .validate()
            .map_err(|e| PluginError::InvalidOutput(format!("lookup window: {e}")))?;
        let Some(region) = self.region else {
            inc(&self.metrics.lookup_window_clamped, 1);
            return Ok(Vec::new());
        };
        let start = query.window.start.max(region.start);
        let end = query.window.end.min(region.end);
        if start != query.window.start || end != query.window.end {
            inc(&self.metrics.lookup_window_clamped, 1);
        }
        if start > end || query.limit == 0 {
            return Ok(Vec::new());
        }
        let window = TimeRange { start, end };
        let cap = self.limits.max_lookup_rows.max(1);
        if query.limit > cap {
            inc(&self.metrics.lookup_limit_clamped, 1);
        }
        let limit = query.limit.min(cap);
        let mut fetch = limit
            .saturating_add(1)
            .min(sfd_state::MAX_OBSERVATION_QUERY_LIMIT);
        let (mut rows, dropped) = loop {
            let q = sfd_state::ObservationQuery {
                entity: query.entity.clone(),
                entity_type: query.entity_type.clone(),
                signal_types: query.signal_types.clone(),
                window,
                limit: fetch,
            };
            let result = {
                let mut tx = self.cell.lock().await;
                Observations::find(*tx, self.tenant, &q).await
            };
            let rows = match result {
                Ok(rows) => rows,
                Err(e) => return Err(self.verdict.storage(e)),
            };
            let last_start = rows.last().map(|o| o.window.start);
            let fetched = rows.len();
            // The store applies the half-open overlap rule and the tenant filter itself; the tenant
            // check is defensive: a row of another tenant must never reach a plugin.
            debug_assert!(rows.iter().all(|o| o.window.overlaps(&window)));
            let readable: Vec<Observation> = rows
                .into_iter()
                .filter(|o| {
                    o.tenant_id == *self.tenant && self.producers.is_none_or(|p| p.allows(o))
                })
                .collect();
            let dropped = (fetched - readable.len()) as u64;
            let complete = fetched < fetch
                || fetch >= sfd_state::MAX_OBSERVATION_QUERY_LIMIT
                || (readable.len() >= limit
                    && last_start.is_some_and(|l| readable[limit - 1].window.start < l));
            if complete {
                break (readable, dropped);
            }
            fetch = fetch
                .saturating_mul(2)
                .min(sfd_state::MAX_OBSERVATION_QUERY_LIMIT);
        };
        if dropped > 0 {
            inc(&self.counters.foreign_observations_dropped, dropped);
        }
        rows.sort_by(crate::stage::observation_order);
        if rows.len() > limit {
            rows.truncate(limit);
            inc(&self.metrics.lookup_rows_capped, 1);
        }
        inc(&self.metrics.lookup_rows, rows.len() as u64);
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfd_contracts::{ManualClock, SharedClock};
    use sfd_state::Store;
    use std::sync::Arc;

    const NS: &str = "sfd.intel.detector/t";

    async fn keys(
        state: &mut BufferedState<'_, '_>,
        prefix: &str,
        after: Option<&str>,
        n: usize,
    ) -> Vec<String> {
        state
            .scan(prefix, after, n)
            .await
            .unwrap()
            .into_iter()
            .map(|(k, v)| format!("{k}={}", String::from_utf8(v).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn scan_merges_buffered_writes_with_stored_rows() {
        let clock: SharedClock = Arc::new(ManualClock::new(chrono::DateTime::UNIX_EPOCH));
        let store = Store::open_temporary(clock).await.unwrap();
        let tenant = TenantId::new("tenant_a").unwrap();
        let mut tx = store.begin_write_as("intel-test").await.unwrap();
        for k in ["a1", "a2", "a3", "a5", "b1"] {
            KvState::put(&mut tx, &tenant, NS, k, b"old", KvExpect::Any)
                .await
                .unwrap();
        }
        let limits = PluginLimits {
            max_scan_results: 3,
            ..PluginLimits::default()
        };
        let counters = PluginCounters::default();
        let cell: TxCell<'_> = Mutex::new(&mut tx);
        let mut state = BufferedState::new(&cell, &tenant, NS, &limits, &counters);
        assert!(state.delete("a2").await.unwrap());
        state.put("a4", b"new").await.unwrap();
        state.put("a3", b"new").await.unwrap();
        state.put("a0", b"new").await.unwrap();
        assert_eq!(state.get("a2").await.unwrap(), None);
        assert!(!state.delete("a2").await.unwrap());

        assert_eq!(
            keys(&mut state, "a", None, 10).await,
            ["a0=new", "a1=old", "a3=new"]
        );
        assert_eq!(
            keys(&mut state, "a", Some("a3"), 10).await,
            ["a4=new", "a5=old"]
        );
        assert_eq!(keys(&mut state, "a", Some("a1"), 1).await, ["a3=new"]);
        assert_eq!(keys(&mut state, "", Some("a5"), 10).await, ["b1=old"]);
        assert_eq!(
            counters
                .scans_truncated
                .load(std::sync::atomic::Ordering::Relaxed),
            3
        );

        assert_eq!(state.apply().await.unwrap(), 4);
        let tx = cell.into_inner();
        let page = KvState::scan(tx, &tenant, NS, "", None, 100).await.unwrap();
        let stored: Vec<String> = page
            .entries
            .into_iter()
            .map(|e| format!("{}={}", e.key, String::from_utf8(e.value).unwrap()))
            .collect();
        assert_eq!(
            stored,
            ["a0=new", "a1=old", "a3=new", "a4=new", "a5=old", "b1=old"]
        );
    }

    #[tokio::test]
    async fn dropping_the_handle_discards_writes() {
        let clock: SharedClock = Arc::new(ManualClock::new(chrono::DateTime::UNIX_EPOCH));
        let store = Store::open_temporary(clock).await.unwrap();
        let tenant = TenantId::new("tenant_a").unwrap();
        let mut tx = store.begin_write_as("intel-test").await.unwrap();
        let limits = PluginLimits::default();
        let counters = PluginCounters::default();
        {
            let cell: TxCell<'_> = Mutex::new(&mut tx);
            let mut state = BufferedState::new(&cell, &tenant, NS, &limits, &counters);
            state.put("k", b"v").await.unwrap();
        }
        assert!(
            KvState::get(&mut tx, &tenant, NS, "k")
                .await
                .unwrap()
                .is_none()
        );
    }
}
