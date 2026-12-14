//! `EntityActivity`: the built-in processor that keeps a compact, durable activity record per
//! entity (spec 6.6 entity state, 9.2 "keep state compact").

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{EntityRef, TenantId};
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

use crate::processor::{EventProcessor, ProcessContext, ProcessorError};
use crate::watermark::{parse_ts, ts};

/// Activity summary of one entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityActivityRecord {
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub event_count: u64,
    pub kinds: BTreeMap<String, u64>,
    pub other_kinds: u64,
    pub corrections: u64,
}

impl EntityActivityRecord {
    fn new() -> Self {
        Self {
            first_seen: None,
            last_seen: None,
            event_count: 0,
            kinds: BTreeMap::new(),
            other_kinds: 0,
            corrections: 0,
        }
    }

    fn record_event(&mut self, at: DateTime<Utc>, kind: &str, max_kinds: usize) {
        self.first_seen = Some(self.first_seen.map_or(at, |f| f.min(at)));
        self.last_seen = Some(self.last_seen.map_or(at, |l| l.max(at)));
        self.event_count = self.event_count.saturating_add(1);
        if let Some(c) = self.kinds.get_mut(kind) {
            *c = c.saturating_add(1);
            return;
        }
        self.kinds.insert(kind.to_owned(), 1);
        self.enforce_bound(max_kinds);
    }

    fn enforce_bound(&mut self, max_kinds: usize) {
        while self.kinds.len() > max_kinds {
            if let Some((_, count)) = self.kinds.pop_last() {
                self.other_kinds = self.other_kinds.saturating_add(count);
            }
        }
    }

    /// Canonical bytes stored in [`KvState`].
    pub fn encode(&self) -> Vec<u8> {
        let kinds: Map<String, Value> = self
            .kinds
            .iter()
            .map(|(k, v)| (k.clone(), Value::from(*v)))
            .collect();
        let value = json!({
            "v": 1,
            "first_seen": self.first_seen.map_or(Value::Null, ts),
            "last_seen": self.last_seen.map_or(Value::Null, ts),
            "event_count": self.event_count,
            "kinds": kinds,
            "other_kinds": self.other_kinds,
            "corrections": self.corrections,
        });
        canonical_json(&value).into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let corrupt = |m: &str| StateError::Corrupt(format!("entity activity record: {m}"));
        let v: Map<String, Value> =
            serde_json::from_slice(bytes).map_err(|e| corrupt(&e.to_string()))?;
        if v.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(corrupt("unsupported version"));
        }
        let u = |name: &str| {
            v.get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| corrupt(&format!("missing {name}")))
        };
        let kinds = v
            .get("kinds")
            .and_then(Value::as_object)
            .ok_or_else(|| corrupt("missing kinds"))?
            .iter()
            .map(|(k, c)| {
                c.as_u64()
                    .map(|c| (k.clone(), c))
                    .ok_or_else(|| corrupt("bad kind count"))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Ok(Self {
            first_seen: opt_ts(v.get("first_seen"), "first_seen")?,
            last_seen: opt_ts(v.get("last_seen"), "last_seen")?,
            event_count: u("event_count")?,
            kinds,
            other_kinds: u("other_kinds")?,
            corrections: u("corrections")?,
        })
    }
}

fn opt_ts(v: Option<&Value>, what: &str) -> Result<Option<DateTime<Utc>>, StateError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        some => parse_ts(some, what).map(Some),
    }
}

/// The built-in entity activity processor.
#[derive(Debug, Clone)]
pub struct EntityActivity {
    namespace: String,
    max_kinds: usize,
    max_entities_per_type: usize,
}

/// Per-entity-type bookkeeping of [`EntityActivity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct TypeCounts {
    pub entities: u64,
    /// Entity references not recorded because the type was at its cap.
    pub overflow: u64,
}

impl TypeCounts {
    fn encode(&self) -> Vec<u8> {
        canonical_json(&json!({"v": 1, "entities": self.entities, "overflow": self.overflow}))
            .into_bytes()
    }

    fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let v: Map<String, Value> = serde_json::from_slice(bytes)
            .map_err(|e| StateError::Corrupt(format!("entity type counts: {e}")))?;
        let u = |n: &str| v.get(n).and_then(Value::as_u64).unwrap_or(0);
        Ok(Self {
            entities: u("entities"),
            overflow: u("overflow"),
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum Basis {
    EventTime(DateTime<Utc>),
    WriteTime(DateTime<Utc>),
}

/// Result of one [`EntityActivity::expire`] or [`EntityActivity::expire_by_write_time`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpirePass {
    pub deleted: u64,
    pub next_after: Option<String>,
}

impl Default for EntityActivity {
    fn default() -> Self {
        Self::new()
    }
}

impl EntityActivity {
    /// Default [`KvState`] namespace.
    pub const NAMESPACE: &'static str = "sfd.entity_activity/v1";
    /// Default bound on per-kind counters.
    pub const DEFAULT_MAX_KINDS: usize = 32;

    pub fn new() -> Self {
        Self {
            namespace: Self::NAMESPACE.to_owned(),
            max_kinds: Self::DEFAULT_MAX_KINDS,
            max_entities_per_type: Self::DEFAULT_MAX_ENTITIES_PER_TYPE,
        }
    }

    /// Default cap on stored records per entity type.
    pub const DEFAULT_MAX_ENTITIES_PER_TYPE: usize = 100_000;

    /// Caps the distinct entities recorded per entity type (at least 1).
    pub fn with_max_entities_per_type(mut self, max: usize) -> Self {
        self.max_entities_per_type = max.max(1);
        self
    }

    fn counts_namespace(&self) -> String {
        format!("{}/counts", self.namespace)
    }

    /// Stored-record count and overflow of an entity type.
    pub async fn type_counts<D: Db>(
        &self,
        db: &mut D,
        tenant: &TenantId,
        entity_type: &sfd_contracts::EntityType,
    ) -> Result<TypeCounts, StateError> {
        KvState::get(db, tenant, &self.counts_namespace(), entity_type.as_str())
            .await?
            .map(|e| TypeCounts::decode(&e.value))
            .transpose()
            .map(Option::unwrap_or_default)
    }

    pub async fn expire(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        older_than: DateTime<Utc>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<ExpirePass, StateError> {
        self.expire_pass(tx, tenant, Basis::EventTime(older_than), after, limit)
            .await
    }

    pub async fn expire_by_write_time(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        written_before: DateTime<Utc>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<ExpirePass, StateError> {
        self.expire_pass(tx, tenant, Basis::WriteTime(written_before), after, limit)
            .await
    }

    async fn expire_pass(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        basis: Basis,
        after: Option<&str>,
        limit: u32,
    ) -> Result<ExpirePass, StateError> {
        let page = KvState::scan(tx, tenant, &self.namespace, "", after, limit).await?;
        let mut deleted = 0u64;
        let mut freed: BTreeMap<String, u64> = BTreeMap::new();
        for entry in &page.entries {
            let expired = match basis {
                Basis::EventTime(older_than) => EntityActivityRecord::decode(&entry.value)?
                    .last_seen
                    .is_none_or(|t| t < older_than),
                Basis::WriteTime(written_before) => entry.updated_at < written_before,
            };
            if expired {
                KvState::delete(tx, tenant, &self.namespace, &entry.key, KvExpect::Any).await?;
                deleted += 1;
                if let Some((ty, _)) = entry.key.split_once('/') {
                    *freed.entry(ty.to_owned()).or_default() += 1;
                }
            }
        }
        let counts_ns = self.counts_namespace();
        for (ty, n) in freed {
            let mut c = match KvState::get(tx, tenant, &counts_ns, &ty).await? {
                Some(e) => TypeCounts::decode(&e.value)?,
                None => TypeCounts::default(),
            };
            c.entities = c.entities.saturating_sub(n);
            KvState::put(tx, tenant, &counts_ns, &ty, &c.encode(), KvExpect::Any).await?;
        }
        Ok(ExpirePass {
            deleted,
            next_after: page.next_after,
        })
    }

    /// Uses another namespace (must be a valid [`KvState`] namespace).
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    /// Bounds the per-kind counters (at least 1).
    pub fn with_max_kinds(mut self, max_kinds: usize) -> Self {
        self.max_kinds = max_kinds.max(1);
        self
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// KvState key of an entity.
    pub fn key(entity: &EntityRef) -> String {
        format!("{}/{}", entity.entity_type.as_str(), entity.id.as_str())
    }

    /// Reads one entity's record.
    pub async fn get<D: Db>(
        &self,
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
    ) -> Result<Option<EntityActivityRecord>, StateError> {
        KvState::get(db, tenant, &self.namespace, &Self::key(entity))
            .await?
            .map(|e| EntityActivityRecord::decode(&e.value))
            .transpose()
    }
}

#[async_trait]
impl EventProcessor for EntityActivity {
    fn name(&self) -> &str {
        "entity_activity"
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let mut touched: BTreeMap<String, (String, Vec<usize>)> = BTreeMap::new();
        for (i, ce) in ctx.events.iter().enumerate() {
            let unique: BTreeSet<&EntityRef> = ce.event.entities.iter().collect();
            for entity in unique {
                touched
                    .entry(Self::key(entity))
                    .or_insert_with(|| (entity.entity_type.as_str().to_owned(), Vec::new()))
                    .1
                    .push(i);
            }
        }
        let mut updates: Vec<(String, EntityActivityRecord, Vec<usize>)> = Vec::new();
        let mut fresh: Vec<(String, String, Vec<usize>)> = Vec::new();
        for (key, (ty, indices)) in touched {
            match KvState::get(tx, ctx.tenant, &self.namespace, &key).await? {
                Some(entry) => {
                    updates.push((key, EntityActivityRecord::decode(&entry.value)?, indices))
                }
                None => fresh.push((key, ty, indices)),
            }
        }
        fresh.sort_by_key(|(_, _, indices)| indices[0]);
        let counts_ns = self.counts_namespace();
        let mut counts: BTreeMap<String, TypeCounts> = BTreeMap::new();
        let mut refused = 0u64;
        for (key, ty, indices) in fresh {
            if !counts.contains_key(&ty) {
                let c = match KvState::get(tx, ctx.tenant, &counts_ns, &ty).await? {
                    Some(e) => TypeCounts::decode(&e.value)?,
                    None => TypeCounts::default(),
                };
                counts.insert(ty.clone(), c);
            }
            let c = counts.get_mut(&ty).expect("inserted above");
            if c.entities >= self.max_entities_per_type as u64 {
                c.overflow = c.overflow.saturating_add(indices.len() as u64);
                refused += indices.len() as u64;
                continue;
            }
            c.entities += 1;
            updates.push((key, EntityActivityRecord::new(), indices));
        }
        if refused > 0 {
            tracing::warn!(
                refused,
                cap = self.max_entities_per_type,
                "entity activity: entity types at their cap; references not recorded"
            );
        }
        for (ty, c) in &counts {
            KvState::put(tx, ctx.tenant, &counts_ns, ty, &c.encode(), KvExpect::Any).await?;
        }
        for (key, mut record, indices) in updates {
            for i in indices {
                let event = &ctx.events[i].event;
                if event.is_correction() {
                    record.corrections = record.corrections.saturating_add(1);
                } else {
                    record.record_event(event.event_time, event.kind.as_str(), self.max_kinds);
                }
            }
            record.enforce_bound(self.max_kinds);
            KvState::put(
                tx,
                ctx.tenant,
                &self.namespace,
                &key,
                &record.encode(),
                KvExpect::Any,
            )
            .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(s: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + chrono::Duration::seconds(s)
    }

    #[test]
    fn kind_bound_is_order_independent() {
        let events = [
            (5, "e"),
            (1, "b"),
            (9, "a"),
            (3, "d"),
            (2, "b"),
            (7, "c"),
            (4, "e"),
            (6, "a"),
        ];
        let mut reference: Option<Vec<u8>> = None;
        let mut perms: Vec<Vec<(i64, &str)>> = vec![events.to_vec()];
        let mut r = events.to_vec();
        r.reverse();
        perms.push(r);
        for k in 1..events.len() {
            let mut p = events.to_vec();
            p.rotate_left(k);
            perms.push(p);
        }
        for p in perms {
            let mut rec = EntityActivityRecord::new();
            for (s, kind) in &p {
                rec.record_event(t(*s), kind, 2);
            }
            let bytes = rec.encode();
            assert_eq!(rec.kinds.len(), 2);
            assert_eq!(rec.kinds.get("a"), Some(&2));
            assert_eq!(rec.kinds.get("b"), Some(&2));
            assert_eq!(rec.other_kinds, 4);
            assert_eq!(rec.first_seen, Some(t(1)));
            assert_eq!(rec.last_seen, Some(t(9)));
            match &reference {
                None => reference = Some(bytes),
                Some(r) => assert_eq!(r, &bytes),
            }
        }
    }

    #[test]
    fn encoding_round_trips() {
        let mut rec = EntityActivityRecord::new();
        rec.record_event(t(3), "network.flow", 4);
        rec.corrections = 2;
        assert_eq!(EntityActivityRecord::decode(&rec.encode()).unwrap(), rec);
    }
}
