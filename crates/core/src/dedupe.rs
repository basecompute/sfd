//! Duplicate suppression by stream position: no per-event storage in the common case.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use sfd_contracts::TenantId;
use sfd_contracts::canonical::canonical_json;
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

const KEY: &str = "position";

/// Committed stream sequences of one consumer (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PositionDedupe {
    floor: u64,
    ranges: BTreeMap<u64, u64>,
    legacy_upto: u64,
    max_committed: u64,
    incarnation: Option<String>,
    dirty: bool,
}

impl PositionDedupe {
    /// KvState namespace of a consumer's position record.
    pub fn namespace_for(consumer: &str) -> String {
        format!("sfd.dedupe/{consumer}")
    }

    /// A fresh record starting at `floor`.
    pub fn starting_at(floor: u64, legacy_upto: u64) -> Self {
        Self {
            floor,
            ranges: BTreeMap::new(),
            legacy_upto,
            max_committed: floor,
            incarnation: None,
            dirty: true,
        }
    }

    /// The stream incarnation the record belongs to, if recorded.
    pub fn incarnation(&self) -> Option<&str> {
        self.incarnation.as_deref()
    }

    /// Records the stream incarnation (persisted with the next write).
    pub fn set_incarnation(&mut self, incarnation: Option<String>) {
        if self.incarnation != incarnation {
            self.incarnation = incarnation;
            self.dirty = true;
        }
    }

    pub async fn load<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
    ) -> Result<Option<Self>, StateError> {
        let Some(entry) = KvState::get(db, tenant, namespace, KEY).await? else {
            return Ok(None);
        };
        let corrupt = |m: &str| StateError::Corrupt(format!("dedupe position: {m}"));
        let v: Value = serde_json::from_slice(&entry.value).map_err(|e| corrupt(&e.to_string()))?;
        if v.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(corrupt("unsupported version"));
        }
        let u = |n: &str| v.get(n).and_then(Value::as_u64).unwrap_or(0);
        let mut ranges = BTreeMap::new();
        for r in v
            .get("ranges")
            .and_then(Value::as_array)
            .ok_or_else(|| corrupt("missing ranges"))?
        {
            let (Some(a), Some(b)) = (
                r.get(0).and_then(Value::as_u64),
                r.get(1).and_then(Value::as_u64),
            ) else {
                return Err(corrupt("bad range"));
            };
            ranges.insert(a, b);
        }
        Ok(Some(Self {
            floor: u("floor"),
            ranges,
            legacy_upto: u("legacy_upto"),
            max_committed: u("max_committed"),
            incarnation: v
                .get("incarnation")
                .and_then(Value::as_str)
                .map(str::to_owned),
            dirty: false,
        }))
    }

    pub async fn persist(
        &mut self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        namespace: &str,
    ) -> Result<(), StateError> {
        if !self.dirty {
            return Ok(());
        }
        let ranges: Vec<Value> = self.ranges.iter().map(|(a, b)| json!([a, b])).collect();
        let value = json!({
            "v": 1,
            "floor": self.floor,
            "ranges": ranges,
            "legacy_upto": self.legacy_upto,
            "max_committed": self.max_committed,
            "incarnation": self.incarnation,
        });
        KvState::put(
            tx,
            tenant,
            namespace,
            KEY,
            canonical_json(&value).as_bytes(),
            KvExpect::Any,
        )
        .await?;
        self.dirty = false;
        Ok(())
    }

    pub fn floor(&self) -> u64 {
        self.floor
    }

    pub fn max_committed(&self) -> u64 {
        self.max_committed
    }

    /// Number of committed ranges above the floor (a health gauge: holes above the floor).
    pub fn ranges(&self) -> usize {
        self.ranges.len()
    }

    /// Whether `seq` may have been committed under per-event processed ids.
    pub fn legacy(&self, seq: u64) -> bool {
        seq <= self.legacy_upto
    }

    /// Whether the transaction holding `seq` committed.
    pub fn contains(&self, seq: u64) -> bool {
        seq <= self.floor
            || self
                .ranges
                .range(..=seq)
                .next_back()
                .is_some_and(|(_, end)| seq <= *end)
    }

    /// Records `seq` as committed (call in the transaction that commits it).
    pub fn insert(&mut self, seq: u64) {
        if self.contains(seq) {
            return;
        }
        self.dirty = true;
        self.max_committed = self.max_committed.max(seq);
        let mut start = seq;
        let mut end = seq;
        if let Some((&a, &b)) = self.ranges.range(..seq).next_back()
            && b + 1 == seq
        {
            start = a;
            self.ranges.remove(&a);
        }
        if let Some(&b) = self.ranges.get(&(seq + 1)) {
            end = b;
            self.ranges.remove(&(seq + 1));
        }
        self.ranges.insert(start, end);
        self.compact();
    }

    /// Raises the floor to `ack_floor` (nothing at or below it is delivered again).
    pub fn advance_to(&mut self, ack_floor: u64) {
        if ack_floor > self.floor {
            self.floor = ack_floor;
            self.max_committed = self.max_committed.max(ack_floor);
            self.dirty = true;
            self.compact();
        }
    }

    fn compact(&mut self) {
        while let Some((&a, &b)) = self.ranges.iter().next() {
            if a > self.floor + 1 {
                break;
            }
            self.ranges.remove(&a);
            self.floor = self.floor.max(b);
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_and_ranges() {
        let mut p = PositionDedupe::starting_at(10, 0);
        assert!(p.contains(10) && !p.contains(11));
        p.insert(13);
        p.insert(12);
        assert_eq!((p.floor(), p.ranges()), (10, 1));
        assert!(p.contains(12) && p.contains(13) && !p.contains(11) && !p.contains(14));
        p.insert(15);
        assert_eq!(p.ranges(), 2);
        p.insert(11);
        assert_eq!((p.floor(), p.ranges()), (13, 1));
        p.insert(14);
        assert_eq!((p.floor(), p.ranges()), (15, 0));
        p.insert(20);
        p.advance_to(18);
        assert_eq!((p.floor(), p.ranges()), (18, 1));
        p.advance_to(25);
        assert_eq!((p.floor(), p.ranges(), p.max_committed()), (25, 0, 25));
    }
}
