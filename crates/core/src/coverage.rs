//! Coverage gaps: work a processor (or one of its units: a plugin, a pack) did **not** do for some
//! events, recorded durably and counted instead of silently missing.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{Event, TenantId};
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

use crate::watermark::{parse_ts, ts};

/// Unit name used when a whole processor was skipped.
pub const WHOLE_PROCESSOR: &str = "*";

/// The aggregated gap of one (processor, unit).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct CoverageGapRecord {
    pub processor: String,
    pub unit: String,
    pub skips: u64,
    pub events: u64,
    pub first_event_time: Option<DateTime<Utc>>,
    pub last_event_time: Option<DateTime<Utc>>,
    pub reason: String,
}

/// Coverage-gap repository.
#[derive(Debug, Clone, Copy)]
pub struct CoverageGaps;

impl CoverageGaps {
    pub fn namespace_for(consumer: &str) -> String {
        format!("sfd.coverage-gaps/{consumer}")
    }

    /// Every (processor, unit) gap of a consumer, by key.
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        consumer: &str,
    ) -> Result<Vec<CoverageGapRecord>, StateError> {
        let ns = Self::namespace_for(consumer);
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = KvState::scan(db, tenant, &ns, "", after.as_deref(), 1000).await?;
            for e in &page.entries {
                out.push(decode(&e.value)?);
            }
            match page.next_after {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        Ok(out)
    }

    /// Adds `events` to the (processor, unit) gap, inside `tx`.
    pub(crate) async fn record(
        tx: &mut WriteTx,
        tenant: &TenantId,
        consumer: &str,
        processor: &str,
        unit: &str,
        events: &[&Event],
        reason: &str,
    ) -> Result<(), StateError> {
        let ns = Self::namespace_for(consumer);
        let key = format!("{processor}/{unit}");
        let mut rec = match KvState::get(tx, tenant, &ns, &key).await? {
            Some(e) => decode(&e.value)?,
            None => CoverageGapRecord {
                processor: processor.to_owned(),
                unit: unit.to_owned(),
                skips: 0,
                events: 0,
                first_event_time: None,
                last_event_time: None,
                reason: String::new(),
            },
        };
        rec.skips = rec.skips.saturating_add(1);
        rec.events = rec.events.saturating_add(events.len() as u64);
        for e in events {
            let t = e.event_time;
            rec.first_event_time = Some(rec.first_event_time.map_or(t, |f| f.min(t)));
            rec.last_event_time = Some(rec.last_event_time.map_or(t, |l| l.max(t)));
        }
        rec.reason = reason.to_owned();
        let value = json!({
            "v": 1,
            "processor": rec.processor,
            "unit": rec.unit,
            "skips": rec.skips,
            "events": rec.events,
            "first_event_time": rec.first_event_time.map_or(Value::Null, ts),
            "last_event_time": rec.last_event_time.map_or(Value::Null, ts),
            "reason": rec.reason,
        });
        KvState::put(
            tx,
            tenant,
            &ns,
            &key,
            canonical_json(&value).as_bytes(),
            KvExpect::Any,
        )
        .await?;
        Ok(())
    }
}

fn decode(bytes: &[u8]) -> Result<CoverageGapRecord, StateError> {
    let corrupt = |m: &str| StateError::Corrupt(format!("coverage gap: {m}"));
    let v: Value = serde_json::from_slice(bytes).map_err(|e| corrupt(&e.to_string()))?;
    let s = |n: &str| {
        v.get(n)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| corrupt(n))
    };
    let opt = |n: &str| match v.get(n) {
        None | Some(Value::Null) => Ok(None),
        some => parse_ts(some, n).map(Some),
    };
    Ok(CoverageGapRecord {
        processor: s("processor")?,
        unit: s("unit")?,
        skips: v.get("skips").and_then(Value::as_u64).unwrap_or(0),
        events: v.get("events").and_then(Value::as_u64).unwrap_or(0),
        first_event_time: opt("first_event_time")?,
        last_event_time: opt("last_event_time")?,
        reason: s("reason")?,
    })
}
