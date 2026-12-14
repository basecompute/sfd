//! Durable per-correlator cursor: when to call a correlator with no new input, and the event-time
//! region its lookups are clamped to.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{Observation, TenantId, TimeRange};
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

/// Where the stage keeps one cursor per correlator version (key: the correlator's state namespace).
pub const CURSOR_NAMESPACE: &str = "sfd.intel.correlator-cursors";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatorCursor {
    pub last_low_watermark: Option<DateTime<Utc>>,
    pub min_input_start: Option<DateTime<Utc>>,
    pub max_input_end: Option<DateTime<Utc>>,
    pub max_input_span_nanos: i64,
}

impl CorrelatorCursor {
    pub(crate) async fn load<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        key: &str,
    ) -> Result<Self, StateError> {
        match KvState::get(db, tenant, CURSOR_NAMESPACE, key).await? {
            Some(e) => serde_json::from_slice(&e.value)
                .map_err(|err| StateError::Corrupt(format!("correlator cursor {key:?}: {err}"))),
            None => Ok(Self::default()),
        }
    }

    pub(crate) async fn store(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        key: &str,
    ) -> Result<(), StateError> {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        KvState::put(tx, tenant, CURSOR_NAMESPACE, key, &bytes, KvExpect::Any).await?;
        Ok(())
    }

    /// Whether `low_watermark` is news to this correlator.
    pub(crate) fn advanced(&self, low_watermark: Option<DateTime<Utc>>) -> bool {
        match (low_watermark, self.last_low_watermark) {
            (Some(w), Some(last)) => w > last,
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    /// The cursor after a successful call with `inputs` and `low_watermark`.
    pub(crate) fn after(
        &self,
        inputs: &[Observation],
        low_watermark: Option<DateTime<Utc>>,
    ) -> Self {
        let mut next = *self;
        for o in inputs {
            next.min_input_start = Some(
                next.min_input_start
                    .map_or(o.window.start, |m| m.min(o.window.start)),
            );
            next.max_input_end = Some(
                next.max_input_end
                    .map_or(o.window.end, |m| m.max(o.window.end)),
            );
            let span = (o.window.end - o.window.start)
                .num_nanoseconds()
                .unwrap_or(i64::MAX);
            next.max_input_span_nanos = next.max_input_span_nanos.max(span);
        }
        if let Some(w) = low_watermark {
            next.last_low_watermark = Some(next.last_low_watermark.map_or(w, |l| l.max(w)));
        }
        next
    }

    pub(crate) fn region(
        &self,
        inputs: &[Observation],
        low_watermark: Option<DateTime<Utc>>,
        lookback: Duration,
    ) -> Option<TimeRange> {
        let with = self.after(inputs, None);
        let span = Duration::nanoseconds(with.max_input_span_nanos);
        let held_floor = match self.last_low_watermark {
            Some(w) => Some(
                w.checked_sub_signed(span)
                    .unwrap_or(DateTime::<Utc>::MIN_UTC),
            ),
            None => self.min_input_start,
        };
        let new_floor = inputs.iter().map(|o| o.window.start).min();
        let floor = match (held_floor, new_floor) {
            (Some(a), Some(b)) => a.min(b),
            (a, b) => a.or(b)?,
        };
        let ceiling = match (with.max_input_end, low_watermark) {
            (Some(e), Some(w)) => e.max(w),
            (e, w) => e.or(w)?,
        };
        Some(TimeRange {
            start: floor
                .checked_sub_signed(lookback)
                .unwrap_or(DateTime::<Utc>::MIN_UTC),
            end: ceiling
                .checked_add_signed(lookback)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        })
    }
}
