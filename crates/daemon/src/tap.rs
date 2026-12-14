//! The dashboard's live event view: the pipeline's `EventTap` bridged to the API's event-tail seam
//! (`ControlPlane::subscribe_event_tail` / `event_tail_snapshot`).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde_json::Value;
use sfd_api::control::{
    EventTailFilter, EventTailLimits, EventTailSubscription, TailEvent, TailItem, TailStatus,
    Timeliness as ApiTimeliness,
};
use sfd_contracts::SharedClock;
use sfd_core::tap::{EventTap, SubscribeRequest, TapClass, TapEvent, TapFilter};
use tokio::sync::Notify;

/// Why a tail could not start.
#[derive(Debug)]
pub enum TailError {
    Filter(String),
    Unavailable(String),
}

fn tap_error(e: sfd_core::tap::TapError) -> TailError {
    match e {
        sfd_core::tap::TapError::InvalidFilter(m) => TailError::Filter(m),
        other => TailError::Unavailable(other.to_string()),
    }
}

/// Channel slots kept free for status reports (events never take them).
const STATUS_RESERVE: usize = 4;

/// The current runtime's tap (none while no runtime runs, or when the view is disabled).
#[derive(Clone, Default)]
pub struct TapSlot {
    current: Arc<RwLock<Option<Arc<EventTap>>>>,
    changed: Arc<Notify>,
}

impl TapSlot {
    pub fn set(&self, tap: Option<Arc<EventTap>>) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = tap;
        self.changed.notify_waiters();
    }

    pub fn get(&self) -> Option<Arc<EventTap>> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// The tap filter for an API filter.
pub fn tap_filter(f: &EventTailFilter) -> TapFilter {
    TapFilter {
        // Never unrestricted for an API caller: a filter without a clearance is treated as the
        // lowest one (fail closed).
        max_classification: Some(
            f.max_classification
                .unwrap_or(sfd_contracts::EffectiveClassification::Public),
        ),
        sources: f
            .sources
            .iter()
            .filter_map(|s| sfd_contracts::SourceId::new(s.clone()).ok())
            .collect(),
        kinds: f
            .kinds
            .iter()
            .map(|k| {
                if k.ends_with('.') {
                    format!("{k}*")
                } else {
                    k.clone()
                }
            })
            .collect(),
        entity_type: f.entity.as_ref().map(|e| e.entity_type.to_string()),
        entity_id: f.entity.as_ref().map(|e| e.id.to_string()),
        classes: f
            .timeliness
            .iter()
            .map(|t| match t {
                ApiTimeliness::OnTime => TapClass::OnTime,
                ApiTimeliness::Late => TapClass::Late,
                ApiTimeliness::Correction => TapClass::Correction,
            })
            .collect(),
        text: f.contains.clone(),
    }
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// One tapped event as the tail shows it.
pub fn tail_event(e: &TapEvent, limits: &EventTailLimits) -> TailEvent {
    let max = limits.max_attribute_bytes as usize;
    let (attributes, truncated) = match &e.rendering {
        None => (Value::Null, false),
        Some(r) => {
            let parsed = serde_json::from_str::<Value>(r).ok();
            let attrs = parsed
                .as_ref()
                .and_then(|v| v.get("attributes").cloned())
                .unwrap_or(Value::Null);
            let text = serde_json::to_string(&attrs).unwrap_or_default();
            if parsed.is_some() && text.len() <= max && !e.rendering_truncated {
                (attrs, false)
            } else {
                // Cut (by the tap's bound or the API's): a string prefix of the attributes'
                // canonical JSON, never a wrapper object.
                let full = if parsed.is_some() {
                    sfd_contracts::canonical::canonical_json(&attrs)
                } else {
                    r.strip_prefix("{\"attributes\":").unwrap_or(r).to_owned()
                };
                (Value::String(cut(&full, max).to_owned()), true)
            }
        }
    };
    TailEvent {
        event_id: e.event_id.to_string(),
        source_id: e.source_id.to_string(),
        kind: e.kind.to_string(),
        event_time: e.event_time,
        ingest_time: e.ingest_time,
        entities: e.entities.clone(),
        timeliness: match e.class {
            TapClass::Correction => ApiTimeliness::Correction,
            TapClass::Late => ApiTimeliness::Late,
            TapClass::OnTime => ApiTimeliness::OnTime,
        },
        classification: e.classification,
        attributes,
        attributes_truncated: truncated,
        original_size_bytes: e.encoded_size as u64,
        loop_guard: e
            .origin
            .as_deref()
            .is_some_and(|o| o.contains("own") || o.contains("protected")),
    }
}

/// The most recent matching events, oldest first.
pub fn snapshot(
    slot: &TapSlot,
    filter: &EventTailFilter,
    limit: u32,
    limits: &EventTailLimits,
) -> Result<Vec<TailEvent>, TailError> {
    let Some(tap) = slot.get() else {
        return Ok(Vec::new());
    };
    tap.recent(&tap_filter(filter), limit.min(200) as usize)
        .map(|v| v.iter().map(|e| tail_event(e, limits)).collect())
        .map_err(tap_error)
}

/// Starts a tail: validates the filter against the current tap, then spawns the bridge.
pub fn subscribe(
    slot: &TapSlot,
    clock: SharedClock,
    filter: &EventTailFilter,
    limits: &EventTailLimits,
) -> Result<EventTailSubscription, TailError> {
    let tf = tap_filter(filter);
    let req = SubscribeRequest {
        filter: tf.clone(),
        max_rate_per_second: limits.max_events_per_second,
    };
    let first = match slot.get() {
        Some(tap) => Some(tap.subscribe(req.clone()).map_err(tap_error)?),
        None => {
            return Err(TailError::Unavailable(
                "the live event view is not running".into(),
            ));
        }
    };
    let (tx, sub) = EventTailSubscription::channel(256);
    let (slot, limits) = (slot.clone(), *limits);
    tokio::spawn(async move {
        let mut current = first;
        let mut own_drops = 0u64;
        let mut unreported = 0u64;
        let mut tap_dropped_seen = 0u64;
        let mut matched_seen = 0u64;
        let mut window: std::collections::VecDeque<f64> = std::collections::VecDeque::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if tx.is_closed() {
                return;
            }
            let Some(s) = current.as_mut() else {
                tokio::select! {
                    _ = tx.closed() => return,
                    _ = slot.changed.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                current = slot.get().and_then(|t| t.subscribe(req.clone()).ok());
                tap_dropped_seen = 0;
                matched_seen = 0;
                continue;
            };
            tokio::select! {
                _ = tx.closed() => return,
                d = s.recv() => match d {
                    Some(d) => {
                        // Keep room for status reports: events never take the last slots.
                        if tx.capacity() <= STATUS_RESERVE {
                            own_drops += 1;
                        } else {
                            let item = TailItem::Event(Box::new(tail_event(&d.event, &limits)));
                            if tx.try_send(item).is_err() {
                                own_drops += 1;
                            }
                        }
                    }
                    None => current = None,
                },
                _ = tick.tick() => {
                    let st = s.stats();
                    let tap_drops = st.dropped.saturating_sub(tap_dropped_seen);
                    tap_dropped_seen = st.dropped;
                    let matched = st.delivered + st.dropped;
                    let sampled = matched.saturating_sub(matched_seen) as f64;
                    matched_seen = matched;
                    window.push_back(sampled * st.sample_one_in.max(1) as f64);
                    if window.len() > 10 {
                        window.pop_front();
                    }
                    let rate = window.iter().sum::<f64>() / window.len() as f64;
                    unreported += tap_drops + std::mem::take(&mut own_drops);
                    let status = TailStatus {
                        at: clock.now(),
                        dropped_since_last: unreported,
                        sampling_ratio: 1.0 / st.sample_one_in.max(1) as f64,
                        source_rate_per_second: rate,
                    };
                    if tx.try_send(TailItem::Status(status)).is_ok() {
                        unreported = 0;
                    }
                }
            }
        }
    });
    Ok(sub)
}
