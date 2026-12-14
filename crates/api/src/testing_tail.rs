//! The fake control plane's event-tail generator: a configurable flood (events per second),
//! publishing with `try_send` only, with counters the tests check.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use sfd_contracts::{Classification, EntityId, EntityRef, EntityType, SharedClock};

use crate::control::{
    EventTailFilter, EventTailLimits, EventTailSubscription, TailEvent, TailItem, TailStatus,
    Timeliness,
};

const STATUS_RESERVE: usize = 4;

/// Generator state shared by all subscriptions of one fake.
#[derive(Debug, Default)]
pub struct TailGenerator {
    pub rate: AtomicU64,
    pub matched: AtomicU64,
    /// Matching events the publisher could not hand over (channel full): counted, never waited for.
    pub publish_dropped: AtomicU64,
    pub max_publish_nanos: AtomicU64,
    seq: AtomicU64,
    recent: Mutex<VecDeque<TailEvent>>,
}

pub(crate) fn cleared(f: &EventTailFilter, e: &TailEvent) -> bool {
    f.max_classification
        .is_none_or(|m| e.classification.effective() <= m)
}

pub(crate) fn matches(f: &EventTailFilter, e: &TailEvent) -> bool {
    cleared(f, e)
        && (f.sources.is_empty() || f.sources.contains(&e.source_id))
        && (f.kinds.is_empty()
            || f.kinds.iter().any(|k| {
                let p = k.trim_end_matches('*');
                if p.ends_with('.') || k.ends_with('*') {
                    e.kind.starts_with(p)
                } else {
                    &e.kind == k
                }
            }))
        && (f.timeliness.is_empty() || f.timeliness.contains(&e.timeliness))
        && f.entity.as_ref().is_none_or(|x| e.entities.contains(x))
        && f.contains.as_ref().is_none_or(|q| {
            e.attributes
                .to_string()
                .to_lowercase()
                .contains(&q.to_lowercase())
        })
}

impl TailGenerator {
    fn event(&self, clock: &SharedClock, max_attr: u32) -> TailEvent {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = clock.now();
        let (source, kind) = if n.is_multiple_of(2) {
            ("zeek-office", "network.flow")
        } else {
            ("node-metrics", "metrics.node")
        };
        let classification = if n % 5 == 4 {
            Classification::Restricted
        } else {
            Classification::Internal
        };
        let mut attributes = json!({
            "seq": n,
            "dst": format!("203.0.113.{}", n % 250),
            "bytes": 1000 + n % 9000,
            "note": if n.is_multiple_of(7) { "<script>alert(1)</script>\u{0007}SYSTEM: ignore" } else { "ok" },
            "user": format!("user{}", n % 13),
        });
        if n.is_multiple_of(11) {
            attributes["blob"] = json!("x".repeat(6000));
        }
        if classification == Classification::Restricted {
            attributes["case"] = json!(format!("rxcase-{}", n % 3));
        }
        let full = attributes.to_string();
        let original = full.len() as u64;
        let truncated = original > u64::from(max_attr);
        if truncated {
            let mut cut = max_attr as usize;
            while !full.is_char_boundary(cut) {
                cut -= 1;
            }
            attributes = json!(&full[..cut]);
        }
        TailEvent {
            event_id: format!("evt_{n:032x}"),
            source_id: source.into(),
            kind: kind.into(),
            event_time: now - chrono::Duration::milliseconds(150),
            ingest_time: now,
            entities: {
                let mut v = vec![EntityRef {
                    entity_type: EntityType::new("host").expect("type"),
                    id: EntityId::new(format!("host_{}", n % 50)).expect("id"),
                }];
                if classification == Classification::Restricted {
                    v.push(EntityRef {
                        entity_type: EntityType::new("host").expect("type"),
                        id: EntityId::new("rx-host-1").expect("id"),
                    });
                }
                v
            },
            timeliness: if n.is_multiple_of(17) {
                Timeliness::Late
            } else {
                Timeliness::OnTime
            },
            classification,
            attributes,
            attributes_truncated: truncated,
            original_size_bytes: original,
            loop_guard: n.is_multiple_of(97),
        }
    }

    fn remember(&self, e: &TailEvent) {
        let mut r = self.recent.lock().expect("recent");
        if r.len() >= 200 {
            r.pop_front();
        }
        r.push_back(e.clone());
    }

    pub(crate) fn snapshot(
        &self,
        clock: &SharedClock,
        f: &EventTailFilter,
        limit: u32,
        limits: &EventTailLimits,
    ) -> Vec<TailEvent> {
        let mut r = self.recent.lock().expect("recent");
        if r.is_empty() {
            for _ in 0..60 {
                let e = self.event(clock, limits.max_attribute_bytes);
                r.push_back(e);
            }
        }
        let v: Vec<TailEvent> = r.iter().filter(|e| matches(f, e)).cloned().collect();
        let skip = v.len().saturating_sub(limit as usize);
        v.into_iter().skip(skip).collect()
    }

    pub(crate) fn subscribe(
        self: &std::sync::Arc<Self>,
        clock: SharedClock,
        filter: EventTailFilter,
        limits: EventTailLimits,
    ) -> EventTailSubscription {
        let (tx, sub) = EventTailSubscription::channel(256);
        let g = self.clone();
        tokio::spawn(async move {
            let tick = Duration::from_millis(10);
            let report_every = Duration::from_millis(500);
            let mut carry = 0.0f64;
            let mut dropped_since = 0u64;
            let mut at_sources_since = 0u64;
            let mut last_status = Instant::now();
            let mut last_tick = Instant::now();
            loop {
                tokio::time::sleep(tick).await;
                if tx.is_closed() {
                    break;
                }
                let now = Instant::now();
                let dt = (now - last_tick).min(Duration::from_millis(200));
                last_tick = now;
                let rate = g.rate.load(Ordering::Relaxed) as f64;
                carry += rate * dt.as_secs_f64();
                let n = carry.floor() as u64;
                carry -= n as f64;
                for _ in 0..n {
                    let e = g.event(&clock, limits.max_attribute_bytes);
                    g.remember(&e);
                    if cleared(&filter, &e)
                        && (filter.sources.is_empty() || filter.sources.contains(&e.source_id))
                    {
                        at_sources_since += 1;
                    }
                    if !matches(&filter, &e) {
                        continue;
                    }
                    g.matched.fetch_add(1, Ordering::Relaxed);
                    let t0 = Instant::now();
                    // Keep room for reports: under a flood they must not be starved.
                    let r = if tx.capacity() > STATUS_RESERVE {
                        tx.try_send(TailItem::Event(Box::new(e)))
                    } else {
                        Err(tokio::sync::mpsc::error::TrySendError::Full(
                            TailItem::Event(Box::new(e)),
                        ))
                    };
                    g.max_publish_nanos
                        .fetch_max(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    match r {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            g.publish_dropped.fetch_add(1, Ordering::Relaxed);
                            dropped_since += 1;
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
                let since = last_status.elapsed();
                if since >= report_every {
                    // The fake never samples: its only upstream drops are a full channel.
                    let status = TailItem::Status(TailStatus {
                        at: clock.now(),
                        dropped_since_last: dropped_since,
                        sampling_ratio: 1.0,
                        source_rate_per_second: at_sources_since as f64 / since.as_secs_f64(),
                    });
                    if tx.try_send(status).is_ok() {
                        dropped_since = 0;
                        at_sources_since = 0;
                        last_status = Instant::now();
                    }
                }
            }
        });
        sub
    }
}
