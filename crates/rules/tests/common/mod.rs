//! Test support: an in-memory `ScopedState`, event builders and a detector driver.
#![allow(dead_code)]

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use serde_json::{Value as Json, json};
use sfd_contracts::common::{Attributes, EntityRef};
use sfd_contracts::{
    Classification, EntityId, EntityType, Event, EventId, EventKind, ManualClock, SchemaVersion,
    SourceId, TenantId,
};
use sfd_core::processor::{ClassifiedEvent, Timeliness};
use sfd_plugins::{Detector, DetectorInput, ObservationDraft, PluginError, ScopedState};
use std::collections::BTreeMap;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MemState {
    pub map: BTreeMap<String, Vec<u8>>,
    pub clock: Option<DateTime<Utc>>,
}

#[async_trait]
impl ScopedState for MemState {
    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        Ok(self.map.get(key).cloned())
    }

    async fn put(&mut self, key: &str, value: &[u8]) -> Result<(), PluginError> {
        assert!(
            !key.chars().any(char::is_control),
            "control char in key {key:?}"
        );
        self.map.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    async fn delete(&mut self, key: &str) -> Result<bool, PluginError> {
        Ok(self.map.remove(key).is_some())
    }

    async fn scan(
        &mut self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
        Ok(self
            .map
            .range(prefix.to_owned()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

impl MemState {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (k, v) in &self.map {
            out.extend_from_slice(k.as_bytes());
            out.push(0);
            out.extend_from_slice(v);
            out.push(0xff);
        }
        out
    }
}

pub fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap()
}

pub fn at(secs: i64) -> DateTime<Utc> {
    t0() + TimeDelta::seconds(secs)
}

#[derive(Clone)]
pub struct Ev {
    pub event: Event,
    pub late: bool,
    pub watermark: Option<DateTime<Utc>>,
}

pub fn ev(id: &str, kind: &str, secs: i64) -> Ev {
    Ev {
        event: Event {
            schema_version: SchemaVersion::CURRENT,
            event_id: EventId::new(format!("evt_{id}")).unwrap(),
            tenant_id: TenantId::new("tenant_a").unwrap(),
            source_id: SourceId::new("src-a").unwrap(),
            kind: EventKind::new(kind).unwrap(),
            event_time: at(secs),
            ingest_time: at(secs),
            entities: Vec::new(),
            attributes: Attributes::new(),
            payload: None,
            payload_ref: None,
            classification: Classification::Internal,
            corrects: None,
        },
        late: false,
        watermark: None,
    }
}

impl Ev {
    pub fn attrs(mut self, v: Json) -> Self {
        let Json::Object(m) = v else {
            panic!("attrs must be an object")
        };
        self.event.attributes = m.into_iter().collect();
        self
    }

    pub fn entity(mut self, t: &str, id: &str) -> Self {
        self.event.entities.push(EntityRef::new(
            EntityType::new(t).unwrap(),
            EntityId::new(id).unwrap(),
        ));
        self
    }

    pub fn class(mut self, c: Classification) -> Self {
        self.event.classification = c;
        self
    }

    pub fn source(mut self, s: &str) -> Self {
        self.event.source_id = SourceId::new(s).unwrap();
        self
    }

    pub fn late(mut self, watermark_secs: i64) -> Self {
        self.late = true;
        self.watermark = Some(at(watermark_secs));
        self
    }

    pub fn corrects(mut self, id: &str) -> Self {
        self.event.corrects = Some(EventId::new(format!("evt_{id}")).unwrap());
        self
    }

    pub fn build(self) -> ClassifiedEvent {
        ClassifiedEvent {
            event: self.event,
            timeliness: if self.late {
                Timeliness::Late
            } else {
                Timeliness::OnTime
            },
            watermark: self.watermark,
            stream_sequence: 0,
        }
    }
}

pub fn events(evs: Vec<Ev>) -> Vec<ClassifiedEvent> {
    evs.into_iter().map(Ev::build).collect()
}

pub async fn run(
    det: &dyn Detector,
    state: &mut MemState,
    batch: &[ClassifiedEvent],
) -> Vec<ObservationDraft> {
    let now = batch
        .iter()
        .map(|e| e.event.ingest_time)
        .max()
        .unwrap_or_else(t0)
        .max(t0())
        .max(state.clock.unwrap_or_else(t0));
    state.clock = Some(now);
    run_at(det, state, batch, now).await
}

pub async fn run_at(
    det: &dyn Detector,
    state: &mut MemState,
    batch: &[ClassifiedEvent],
    now: DateTime<Utc>,
) -> Vec<ObservationDraft> {
    let tenant = TenantId::new("tenant_a").unwrap();
    let clock = ManualClock::new(now);
    let input = DetectorInput {
        tenant: &tenant,
        events: batch,
        gaps: &[],
        clock: &clock,
    };
    det.evaluate(&input, state).await.expect("evaluate")
}

pub async fn run_split(
    det: &dyn Detector,
    state: &mut MemState,
    all: &[ClassifiedEvent],
    sizes: &[usize],
) -> Vec<ObservationDraft> {
    let mut out = Vec::new();
    let mut i = 0;
    for &n in sizes {
        let end = (i + n).min(all.len());
        if end > i {
            out.extend(run(det, state, &all[i..end]).await);
        }
        i = end;
    }
    if i < all.len() {
        out.extend(run(det, state, &all[i..]).await);
    }
    out
}

pub fn rule(v: Json) -> Json {
    v
}

pub fn detector(rules: Vec<Json>) -> sfd_rules::RuleDetector {
    sfd_rules::build_rule_detector(&json!({ "id": "test-rules", "rules": rules }))
        .unwrap_or_else(|e| panic!("{e}"))
}

pub fn attr<'a>(d: &'a ObservationDraft, k: &str) -> &'a Json {
    d.attributes.get(k).unwrap_or(&Json::Null)
}
