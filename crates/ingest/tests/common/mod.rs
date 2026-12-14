#![allow(dead_code)]

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sfd_contracts::{Classification, Event, EventId, ManualClock, SourceId, TenantId};
use sfd_core::source::{
    AcceptReceipt, EventBatch, EventSink, SinkError, SourceContext, SourcePosition,
};
use sfd_ingest::MappingConfig;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Ok,
    Overloaded,
    Unavailable,
    Rejected,
    AcceptThenCrash,
}

type Poison = Box<dyn Fn(&Event) -> bool + Send>;

#[derive(Default)]
struct State {
    attempts: usize,
    script: VecDeque<Step>,
    batches: Vec<EventBatch>,
    seen: HashSet<EventId>,
    cancel_after: Option<(usize, CancellationToken)>,
    crash_token: Option<CancellationToken>,
    poison: Option<Poison>,
}

/// An in-memory sink with failure injection.
#[derive(Default)]
pub struct FakeSink {
    state: Mutex<State>,
}

impl FakeSink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn script(&self, steps: impl IntoIterator<Item = Step>) {
        self.state.lock().unwrap().script.extend(steps);
    }

    pub fn cancel_after(&self, n: usize, token: CancellationToken) {
        self.state.lock().unwrap().cancel_after = Some((n, token));
    }

    pub fn poison(&self, f: impl Fn(&Event) -> bool + Send + 'static) {
        self.state.lock().unwrap().poison = Some(Box::new(f));
    }

    pub fn crash_token(&self, token: CancellationToken) {
        self.state.lock().unwrap().crash_token = Some(token);
    }

    pub fn clear_script(&self) {
        self.state.lock().unwrap().script.clear();
    }

    pub fn attempts(&self) -> usize {
        self.state.lock().unwrap().attempts
    }

    pub fn batches(&self) -> Vec<EventBatch> {
        self.state.lock().unwrap().batches.clone()
    }

    pub fn events(&self) -> Vec<Event> {
        self.batches().into_iter().flat_map(|b| b.events).collect()
    }

    pub fn unique_ids(&self) -> usize {
        self.state.lock().unwrap().seen.len()
    }

    pub fn last_position(&self) -> Option<SourcePosition> {
        self.batches().into_iter().rev().find_map(|b| b.position)
    }
}

#[async_trait]
impl EventSink for FakeSink {
    async fn accept(&self, batch: EventBatch) -> Result<AcceptReceipt, SinkError> {
        let mut s = self.state.lock().unwrap();
        s.attempts += 1;
        let step = s.script.pop_front().unwrap_or(Step::Ok);
        match step {
            Step::Overloaded => return Err(SinkError::Overloaded("queue full".into())),
            Step::Unavailable => return Err(SinkError::Unavailable("store down".into())),
            Step::Rejected => return Err(SinkError::Rejected("bad batch".into())),
            Step::Ok | Step::AcceptThenCrash => {}
        }
        if let Some(p) = &s.poison
            && batch.events.iter().any(p)
        {
            return Err(SinkError::Rejected("message too large".into()));
        }
        let mut receipt = AcceptReceipt::default();
        for e in &batch.events {
            if s.seen.insert(e.event_id.clone()) {
                receipt.accepted += 1;
            } else {
                receipt.duplicates += 1;
            }
        }
        s.batches.push(batch);
        if step == Step::AcceptThenCrash {
            if let Some(t) = &s.crash_token {
                t.cancel();
            }
            return Err(SinkError::Unavailable("connection lost".into()));
        }
        if let Some((n, token)) = &s.cancel_after
            && s.batches.len() >= *n
        {
            token.cancel();
        }
        Ok(receipt)
    }
}

pub fn tenant() -> TenantId {
    TenantId::new("tenant-a").unwrap()
}

pub fn source_id(s: &str) -> SourceId {
    SourceId::new(s).unwrap()
}

pub fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

pub fn clock() -> ManualClock {
    ManualClock::new(t("2026-12-12T07:00:00Z"))
}

pub fn ctx(clock: &ManualClock, resume: Vec<SourcePosition>) -> SourceContext {
    SourceContext {
        tenant_id: tenant(),
        clock: Arc::new(clock.clone()),
        default_classification: Classification::Internal,
        resume,
        shutdown: CancellationToken::new(),
    }
}

pub fn mapping() -> MappingConfig {
    serde_json::from_value(json!({
        "kind": {"field": "type", "prefix": "app.", "default": "app.other"},
        "event_time": {"field": "ts", "formats": ["rfc3339", "epoch_millis"]},
        "entities": [{"type": "user", "field": "user"}],
        "identity": {"native_id_field": "id"},
        "classification": {"field": "classification"}
    }))
    .unwrap()
}

pub fn record(i: usize) -> Value {
    json!({
        "id": format!("r{i}"),
        "ts": format!("2026-12-12T06:00:{:02}Z", i % 60),
        "type": "login",
        "user": format!("user{}", i % 3),
        "n": i,
    })
}

/// Events with `ingest_time` cleared, sorted by id: what must match across transports.
pub fn comparable(mut events: Vec<Event>) -> Vec<Event> {
    let epoch = DateTime::<Utc>::UNIX_EPOCH;
    for e in &mut events {
        e.ingest_time = epoch;
    }
    events.sort_by(|a, b| a.event_id.cmp(&b.event_id));
    events
}

pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

pub mod otlp_data;

pub struct MapSecrets(pub std::collections::HashMap<String, Vec<u8>>);

#[async_trait]
impl sfd_connectors::secret::SecretResolver for MapSecrets {
    async fn resolve(
        &self,
        r: &sfd_connectors::secret::SecretRef,
    ) -> Result<sfd_connectors::secret::SecretBytes, sfd_connectors::secret::SecretError> {
        match self.0.get(r.name()) {
            Some(v) => Ok(sfd_connectors::secret::SecretBytes::new(v.clone())),
            None => Err(sfd_connectors::secret::SecretError::NotFound {
                reference: r.clone(),
                hint: String::new(),
            }),
        }
    }
}

pub async fn replay_records(
    items: impl IntoIterator<
        Item = (
            sfd_ingest::RecordPipeline,
            sfd_ingest::stream_input::TransportRecord,
        ),
    >,
) -> Vec<Event> {
    let mut out = Vec::new();
    for (pipeline, record) in items {
        let outcome = pipeline
            .finish(record.prepare(&pipeline), None)
            .await
            .unwrap();
        out.extend(outcome.events);
    }
    out
}
