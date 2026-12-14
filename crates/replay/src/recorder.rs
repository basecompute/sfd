//! Recording adapters and the
//! calibration/holdout boundary.

use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{Event, TenantId};
use sfd_core::{ClassifiedEvent, DataGap, EventProcessor, ProcessContext, ProcessorError};
use sfd_state::{Db, KvExpect, KvState, StateError, Store, WriteTx};

/// The calibration/holdout boundary of spec 17.1, on event time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutBoundary {
    pub at: DateTime<Utc>,
}

/// Which side of a [`HoldoutBoundary`] something is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Calibration,
    Holdout,
}

impl HoldoutBoundary {
    pub fn new(at: DateTime<Utc>) -> Self {
        Self { at }
    }

    pub fn period_at(&self, event_time: DateTime<Utc>) -> Period {
        if event_time < self.at {
            Period::Calibration
        } else {
            Period::Holdout
        }
    }

    pub fn period_of(&self, event: &Event) -> Period {
        self.period_at(event.event_time)
    }

    /// A data gap belongs to the period of the last event time seen before it.
    pub fn period_of_gap(&self, gap: &DataGap) -> Period {
        self.period_at(gap.last_event_time)
    }
}

pub(crate) async fn read_json<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    namespace: &str,
    key: &str,
) -> Result<Option<Value>, StateError> {
    match KvState::get(db, tenant, namespace, key).await? {
        None => Ok(None),
        Some(e) => serde_json::from_slice(&e.value)
            .map(Some)
            .map_err(|err| StateError::Corrupt(format!("{namespace}/{key}: {err}"))),
    }
}

pub(crate) async fn write_json(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    key: &str,
    value: &Value,
) -> Result<(), StateError> {
    KvState::put(
        tx,
        tenant,
        namespace,
        key,
        canonical_json(value).as_bytes(),
        KvExpect::Any,
    )
    .await
    .map(|_| ())
}

pub(crate) fn field(v: &Option<Value>, name: &str) -> u64 {
    v.as_ref()
        .and_then(|v| v.get(name))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn usize_of(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// What an [`EventRecorder`] saw, in commit order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Recording {
    pub events: Vec<ClassifiedEvent>,
    pub gaps: Vec<DataGap>,
    pub idle_checks: Vec<DateTime<Utc>>,
}

impl Recording {
    /// The recorded events on one side of `boundary`.
    pub fn in_period(
        &self,
        boundary: &HoldoutBoundary,
        period: Period,
    ) -> impl Iterator<Item = &ClassifiedEvent> {
        let b = *boundary;
        self.events
            .iter()
            .filter(move |c| b.period_of(&c.event) == period)
    }

    fn lens(&self) -> [u64; 3] {
        [
            self.events.len() as u64,
            self.gaps.len() as u64,
            self.idle_checks.len() as u64,
        ]
    }

    fn truncate(&mut self, n: [u64; 3]) {
        self.events.truncate(usize_of(n[0]));
        self.gaps.truncate(usize_of(n[1]));
        self.idle_checks.truncate(usize_of(n[2]));
    }
}

#[derive(Debug)]
pub struct EventRecorder {
    name: String,
    namespace: String,
    boundary: Option<HoldoutBoundary>,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    rec: Recording,
    base: [u64; 3],
}

const COUNTERS: [&str; 3] = ["events", "gaps", "idle_checks"];

fn counters(v: &Option<Value>) -> [u64; 3] {
    COUNTERS.map(|k| field(v, k))
}

impl Inner {
    fn align(&mut self, committed: [u64; 3]) {
        let lens = self.rec.lens();
        let stale =
            (0..3).any(|i| committed[i] > self.base[i] + lens[i] || committed[i] < self.base[i]);
        if stale {
            // Commits this instance never saw: start afresh from the committed point.
            self.rec = Recording::default();
            self.base = committed;
            return;
        }
        self.rec
            .truncate(std::array::from_fn(|i| committed[i] - self.base[i]));
    }

    fn totals(&self) -> [u64; 3] {
        let lens = self.rec.lens();
        std::array::from_fn(|i| self.base[i] + lens[i])
    }
}

impl EventRecorder {
    pub fn new(name: &str) -> Result<Self, StateError> {
        let namespace = format!("sfd.recorder/{name}");
        sfd_state::validate_namespace(&namespace)?;
        Ok(Self {
            name: format!("recorder:{name}"),
            namespace,
            boundary: None,
            inner: Mutex::new(Inner::default()),
        })
    }

    pub fn with_boundary(mut self, boundary: Option<HoldoutBoundary>) -> Self {
        self.boundary = boundary;
        self
    }

    /// The boundary a recording consumer should use to tell calibration from holdout.
    pub fn boundary(&self) -> Option<HoldoutBoundary> {
        self.boundary
    }

    /// Which side of the boundary an event is on (`None` without a boundary).
    pub fn period_of(&self, event: &Event) -> Option<Period> {
        self.boundary.map(|b| b.period_of(event))
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The committed recording, as of the last commit visible in `store`.
    pub async fn committed(
        &self,
        store: &Store,
        tenant: &TenantId,
    ) -> Result<Recording, StateError> {
        let mut conn = store.read().await?;
        let c = counters(&read_json(&mut conn, tenant, &self.namespace, "committed").await?);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut rec = inner.rec.clone();
        rec.truncate(std::array::from_fn(|i| c[i].saturating_sub(inner.base[i])));
        Ok(rec)
    }
}

#[async_trait]
impl EventProcessor for EventRecorder {
    fn name(&self) -> &str {
        &self.name
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let c = counters(&read_json(tx, ctx.tenant, &self.namespace, "committed").await?);
        let totals = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.align(c);
            inner.rec.events.extend(ctx.events.iter().cloned());
            inner.rec.gaps.extend(ctx.gaps.iter().cloned());
            inner.rec.idle_checks.extend(ctx.idle_check_at);
            inner.totals()
        };
        let value: serde_json::Map<String, Value> = COUNTERS
            .iter()
            .zip(totals)
            .map(|(k, v)| ((*k).to_owned(), Value::from(v)))
            .collect();
        write_json(
            tx,
            ctx.tenant,
            &self.namespace,
            "committed",
            &Value::Object(value),
        )
        .await?;
        Ok(())
    }
}
