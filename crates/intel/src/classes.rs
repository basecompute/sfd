//! Host-side classification floors for evidence and observations (spec 6.0: a derived object takes
//! the highest classification of its parts; a plugin may raise a classification, never lower it).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{Classification, EventId, EventKind, SourceId, TenantId, TimeRange};
use sfd_core::ClassifiedEvent;
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

/// The stage's record of processed events' classifications.
pub const EVENT_CLASS_NAMESPACE: &str = "sfd.intel.event-classes";

const MAX_RANGE_SCAN: usize = 100_000;

/// Order-preserving fixed-width encoding of an instant (handles times before 1970).
pub(crate) fn time_key(t: DateTime<Utc>) -> String {
    let nanos = t.timestamp_nanos_opt().unwrap_or(if t.timestamp() < 0 {
        i64::MIN
    } else {
        i64::MAX
    });
    format!("{:020}", (i128::from(nanos) - i128::from(i64::MIN)) as u128)
}

fn label_of(s: &str) -> Classification {
    Classification::from_label(s)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Summary {
    first: String,
    mixed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pruned_max: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pruned_through: Option<DateTime<Utc>>,
}

impl Summary {
    fn first(&self) -> Classification {
        label_of(&self.first)
    }

    fn rowless(&self) -> Classification {
        match &self.pruned_max {
            Some(p) => self.first().join(label_of(p)),
            None => self.first(),
        }
    }
}

fn summary_key(source: &SourceId) -> String {
    format!("src/{source}")
}

async fn load<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    source: &SourceId,
) -> Result<Option<Summary>, StateError> {
    match KvState::get(db, tenant, EVENT_CLASS_NAMESPACE, &summary_key(source)).await? {
        Some(e) => serde_json::from_slice(&e.value)
            .map(Some)
            .map_err(|err| StateError::Corrupt(format!("classification summary {source}: {err}"))),
        None => Ok(None),
    }
}

async fn store(
    tx: &mut WriteTx,
    tenant: &TenantId,
    source: &SourceId,
    s: &Summary,
) -> Result<(), StateError> {
    let bytes = serde_json::to_vec(s).unwrap_or_default();
    KvState::put(
        tx,
        tenant,
        EVENT_CLASS_NAMESPACE,
        &summary_key(source),
        &bytes,
        KvExpect::Any,
    )
    .await?;
    Ok(())
}

/// Records `events` (those routed to some detector), in processing order.
pub(crate) async fn record(
    tx: &mut WriteTx,
    tenant: &TenantId,
    events: &[&ClassifiedEvent],
) -> Result<(), StateError> {
    let mut summaries: BTreeMap<SourceId, (Option<Summary>, bool)> = BTreeMap::new();
    for ce in events {
        let e = &ce.event;
        if !summaries.contains_key(&e.source_id) {
            let s = load(tx, tenant, &e.source_id).await?;
            summaries.insert(e.source_id.clone(), (s, false));
        }
        let (slot, changed) = summaries.get_mut(&e.source_id).expect("inserted above");
        let label = e.classification.as_str();
        let write_row = match slot {
            None => {
                *slot = Some(Summary {
                    first: label.to_owned(),
                    mixed: false,
                    pruned_max: None,
                    pruned_through: None,
                });
                *changed = true;
                false
            }
            Some(s) if s.first == label => false,
            Some(s) => {
                if !s.mixed {
                    s.mixed = true;
                    *changed = true;
                }
                true
            }
        };
        if write_row {
            let tk = time_key(e.event_time);
            KvState::put(
                tx,
                tenant,
                EVENT_CLASS_NAMESPACE,
                &format!("e/{}", e.event_id),
                format!("{label}|{}", e.source_id).as_bytes(),
                KvExpect::Any,
            )
            .await?;
            KvState::put(
                tx,
                tenant,
                EVENT_CLASS_NAMESPACE,
                &format!("t/{}/{tk}/{}", e.source_id, e.event_id),
                format!("{label}|{}", e.kind).as_bytes(),
                KvExpect::Any,
            )
            .await?;
        }
    }
    for (source, (s, changed)) in &summaries {
        if let (Some(s), true) = (s, changed) {
            store(tx, tenant, source, s).await?;
        }
    }
    Ok(())
}

/// Prunes up to `limit` rows of mixed sources whose event time is before `before`.
pub(crate) async fn prune(
    tx: &mut WriteTx,
    tenant: &TenantId,
    before: DateTime<Utc>,
    limit: u32,
) -> Result<u64, StateError> {
    let mut sources: Vec<SourceId> = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = KvState::scan(
            tx,
            tenant,
            EVENT_CLASS_NAMESPACE,
            "src/",
            after.as_deref(),
            1000,
        )
        .await?;
        for e in &page.entries {
            if let Some(src) = e.key.strip_prefix("src/")
                && let Ok(s) = serde_json::from_slice::<Summary>(&e.value)
                && s.mixed
                && let Ok(id) = SourceId::new(src)
            {
                sources.push(id);
            }
        }
        match page.next_after {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    let mut budget = limit;
    let mut n = 0;
    for source in sources {
        if budget == 0 {
            break;
        }
        let prefix = format!("t/{source}/");
        let bound = format!("{prefix}{}", time_key(before));
        let page = KvState::scan(tx, tenant, EVENT_CLASS_NAMESPACE, &prefix, None, budget).await?;
        let mut pruned: Option<Classification> = None;
        let mut through: Option<DateTime<Utc>> = None;
        for e in page.entries {
            if e.key >= bound {
                break;
            }
            let id = e.key.rsplit('/').next().unwrap_or_default().to_owned();
            let label = String::from_utf8_lossy(&e.value)
                .split('|')
                .next()
                .unwrap_or_default()
                .to_owned();
            pruned = Some(pruned.map_or(label_of(&label), |p| p.join(label_of(&label))));
            through = Some(before);
            KvState::delete(tx, tenant, EVENT_CLASS_NAMESPACE, &e.key, KvExpect::Any).await?;
            KvState::delete(
                tx,
                tenant,
                EVENT_CLASS_NAMESPACE,
                &format!("e/{id}"),
                KvExpect::Any,
            )
            .await?;
            n += 1;
            budget = budget.saturating_sub(1);
        }
        if let Some(p) = pruned
            && let Some(mut s) = load(tx, tenant, &source).await?
        {
            let joined = s.pruned_max.as_deref().map_or(p, |m| label_of(m).join(p));
            s.pruned_max = Some(joined.as_str().to_owned());
            s.pruned_through = through.max(s.pruned_through);
            store(tx, tenant, &source, &s).await?;
        }
    }
    Ok(n)
}

pub(crate) async fn record_routed(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    sources: &std::collections::BTreeSet<&SourceId>,
) -> Result<(), StateError> {
    for s in sources {
        let key = format!("routed/{namespace}/{s}");
        if KvState::get(tx, tenant, EVENT_CLASS_NAMESPACE, &key)
            .await?
            .is_none()
        {
            KvState::put(tx, tenant, EVENT_CLASS_NAMESPACE, &key, b"", KvExpect::Any).await?;
        }
    }
    Ok(())
}

pub(crate) async fn record_high_water(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    label: Classification,
) -> Result<(), StateError> {
    let key = format!("hw/{namespace}");
    let current = KvState::get(tx, tenant, EVENT_CLASS_NAMESPACE, &key)
        .await?
        .map(|e| label_of(&String::from_utf8_lossy(&e.value)));
    let next = current.map_or(label, |c| c.join(label));
    if current != Some(next) {
        KvState::put(
            tx,
            tenant,
            EVENT_CLASS_NAMESPACE,
            &key,
            next.as_str().as_bytes(),
            KvExpect::Any,
        )
        .await?;
    }
    Ok(())
}

type RangeKey = (SourceId, DateTime<Utc>, DateTime<Utc>, Vec<EventKind>);

/// Floors resolved during one transaction (cached).
#[derive(Default)]
pub(crate) struct Floors {
    events: BTreeMap<(EventId, SourceId), Classification>,
    ranges: BTreeMap<RangeKey, Classification>,
    routed: BTreeMap<String, std::collections::BTreeSet<SourceId>>,
}

impl Floors {
    pub(crate) async fn high_water<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
    ) -> Result<Classification, StateError> {
        Ok(KvState::get(
            db,
            tenant,
            EVENT_CLASS_NAMESPACE,
            &format!("hw/{namespace}"),
        )
        .await?
        .map_or(Classification::Public, |e| {
            label_of(&String::from_utf8_lossy(&e.value))
        }))
    }

    /// The sources ever routed to the plugin with state namespace `namespace`.
    pub(crate) async fn routed_sources<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
    ) -> Result<std::collections::BTreeSet<SourceId>, StateError> {
        if let Some(s) = self.routed.get(namespace) {
            return Ok(s.clone());
        }
        let prefix = format!("routed/{namespace}/");
        let mut out = std::collections::BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let page = KvState::scan(
                db,
                tenant,
                EVENT_CLASS_NAMESPACE,
                &prefix,
                after.as_deref(),
                1000,
            )
            .await?;
            for e in &page.entries {
                if let Some(src) = e.key.strip_prefix(&prefix)
                    && let Ok(id) = SourceId::new(src)
                {
                    out.insert(id);
                }
            }
            match page.next_after {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        self.routed.insert(namespace.to_owned(), out.clone());
        Ok(out)
    }

    /// The source recorded for an exception event, if it has a row.
    pub(crate) async fn exception_source<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        id: &EventId,
    ) -> Result<Option<String>, StateError> {
        Ok(
            KvState::get(db, tenant, EVENT_CLASS_NAMESPACE, &format!("e/{id}"))
                .await?
                .and_then(|e| {
                    String::from_utf8_lossy(&e.value)
                        .split('|')
                        .nth(1)
                        .map(str::to_owned)
                }),
        )
    }

    pub(crate) async fn observation<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        namespace: &str,
        window: &TimeRange,
        kinds: &[EventKind],
    ) -> Result<Classification, StateError> {
        let sources = self.routed_sources(db, tenant, namespace).await?;
        let mut floor = Classification::Public;
        for s in &sources {
            floor = floor.join(self.range(db, tenant, s, window, kinds).await?);
        }
        Ok(floor)
    }

    pub(crate) async fn event<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        id: &EventId,
        source: &SourceId,
    ) -> Result<Classification, StateError> {
        let key = (id.clone(), source.clone());
        if let Some(c) = self.events.get(&key) {
            return Ok(*c);
        }
        let c = match KvState::get(db, tenant, EVENT_CLASS_NAMESPACE, &format!("e/{id}")).await? {
            Some(e) => label_of(
                String::from_utf8_lossy(&e.value)
                    .split('|')
                    .next()
                    .unwrap_or_default(),
            ),
            None => match load(db, tenant, source).await? {
                Some(s) => s.rowless(),
                None => Classification::Unknown,
            },
        };
        self.events.insert(key, c);
        Ok(c)
    }

    pub(crate) async fn range<D: Db>(
        &mut self,
        db: &mut D,
        tenant: &TenantId,
        source: &SourceId,
        range: &TimeRange,
        kinds: &[EventKind],
    ) -> Result<Classification, StateError> {
        let key = (source.clone(), range.start, range.end, kinds.to_vec());
        if let Some(c) = self.ranges.get(&key) {
            return Ok(*c);
        }
        let c = match load(db, tenant, source).await? {
            None => Classification::Unknown,
            Some(s) if !s.mixed => s.first(),
            Some(s) => {
                let mut floor = s.first();
                let mut add = |c: Classification| floor = floor.join(c);
                if let (Some(p), Some(through)) = (&s.pruned_max, s.pruned_through)
                    && range.start < through
                {
                    add(label_of(p));
                }
                let prefix = format!("t/{source}/");
                let start = range.start - chrono::Duration::nanoseconds(1);
                let mut after = format!("{prefix}{}/~", time_key(start));
                let end_bound = format!("{prefix}{}/~", time_key(range.end));
                let mut scanned = 0usize;
                'scan: loop {
                    let page = KvState::scan(
                        db,
                        tenant,
                        EVENT_CLASS_NAMESPACE,
                        &prefix,
                        Some(&after),
                        1000,
                    )
                    .await?;
                    for e in &page.entries {
                        if e.key > end_bound {
                            break 'scan;
                        }
                        scanned += 1;
                        if scanned > MAX_RANGE_SCAN {
                            add(Classification::Unknown);
                            break 'scan;
                        }
                        let v = String::from_utf8_lossy(&e.value);
                        let (label, kind) = v.split_once('|').unwrap_or((&v, ""));
                        if kinds.iter().any(|k| k.as_str() == kind) {
                            add(label_of(label));
                        }
                    }
                    match page.next_after {
                        Some(n) => after = n,
                        None => break,
                    }
                }
                floor
            }
        };
        self.ranges.insert(key, c);
        Ok(c)
    }
}
