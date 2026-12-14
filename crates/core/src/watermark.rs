//! Watermarks, lateness and idle sources (spec 6.1 "Default lateness policy", 9.2, 17.1).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{Event, SourceId, TenantId};
use sfd_state::{Db, KvExpect, KvState, StateError, WriteTx};

/// Lateness and idle settings of one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatenessPolicy {
    pub allowed_lateness: Duration,
    pub idle_timeout: Option<Duration>,
}

impl LatenessPolicy {
    /// 5 minutes of allowed lateness, 15 minutes idle timeout.
    pub const DEFAULT: LatenessPolicy = LatenessPolicy {
        allowed_lateness: Duration::from_secs(5 * 60),
        idle_timeout: Some(Duration::from_secs(15 * 60)),
    };
}

impl Default for LatenessPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LatenessPolicyMs {
    allowed_lateness_ms: u64,
    #[serde(default)]
    idle_timeout_ms: Option<u64>,
}

fn whole_ms<E: serde::ser::Error>(d: Duration, what: &str) -> Result<u64, E> {
    if !d.subsec_nanos().is_multiple_of(1_000_000) {
        return Err(E::custom(format!(
            "{what} {d:?} is not a whole number of milliseconds"
        )));
    }
    u64::try_from(d.as_millis()).map_err(|_| E::custom(format!("{what} {d:?} is too large")))
}

impl Serialize for LatenessPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LatenessPolicyMs {
            allowed_lateness_ms: whole_ms(self.allowed_lateness, "allowed_lateness")?,
            idle_timeout_ms: self
                .idle_timeout
                .map(|d| whole_ms(d, "idle_timeout"))
                .transpose()?,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LatenessPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ms = LatenessPolicyMs::deserialize(deserializer)?;
        Ok(Self {
            allowed_lateness: Duration::from_millis(ms.allowed_lateness_ms),
            idle_timeout: ms.idle_timeout_ms.map(Duration::from_millis),
        })
    }
}

/// The default policy plus per-source overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatermarkConfig {
    pub default: LatenessPolicy,
    pub per_source: BTreeMap<SourceId, LatenessPolicy>,
}

impl WatermarkConfig {
    pub fn policy(&self, source: &SourceId) -> &LatenessPolicy {
        self.per_source.get(source).unwrap_or(&self.default)
    }

    pub fn with_source(mut self, source: SourceId, policy: LatenessPolicy) -> Self {
        self.per_source.insert(source, policy);
        self
    }
}

/// Whether an event was at or ahead of its partition's watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Timeliness {
    OnTime,
    Late,
}

/// A period in which a source produced nothing for longer than its idle timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataGap {
    pub source_id: SourceId,
    pub last_ingest_time: DateTime<Utc>,
    pub last_event_time: DateTime<Utc>,
    pub idle_deadline: DateTime<Utc>,
    pub watermark_before: DateTime<Utc>,
    pub watermark_after: DateTime<Utc>,
    pub resumed_at: Option<DateTime<Utc>>,
}

impl DataGap {
    pub fn is_open(&self) -> bool {
        self.resumed_at.is_none()
    }
}

/// Watermark state of one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionWatermark {
    pub max_event_time: DateTime<Utc>,
    pub watermark: DateTime<Utc>,
    pub last_ingest_time: DateTime<Utc>,
    pub open_gap: Option<DataGap>,
}

/// What [`WatermarkTracker::observe`] decided for one event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub timeliness: Timeliness,
    pub watermark: Option<DateTime<Utc>>,
    pub gaps: Vec<DataGap>,
    pub future: bool,
}

/// Per-source watermark state of one pipeline, mirrored in [`KvState`].
#[derive(Debug, Clone)]
pub struct WatermarkTracker {
    config: Arc<WatermarkConfig>,
    namespace: String,
    partitions: BTreeMap<SourceId, PartitionWatermark>,
    dirty: BTreeSet<SourceId>,
    max_future_skew: Duration,
    future_skew_per_source: Arc<BTreeMap<SourceId, Duration>>,
}

pub const DEFAULT_MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);

fn chrono_dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

fn sat_add(t: DateTime<Utc>, d: Duration) -> DateTime<Utc> {
    t.checked_add_signed(chrono_dur(d))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

fn sat_sub(t: DateTime<Utc>, d: Duration) -> DateTime<Utc> {
    t.checked_sub_signed(chrono_dur(d))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

impl WatermarkTracker {
    /// KvState namespace used for a consumer's watermarks.
    pub fn namespace_for(consumer: &str) -> String {
        format!("sfd.watermarks/{consumer}")
    }

    /// An empty tracker (no persisted state).
    pub fn new(config: Arc<WatermarkConfig>, namespace: impl Into<String>) -> Self {
        Self {
            config,
            namespace: namespace.into(),
            partitions: BTreeMap::new(),
            dirty: BTreeSet::new(),
            max_future_skew: DEFAULT_MAX_FUTURE_SKEW,
            future_skew_per_source: Arc::new(BTreeMap::new()),
        }
    }

    /// Sets the future-event bound (default [`DEFAULT_MAX_FUTURE_SKEW`]) and per-source overrides.
    pub fn with_max_future_skew(
        mut self,
        default: Duration,
        per_source: BTreeMap<SourceId, Duration>,
    ) -> Self {
        self.max_future_skew = default;
        self.future_skew_per_source = Arc::new(per_source);
        self
    }

    /// The future-event bound applying to `source`.
    pub fn max_future_skew(&self, source: &SourceId) -> Duration {
        self.future_skew_per_source
            .get(source)
            .copied()
            .unwrap_or(self.max_future_skew)
    }

    /// Restores the persisted state of every source from `namespace`.
    pub async fn load<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        config: Arc<WatermarkConfig>,
        namespace: impl Into<String>,
    ) -> Result<Self, StateError> {
        let mut tracker = Self::new(config, namespace);
        let mut after: Option<String> = None;
        loop {
            let page =
                KvState::scan(db, tenant, &tracker.namespace, "", after.as_deref(), 1000).await?;
            for entry in page.entries {
                let source = SourceId::new(entry.key.clone()).map_err(|e| {
                    StateError::Corrupt(format!("watermark key {:?}: {e}", entry.key))
                })?;
                let state = decode_partition(&source, &entry.value)?;
                tracker.partitions.insert(source, state);
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        Ok(tracker)
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn config(&self) -> &WatermarkConfig {
        &self.config
    }

    pub fn get(&self, source: &SourceId) -> Option<&PartitionWatermark> {
        self.partitions.get(source)
    }

    pub fn partitions(&self) -> impl Iterator<Item = (&SourceId, &PartitionWatermark)> {
        self.partitions.iter()
    }

    /// The lowest watermark across sources, or `None` if it cannot be stated.
    pub fn low_watermark(&self, expected: &BTreeSet<SourceId>) -> Option<DateTime<Utc>> {
        if expected.iter().any(|s| !self.partitions.contains_key(s)) {
            return None;
        }
        low_of(self.partitions.values())
    }

    fn low_excluding(&self, source: &SourceId) -> Option<DateTime<Utc>> {
        low_of(
            self.partitions
                .iter()
                .filter(|(s, _)| *s != source)
                .map(|(_, p)| p),
        )
    }

    /// The all-idle flush (module docs, "When every source is idle").
    pub fn flush_all_idle(
        &mut self,
        now: DateTime<Utc>,
        min_step: Duration,
        force: bool,
    ) -> Option<DateTime<Utc>> {
        if self.partitions.is_empty() || self.partitions.values().any(|p| p.open_gap.is_none()) {
            return None;
        }
        let max_event = self.partitions.values().map(|p| p.max_event_time).max()?;
        let max_ingest = self.partitions.values().map(|p| p.last_ingest_time).max()?;
        let silence = (now - max_ingest).max(chrono::Duration::zero());
        let flush = max_event
            .checked_add_signed(silence)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let current = low_of(self.partitions.values())?;
        if flush <= current || (!force && flush < sat_add(current, min_step)) {
            return None;
        }
        for (source, p) in &mut self.partitions {
            if p.watermark < flush {
                p.watermark = flush;
                self.dirty.insert(source.clone());
            }
        }
        Some(flush)
    }

    /// Classifies `event` and updates its partition (module docs, steps 1-5).
    pub fn observe(&mut self, event: &Event) -> Observation {
        let policy = *self.config.policy(&event.source_id);
        let t = event.event_time;
        // It is processed (late, recorded time unchanged) and still counts as an arrival for idle
        // detection, but never creates or moves a watermark.
        let future = t > sat_add(event.ingest_time, self.max_future_skew(&event.source_id));
        if future && !self.partitions.contains_key(&event.source_id) {
            return Observation {
                timeliness: Timeliness::Late,
                watermark: None,
                gaps: Vec::new(),
                future,
            };
        }
        self.dirty.insert(event.source_id.clone());
        let resuming = self.partitions.get(&event.source_id).is_some_and(|p| {
            p.open_gap.is_some()
                || policy
                    .idle_timeout
                    .is_some_and(|idle| event.ingest_time >= sat_add(p.last_ingest_time, idle))
        });
        let floor = if resuming {
            self.low_excluding(&event.source_id)
        } else {
            None
        };
        let Some(p) = self.partitions.get_mut(&event.source_id) else {
            self.partitions.insert(
                event.source_id.clone(),
                PartitionWatermark {
                    max_event_time: t,
                    watermark: sat_sub(t, policy.allowed_lateness),
                    last_ingest_time: event.ingest_time,
                    open_gap: None,
                },
            );
            return Observation {
                timeliness: Timeliness::OnTime,
                watermark: None,
                gaps: Vec::new(),
                future: false,
            };
        };

        let mut gaps = Vec::new();
        if p.open_gap.is_none()
            && let Some(idle) = policy.idle_timeout
            && event.ingest_time >= sat_add(p.last_ingest_time, idle)
        {
            gaps.push(open_gap(&event.source_id, p, idle));
        }
        if let Some(mut gap) = p.open_gap.take() {
            gap.resumed_at = Some(event.ingest_time);
            gaps.push(gap);
            if let Some(floor) = floor {
                p.watermark = p.watermark.max(floor);
            }
        }

        let applied = p.watermark;
        if future {
            p.last_ingest_time = p.last_ingest_time.max(event.ingest_time);
            return Observation {
                timeliness: Timeliness::Late,
                watermark: Some(applied),
                gaps,
                future,
            };
        }
        let timeliness = if t >= applied {
            Timeliness::OnTime
        } else {
            Timeliness::Late
        };
        p.max_event_time = p.max_event_time.max(t);
        p.watermark = p
            .watermark
            .max(sat_sub(p.max_event_time, policy.allowed_lateness));
        p.last_ingest_time = p.last_ingest_time.max(event.ingest_time);
        Observation {
            timeliness,
            watermark: Some(applied),
            gaps,
            future: false,
        }
    }

    pub fn check_idle(&mut self, now: DateTime<Utc>) -> Vec<DataGap> {
        let mut gaps = Vec::new();
        for (source, p) in &mut self.partitions {
            if p.open_gap.is_some() {
                continue;
            }
            let Some(idle) = self.config.policy(source).idle_timeout else {
                continue;
            };
            if now >= sat_add(p.last_ingest_time, idle) {
                gaps.push(open_gap(source, p, idle));
                self.dirty.insert(source.clone());
            }
        }
        gaps
    }

    /// Writes every partition changed since the last `persist` into `tx`.
    pub async fn persist(&mut self, tx: &mut WriteTx, tenant: &TenantId) -> Result<(), StateError> {
        for source in std::mem::take(&mut self.dirty) {
            if let Some(p) = self.partitions.get(&source) {
                KvState::put(
                    tx,
                    tenant,
                    &self.namespace,
                    source.as_str(),
                    &encode_partition(p),
                    KvExpect::Any,
                )
                .await?;
            }
        }
        Ok(())
    }
}

fn low_of<'a>(
    parts: impl Iterator<Item = &'a PartitionWatermark> + Clone,
) -> Option<DateTime<Utc>> {
    parts
        .clone()
        .filter(|p| p.open_gap.is_none())
        .map(|p| p.watermark)
        .min()
        .or_else(|| parts.map(|p| p.watermark).min())
}

/// Opens a gap on `p` (which must not have one) and returns the opening record.
fn open_gap(source: &SourceId, p: &mut PartitionWatermark, idle: Duration) -> DataGap {
    let before = p.watermark;
    let after = p.watermark.max(p.max_event_time);
    p.watermark = after;
    let gap = DataGap {
        source_id: source.clone(),
        last_ingest_time: p.last_ingest_time,
        last_event_time: p.max_event_time,
        idle_deadline: sat_add(p.last_ingest_time, idle),
        watermark_before: before,
        watermark_after: after,
        resumed_at: None,
    };
    p.open_gap = Some(gap.clone());
    gap
}

pub(crate) fn ts(t: DateTime<Utc>) -> Value {
    Value::String(t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

pub(crate) fn parse_ts(v: Option<&Value>, what: &str) -> Result<DateTime<Utc>, StateError> {
    let s = v
        .and_then(Value::as_str)
        .ok_or_else(|| StateError::Corrupt(format!("missing timestamp {what}")))?;
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| StateError::Corrupt(format!("bad timestamp {what} {s:?}: {e}")))
}

fn encode_partition(p: &PartitionWatermark) -> Vec<u8> {
    let gap = match &p.open_gap {
        None => Value::Null,
        Some(g) => json!({
            "last_ingest_time": ts(g.last_ingest_time),
            "last_event_time": ts(g.last_event_time),
            "idle_deadline": ts(g.idle_deadline),
            "watermark_before": ts(g.watermark_before),
            "watermark_after": ts(g.watermark_after),
        }),
    };
    let value = json!({
        "v": 1,
        "max_event_time": ts(p.max_event_time),
        "watermark": ts(p.watermark),
        "last_ingest_time": ts(p.last_ingest_time),
        "open_gap": gap,
    });
    canonical_json(&value).into_bytes()
}

fn decode_partition(source: &SourceId, bytes: &[u8]) -> Result<PartitionWatermark, StateError> {
    let corrupt = |m: String| StateError::Corrupt(format!("watermark state of {source}: {m}"));
    let v: Map<String, Value> =
        serde_json::from_slice(bytes).map_err(|e| corrupt(e.to_string()))?;
    if v.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(corrupt("unsupported version".into()));
    }
    let open_gap = match v.get("open_gap") {
        None | Some(Value::Null) => None,
        Some(Value::Object(g)) => Some(DataGap {
            source_id: source.clone(),
            last_ingest_time: parse_ts(g.get("last_ingest_time"), "last_ingest_time")?,
            last_event_time: parse_ts(g.get("last_event_time"), "last_event_time")?,
            idle_deadline: parse_ts(g.get("idle_deadline"), "idle_deadline")?,
            watermark_before: parse_ts(g.get("watermark_before"), "watermark_before")?,
            watermark_after: parse_ts(g.get("watermark_after"), "watermark_after")?,
            resumed_at: None,
        }),
        Some(_) => return Err(corrupt("open_gap is not an object".into())),
    };
    Ok(PartitionWatermark {
        max_event_time: parse_ts(v.get("max_event_time"), "max_event_time")?,
        watermark: parse_ts(v.get("watermark"), "watermark")?,
        last_ingest_time: parse_ts(v.get("last_ingest_time"), "last_ingest_time")?,
        open_gap,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use sfd_contracts::{EventId, EventKind, SchemaVersion};

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap() + chrono::Duration::seconds(secs)
    }

    fn ev(n: u32, event_secs: i64, ingest_secs: i64) -> Event {
        Event {
            schema_version: SchemaVersion::CURRENT,
            event_id: EventId::new(format!("evt_{n:04}")).unwrap(),
            tenant_id: TenantId::new("tenant_a").unwrap(),
            source_id: SourceId::new("src").unwrap(),
            kind: EventKind::new("network.flow").unwrap(),
            event_time: t(event_secs),
            ingest_time: t(ingest_secs),
            entities: vec![],
            attributes: Default::default(),
            payload: None,
            payload_ref: None,
            classification: Default::default(),
            corrects: None,
        }
    }

    fn tracker(lateness: u64, idle: Option<u64>) -> WatermarkTracker {
        let config = WatermarkConfig {
            default: LatenessPolicy {
                allowed_lateness: Duration::from_secs(lateness),
                idle_timeout: idle.map(Duration::from_secs),
            },
            per_source: BTreeMap::new(),
        };
        WatermarkTracker::new(Arc::new(config), "sfd.watermarks/test")
            .with_max_future_skew(Duration::from_secs(1 << 40), BTreeMap::new())
    }

    #[test]
    fn a_future_event_never_moves_a_watermark() {
        let mut tr =
            WatermarkTracker::new(Arc::new(WatermarkConfig::default()), "sfd.watermarks/test");
        let src = SourceId::new("src").unwrap();
        let o = tr.observe(&ev(1, 10_000, 0));
        assert!(o.future);
        assert_eq!((o.timeliness, o.watermark), (Timeliness::Late, None));
        assert!(tr.get(&src).is_none());
        tr.observe(&ev(2, 100, 100));
        let before = tr.get(&src).unwrap().clone();
        let o = tr.observe(&ev(3, 100 + 300, 100));
        assert!(!o.future);
        let o = tr.observe(&ev(4, 10_000_000, 101));
        assert!(o.future);
        assert_eq!(o.timeliness, Timeliness::Late);
        let after = tr.get(&src).unwrap();
        assert_eq!(
            after.max_event_time,
            t(400),
            "untouched by the future event"
        );
        assert_eq!(
            after.last_ingest_time,
            t(101),
            "but it counts as an arrival"
        );
        assert!(after.watermark >= before.watermark);
        assert_eq!(tr.low_watermark(&BTreeSet::new()), Some(t(100)));
    }

    #[test]
    fn within_lateness_is_on_time_in_any_order() {
        let times = [100, 40, 70, 41, 99, 60];
        let mut orders = vec![times.to_vec()];
        let mut rev = times.to_vec();
        rev.reverse();
        orders.push(rev);
        for order in orders {
            let mut tr = tracker(60, None);
            for (i, s) in order.iter().enumerate() {
                let o = tr.observe(&ev(i as u32, *s, 0));
                assert_eq!(o.timeliness, Timeliness::OnTime, "{order:?} at {s}");
            }
        }
    }

    #[test]
    fn beyond_lateness_is_late_and_watermark_is_monotonic() {
        let mut tr = tracker(60, None);
        assert_eq!(tr.observe(&ev(1, 1000, 0)).watermark, None);
        let o = tr.observe(&ev(2, 939, 0));
        assert_eq!(o.timeliness, Timeliness::Late);
        assert_eq!(o.watermark, Some(t(940)));
        let o = tr.observe(&ev(3, 940, 0));
        assert_eq!(
            o.timeliness,
            Timeliness::OnTime,
            "exactly at the watermark is on time"
        );
        tr.observe(&ev(4, 500, 0));
        assert_eq!(
            tr.get(&SourceId::new("src").unwrap()).unwrap().watermark,
            t(940)
        );
    }

    #[test]
    fn idle_gap_same_from_clock_and_from_data() {
        let mut a = tracker(60, Some(300));
        a.observe(&ev(1, 1000, 1000));
        assert!(a.check_idle(t(1299)).is_empty());
        let opened = a.check_idle(t(1300));
        assert_eq!(opened.len(), 1);
        assert!(a.check_idle(t(5000)).is_empty(), "opened once");
        let resumed = a.observe(&ev(2, 990, 2000));
        let mut b = tracker(60, Some(300));
        b.observe(&ev(1, 1000, 1000));
        let both = b.observe(&ev(2, 990, 2000));
        assert_eq!(both.gaps.len(), 2);
        assert_eq!(both.gaps[0], opened[0]);
        assert_eq!(both.gaps[1], resumed.gaps[0]);
        assert_eq!(both.timeliness, resumed.timeliness);
        assert_eq!(
            both.timeliness,
            Timeliness::Late,
            "watermark advanced to max"
        );
        assert_eq!(opened[0].watermark_after, t(1000));
        assert_eq!(
            a.get(&SourceId::new("src").unwrap()),
            b.get(&SourceId::new("src").unwrap())
        );
    }

    #[test]
    fn serde_forms() {
        let policy = LatenessPolicy {
            allowed_lateness: Duration::from_secs(60),
            idle_timeout: None,
        };
        let v = serde_json::to_value(policy).unwrap();
        assert_eq!(
            v,
            json!({"allowed_lateness_ms": 60000, "idle_timeout_ms": null})
        );
        assert_eq!(serde_json::from_value::<LatenessPolicy>(v).unwrap(), policy);
        assert_eq!(
            serde_json::from_value::<LatenessPolicy>(json!({"allowed_lateness_ms": 5})).unwrap(),
            LatenessPolicy {
                allowed_lateness: Duration::from_millis(5),
                idle_timeout: None,
            }
        );
        assert!(
            serde_json::from_value::<LatenessPolicy>(json!({"allowed_lateness_ms": 5, "x": 1}))
                .is_err()
        );
        let sub_ms = LatenessPolicy {
            allowed_lateness: Duration::from_micros(1500),
            idle_timeout: None,
        };
        assert!(
            serde_json::to_value(sub_ms).is_err(),
            "no silent truncation"
        );

        let config = WatermarkConfig::default().with_source(SourceId::new("okta").unwrap(), policy);
        let v = serde_json::to_value(&config).unwrap();
        assert_eq!(
            v,
            json!({
                "default": {"allowed_lateness_ms": 300000, "idle_timeout_ms": 900000},
                "per_source": {"okta": {"allowed_lateness_ms": 60000, "idle_timeout_ms": null}},
            })
        );
        assert_eq!(
            serde_json::from_value::<WatermarkConfig>(v).unwrap(),
            config
        );
        assert_eq!(
            serde_json::from_value::<WatermarkConfig>(json!({})).unwrap(),
            WatermarkConfig::default()
        );

        assert_eq!(
            serde_json::to_value(Timeliness::OnTime).unwrap(),
            json!("on_time")
        );
        assert_eq!(
            serde_json::to_value(Timeliness::Late).unwrap(),
            json!("late")
        );

        let mut tr = tracker(60, Some(300));
        tr.observe(&ev(1, 1000, 1000));
        let gap = tr.check_idle(t(1300)).remove(0);
        let back: DataGap = serde_json::from_value(serde_json::to_value(&gap).unwrap()).unwrap();
        assert_eq!(back, gap);
        let p = tr.get(&SourceId::new("src").unwrap()).unwrap().clone();
        let back: PartitionWatermark =
            serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn low_watermark_rules() {
        let mut tr = tracker(60, Some(300));
        let none = BTreeSet::new();
        assert_eq!(tr.low_watermark(&none), None, "no source known");
        tr.observe(&ev(1, 1000, 1000));
        assert_eq!(tr.low_watermark(&none), Some(t(940)));
        let expected: BTreeSet<SourceId> = [
            SourceId::new("src").unwrap(),
            SourceId::new("other").unwrap(),
        ]
        .into();
        assert_eq!(
            tr.low_watermark(&expected),
            None,
            "expected source never seen"
        );
    }

    #[test]
    fn partition_encoding_round_trips() {
        let mut a = tracker(60, Some(300));
        a.observe(&ev(1, 1000, 1000));
        a.check_idle(t(1300));
        let src = SourceId::new("src").unwrap();
        let p = a.get(&src).unwrap();
        let back = decode_partition(&src, &encode_partition(p)).unwrap();
        assert_eq!(&back, p);
    }
}
