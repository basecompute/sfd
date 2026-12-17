//! [`RuleDetector`]: a [`Detector`] (spec 7, tier L0 of spec 9.1) that evaluates a compiled rule
//! set against each batch.

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json, json};
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sfd_contracts::common::{Attributes, EntityRef, TimeRange};
use sfd_contracts::{Classification, DedupeKey, DetectorId, EntityId, SourceId};
use sfd_core::processor::ClassifiedEvent;
use sfd_plugins::{
    Detector, DetectorDescriptor, DetectorInput, EvidenceDraft, ObservationDraft, PluginError,
    ScopedState,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::diagnostics::{Diagnostics, EvalError, EvalErrorKind, RuleCounters};
use crate::engine::Budget;
use crate::field::{FieldRef, KeyIds, format_time, safe_component};
use crate::rule::{CompiledRule, RuleOrigin, RuleSet, Threshold};
use crate::sigma::SigmaReport;

/// Default future-event bound, the detection engine's rule: 15 minutes.
pub const DEFAULT_MAX_FUTURE_SKEW: TimeDelta = TimeDelta::minutes(15);

/// Default state retention beyond a window's end.
pub const DEFAULT_STATE_RETENTION: TimeDelta = TimeDelta::hours(24);

/// A detector over a compiled rule set.
pub struct RuleDetector {
    descriptor: DetectorDescriptor,
    rules: Arc<RuleSet>,
    diagnostics: Diagnostics,
    retention: TimeDelta,
    stateful: bool,
    max_future_skew: TimeDelta,
    sigma_report: Option<SigmaReport>,
}

impl std::fmt::Debug for RuleDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleDetector")
            .field("descriptor", &self.descriptor)
            .field("rules", &self.rules)
            .finish()
    }
}

impl RuleDetector {
    pub fn new(
        id: DetectorId,
        version: &str,
        rules: RuleSet,
        state_retention: TimeDelta,
    ) -> Result<RuleDetector, String> {
        if rules.is_empty() {
            return Err("the rule set is empty".into());
        }
        if state_retention <= TimeDelta::zero() {
            return Err("state_retention must be positive".into());
        }
        let descriptor = DetectorDescriptor {
            id,
            version: format!("{version}+rules.{}", &rules.digest()[..16]),
            required_kinds: rules.kinds(),
            optional_kinds: Vec::new(),
            signals: rules.signals(),
        };
        let stateful = rules
            .rules()
            .iter()
            .any(|r| r.threshold.is_some() || r.cooldown.is_some());
        Ok(RuleDetector {
            descriptor,
            rules: Arc::new(rules),
            diagnostics: Diagnostics::default(),
            retention: state_retention,
            stateful,
            max_future_skew: DEFAULT_MAX_FUTURE_SKEW,
            sigma_report: None,
        })
    }

    pub fn with_max_future_skew(mut self, skew: TimeDelta) -> Result<Self, String> {
        if skew <= TimeDelta::zero() {
            return Err("max_future_skew must be positive".into());
        }
        self.max_future_skew = skew;
        Ok(self)
    }

    pub(crate) fn with_sigma_report(mut self, report: SigmaReport) -> Self {
        self.sigma_report = Some(report);
        self
    }

    fn key_ids<'a>(&'a self, rule: &'a CompiledRule) -> KeyIds<'a> {
        KeyIds {
            rule: &rule.id,
            detector: self.descriptor.id.as_str(),
        }
    }

    /// The metrics and errors handle (see [`crate::diagnostics`]).
    pub fn diagnostics(&self) -> Diagnostics {
        self.diagnostics.clone()
    }

    pub fn rule_set(&self) -> &RuleSet {
        &self.rules
    }

    /// The Sigma translation report, when the detector was built with Sigma rules.
    pub fn sigma_report(&self) -> Option<&SigmaReport> {
        self.sigma_report.as_ref()
    }
}

#[async_trait]
impl Detector for RuleDetector {
    fn descriptor(&self) -> &DetectorDescriptor {
        &self.descriptor
    }

    fn diagnostics(&self) -> Option<Json> {
        Some(diagnostics_json(
            &self.diagnostics.snapshot(),
            self.sigma_report.as_ref(),
            self.rules.len(),
            MAX_DIAGNOSTICS_BYTES,
        ))
    }

    async fn evaluate(
        &self,
        input: &DetectorInput<'_>,
        state: &mut dyn ScopedState,
    ) -> Result<Vec<ObservationDraft>, PluginError> {
        let rs = &*self.rules;
        let mut counters: BTreeMap<String, RuleCounters> = BTreeMap::new();

        let limits = &rs.limits;
        let mut batch_left = limits.max_batch_cost;
        let mut hits: Vec<Vec<usize>> = vec![Vec::new(); input.events.len()];
        for (ei, ce) in input.events.iter().enumerate() {
            let idxs = rs.rules_for(&ce.event.kind);
            if idxs.is_empty() {
                continue;
            }
            let fail = |c: &mut RuleCounters, e: &EvalError| {
                *c.errors.entry(e.kind).or_default() += 1;
                c.last_error = Some(e.message.clone());
            };
            match rs.engine.bind(ce) {
                Err(e) => {
                    for &ri in idxs {
                        let c = counters.entry(rs.rules[ri].id.clone()).or_default();
                        c.evaluations += 1;
                        fail(c, &e);
                    }
                }
                Ok(ctx) => {
                    let mut event_left = limits.max_event_cost;
                    for &ri in idxs {
                        let rule = &rs.rules[ri];
                        let c = counters.entry(rule.id.clone()).or_default();
                        c.evaluations += 1;
                        let budget = [
                            (limits.max_cost, EvalErrorKind::CostBudget),
                            (event_left, EvalErrorKind::EventCostBudget),
                            (batch_left, EvalErrorKind::BatchCostBudget),
                        ]
                        .into_iter()
                        .min_by_key(|(l, _)| *l)
                        .map(|(limit, kind)| Budget { limit, kind })
                        .unwrap_or(Budget {
                            limit: 0,
                            kind: EvalErrorKind::CostBudget,
                        });
                        if budget.limit == 0 {
                            fail(
                                c,
                                &EvalError::new(
                                    budget.kind,
                                    "not evaluated: the detector's cost total for this event or batch is spent",
                                ),
                            );
                            continue;
                        }
                        let (outcome, cost) = rs.engine.eval(&ctx, &rule.condition, budget);
                        c.max_cost = c.max_cost.max(cost);
                        event_left = event_left.saturating_sub(cost);
                        batch_left = batch_left.saturating_sub(cost);
                        match outcome {
                            Ok(true) => {
                                c.matches += 1;
                                hits[ei].push(ri);
                            }
                            Ok(false) => {}
                            Err(e) => fail(c, &e),
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        let horizon = input
            .clock
            .now()
            .checked_add_signed(self.max_future_skew)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let result = if self.stateful {
            self.apply_stateful(input, &hits, horizon, state, &mut counters, &mut out)
                .await
        } else {
            let mut r = Ok(());
            'events: for (ei, ce) in input.events.iter().enumerate() {
                let when = When::of(ce, horizon);
                for &ri in &hits[ei] {
                    let rule = &rs.rules[ri];
                    let c = counters.entry(rule.id.clone()).or_default();
                    if when.future {
                        c.future_events += 1;
                    }
                    match self.event_draft(rule, ce, point(when.at), &when) {
                        Ok(d) => out.push(d),
                        Err(e) => {
                            r = Err(e);
                            break 'events;
                        }
                    }
                    c.emitted += 1;
                }
            }
            r
        };
        self.diagnostics.merge(counters);
        result.map(|()| out)
    }
}

/// Size budget of [`Detector::diagnostics`] (the host truncates above 16 KiB).
pub const MAX_DIAGNOSTICS_BYTES: usize = 15 * 1024;

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

pub(crate) fn diagnostics_json(
    snap: &crate::diagnostics::DiagnosticsSnapshot,
    sigma: Option<&SigmaReport>,
    rules: usize,
    max_bytes: usize,
) -> Json {
    let mut totals = RuleCounters::default();
    let mut errors_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for c in snap.rules.values() {
        totals.evaluations += c.evaluations;
        totals.matches += c.matches;
        totals.emitted += c.emitted;
        totals.suppressed += c.suppressed;
        totals.missing_group_key += c.missing_group_key;
        totals.beyond_retention += c.beyond_retention;
        totals.late_closed_window += c.late_closed_window;
        totals.corrections_not_counted += c.corrections_not_counted;
        totals.max_cost = totals.max_cost.max(c.max_cost);
        for (k, n) in &c.errors {
            let k = serde_json::to_value(k)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            *errors_by_kind.entry(k).or_default() += n;
        }
    }
    let mut failing: Vec<(&String, &RuleCounters)> = snap
        .rules
        .iter()
        .filter(|(_, c)| c.error_total() > 0)
        .collect();
    failing.sort_by(|a, b| b.1.error_total().cmp(&a.1.error_total()).then(a.0.cmp(b.0)));
    let reason_tag = |r: &crate::sigma::RejectReason| {
        serde_json::to_value(r)
            .ok()
            .and_then(|v| v.get("reason").and_then(Json::as_str).map(str::to_owned))
            .unwrap_or_default()
    };
    let build = |rule_sample: usize, sigma_sample: usize| {
        let failing_rules: Vec<Json> = failing
            .iter()
            .take(rule_sample)
            .map(|(id, c)| {
                json!({
                    "id": id,
                    "evaluations": c.evaluations,
                    "max_cost": c.max_cost,
                    "errors": c.errors,
                    "last_error": c.last_error.as_deref().map(|m| truncate(m, 160)),
                })
            })
            .collect();
        let mut doc = json!({
            "rules": rules,
            "totals": {
                "evaluations": totals.evaluations,
                "matches": totals.matches,
                "emitted": totals.emitted,
                "suppressed": totals.suppressed,
                "missing_group_key": totals.missing_group_key,
                "beyond_retention": totals.beyond_retention,
                "late_closed_window": totals.late_closed_window,
                "corrections_not_counted": totals.corrections_not_counted,
                "max_cost": totals.max_cost,
            },
            "errors_by_kind": errors_by_kind,
            "failing_rules_total": failing.len(),
            "failing_rules": failing_rules,
        });
        if let Some(rep) = sigma {
            let mut by_reason: BTreeMap<String, u64> = BTreeMap::new();
            for r in &rep.rejected {
                let tags: BTreeSet<String> = r.reasons.iter().map(reason_tag).collect();
                for t in tags {
                    *by_reason.entry(t).or_default() += 1;
                }
            }
            let sample: Vec<Json> = rep
                .rejected
                .iter()
                .take(sigma_sample)
                .map(|r| {
                    json!({
                        "index": r.index,
                        "sigma_id": r.sigma_id.as_deref().map(|s| truncate(s, 64)),
                        "title": r.title.as_deref().map(|s| truncate(s, 80)),
                        "reasons": r.reasons.iter().take(5).map(reason_tag).collect::<Vec<_>>(),
                    })
                })
                .collect();
            doc["sigma"] = json!({
                "accepted": rep.accepted.len(),
                "rejected": rep.rejected.len(),
                "rejected_by_reason": by_reason,
                "rejected_sample": sample,
            });
        }
        doc
    };
    let (mut rs, mut ss) = (50usize, 30usize);
    loop {
        let doc = build(rs, ss);
        if canonical_json(&doc).len() <= max_bytes || (rs == 0 && ss == 0) {
            return doc;
        }
        rs /= 2;
        ss /= 2;
    }
}

struct When {
    at: DateTime<Utc>,
    future: bool,
}

impl When {
    fn of(ce: &ClassifiedEvent, horizon: DateTime<Utc>) -> When {
        let t = ce.event.event_time;
        if t > horizon {
            When {
                at: ce.event.ingest_time.min(horizon),
                future: true,
            }
        } else {
            When {
                at: t,
                future: false,
            }
        }
    }
}

fn point(t: DateTime<Utc>) -> TimeRange {
    TimeRange { start: t, end: t }
}

const HW_KEY: &str = "hw";
const EXPIRY_PREFIX: &str = "x/";
const EXPIRY_OFFSET_MS: i64 = 1_000_000_000_000_000;

fn expiry_key(expiry_ms: i64, key: &str) -> String {
    format!(
        "{EXPIRY_PREFIX}{:020}/{key}",
        expiry_ms.saturating_add(EXPIRY_OFFSET_MS).max(0)
    )
}

fn parse_expiry_key(k: &str) -> Option<(i64, &str)> {
    let rest = k.strip_prefix(EXPIRY_PREFIX)?;
    let (num, key) = rest.split_once('/')?;
    let v: i64 = num.parse().ok()?;
    Some((v - EXPIRY_OFFSET_MS, key))
}

fn from_ms(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Bucket {
    n: u64,
    fired: bool,
    #[serde(default)]
    tmax: i64,
    cls: Option<Classification>,
    ev: Vec<EvRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    seen: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvRef {
    id: String,
    src: String,
    t: i64,
    cls: Classification,
    x: Json,
}

struct Cache<'s> {
    state: &'s mut dyn ScopedState,
    values: BTreeMap<String, Option<Vec<u8>>>,
    dirty: BTreeSet<String>,
}

impl<'s> Cache<'s> {
    fn new(state: &'s mut dyn ScopedState) -> Self {
        Cache {
            state,
            values: BTreeMap::new(),
            dirty: BTreeSet::new(),
        }
    }

    async fn get(&mut self, key: &str) -> Result<Option<Vec<u8>>, PluginError> {
        if let Some(v) = self.values.get(key) {
            return Ok(v.clone());
        }
        let v = self.state.get(key).await?;
        self.values.insert(key.to_owned(), v.clone());
        Ok(v)
    }

    fn put(&mut self, key: String, value: Vec<u8>) {
        self.dirty.insert(key.clone());
        self.values.insert(key, Some(value));
    }

    async fn flush(&mut self) -> Result<(), PluginError> {
        for k in std::mem::take(&mut self.dirty) {
            match self.values.get(&k) {
                Some(Some(v)) => self.state.put(&k, v).await?,
                Some(None) => {
                    self.state.delete(&k).await?;
                }
                None => {}
            }
        }
        Ok(())
    }

    async fn evict(&mut self, cutoff_ms: i64) -> Result<(), PluginError> {
        const CHUNK: usize = 256;
        let mut after: Option<String> = None;
        loop {
            let page = self
                .state
                .scan(EXPIRY_PREFIX, after.as_deref(), CHUNK)
                .await?;
            let n = page.len();
            for (k, _) in page {
                let Some((expiry, key)) = parse_expiry_key(&k) else {
                    // Not ours; skip it rather than fail the batch.
                    after = Some(k);
                    continue;
                };
                if expiry >= cutoff_ms {
                    return Ok(());
                }
                self.state.delete(key).await?;
                self.state.delete(&k).await?;
                after = Some(k);
            }
            if n < CHUNK {
                return Ok(());
            }
        }
    }
}

fn state_err(e: impl std::fmt::Display) -> PluginError {
    PluginError::State(e.to_string())
}

impl RuleDetector {
    async fn apply_stateful(
        &self,
        input: &DetectorInput<'_>,
        hits: &[Vec<usize>],
        horizon: DateTime<Utc>,
        state: &mut dyn ScopedState,
        counters: &mut BTreeMap<String, RuleCounters>,
        out: &mut Vec<ObservationDraft>,
    ) -> Result<(), PluginError> {
        let rs = &*self.rules;
        let horizon_ms = horizon.timestamp_millis();
        let mut cache = Cache::new(state);
        let mut hw: Option<i64> = match cache.get(HW_KEY).await? {
            Some(b) => Some(
                std::str::from_utf8(&b)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| state_err("corrupt high-water mark"))?,
            ),
            None => None,
        };
        let hw_before_batch = hw;
        let hw_repaired = hw.is_some_and(|h| h > horizon_ms);
        hw = hw.map(|h| h.min(horizon_ms));
        let retention_ms = self.retention.num_milliseconds();

        for (ei, ce) in input.events.iter().enumerate() {
            let cutoff = hw.map(|h| h.saturating_sub(retention_ms));
            let when = When::of(ce, horizon);
            for &ri in &hits[ei] {
                let rule = &rs.rules[ri];
                let c = counters.entry(rule.id.clone()).or_default();
                if when.future {
                    c.future_events += 1;
                }
                match &rule.threshold {
                    // A future event never counts towards a threshold.
                    Some(_) if when.future => {}
                    Some(th) => {
                        self.on_threshold(rule, th, ce, cutoff, &mut cache, c, out)
                            .await?
                    }
                    None => match rule.cooldown {
                        None => {
                            out.push(self.event_draft(rule, ce, point(when.at), &when)?);
                            c.emitted += 1;
                        }
                        Some(cd) => {
                            let anchor = when.at.timestamp_millis();
                            let dedupe = rule.dedupe.render(&ce.event, self.key_ids(rule));
                            match self
                                .cooldown_period(rule, cd, &dedupe, anchor, cutoff, &mut cache)
                                .await?
                            {
                                Cooldown::Open => {
                                    out.push(self.event_draft(rule, ce, point(when.at), &when)?);
                                    c.emitted += 1;
                                }
                                Cooldown::Suppressed => c.suppressed += 1,
                                Cooldown::BeyondRetention => c.beyond_retention += 1,
                            }
                        }
                    },
                }
            }
            if !when.future {
                let t = ce.event.event_time.timestamp_millis();
                hw = Some(hw.map_or(t, |h| h.max(t)));
            }
        }

        if (hw != hw_before_batch || hw_repaired)
            && let Some(h) = hw
        {
            cache.put(HW_KEY.to_owned(), h.to_string().into_bytes());
        }
        cache.flush().await?;
        if let Some(h) = hw {
            cache.evict(h.saturating_sub(retention_ms)).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn on_threshold(
        &self,
        rule: &CompiledRule,
        th: &Threshold,
        ce: &ClassifiedEvent,
        cutoff: Option<i64>,
        cache: &mut Cache<'_>,
        c: &mut RuleCounters,
        out: &mut Vec<ObservationDraft>,
    ) -> Result<(), PluginError> {
        let ev = &ce.event;
        if ce.is_correction() {
            c.corrections_not_counted += 1;
            return Ok(());
        }
        let mut group = Vec::with_capacity(th.group_by.len());
        for f in &th.group_by {
            match f.key_component(ev, self.key_ids(rule)) {
                Some(v) => group.push((f, v)),
                None => {
                    c.missing_group_key += 1;
                    return Ok(());
                }
            }
        }
        let w = th.window.num_milliseconds();
        let t = ev.event_time.timestamp_millis();
        let start = t.div_euclid(w).saturating_mul(w);
        let end = start.saturating_add(w);
        if cutoff.is_some_and(|cut| end < cut) {
            c.beyond_retention += 1;
            return Ok(());
        }
        let gk = Json::Array(group.iter().map(|(_, v)| Json::String(v.clone())).collect());
        let gk_hash = &sha256_hex(canonical_json(&gk).as_bytes())[..32];
        let key = format!("t/{}/{}/{}", rule.id, gk_hash, start);
        let existing = cache.get(&key).await?;
        let created = existing.is_none();
        let mut bucket: Bucket = match existing {
            Some(b) => serde_json::from_slice(&b).map_err(state_err)?,
            None => Bucket::default(),
        };
        if let Some(field) = &th.distinct {
            if bucket.fired || bucket.seen.len() >= th.count as usize {
                return Ok(());
            }
            let Some(value) = field.key_component(ev, self.key_ids(rule)) else {
                c.missing_group_key += 1;
                return Ok(());
            };
            let digest = sha256_hex(value.as_bytes())[..16].to_owned();
            match bucket.seen.binary_search(&digest) {
                Ok(_) => return Ok(()),
                Err(at) => bucket.seen.insert(at, digest),
            }
        }
        bucket.n = bucket.n.saturating_add(1);
        if !bucket.fired {
            bucket.tmax = if bucket.n == 1 { t } else { bucket.tmax.max(t) };
            bucket.cls = Some(match bucket.cls {
                Some(cls) => cls.join(ev.classification),
                None => ev.classification,
            });
            if bucket.ev.len() < self.rules.limits.max_evidence_events {
                bucket.ev.push(EvRef {
                    id: ev.event_id.to_string(),
                    src: ev.source_id.to_string(),
                    t,
                    cls: ev.classification,
                    x: self.excerpt(rule, ce),
                });
            }
            if bucket.n >= u64::from(th.count) {
                let closed =
                    ce.is_late() && ce.watermark.is_some_and(|wm| wm.timestamp_millis() >= end);
                if closed {
                    c.late_closed_window += 1;
                } else {
                    bucket.fired = true;
                    bucket.seen = Vec::new();
                    let dedupe = rule.dedupe.render(ev, self.key_ids(rule));
                    // The window ends at the latest counted event, never at the (possibly future)
                    // end of the tumbling window.
                    let window = TimeRange {
                        start: from_ms(start),
                        end: from_ms(bucket.tmax.max(start)),
                    };
                    let emit = match rule.cooldown {
                        None => true,
                        Some(cd) => match self
                            .cooldown_period(rule, cd, &dedupe, start, cutoff, cache)
                            .await?
                        {
                            Cooldown::Open => true,
                            Cooldown::Suppressed => {
                                c.suppressed += 1;
                                false
                            }
                            Cooldown::BeyondRetention => {
                                c.beyond_retention += 1;
                                false
                            }
                        },
                    };
                    if emit {
                        out.push(self.threshold_draft(rule, th, &group, &bucket, window, dedupe)?);
                        c.emitted += 1;
                    }
                }
            }
        }
        let bytes = serde_json::to_vec(&bucket).map_err(state_err)?;
        if created {
            cache.put(expiry_key(end, &key), Vec::new());
        }
        cache.put(key, bytes);
        Ok(())
    }

    /// Claims the cooldown period of `anchor_ms` for `dedupe`, unless already claimed.
    async fn cooldown_period(
        &self,
        rule: &CompiledRule,
        cd: TimeDelta,
        dedupe: &str,
        anchor_ms: i64,
        cutoff: Option<i64>,
        cache: &mut Cache<'_>,
    ) -> Result<Cooldown, PluginError> {
        let len = cd.num_milliseconds();
        let start = anchor_ms.div_euclid(len).saturating_mul(len);
        let end = start.saturating_add(len);
        if cutoff.is_some_and(|cut| end < cut) {
            return Ok(Cooldown::BeyondRetention);
        }
        let key = format!(
            "c/{}/{}/{}",
            rule.id,
            &sha256_hex(dedupe.as_bytes())[..32],
            start
        );
        if cache.get(&key).await?.is_some() {
            return Ok(Cooldown::Suppressed);
        }
        cache.put(expiry_key(end, &key), Vec::new());
        cache.put(key, b"1".to_vec());
        Ok(Cooldown::Open)
    }
}

enum Cooldown {
    Open,
    Suppressed,
    BeyondRetention,
}

impl RuleDetector {
    fn base_attributes(&self, rule: &CompiledRule) -> Attributes {
        let mut a = Map::new();
        a.insert("rule_id".into(), json!(rule.id));
        a.insert("rule_version".into(), json!(rule.version));
        a.insert("detection_tier".into(), json!("L0"));
        a.insert("mandatory".into(), json!(rule.mandatory));
        match &rule.origin {
            RuleOrigin::Native => {
                a.insert("rule_origin".into(), json!("native"));
            }
            RuleOrigin::Sigma { sigma_id, .. } => {
                a.insert("rule_origin".into(), json!("sigma"));
                a.insert("sigma_id".into(), json!(sigma_id));
            }
        }
        if !rule.attack.is_empty() {
            a.insert("attack_techniques".into(), json!(rule.attack));
        }
        a
    }

    fn excerpt(&self, rule: &CompiledRule, ce: &ClassifiedEvent) -> Json {
        let ev = &ce.event;
        let mut x = Map::new();
        x.insert("kind".into(), json!(ev.kind));
        x.insert("event_time".into(), json!(format_time(ev.event_time)));
        let max = self.rules.limits.max_excerpt_value_bytes;
        for f in &rule.evidence_fields {
            if let Some(v) = f.extract(ev) {
                let v = v.as_json().into_owned();
                let text = canonical_json(&v);
                let v = if text.len() > max {
                    json!({
                        "truncated": true,
                        "bytes": text.len(),
                        "sha256": sha256_hex(text.as_bytes()),
                    })
                } else {
                    v
                };
                x.insert(f.to_string(), v);
            }
        }
        Json::Object(x)
    }

    fn dedupe_key(s: String) -> Result<DedupeKey, PluginError> {
        DedupeKey::new(s).map_err(|e| PluginError::InvalidOutput(e.to_string()))
    }

    fn event_draft(
        &self,
        rule: &CompiledRule,
        ce: &ClassifiedEvent,
        window: TimeRange,
        when: &When,
    ) -> Result<ObservationDraft, PluginError> {
        let ev = &ce.event;
        let mut entities: Vec<EntityRef> = Vec::new();
        for e in &ev.entities {
            let wanted = rule
                .evidence_entities
                .as_ref()
                .is_none_or(|t| t.contains(&e.entity_type));
            if wanted && !entities.contains(e) {
                entities.push(e.clone());
            }
        }
        let mut attributes = self.base_attributes(rule);
        attributes.insert("late".into(), json!(ce.is_late()));
        if when.future {
            attributes.insert(
                "future_event_time".into(),
                json!(format_time(ev.event_time)),
            );
        }
        if let Some(c) = &ev.corrects {
            attributes.insert("correction_of".into(), json!(c));
        }
        Ok(ObservationDraft {
            window,
            entities,
            signal_type: rule.signal.clone(),
            score: 1.0,
            score_calibrated: false,
            dedupe_key: Self::dedupe_key(rule.dedupe.render(ev, self.key_ids(rule)))?,
            expected_value: None,
            observed_value: None,
            threshold: None,
            severity: Some(rule.severity),
            classification: ev.classification,
            evidence: vec![EvidenceDraft {
                source_id: ev.source_id.clone(),
                event_id: Some(ev.event_id.clone()),
                time_range: None,
                excerpt: Some(self.excerpt(rule, ce)),
                classification: ev.classification,
            }],
            attributes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn threshold_draft(
        &self,
        rule: &CompiledRule,
        th: &Threshold,
        group: &[(&FieldRef, String)],
        bucket: &Bucket,
        window: TimeRange,
        dedupe: String,
    ) -> Result<ObservationDraft, PluginError> {
        let mut entities = Vec::new();
        let mut group_json = Map::new();
        for (f, v) in group {
            if let FieldRef::Entity(t) = f
                && let Ok(id) = EntityId::new(v.clone())
            {
                entities.push(EntityRef::new(t.clone(), id));
            }
            group_json.insert(f.to_string(), json!(safe_component(v)));
        }
        let mut evs = bucket.ev.clone();
        evs.sort_by(|a, b| (a.t, &a.id).cmp(&(b.t, &b.id)));
        let mut evidence = Vec::with_capacity(evs.len());
        for e in evs {
            let (Ok(src), Ok(id)) = (SourceId::new(e.src), sfd_contracts::EventId::new(e.id))
            else {
                return Err(state_err("corrupt evidence reference in state"));
            };
            evidence.push(EvidenceDraft {
                source_id: src,
                event_id: Some(id),
                time_range: None,
                excerpt: Some(e.x),
                classification: e.cls,
            });
        }
        let mut attributes = self.base_attributes(rule);
        attributes.insert(
            "threshold".into(),
            json!({
                "count": th.count,
                "window_seconds": th.window.num_seconds(),
                "group": group_json,
            }),
        );
        if let Some(field) = &th.distinct {
            attributes["threshold"]["distinct"] = json!(field.to_string());
        }
        Ok(ObservationDraft {
            window,
            entities,
            signal_type: rule.signal.clone(),
            score: 1.0,
            score_calibrated: false,
            dedupe_key: Self::dedupe_key(dedupe)?,
            expected_value: None,
            observed_value: Some(json!(bucket.n)),
            threshold: Some(json!(th.count)),
            severity: Some(rule.severity),
            classification: bucket.cls.unwrap_or(Classification::Unknown),
            evidence,
            attributes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_keys_sort_numerically() {
        let a = expiry_key(-5, "k");
        let b = expiry_key(3, "k");
        let c = expiry_key(1_700_000_000_000, "k");
        assert!(a < b && b < c);
        assert_eq!(parse_expiry_key(&c), Some((1_700_000_000_000, "k")));
        assert_eq!(parse_expiry_key(&a), Some((-5, "k")));
    }
}
