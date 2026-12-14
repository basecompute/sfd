//! [`RecordPipeline`]: **the single definition of what ingestion does with a record.**

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sfd_contracts::{Classification, Event, SourceId, TenantId};

use crate::jsonl::RecordFormat;
use crate::loop_guard::{
    Arrival, ExternalRefLookup, LoopGuard, Mapped, ReconcileError, ReturnedFinding, ReturnedShape,
    flag, map_record,
};
use crate::metrics::{IngestMetrics, RecordLocation, RecordRejection};
use crate::normalise::{MappingConfig, MappingError, Normaliser, RecordContext, RecordOffset};
use crate::otlp::{
    OtlpMappingConfig, OtlpNormaliser, OtlpPayload, OtlpRecordContext, TooManyItems,
    decode_otlp_json,
};

/// Per-record inputs that are not part of the record.
#[derive(Debug, Clone)]
pub struct RecordInput<'a> {
    pub ingest_time: DateTime<Utc>,
    pub arrival: Arrival,
    pub location: RecordLocation,
    pub offset: Option<RecordOffset<'a>>,
}

/// Counters a record moves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutcomeCounters {
    pub records_received: u64,
    pub loop_foreign: u64,
    pub loop_unverified: u64,
    pub external_ref_matches: u64,
    pub lookup_failures: u64,
    pub event_time_adjusted: u64,
}

/// What ingestion does with a record (or an OTLP request).
#[derive(Debug, Default)]
pub struct RecordOutcome {
    pub events: Vec<Event>,
    pub returned: Vec<ReturnedFinding>,
    pub rejected: Vec<(RecordLocation, String)>,
    pub counters: OutcomeCounters,
}

struct Candidate {
    event_index: usize,
    external_ref: String,
    record: Value,
}

/// The synchronous half of a record's handling; complete it with [`RecordPipeline::finish`].
pub struct Prepared {
    outcome: RecordOutcome,
    candidates: Vec<Candidate>,
    ingest_time: DateTime<Utc>,
    arrival: Arrival,
    location: RecordLocation,
}

impl Prepared {
    /// The outcome so far (before external references are resolved).
    pub fn outcome(&self) -> &RecordOutcome {
        &self.outcome
    }

    /// True when the record (or any OTLP item) was rejected.
    pub fn has_rejections(&self) -> bool {
        !self.outcome.rejected.is_empty()
    }
}

enum Decoder {
    Json(Normaliser),
    Otlp(OtlpNormaliser),
}

#[derive(Debug, Clone, Copy)]
struct EventBounds {
    max_future_skew: chrono::TimeDelta,
    max_event_bytes: usize,
}

impl EventBounds {
    fn of(limits: &crate::limits::RecordLimits) -> Self {
        Self {
            max_future_skew: chrono::TimeDelta::seconds(
                i64::try_from(limits.max_future_skew_secs).unwrap_or(i64::MAX / 1000),
            ),
            max_event_bytes: limits.max_event_bytes,
        }
    }
}

/// The event attribute recording an event time that was replaced.
pub const EVENT_TIME_ADJUSTED_ATTR: &str = "sfd.event_time_adjusted";

/// How a line of a file becomes a record (JSONL source options).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineShape {
    pub text: bool,
    pub inject: Option<(String, String)>,
}

struct Inner {
    bounds: EventBounds,
    line: LineShape,
    decoder: Decoder,
    default_classification: Classification,
    guard: Option<LoopGuard>,
    tenant: TenantId,
    source_id: SourceId,
}

/// Guarded normalisation for one source.
#[derive(Clone)]
pub struct RecordPipeline {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for RecordPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordPipeline")
            .field("tenant", &self.inner.tenant)
            .field("source_id", &self.inner.source_id)
            .field("guard", &self.inner.guard)
            .finish()
    }
}

impl RecordPipeline {
    /// A pipeline for a JSONL record format (JSON mapping or OTLP/JSON lines).
    pub fn new(
        tenant: TenantId,
        source_id: SourceId,
        format: &RecordFormat,
        default_classification: Classification,
        guard: Option<LoopGuard>,
    ) -> Result<Self, MappingError> {
        match format {
            RecordFormat::Json(m) => Self::json(
                tenant,
                source_id,
                (**m).clone(),
                default_classification,
                guard,
            ),
            RecordFormat::OtlpJson(m) => {
                Self::otlp(tenant, source_id, m.clone(), default_classification, guard)
            }
        }
    }

    pub fn json(
        tenant: TenantId,
        source_id: SourceId,
        mapping: MappingConfig,
        default_classification: Classification,
        guard: Option<LoopGuard>,
    ) -> Result<Self, MappingError> {
        let bounds = EventBounds::of(&mapping.limits);
        let n = Normaliser::new(tenant.clone(), source_id.clone(), mapping)?;
        Ok(Self::from_parts(
            bounds,
            Decoder::Json(n),
            tenant,
            source_id,
            default_classification,
            guard,
        ))
    }

    pub fn otlp(
        tenant: TenantId,
        source_id: SourceId,
        mapping: OtlpMappingConfig,
        default_classification: Classification,
        guard: Option<LoopGuard>,
    ) -> Result<Self, MappingError> {
        let bounds = EventBounds::of(&mapping.limits.record);
        let n = OtlpNormaliser::new(tenant.clone(), source_id.clone(), mapping)?;
        Ok(Self::from_parts(
            bounds,
            Decoder::Otlp(n),
            tenant,
            source_id,
            default_classification,
            guard,
        ))
    }

    fn from_parts(
        bounds: EventBounds,
        decoder: Decoder,
        tenant: TenantId,
        source_id: SourceId,
        default_classification: Classification,
        guard: Option<LoopGuard>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                bounds,
                line: LineShape::default(),
                decoder,
                default_classification,
                guard,
                tenant,
                source_id,
            }),
        }
    }

    /// The same pipeline with `guard` (replacing any previous one).
    pub fn with_loop_guard(&self, guard: Option<LoopGuard>) -> Self {
        let decoder = match &self.inner.decoder {
            Decoder::Json(n) => Decoder::Json(n.clone()),
            Decoder::Otlp(n) => Decoder::Otlp(n.clone()),
        };
        Self::from_parts(
            self.inner.bounds,
            decoder,
            self.inner.tenant.clone(),
            self.inner.source_id.clone(),
            self.inner.default_classification,
            guard,
        )
        .with_line_shape(self.inner.line.clone())
    }

    /// The same pipeline reading lines as `shape` says (JSON-mapped pipelines only).
    pub fn with_line_shape(&self, shape: LineShape) -> Self {
        let decoder = match &self.inner.decoder {
            Decoder::Json(n) => Decoder::Json(n.clone()),
            Decoder::Otlp(n) => Decoder::Otlp(n.clone()),
        };
        Self {
            inner: Arc::new(Inner {
                bounds: self.inner.bounds,
                line: shape,
                decoder,
                default_classification: self.inner.default_classification,
                guard: self.inner.guard.clone(),
                tenant: self.inner.tenant.clone(),
                source_id: self.inner.source_id.clone(),
            }),
        }
    }

    pub fn tenant_id(&self) -> &TenantId {
        &self.inner.tenant
    }

    pub fn source_id(&self) -> &SourceId {
        &self.inner.source_id
    }

    pub fn guard(&self) -> Option<&LoopGuard> {
        self.inner.guard.as_ref()
    }

    pub fn default_classification(&self) -> Classification {
        self.inner.default_classification
    }

    fn prepared(&self, input: &RecordInput<'_>) -> Prepared {
        Prepared {
            outcome: RecordOutcome::default(),
            candidates: Vec::new(),
            ingest_time: input.ingest_time,
            arrival: input.arrival,
            location: input.location.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn returned(
        &self,
        p: &Prepared,
        shape: ReturnedShape,
        finding_id: sfd_contracts::FindingId,
        revision: Option<u64>,
        external_ref: Option<String>,
        suppressed: bool,
        record: Value,
    ) -> ReturnedFinding {
        ReturnedFinding {
            tenant_id: self.inner.tenant.clone(),
            source_id: self.inner.source_id.clone(),
            arrival: p.arrival,
            shape,
            deployment_id: self
                .guard()
                .map(|g| g.deployment_id().to_owned())
                .unwrap_or_default(),
            finding_id,
            revision,
            external_ref,
            suppressed,
            received_at: p.ingest_time,
            record,
        }
    }

    /// A JSONL line, as the JSONL source reads it (the line without its newline).
    pub fn prepare_line(&self, line: &[u8], input: &RecordInput<'_>) -> Prepared {
        let mut p = self.prepared(input);
        if line.iter().all(u8::is_ascii_whitespace) {
            return p;
        }
        let shape = &self.inner.line;
        match &self.inner.decoder {
            Decoder::Json(_) if shape.text || shape.inject.is_some() => {
                let mut v = if shape.text {
                    let mut rec = Map::new();
                    match std::str::from_utf8(line) {
                        Ok(s) => {
                            rec.insert("message".into(), s.trim_end_matches('\r').into());
                        }
                        Err(_) => {
                            rec.insert(
                                "message".into(),
                                String::from_utf8_lossy(line).into_owned().into(),
                            );
                            rec.insert("invalid_utf8".into(), true.into());
                        }
                    }
                    Value::Object(rec)
                } else {
                    match serde_json::from_slice::<Value>(line) {
                        Ok(v) => v,
                        Err(e) => {
                            p.outcome.counters.records_received = 1;
                            p.outcome
                                .rejected
                                .push((input.location.clone(), format!("invalid JSON: {e}")));
                            return p;
                        }
                    }
                };
                if let (Some((k, val)), Value::Object(m)) = (&shape.inject, &mut v) {
                    m.entry(k.clone())
                        .or_insert_with(|| Value::String(val.clone()));
                }
                return self.prepare_record(&v, input);
            }
            Decoder::Json(_) => match serde_json::from_slice::<Value>(line) {
                Ok(v) => return self.prepare_record(&v, input),
                Err(e) => {
                    p.outcome.counters.records_received = 1;
                    p.outcome
                        .rejected
                        .push((input.location.clone(), format!("invalid JSON: {e}")));
                }
            },
            Decoder::Otlp(_) => match decode_otlp_json(line) {
                Ok(payload) => match self.prepare_otlp(&payload, input) {
                    Ok(prepared) => return prepared,
                    Err(e) => {
                        p.outcome.counters.records_received = e.items as u64;
                        p.outcome
                            .rejected
                            .push((input.location.clone(), e.to_string()));
                    }
                },
                Err(reason) => {
                    p.outcome.counters.records_received = 1;
                    p.outcome.rejected.push((input.location.clone(), reason));
                }
            },
        }
        p
    }

    pub fn prepare_rejection(
        &self,
        input: &RecordInput<'_>,
        reason: impl Into<String>,
    ) -> Prepared {
        let mut p = self.prepared(input);
        p.outcome.counters.records_received = 1;
        p.outcome
            .rejected
            .push((input.location.clone(), reason.into()));
        p
    }

    /// One parsed record through a JSON mapping.
    pub fn prepare_record(&self, record: &Value, input: &RecordInput<'_>) -> Prepared {
        let mut p = self.prepared(input);
        p.outcome.counters.records_received = 1;
        let Decoder::Json(n) = &self.inner.decoder else {
            p.outcome.rejected.push((
                input.location.clone(),
                "this source maps OTLP, not JSON records".into(),
            ));
            return p;
        };
        let rc = RecordContext {
            ingest_time: input.ingest_time,
            default_classification: self.inner.default_classification,
            offset: input.offset,
        };
        let parts = match n.expand(record) {
            Ok(parts) => parts,
            Err(e) => {
                p.outcome.rejected.push((input.location.clone(), e.0));
                return p;
            }
        };
        let several = parts.len() > 1;
        for (i, part) in parts.into_iter().enumerate() {
            let at = |reason: String| {
                if several {
                    format!("record {i}: {reason}")
                } else {
                    reason
                }
            };
            let part = match part {
                Ok(r) => r,
                Err(e) => {
                    p.outcome.rejected.push((input.location.clone(), at(e.0)));
                    continue;
                }
            };
            let mapped = match map_record(self.guard(), n, &part, &rc) {
                Ok(m) => m,
                Err(e) => {
                    p.outcome.rejected.push((input.location.clone(), at(e.0)));
                    continue;
                }
            };
            self.push_mapped(&mut p, mapped, &part);
        }
        p
    }

    fn push_mapped(&self, p: &mut Prepared, mapped: Mapped, record: &Value) {
        match mapped {
            Mapped::Event(e, flagged) => {
                match flagged {
                    Some("foreign") => p.outcome.counters.loop_foreign += 1,
                    Some(_) => p.outcome.counters.loop_unverified += 1,
                    None => {}
                }
                p.outcome.events.push(e);
            }
            Mapped::Returned { event, marker } => {
                let r = self.returned(
                    p,
                    ReturnedShape::CloudEvent,
                    marker.finding_id,
                    Some(marker.revision),
                    None,
                    event.is_none(),
                    record.clone(),
                );
                p.outcome.returned.push(r);
                p.outcome.events.extend(event);
            }
            Mapped::Candidate {
                event,
                external_ref,
            } => {
                p.candidates.push(Candidate {
                    event_index: p.outcome.events.len(),
                    external_ref,
                    record: record.clone(),
                });
                p.outcome.events.push(event);
            }
            Mapped::Dropped => {}
        }
    }

    /// One OTLP request through the OTLP mapping.
    pub fn prepare_otlp(
        &self,
        payload: &OtlpPayload,
        input: &RecordInput<'_>,
    ) -> Result<Prepared, TooManyItems> {
        let mut p = self.prepared(input);
        let Decoder::Otlp(n) = &self.inner.decoder else {
            p.outcome.counters.records_received = 1;
            p.outcome.rejected.push((
                input.location.clone(),
                "this source maps JSON records, not OTLP".into(),
            ));
            return Ok(p);
        };
        let rc = OtlpRecordContext {
            ingest_time: input.ingest_time,
            default_classification: self.inner.default_classification,
            line_offset: input.offset.map(|o| o.offset),
        };
        let mut expanded = n.expand_guarded(payload, &rc, self.guard())?;
        p.outcome.counters.records_received = expanded.items as u64;
        if self.guard().is_some() {
            for e in &expanded.events {
                match e
                    .attributes
                    .get(crate::loop_guard::ORIGIN_FLAG_ATTR)
                    .and_then(|f| f.get("status"))
                    .and_then(Value::as_str)
                {
                    Some("foreign") => p.outcome.counters.loop_foreign += 1,
                    Some("unverified") => p.outcome.counters.loop_unverified += 1,
                    _ => {}
                }
            }
        }
        for r in std::mem::take(&mut expanded.returned) {
            let rf = self.returned(
                &p,
                ReturnedShape::OtlpLog,
                r.marker.finding_id,
                Some(r.marker.revision),
                None,
                r.suppressed,
                r.record,
            );
            p.outcome.returned.push(rf);
        }
        for c in std::mem::take(&mut expanded.external_refs) {
            let Some(e) = expanded.events.get(c.event_index) else {
                continue;
            };
            p.candidates.push(Candidate {
                event_index: c.event_index,
                external_ref: c.external_ref,
                record: Value::Object(e.attributes.clone()),
            });
        }
        p.outcome.events = expanded.events;
        p.outcome.rejected = expanded.rejected;
        Ok(p)
    }

    pub async fn finish(
        &self,
        prepared: Prepared,
        lookup: Option<&dyn ExternalRefLookup>,
    ) -> Result<RecordOutcome, ReconcileError> {
        let (ingest_time, location) = (prepared.ingest_time, prepared.location.clone());
        let mut outcome = self.resolve(prepared, lookup).await?;
        self.bound(&mut outcome, ingest_time, &location);
        Ok(outcome)
    }

    fn bound(&self, outcome: &mut RecordOutcome, ingest_time: DateTime<Utc>, at: &RecordLocation) {
        let b = self.inner.bounds;
        let latest = ingest_time + b.max_future_skew;
        let mut kept = Vec::with_capacity(outcome.events.len());
        for mut e in std::mem::take(&mut outcome.events) {
            if e.event_time > latest {
                let original = e
                    .event_time
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
                e.event_time = ingest_time;
                e.attributes.insert(
                    EVENT_TIME_ADJUSTED_ATTR.into(),
                    serde_json::json!({"original": original, "reason": "future"}),
                );
                outcome.counters.event_time_adjusted += 1;
            }
            let size = published_size(&e);
            if size > b.max_event_bytes {
                outcome.rejected.push((
                    at.clone(),
                    format!(
                        "event {} is {size} bytes as published; max_event_bytes is {}",
                        e.event_id, b.max_event_bytes
                    ),
                ));
                continue;
            }
            kept.push(e);
        }
        outcome.events = kept;
    }

    async fn resolve(
        &self,
        prepared: Prepared,
        lookup: Option<&dyn ExternalRefLookup>,
    ) -> Result<RecordOutcome, ReconcileError> {
        let Prepared {
            mut outcome,
            candidates,
            ingest_time,
            arrival,
            location: _,
        } = prepared;
        if candidates.is_empty() {
            return Ok(outcome);
        }
        let Some(g) = self.guard() else {
            return Ok(outcome);
        };
        let lookup: &dyn ExternalRefLookup = match (lookup, g.external_refs()) {
            (Some(l), _) => l,
            (None, Some(l)) => l.as_ref(),
            (None, None) => return Ok(outcome),
        };
        let mut remove = Vec::new();
        for c in candidates {
            let found = match lookup
                .find_by_external_ref(&self.inner.tenant, &c.external_ref)
                .await
            {
                Ok(f) => f,
                Err(ReconcileError::Permanent(e)) => {
                    outcome.counters.lookup_failures += 1;
                    tracing::warn!(error = %e,
                        "external reference lookup failed; treating the record as ordinary telemetry");
                    None
                }
                Err(e) => return Err(e),
            };
            let Some(matched) = found else { continue };
            outcome.counters.external_ref_matches += 1;
            let Some(event) = outcome.events.get_mut(c.event_index) else {
                continue;
            };
            let suppressed = !g.protects(&event.kind);
            if suppressed {
                remove.push(c.event_index);
            } else {
                let mut claim = Map::new();
                claim.insert("deployment_id".into(), cut(g.deployment_id()).into());
                claim.insert("finding_id".into(), matched.finding_id.as_str().into());
                if let Some(r) = matched.revision {
                    claim.insert("revision".into(), r.into());
                }
                claim.insert("external_ref".into(), cut(&c.external_ref).into());
                flag(&mut event.attributes, "own_protected_kind", claim);
            }
            outcome.returned.push(ReturnedFinding {
                tenant_id: self.inner.tenant.clone(),
                source_id: self.inner.source_id.clone(),
                arrival,
                shape: ReturnedShape::ExternalRef,
                deployment_id: g.deployment_id().to_owned(),
                finding_id: matched.finding_id,
                revision: matched.revision,
                external_ref: Some(c.external_ref),
                suppressed,
                received_at: ingest_time,
                record: c.record,
            });
        }
        remove.sort_unstable();
        for i in remove.into_iter().rev() {
            outcome.events.remove(i);
        }
        Ok(outcome)
    }

    pub async fn reconcile(
        &self,
        returned: ReturnedFinding,
        metrics: &IngestMetrics,
    ) -> Result<(), ReconcileError> {
        let Some(g) = self.guard() else {
            return Ok(());
        };
        let suppressed = returned.suppressed;
        let has_sink = g.has_reconciliation();
        match g.reconcile(returned).await {
            Ok(()) => {
                if has_sink {
                    metrics.reconciled();
                }
            }
            Err(ReconcileError::Permanent(e)) => {
                metrics.reconciliation_failure();
                tracing::warn!(error = %e, "reconciliation of a returned finding failed permanently");
            }
            Err(e) => return Err(e),
        }
        if suppressed {
            metrics.loop_suppressed();
        } else {
            metrics.loop_protected();
        }
        Ok(())
    }
}

fn published_size(e: &Event) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    match serde_json::to_writer(&mut c, e) {
        Ok(()) => c.0,
        Err(_) => usize::MAX,
    }
}

fn cut(s: &str) -> String {
    s.chars().take(128).collect()
}

impl IngestMetrics {
    pub fn record_outcome(&self, source_id: &SourceId, outcome: &RecordOutcome) {
        self.apply_counters(&outcome.counters);
        for (location, reason) in &outcome.rejected {
            self.reject(RecordRejection {
                source_id: source_id.clone(),
                location: location.clone(),
                reason: reason.clone(),
            });
        }
    }

    /// Applies counters only.
    pub fn apply_counters(&self, c: &OutcomeCounters) {
        self.received(c.records_received as usize);
        for _ in 0..c.loop_foreign {
            self.loop_foreign();
        }
        for _ in 0..c.loop_unverified {
            self.loop_unverified();
        }
        for _ in 0..c.external_ref_matches {
            self.external_ref_match();
        }
        for _ in 0..c.lookup_failures {
            self.reconciliation_failure();
        }
        self.event_time_adjusted(c.event_time_adjusted);
    }
}
