//! OTLP to [`Event`] mapping.

use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::metrics::v1::{
    ExponentialHistogramDataPoint, HistogramDataPoint, Metric, NumberDataPoint, SummaryDataPoint,
    metric::Data, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::Span;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sfd_contracts::{
    Classification, EntityRef, EntityType, Event, EventId, EventIdBasis, EventKind, SchemaVersion,
    SourceId, TenantId,
};

use super::rules::{ItemInfo, KindRule, KindRules, Layout, Merges, shape};
use crate::limits::RecordLimits;
use crate::loop_guard::{LoopGuard, OriginMarker, Verdict, flag, marker_claim};
use crate::metrics::RecordLocation;
use crate::normalise::time::from_unix_nanos;
use crate::normalise::{
    EVENT_TIME_SOURCE_ATTR, MappingError, MissingTimePolicy, UnrecognisedLabel, apply_label,
    push_entity, scalar_id,
};

/// How OTLP data becomes events. Every field has a default, so `{}` is a valid config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OtlpMappingConfig {
    /// Entities derived from resource (or record) attributes. Defaults: see
    /// [`OtlpEntityRule::defaults`].
    pub entities: Vec<OtlpEntityRule>,
    /// An attribute carrying a classification label, looked up on the record first, then on
    /// the resource. Raise-only, like every classification label.
    pub classification_attribute: Option<String>,
    /// What an unrecognised classification label means: unknown (handled as restricted;
    /// default), or ignored in favour of the source default.
    pub unrecognised_label: UnrecognisedLabel,
    /// Applies when a log record has neither `time_unix_nano` nor `observed_time_unix_nano`,
    /// a span has no `start_time_unix_nano`, or a data point has no `time_unix_nano`.
    pub missing_time: MissingTimePolicy,
    /// A log-record attribute holding a unique record id (OTel semantic convention
    /// `log.record.uid`). When present the native id is `log:<producer>:<value>` (producer as
    /// for spans); otherwise logs use content.
    pub log_native_id_attribute: Option<String>,
    /// How span event ids are derived: native (trace and span id; default), span_id (span id
    /// only), or content.
    pub span_identity: SpanIdentity,
    /// Fan-out and size limits.
    pub limits: OtlpLimits,
    /// Attribute layout for items no kind rule matches (and rules without their own).
    /// Default `nested`: record attributes under `attributes`. See [`super::rules`].
    #[schemars(
        description = "Attribute layout for items no kind rule matches, and for rules without their own: nested (default; record attributes under attributes) or flat (record attributes at the top level, with span timing and status, metric unit)."
    )]
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "Layout::is_nested")]
    pub layout: Layout,
    /// Ordered, per-signal rules deriving domain kinds. Empty: `otel.*` kinds.
    #[schemars(!skip_serializing_if)]
    #[serde(skip_serializing_if = "KindRules::is_empty")]
    pub kind_rules: KindRules,
    /// Log records only: an attribute holding an external reference (e.g. a ticket id) that
    /// the loop guard looks up in delivery receipts (see [`crate::loop_guard`]).
    #[schemars(
        description = "Log records only: an attribute holding an external reference (e.g. a ticket id) that is checked against SFD's own delivery receipts, so SFD's alerts returning through this source are recognised and not re-analysed."
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ref_attribute: Option<String>,
}

impl Default for OtlpMappingConfig {
    fn default() -> Self {
        Self {
            entities: OtlpEntityRule::defaults(),
            classification_attribute: None,
            unrecognised_label: UnrecognisedLabel::Unknown,
            missing_time: MissingTimePolicy::Reject,
            log_native_id_attribute: Some("log.record.uid".to_owned()),
            span_identity: SpanIdentity::Native,
            limits: OtlpLimits::default(),
            layout: Layout::Nested,
            kind_rules: KindRules::default(),
            external_ref_attribute: None,
        }
    }
}

/// Where an entity attribute is looked up.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AttributeScope {
    #[default]
    Resource,
    /// The log record's, span's or data point's own attributes.
    Record,
}

/// `{type: k8s.pod, attribute: k8s.pod.name, qualifier: k8s.namespace.name}` yields entity
/// `k8s.pod` with id `<namespace>/<pod>` (or just `<pod>` when the qualifier is absent).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OtlpEntityRule {
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::entity_type")]
    pub entity_type: EntityType,
    /// The attribute holding the entity id, e.g. host.name.
    pub attribute: String,
    /// An attribute whose value prefixes the id as <qualifier>/<id>, e.g. k8s.namespace.name
    /// for pods.
    #[serde(default)]
    pub qualifier: Option<String>,
    /// Where the attribute is looked up: resource (default) or record (the log record's, span's
    /// or data point's own attributes).
    #[serde(default)]
    pub from: AttributeScope,
    /// Where the qualifier is looked up; default: the same scope as `from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier_from: Option<AttributeScope>,
    /// Apply only to events of these kinds (after kind rules). Default: every event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::opt_event_kinds")]
    pub kinds: Option<Vec<EventKind>>,
}

impl OtlpEntityRule {
    fn rule(t: &str, attr: &str, qualifier: Option<&str>) -> Self {
        Self {
            entity_type: EntityType::new(t).expect("valid built-in entity type"),
            attribute: attr.to_owned(),
            qualifier: qualifier.map(str::to_owned),
            from: AttributeScope::Resource,
            qualifier_from: None,
            kinds: None,
        }
    }

    pub fn defaults() -> Vec<Self> {
        vec![
            Self::rule("service", "service.name", Some("service.namespace")),
            Self::rule("host", "host.name", None),
            Self::rule("container", "container.id", None),
            Self::rule("k8s.cluster", "k8s.cluster.name", None),
            Self::rule("k8s.namespace", "k8s.namespace.name", None),
            Self::rule("k8s.node", "k8s.node.name", None),
            Self::rule("k8s.pod", "k8s.pod.name", Some("k8s.namespace.name")),
            Self::rule(
                "k8s.deployment",
                "k8s.deployment.name",
                Some("k8s.namespace.name"),
            ),
        ]
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SpanIdentity {
    /// Native id `span:<trace_id hex>:<span_id hex>:<producer>` when both ids are valid (16 / 8
    /// non-zero bytes), else content; `<producer>` is the first 16 hex digits of the SHA-256 of
    /// the canonical resource attributes, so another service cannot pre-empt a span by reusing
    /// its ids. A span re-exported by the same producer with changed fields keeps its id, so
    /// the later copy is a duplicate.
    #[default]
    Native,
    /// Always content.
    Content,
    /// Native id = the span id alone (lowercase hex) when valid, else content. Matches a
    /// JSON mapping with `identity: {basis: native, native_id_field: span_id}`, so OTLP spans
    /// and hand-shaped span fixtures of one source get the same event ids. Not scoped by
    /// producer: use it only where every producer of the source is trusted (a second producer
    /// reusing a span id makes the later span a duplicate).
    SpanId,
}

/// Fan-out and size bounds for OTLP. Violations reject the item (reported as an OTLP partial
/// success) or, for `max_items_per_request`, the whole request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OtlpLimits {
    /// Structural limits on each flattened item (the event's attributes).
    pub record: RecordLimits,
    /// Log records + spans + data points in one request (one event each).
    #[schemars(range(min = 1))]
    pub max_items_per_request: usize,
    /// Buckets in one histogram data point (each side, for exponential histograms). A
    /// histogram is always one event per data point, never one per bucket.
    #[schemars(range(min = 1))]
    pub max_histogram_buckets: usize,
    /// Quantiles in one summary data point.
    #[schemars(range(min = 1))]
    pub max_summary_quantiles: usize,
    /// Events in one span.
    #[schemars(range(min = 1))]
    pub max_span_events: usize,
    /// Links in one span.
    #[schemars(range(min = 1))]
    pub max_span_links: usize,
}

impl Default for OtlpLimits {
    fn default() -> Self {
        Self {
            record: RecordLimits::default(),
            max_items_per_request: 20_000,
            max_histogram_buckets: 512,
            max_summary_quantiles: 256,
            max_span_events: 1024,
            max_span_links: 1024,
        }
    }
}

impl OtlpMappingConfig {
    pub fn validate(&self) -> Result<(), MappingError> {
        self.limits.record.validate().map_err(MappingError)?;
        let l = &self.limits;
        if [
            l.max_items_per_request,
            l.max_histogram_buckets,
            l.max_summary_quantiles,
            l.max_span_events,
            l.max_span_links,
        ]
        .contains(&0)
        {
            return Err(MappingError("otlp limits must be greater than zero".into()));
        }
        for r in &self.entities {
            if r.attribute.is_empty() {
                return Err(MappingError(
                    "entity rule attribute must not be empty".into(),
                ));
            }
        }
        self.kind_rules.validate().map_err(MappingError)?;
        Ok(())
    }
}

/// One OTLP export request of any signal.
#[derive(Debug, Clone, PartialEq)]
pub enum OtlpPayload {
    Logs(ExportLogsServiceRequest),
    Traces(ExportTraceServiceRequest),
    Metrics(ExportMetricsServiceRequest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Logs,
    Traces,
    Metrics,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Logs => "logs",
            Signal::Traces => "traces",
            Signal::Metrics => "metrics",
        }
    }
}

impl OtlpPayload {
    pub fn signal(&self) -> Signal {
        match self {
            OtlpPayload::Logs(_) => Signal::Logs,
            OtlpPayload::Traces(_) => Signal::Traces,
            OtlpPayload::Metrics(_) => Signal::Metrics,
        }
    }

    /// Log records, spans or data points in the request.
    pub fn item_count(&self) -> usize {
        match self {
            OtlpPayload::Logs(r) => r
                .resource_logs
                .iter()
                .flat_map(|r| &r.scope_logs)
                .map(|s| s.log_records.len())
                .sum(),
            OtlpPayload::Traces(r) => r
                .resource_spans
                .iter()
                .flat_map(|r| &r.scope_spans)
                .map(|s| s.spans.len())
                .sum(),
            OtlpPayload::Metrics(r) => r
                .resource_metrics
                .iter()
                .flat_map(|r| &r.scope_metrics)
                .flat_map(|s| &s.metrics)
                .map(metric_points)
                .sum(),
        }
    }
}

fn metric_points(m: &Metric) -> usize {
    match &m.data {
        None => 0,
        Some(Data::Gauge(g)) => g.data_points.len(),
        Some(Data::Sum(s)) => s.data_points.len(),
        Some(Data::Histogram(h)) => h.data_points.len(),
        Some(Data::ExponentialHistogram(h)) => h.data_points.len(),
        Some(Data::Summary(s)) => s.data_points.len(),
    }
}

pub fn decode_otlp_json(bytes: &[u8]) -> Result<OtlpPayload, String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = v.as_object().ok_or("OTLP/JSON line is not an object")?;
    let de = |e: serde_json::Error| format!("invalid OTLP/JSON: {e}");
    if obj.contains_key("resourceLogs") {
        serde_json::from_value(v).map(OtlpPayload::Logs).map_err(de)
    } else if obj.contains_key("resourceSpans") {
        serde_json::from_value(v)
            .map(OtlpPayload::Traces)
            .map_err(de)
    } else if obj.contains_key("resourceMetrics") {
        serde_json::from_value(v)
            .map(OtlpPayload::Metrics)
            .map_err(de)
    } else {
        Err("OTLP/JSON line has none of resourceLogs, resourceSpans, resourceMetrics".to_owned())
    }
}

/// Per-request inputs that are not part of the data.
#[derive(Debug, Clone, Copy)]
pub struct OtlpRecordContext {
    pub ingest_time: DateTime<Utc>,
    pub default_classification: Classification,
    /// The JSONL line offset, for error locations only (never for identity).
    pub line_offset: Option<u64>,
}

/// The result of expanding a request: events, plus the items that could not be mapped.
#[derive(Debug, Default)]
pub struct Expanded {
    pub events: Vec<Event>,
    pub rejected: Vec<(RecordLocation, String)>,
    pub items: usize,
    pub returned: Vec<ReturnedItem>,
    pub external_refs: Vec<ExternalRefCandidate>,
}

/// A log record recognised as one of this deployment's findings.
#[derive(Debug, Clone, PartialEq)]
pub struct ReturnedItem {
    pub location: RecordLocation,
    pub marker: OriginMarker,
    pub record: Value,
    pub suppressed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExternalRefCandidate {
    pub event_index: usize,
    pub external_ref: String,
    pub location: RecordLocation,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("request has {items} OTLP items, more than the limit of {limit}; send smaller batches")]
pub struct TooManyItems {
    pub items: usize,
    pub limit: usize,
}

/// Maps OTLP requests to events for one tenant and source.
#[derive(Debug, Clone)]
pub struct OtlpNormaliser {
    tenant: TenantId,
    source_id: SourceId,
    config: Arc<OtlpMappingConfig>,
    kinds: [EventKind; 3],
}

impl OtlpNormaliser {
    pub fn new(
        tenant: TenantId,
        source_id: SourceId,
        config: OtlpMappingConfig,
    ) -> Result<Self, MappingError> {
        config.validate()?;
        let k = |s: &str| EventKind::new(s).expect("valid built-in kind");
        Ok(Self {
            tenant,
            source_id,
            config: Arc::new(config),
            kinds: [k("otel.log"), k("otel.span"), k("otel.metric")],
        })
    }

    pub fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    pub fn config(&self) -> &OtlpMappingConfig {
        &self.config
    }

    /// Maps every item of `payload`.
    pub fn expand(
        &self,
        payload: &OtlpPayload,
        rc: &OtlpRecordContext,
    ) -> Result<Expanded, TooManyItems> {
        self.expand_guarded(payload, rc, None)
    }

    pub fn expand_guarded(
        &self,
        payload: &OtlpPayload,
        rc: &OtlpRecordContext,
        guard: Option<&LoopGuard>,
    ) -> Result<Expanded, TooManyItems> {
        let items = payload.item_count();
        let limit = self.config.limits.max_items_per_request;
        if items > limit {
            return Err(TooManyItems { items, limit });
        }
        let mut out = Expanded {
            events: Vec::with_capacity(items),
            items,
            ..Default::default()
        };
        match payload {
            OtlpPayload::Logs(r) => self.logs(r, rc, guard, &mut out),
            OtlpPayload::Traces(r) => self.traces(r, rc, &mut out),
            OtlpPayload::Metrics(r) => self.metrics(r, rc, &mut out),
        }
        Ok(out)
    }

    fn depth(&self) -> usize {
        self.config.limits.record.max_depth
    }

    fn logs(
        &self,
        req: &ExportLogsServiceRequest,
        rc: &OtlpRecordContext,
        guard: Option<&LoopGuard>,
        out: &mut Expanded,
    ) {
        for (ri, rl) in req.resource_logs.iter().enumerate() {
            let resource = resource_map(rl.resource.as_ref(), self.depth());
            let producer = resource.as_ref().map(producer_scope).unwrap_or_default();
            for (si, sl) in rl.scope_logs.iter().enumerate() {
                let scope = scope_map(sl.scope.as_ref(), self.depth());
                for (li, lr) in sl.log_records.iter().enumerate() {
                    let loc = loc(Signal::Logs, ri, si, li, None, rc);
                    let built = (|| {
                        let mut flat = base_map(&resource, &scope)?;
                        let attributes = kv_map(&lr.attributes, 1, self.depth())?;
                        let native = self
                            .config
                            .log_native_id_attribute
                            .as_ref()
                            .and_then(|k| attributes.get(k))
                            .map(|v| {
                                scalar_id(v, self.config.limits.record.max_id_bytes)
                                    .map(|id| format!("log:{producer}:{id}"))
                            })
                            .transpose()
                            .map_err(|e| format!("invalid log record id: {e}"))?;
                        flat.insert("attributes".into(), Value::Object(attributes));
                        if lr.severity_number != 0 {
                            flat.insert("severity_number".into(), lr.severity_number.into());
                        }
                        put_str(&mut flat, "severity_text", &lr.severity_text);
                        if let Some(body) = &lr.body {
                            flat.insert("body".into(), any_json(body, 1, self.depth())?);
                        }
                        put_hex(&mut flat, "trace_id", &lr.trace_id);
                        put_hex(&mut flat, "span_id", &lr.span_id);
                        if lr.flags != 0 {
                            flat.insert("flags".into(), lr.flags.into());
                        }
                        put_str(&mut flat, "event_name", &lr.event_name);
                        if lr.dropped_attributes_count != 0 {
                            flat.insert(
                                "dropped_attributes_count".into(),
                                lr.dropped_attributes_count.into(),
                            );
                        }
                        let observed = from_unix_nanos(lr.observed_time_unix_nano)?;
                        if let Some(o) = observed {
                            flat.insert("observed_time".into(), rfc3339(o).into());
                        }
                        let time = match from_unix_nanos(lr.time_unix_nano)? {
                            Some(t) => Some(t),
                            None => {
                                if observed.is_some() {
                                    flat.insert(
                                        EVENT_TIME_SOURCE_ATTR.into(),
                                        "observed_time".into(),
                                    );
                                }
                                observed
                            }
                        };
                        Ok(Built { flat, time, native })
                    })();
                    let info = ItemInfo {
                        scope_name: scope_name(sl.scope.as_ref()),
                        event_name: Some(&lr.event_name),
                        ..Default::default()
                    };
                    self.process(Signal::Logs, built, &info, loc, rc, guard, out, None);
                }
            }
        }
    }

    fn traces(&self, req: &ExportTraceServiceRequest, rc: &OtlpRecordContext, out: &mut Expanded) {
        for (ri, rs) in req.resource_spans.iter().enumerate() {
            let resource = resource_map(rs.resource.as_ref(), self.depth());
            let producer = resource.as_ref().map(producer_scope).unwrap_or_default();
            for (si, ss) in rs.scope_spans.iter().enumerate() {
                let scope = scope_map(ss.scope.as_ref(), self.depth());
                for (pi, span) in ss.spans.iter().enumerate() {
                    let loc = loc(Signal::Traces, ri, si, pi, None, rc);
                    let built = (|| {
                        let flat = self.span_flat(span, &resource, &scope)?;
                        let native = match self.config.span_identity {
                            SpanIdentity::Native
                                if valid_id(&span.trace_id, 16) && valid_id(&span.span_id, 8) =>
                            {
                                Some(format!(
                                    "span:{}:{}:{producer}",
                                    hex(&span.trace_id),
                                    hex(&span.span_id)
                                ))
                            }
                            SpanIdentity::SpanId if valid_id(&span.span_id, 8) => {
                                Some(hex(&span.span_id))
                            }
                            _ => None,
                        };
                        let time = from_unix_nanos(span.start_time_unix_nano)?;
                        Ok(Built { flat, time, native })
                    })();
                    let info = ItemInfo {
                        scope_name: scope_name(ss.scope.as_ref()),
                        span_name: Some(&span.name),
                        start_nanos: span.start_time_unix_nano,
                        end_nanos: span.end_time_unix_nano,
                        ..Default::default()
                    };
                    self.process(Signal::Traces, built, &info, loc, rc, None, out, None);
                }
            }
        }
    }

    fn metrics(
        &self,
        req: &ExportMetricsServiceRequest,
        rc: &OtlpRecordContext,
        out: &mut Expanded,
    ) {
        let mut merges = Merges::default();
        for (ri, rm) in req.resource_metrics.iter().enumerate() {
            let resource = resource_map(rm.resource.as_ref(), self.depth());
            for (si, sm) in rm.scope_metrics.iter().enumerate() {
                let scope = scope_map(sm.scope.as_ref(), self.depth());
                for (mi, metric) in sm.metrics.iter().enumerate() {
                    let meta = metric_meta(metric, self.depth());
                    let n = metric_points(metric);
                    for pi in 0..n {
                        let loc = loc(Signal::Metrics, ri, si, mi, Some(pi), rc);
                        let built = (|| {
                            let mut flat = base_map(&resource, &scope)?;
                            flat.insert("metric".into(), Value::Object(meta.clone()?));
                            let time = self.point(metric, pi, &mut flat)?;
                            Ok(Built {
                                flat,
                                time,
                                native: None,
                            })
                        })();
                        let info = ItemInfo {
                            scope_name: scope_name(sm.scope.as_ref()),
                            metric_name: Some(&metric.name),
                            unit: Some(&metric.unit),
                            number_value: number_value(metric, pi),
                            ..Default::default()
                        };
                        self.process(
                            Signal::Metrics,
                            built,
                            &info,
                            loc,
                            rc,
                            None,
                            out,
                            Some(&mut merges),
                        );
                    }
                }
            }
        }
        for g in merges.groups.into_values() {
            let time = i64::try_from(g.time_nanos)
                .ok()
                .map(DateTime::<Utc>::from_timestamp_nanos);
            let flat = g.flat();
            match self.finish(g.kind.clone(), flat, time, None, rc, &g.resource, &g.keys) {
                Ok(e) => out.events.push(e),
                Err(e) => out.rejected.push((g.first, e)),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &self,
        signal: Signal,
        built: Result<Built, String>,
        info: &ItemInfo<'_>,
        loc: RecordLocation,
        rc: &OtlpRecordContext,
        guard: Option<&LoopGuard>,
        out: &mut Expanded,
        merges: Option<&mut Merges>,
    ) {
        let Built { flat, time, native } = match built {
            Ok(b) => b,
            Err(e) => {
                out.rejected.push((loc, e));
                return;
            }
        };
        let obj = |k: &str| match flat.get(k) {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        let (resource, record) = (obj("resource"), obj("attributes"));
        let default = &self.kinds[match signal {
            Signal::Logs => 0,
            Signal::Traces => 1,
            Signal::Metrics => 2,
        }];
        let rule: Option<&KindRule> = self
            .config
            .kind_rules
            .for_signal(signal)
            .iter()
            .find(|r| r.when.holds(info, &resource, &record));
        let kind = rule.map_or_else(
            || default.clone(),
            |r| r.kind(info, &resource, &record, default),
        );

        let verdict = match (signal, guard) {
            (Signal::Logs, Some(g)) => g.inspect_otlp_log(
                &resource,
                info.scope_name,
                &record,
                info.event_name.unwrap_or(""),
                &self.tenant,
            ),
            _ => Verdict::None,
        };
        if let Verdict::Own(marker) = &verdict
            && !guard.is_some_and(|g| g.protects(&kind))
        {
            out.returned.push(ReturnedItem {
                location: loc,
                marker: marker.clone(),
                record: Value::Object(flat),
                suppressed: true,
            });
            return;
        }

        if let (Some(merges), Some(r)) = (merges, rule)
            && r.merge_by.is_some()
        {
            let scope = flat.get("scope").cloned().unwrap_or(Value::Null);
            let added = match time.and_then(|t| t.timestamp_nanos_opt()) {
                None => Err("missing time".to_owned()),
                Some(t) => merges.add(
                    loc.clone(),
                    kind,
                    r,
                    info,
                    t as u64,
                    &resource,
                    scope,
                    &record,
                ),
            };
            if let Err(e) = added {
                out.rejected.push((loc, e));
            }
            return;
        }

        let external_ref = match (signal, guard, &self.config.external_ref_attribute) {
            (Signal::Logs, Some(g), Some(k))
                if g.external_refs().is_some() && !matches!(verdict, Verdict::Own(_)) =>
            {
                record
                    .get(k)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && s.len() <= 512)
                    .map(str::to_owned)
            }
            _ => None,
        };
        let layout = rule.and_then(|r| r.layout).unwrap_or(self.config.layout);
        let shaped = shape(flat, signal, layout, rule, info);
        match self.finish(kind, shaped, time, native, rc, &resource, &record) {
            Ok(mut ev) => {
                match verdict {
                    Verdict::Own(marker) => {
                        out.returned.push(ReturnedItem {
                            location: loc.clone(),
                            marker: marker.clone(),
                            record: Value::Object(ev.attributes.clone()),
                            suppressed: false,
                        });
                        flag(
                            &mut ev.attributes,
                            "own_protected_kind",
                            marker_claim(&marker),
                        );
                    }
                    Verdict::Foreign(c) => flag(&mut ev.attributes, "foreign", c),
                    Verdict::Unverified(c) => flag(&mut ev.attributes, "unverified", c),
                    Verdict::None => {}
                }
                if let Some(external_ref) = external_ref {
                    out.external_refs.push(ExternalRefCandidate {
                        event_index: out.events.len(),
                        external_ref,
                        location: loc,
                    });
                }
                out.events.push(ev);
            }
            Err(e) => out.rejected.push((loc, e)),
        }
    }

    fn span_flat(
        &self,
        span: &Span,
        resource: &Result<Map<String, Value>, String>,
        scope: &Result<Map<String, Value>, String>,
    ) -> Result<Map<String, Value>, String> {
        let l = &self.config.limits;
        let d = self.depth();
        if span.events.len() > l.max_span_events {
            return Err(format!(
                "{} span events exceed max_span_events {}",
                span.events.len(),
                l.max_span_events
            ));
        }
        if span.links.len() > l.max_span_links {
            return Err(format!(
                "{} span links exceed max_span_links {}",
                span.links.len(),
                l.max_span_links
            ));
        }
        let mut flat = base_map(resource, scope)?;
        flat.insert(
            "attributes".into(),
            Value::Object(kv_map(&span.attributes, 1, d)?),
        );
        flat.insert("name".into(), span.name.clone().into());
        flat.insert("kind".into(), span_kind(span.kind));
        put_hex(&mut flat, "trace_id", &span.trace_id);
        put_hex(&mut flat, "span_id", &span.span_id);
        put_hex(&mut flat, "parent_span_id", &span.parent_span_id);
        put_str(&mut flat, "trace_state", &span.trace_state);
        if span.flags != 0 {
            flat.insert("flags".into(), span.flags.into());
        }
        let start = from_unix_nanos(span.start_time_unix_nano)?;
        let end = from_unix_nanos(span.end_time_unix_nano)?;
        if let Some(e) = end {
            flat.insert("end_time".into(), rfc3339(e).into());
        }
        if start.is_some() && end.is_some() && span.end_time_unix_nano >= span.start_time_unix_nano
        {
            flat.insert(
                "duration_ns".into(),
                (span.end_time_unix_nano - span.start_time_unix_nano).into(),
            );
        }
        if let Some(st) = &span.status {
            let mut s = Map::new();
            s.insert("code".into(), status_code(st.code));
            put_str(&mut s, "message", &st.message);
            flat.insert("status".into(), Value::Object(s));
        }
        if !span.events.is_empty() {
            let mut evs = Vec::with_capacity(span.events.len());
            for ev in &span.events {
                let mut m = Map::new();
                if let Some(t) = from_unix_nanos(ev.time_unix_nano)? {
                    m.insert("time".into(), rfc3339(t).into());
                }
                m.insert("name".into(), ev.name.clone().into());
                m.insert(
                    "attributes".into(),
                    Value::Object(kv_map(&ev.attributes, 2, d)?),
                );
                if ev.dropped_attributes_count != 0 {
                    m.insert(
                        "dropped_attributes_count".into(),
                        ev.dropped_attributes_count.into(),
                    );
                }
                evs.push(Value::Object(m));
            }
            flat.insert("events".into(), Value::Array(evs));
        }
        if !span.links.is_empty() {
            let mut links = Vec::with_capacity(span.links.len());
            for link in &span.links {
                let mut m = Map::new();
                put_hex(&mut m, "trace_id", &link.trace_id);
                put_hex(&mut m, "span_id", &link.span_id);
                put_str(&mut m, "trace_state", &link.trace_state);
                m.insert(
                    "attributes".into(),
                    Value::Object(kv_map(&link.attributes, 2, d)?),
                );
                if link.flags != 0 {
                    m.insert("flags".into(), link.flags.into());
                }
                links.push(Value::Object(m));
            }
            flat.insert("links".into(), Value::Array(links));
        }
        for (k, v) in [
            ("dropped_attributes_count", span.dropped_attributes_count),
            ("dropped_events_count", span.dropped_events_count),
            ("dropped_links_count", span.dropped_links_count),
        ] {
            if v != 0 {
                flat.insert(k.into(), v.into());
            }
        }
        Ok(flat)
    }

    fn point(
        &self,
        metric: &Metric,
        pi: usize,
        flat: &mut Map<String, Value>,
    ) -> Result<Option<DateTime<Utc>>, String> {
        let l = &self.config.limits;
        let d = self.depth();
        let common = |flat: &mut Map<String, Value>,
                      attrs: &[KeyValue],
                      start: u64,
                      flags: u32,
                      exemplars: usize|
         -> Result<(), String> {
            flat.insert("attributes".into(), Value::Object(kv_map(attrs, 1, d)?));
            if let Some(s) = from_unix_nanos(start)? {
                flat.insert("start_time".into(), rfc3339(s).into());
            }
            if flags != 0 {
                flat.insert("flags".into(), flags.into());
            }
            if exemplars != 0 {
                flat.insert("exemplar_count".into(), exemplars.into());
            }
            Ok(())
        };
        let number = |flat: &mut Map<String, Value>, p: &NumberDataPoint| -> Result<u64, String> {
            common(
                flat,
                &p.attributes,
                p.start_time_unix_nano,
                p.flags,
                p.exemplars.len(),
            )?;
            let v = match p.value {
                Some(number_data_point::Value::AsDouble(f)) => float_json(f),
                Some(number_data_point::Value::AsInt(i)) => i.into(),
                None => Value::Null,
            };
            flat.insert("value".into(), v);
            Ok(p.time_unix_nano)
        };
        let buckets_ok = |n: usize| {
            if n > l.max_histogram_buckets {
                Err(format!(
                    "{n} histogram buckets exceed max_histogram_buckets {}",
                    l.max_histogram_buckets
                ))
            } else {
                Ok(())
            }
        };
        let time = match &metric.data {
            None => return Err("metric has no data".to_owned()),
            Some(Data::Gauge(g)) => number(flat, &g.data_points[pi])?,
            Some(Data::Sum(s)) => number(flat, &s.data_points[pi])?,
            Some(Data::Histogram(h)) => {
                let p: &HistogramDataPoint = &h.data_points[pi];
                buckets_ok(p.bucket_counts.len().max(p.explicit_bounds.len()))?;
                common(
                    flat,
                    &p.attributes,
                    p.start_time_unix_nano,
                    p.flags,
                    p.exemplars.len(),
                )?;
                flat.insert("count".into(), p.count.into());
                put_opt_f64(flat, "sum", p.sum);
                put_opt_f64(flat, "min", p.min);
                put_opt_f64(flat, "max", p.max);
                flat.insert("bucket_counts".into(), p.bucket_counts.clone().into());
                flat.insert(
                    "explicit_bounds".into(),
                    Value::Array(p.explicit_bounds.iter().map(|f| float_json(*f)).collect()),
                );
                p.time_unix_nano
            }
            Some(Data::ExponentialHistogram(h)) => {
                let p: &ExponentialHistogramDataPoint = &h.data_points[pi];
                let side = |b: &Option<
                    opentelemetry_proto::tonic::metrics::v1::exponential_histogram_data_point::Buckets,
                >|
                 -> Result<Value, String> {
                    match b {
                        None => Ok(Value::Null),
                        Some(b) => {
                            buckets_ok(b.bucket_counts.len())?;
                            let mut m = Map::new();
                            m.insert("offset".into(), b.offset.into());
                            m.insert("bucket_counts".into(), b.bucket_counts.clone().into());
                            Ok(Value::Object(m))
                        }
                    }
                };
                let positive = side(&p.positive)?;
                let negative = side(&p.negative)?;
                common(
                    flat,
                    &p.attributes,
                    p.start_time_unix_nano,
                    p.flags,
                    p.exemplars.len(),
                )?;
                flat.insert("count".into(), p.count.into());
                put_opt_f64(flat, "sum", p.sum);
                put_opt_f64(flat, "min", p.min);
                put_opt_f64(flat, "max", p.max);
                flat.insert("scale".into(), p.scale.into());
                flat.insert("zero_count".into(), p.zero_count.into());
                flat.insert("zero_threshold".into(), float_json(p.zero_threshold));
                flat.insert("positive".into(), positive);
                flat.insert("negative".into(), negative);
                p.time_unix_nano
            }
            Some(Data::Summary(s)) => {
                let p: &SummaryDataPoint = &s.data_points[pi];
                if p.quantile_values.len() > l.max_summary_quantiles {
                    return Err(format!(
                        "{} quantiles exceed max_summary_quantiles {}",
                        p.quantile_values.len(),
                        l.max_summary_quantiles
                    ));
                }
                common(flat, &p.attributes, p.start_time_unix_nano, p.flags, 0)?;
                flat.insert("count".into(), p.count.into());
                flat.insert("sum".into(), float_json(p.sum));
                flat.insert(
                    "quantile_values".into(),
                    Value::Array(
                        p.quantile_values
                            .iter()
                            .map(|q| {
                                let mut m = Map::new();
                                m.insert("quantile".into(), float_json(q.quantile));
                                m.insert("value".into(), float_json(q.value));
                                Value::Object(m)
                            })
                            .collect(),
                    ),
                );
                p.time_unix_nano
            }
        };
        from_unix_nanos(time)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        kind: EventKind,
        mut flat: Map<String, Value>,
        time: Option<DateTime<Utc>>,
        native: Option<String>,
        rc: &OtlpRecordContext,
        resource: &Map<String, Value>,
        record: &Map<String, Value>,
    ) -> Result<Event, String> {
        let c = &*self.config;
        let event_time = match time {
            Some(t) => t,
            None => match c.missing_time {
                MissingTimePolicy::Reject => return Err("missing time".to_owned()),
                MissingTimePolicy::IngestTime => {
                    flat.insert(EVENT_TIME_SOURCE_ATTR.into(), "ingest_time".into());
                    rc.ingest_time
                }
            },
        };
        let flat = Value::Object(flat);
        c.limits.record.check(&flat)?;
        let basis = match &native {
            Some(id) => EventIdBasis::NativeRecordId(id),
            None => EventIdBasis::Content {
                payload: &flat,
                event_time,
            },
        };
        let event_id =
            EventId::derive(&self.tenant, &self.source_id, basis).map_err(|e| e.to_string())?;
        let attributes = match flat {
            Value::Object(m) => m,
            _ => Map::new(),
        };

        let mut entities: Vec<EntityRef> = Vec::new();
        let scope_of = |s: AttributeScope| match s {
            AttributeScope::Resource => resource,
            AttributeScope::Record => record,
        };
        for rule in &c.entities {
            if rule.kinds.as_ref().is_some_and(|ks| !ks.contains(&kind)) {
                continue;
            }
            let src = scope_of(rule.from);
            let qsrc = scope_of(rule.qualifier_from.unwrap_or(rule.from));
            let Some(v) = src.get(&rule.attribute) else {
                continue;
            };
            if v.is_null() {
                continue;
            }
            let id = scalar_id(v, c.limits.record.max_id_bytes)
                .map_err(|e| format!("entity attribute {}: {e}", rule.attribute))?;
            let id = match rule.qualifier.as_ref().and_then(|q| qsrc.get(q)) {
                Some(q) if !q.is_null() => {
                    let q = scalar_id(q, c.limits.record.max_id_bytes)
                        .map_err(|e| format!("entity qualifier: {e}"))?;
                    format!("{q}/{id}")
                }
                _ => id,
            };
            push_entity(
                &mut entities,
                &rule.entity_type,
                &Value::String(id),
                &c.limits.record,
            )
            .map_err(|e| format!("entity attribute {}: {e}", rule.attribute))?;
        }

        let label = c.classification_attribute.as_ref().and_then(|k| {
            record.get(k).or_else(|| resource.get(k)).map(|v| match v {
                Value::String(s) => Classification::from_label(s),
                _ => Classification::Unknown,
            })
        });
        let classification = apply_label(rc.default_classification, label, c.unrecognised_label);

        let event = Event {
            schema_version: SchemaVersion::CURRENT,
            event_id,
            tenant_id: self.tenant.clone(),
            source_id: self.source_id.clone(),
            kind,
            event_time,
            ingest_time: rc.ingest_time,
            entities,
            attributes,
            payload: None,
            payload_ref: None,
            classification,
            corrects: None,
        };
        event.validate().map_err(|e| e.to_string())?;
        Ok(event)
    }
}

struct Built {
    flat: Map<String, Value>,
    time: Option<DateTime<Utc>>,
    native: Option<String>,
}

fn scope_name(s: Option<&InstrumentationScope>) -> &str {
    s.map_or("", |s| s.name.as_str())
}

fn number_value(m: &Metric, pi: usize) -> Option<Value> {
    let p = match &m.data {
        Some(Data::Gauge(g)) => g.data_points.get(pi)?,
        Some(Data::Sum(s)) => s.data_points.get(pi)?,
        _ => return None,
    };
    Some(match p.value {
        Some(number_data_point::Value::AsDouble(f)) => float_json(f),
        Some(number_data_point::Value::AsInt(i)) => i.into(),
        None => Value::Null,
    })
}

fn loc(
    signal: Signal,
    resource: usize,
    scope: usize,
    item: usize,
    point: Option<usize>,
    rc: &OtlpRecordContext,
) -> RecordLocation {
    RecordLocation::Otlp {
        signal: signal.as_str(),
        resource,
        scope,
        item,
        point,
        line_offset: rc.line_offset,
    }
}

pub(crate) fn producer_scope(resource: &Map<String, Value>) -> String {
    let h = sfd_contracts::ContentHash::of_json(&Value::Object(resource.clone())).to_string();
    h.trim_start_matches("sha256:").chars().take(16).collect()
}

fn resource_map(r: Option<&Resource>, max_depth: usize) -> Result<Map<String, Value>, String> {
    match r {
        None => Ok(Map::new()),
        Some(r) => kv_map(&r.attributes, 1, max_depth),
    }
}

fn scope_map(
    s: Option<&InstrumentationScope>,
    max_depth: usize,
) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    if let Some(s) = s {
        put_str(&mut m, "name", &s.name);
        put_str(&mut m, "version", &s.version);
        if !s.attributes.is_empty() {
            m.insert(
                "attributes".into(),
                Value::Object(kv_map(&s.attributes, 2, max_depth)?),
            );
        }
    }
    Ok(m)
}

fn base_map(
    resource: &Result<Map<String, Value>, String>,
    scope: &Result<Map<String, Value>, String>,
) -> Result<Map<String, Value>, String> {
    let mut flat = Map::new();
    flat.insert(
        "resource".into(),
        Value::Object(resource.clone().map_err(|e| format!("resource: {e}"))?),
    );
    flat.insert(
        "scope".into(),
        Value::Object(scope.clone().map_err(|e| format!("scope: {e}"))?),
    );
    Ok(flat)
}

fn metric_meta(m: &Metric, max_depth: usize) -> Result<Map<String, Value>, String> {
    let mut meta = Map::new();
    meta.insert("name".into(), m.name.clone().into());
    put_str(&mut meta, "description", &m.description);
    put_str(&mut meta, "unit", &m.unit);
    let (ty, temporality, monotonic) = match &m.data {
        None => ("none", None, None),
        Some(Data::Gauge(_)) => ("gauge", None, None),
        Some(Data::Sum(s)) => ("sum", Some(s.aggregation_temporality), Some(s.is_monotonic)),
        Some(Data::Histogram(h)) => ("histogram", Some(h.aggregation_temporality), None),
        Some(Data::ExponentialHistogram(h)) => (
            "exponential_histogram",
            Some(h.aggregation_temporality),
            None,
        ),
        Some(Data::Summary(_)) => ("summary", None, None),
    };
    meta.insert("type".into(), ty.into());
    if let Some(t) = temporality {
        let t = match t {
            1 => Value::from("delta"),
            2 => Value::from("cumulative"),
            0 => Value::from("unspecified"),
            n => Value::from(n),
        };
        meta.insert("temporality".into(), t);
    }
    if let Some(mono) = monotonic {
        meta.insert("monotonic".into(), mono.into());
    }
    if !m.metadata.is_empty() {
        meta.insert(
            "metadata".into(),
            Value::Object(kv_map(&m.metadata, 2, max_depth)?),
        );
    }
    Ok(meta)
}

fn kv_map(kvs: &[KeyValue], depth: usize, max_depth: usize) -> Result<Map<String, Value>, String> {
    if depth > max_depth {
        return Err(format!("attribute nesting exceeds max_depth {max_depth}"));
    }
    let mut m = Map::new();
    for kv in kvs {
        let v = match &kv.value {
            Some(v) => any_json(v, depth + 1, max_depth)?,
            None => Value::Null,
        };
        m.insert(kv.key.clone(), v);
    }
    Ok(m)
}

fn any_json(v: &AnyValue, depth: usize, max_depth: usize) -> Result<Value, String> {
    if depth > max_depth {
        return Err(format!("attribute nesting exceeds max_depth {max_depth}"));
    }
    Ok(match &v.value {
        None => Value::Null,
        Some(any_value::Value::StringValue(s)) => Value::String(s.clone()),
        Some(any_value::Value::BoolValue(b)) => Value::Bool(*b),
        Some(any_value::Value::IntValue(i)) => Value::from(*i),
        Some(any_value::Value::DoubleValue(f)) => float_json(*f),
        Some(any_value::Value::BytesValue(b)) => Value::String(hex(b)),
        Some(any_value::Value::ArrayValue(a)) => Value::Array(
            a.values
                .iter()
                .map(|x| any_json(x, depth + 1, max_depth))
                .collect::<Result<_, _>>()?,
        ),
        Some(any_value::Value::KvlistValue(kv)) => {
            Value::Object(kv_map(&kv.values, depth + 1, max_depth)?)
        }
        Some(any_value::Value::StringValueStrindex(_)) => {
            return Err("string-table references are not supported outside profiles".to_owned());
        }
    })
}

fn float_json(f: f64) -> Value {
    match serde_json::Number::from_f64(f) {
        Some(n) => Value::Number(n),
        None if f.is_nan() => Value::from("NaN"),
        None if f > 0.0 => Value::from("Infinity"),
        None => Value::from("-Infinity"),
    }
}

fn put_opt_f64(m: &mut Map<String, Value>, k: &str, v: Option<f64>) {
    if let Some(f) = v {
        m.insert(k.into(), float_json(f));
    }
}

fn put_str(m: &mut Map<String, Value>, k: &str, v: &str) {
    if !v.is_empty() {
        m.insert(k.into(), v.into());
    }
}

fn put_hex(m: &mut Map<String, Value>, k: &str, v: &[u8]) {
    if !v.is_empty() {
        m.insert(k.into(), hex(v).into());
    }
}

fn valid_id(b: &[u8], len: usize) -> bool {
    b.len() == len && b.iter().any(|x| *x != 0)
}

pub(crate) fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(DIGITS[(x >> 4) as usize] as char);
        s.push(DIGITS[(x & 0xf) as usize] as char);
    }
    s
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn span_kind(k: i32) -> Value {
    match k {
        0 => "unspecified".into(),
        1 => "internal".into(),
        2 => "server".into(),
        3 => "client".into(),
        4 => "producer".into(),
        5 => "consumer".into(),
        n => n.into(),
    }
}

fn status_code(c: i32) -> Value {
    match c {
        0 => "unset".into(),
        1 => "ok".into(),
        2 => "error".into(),
        n => n.into(),
    }
}
