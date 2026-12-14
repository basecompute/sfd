//! An upper bound of the heap a prost decode of an OTLP export request allocates, computed from the
//! wire bytes in one pass without allocating per element.

use std::mem::size_of;

use opentelemetry_proto::tonic::common::v1 as common;
use opentelemetry_proto::tonic::logs::v1 as logs;
use opentelemetry_proto::tonic::metrics::v1 as metrics;
use opentelemetry_proto::tonic::resource::v1 as resource;
use opentelemetry_proto::tonic::trace::v1 as trace;

use super::mapping::Signal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum M {
    LogsReq,
    TraceReq,
    MetricsReq,
    ResourceLogs,
    ResourceSpans,
    ResourceMetrics,
    Resource,
    EntityRef,
    ScopeLogs,
    ScopeSpans,
    ScopeMetrics,
    Scope,
    LogRecord,
    Span,
    SpanEvent,
    SpanLink,
    Status,
    KeyValue,
    AnyValue,
    ArrayValue,
    KvList,
    Metric,
    NumberPoints,
    HistogramPoints,
    SummaryPoints,
    NumberPoint,
    HistogramPoint,
    ExpHistogram,
    ExpHistogramPoint,
    Buckets,
    SummaryPoint,
    Quantile,
    Exemplar,
}

#[derive(Debug, Clone, Copy)]
enum F {
    Msg(M, bool),
    Bytes(bool),
    Scalars,
    Other,
}

fn size(m: M) -> u64 {
    (match m {
        M::LogsReq | M::TraceReq | M::MetricsReq => 24,
        M::ResourceLogs => size_of::<logs::ResourceLogs>(),
        M::ResourceSpans => size_of::<trace::ResourceSpans>(),
        M::ResourceMetrics => size_of::<metrics::ResourceMetrics>(),
        M::Resource => size_of::<resource::Resource>(),
        M::EntityRef => size_of::<common::EntityRef>(),
        M::ScopeLogs => size_of::<logs::ScopeLogs>(),
        M::ScopeSpans => size_of::<trace::ScopeSpans>(),
        M::ScopeMetrics => size_of::<metrics::ScopeMetrics>(),
        M::Scope => size_of::<common::InstrumentationScope>(),
        M::LogRecord => size_of::<logs::LogRecord>(),
        M::Span => size_of::<trace::Span>(),
        M::SpanEvent => size_of::<trace::span::Event>(),
        M::SpanLink => size_of::<trace::span::Link>(),
        M::Status => size_of::<trace::Status>(),
        M::KeyValue => size_of::<common::KeyValue>(),
        M::AnyValue => size_of::<common::AnyValue>(),
        M::ArrayValue => size_of::<common::ArrayValue>(),
        M::KvList => size_of::<common::KeyValueList>(),
        M::Metric => size_of::<metrics::Metric>(),
        M::NumberPoints => size_of::<metrics::Sum>(),
        M::HistogramPoints => size_of::<metrics::Histogram>(),
        M::SummaryPoints => size_of::<metrics::Summary>(),
        M::NumberPoint => size_of::<metrics::NumberDataPoint>(),
        M::HistogramPoint => size_of::<metrics::HistogramDataPoint>(),
        M::ExpHistogram => size_of::<metrics::ExponentialHistogram>(),
        M::ExpHistogramPoint => size_of::<metrics::ExponentialHistogramDataPoint>(),
        M::Buckets => size_of::<metrics::exponential_histogram_data_point::Buckets>(),
        M::SummaryPoint => size_of::<metrics::SummaryDataPoint>(),
        M::Quantile => size_of::<metrics::summary_data_point::ValueAtQuantile>(),
        M::Exemplar => size_of::<metrics::Exemplar>(),
    }) as u64
}

fn field(m: M, n: u32) -> F {
    use F::*;
    match (m, n) {
        (M::LogsReq, 1) => Msg(M::ResourceLogs, true),
        (M::TraceReq, 1) => Msg(M::ResourceSpans, true),
        (M::MetricsReq, 1) => Msg(M::ResourceMetrics, true),
        (M::ResourceLogs | M::ResourceSpans | M::ResourceMetrics, 1) => Msg(M::Resource, false),
        (M::ResourceLogs, 2) => Msg(M::ScopeLogs, true),
        (M::ResourceSpans, 2) => Msg(M::ScopeSpans, true),
        (M::ResourceMetrics, 2) => Msg(M::ScopeMetrics, true),
        (M::ResourceLogs | M::ResourceSpans | M::ResourceMetrics, 3) => Bytes(false),
        (M::Resource, 1) => Msg(M::KeyValue, true),
        (M::Resource, 3) => Msg(M::EntityRef, true),
        (M::EntityRef, 1 | 2) => Bytes(false),
        (M::EntityRef, 3 | 4) => Bytes(true),
        (M::ScopeLogs | M::ScopeSpans | M::ScopeMetrics, 1) => Msg(M::Scope, false),
        (M::ScopeLogs, 2) => Msg(M::LogRecord, true),
        (M::ScopeSpans, 2) => Msg(M::Span, true),
        (M::ScopeMetrics, 2) => Msg(M::Metric, true),
        (M::ScopeLogs | M::ScopeSpans | M::ScopeMetrics, 3) => Bytes(false),
        (M::Scope, 1 | 2) => Bytes(false),
        (M::Scope, 3) => Msg(M::KeyValue, true),
        (M::LogRecord, 3 | 9 | 10 | 12) => Bytes(false),
        (M::LogRecord, 5) => Msg(M::AnyValue, false),
        (M::LogRecord, 6) => Msg(M::KeyValue, true),
        (M::Span, 1..=5) => Bytes(false),
        (M::Span, 9) => Msg(M::KeyValue, true),
        (M::Span, 11) => Msg(M::SpanEvent, true),
        (M::Span, 13) => Msg(M::SpanLink, true),
        (M::Span, 15) => Msg(M::Status, false),
        (M::SpanEvent, 2) => Bytes(false),
        (M::SpanEvent, 3) => Msg(M::KeyValue, true),
        (M::SpanLink, 1..=3) => Bytes(false),
        (M::SpanLink, 4) => Msg(M::KeyValue, true),
        (M::Status, 2) => Bytes(false),
        (M::KeyValue, 1) => Bytes(false),
        (M::KeyValue, 2) => Msg(M::AnyValue, false),
        (M::AnyValue, 1 | 7) => Bytes(false),
        (M::AnyValue, 5) => Msg(M::ArrayValue, false),
        (M::AnyValue, 6) => Msg(M::KvList, false),
        (M::ArrayValue, 1) => Msg(M::AnyValue, true),
        (M::KvList, 1) => Msg(M::KeyValue, true),
        (M::Metric, 1..=3) => Bytes(false),
        (M::Metric, 12) => Msg(M::KeyValue, true),
        (M::Metric, 5 | 7) => Msg(M::NumberPoints, false),
        (M::Metric, 9) => Msg(M::HistogramPoints, false),
        (M::Metric, 10) => Msg(M::ExpHistogram, false),
        (M::Metric, 11) => Msg(M::SummaryPoints, false),
        (M::NumberPoints, 1) => Msg(M::NumberPoint, true),
        (M::HistogramPoints, 1) => Msg(M::HistogramPoint, true),
        (M::SummaryPoints, 1) => Msg(M::SummaryPoint, true),
        (M::ExpHistogram, 1) => Msg(M::ExpHistogramPoint, true),
        (M::NumberPoint, 7) => Msg(M::KeyValue, true),
        (M::NumberPoint, 5) => Msg(M::Exemplar, true),
        (M::HistogramPoint, 9) => Msg(M::KeyValue, true),
        (M::HistogramPoint, 6 | 7) => Scalars,
        (M::HistogramPoint, 8) => Msg(M::Exemplar, true),
        (M::ExpHistogramPoint, 1) => Msg(M::KeyValue, true),
        (M::ExpHistogramPoint, 8 | 9) => Msg(M::Buckets, false),
        (M::ExpHistogramPoint, 11) => Msg(M::Exemplar, true),
        (M::Buckets, 2) => Scalars,
        (M::SummaryPoint, 7) => Msg(M::KeyValue, true),
        (M::SummaryPoint, 6) => Msg(M::Quantile, true),
        (M::Exemplar, 7) => Msg(M::KeyValue, true),
        (M::Exemplar, 4 | 5) => Bytes(false),
        _ => Other,
    }
}

/// Malformed protobuf, or too deep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstimateError(pub String);

/// The estimated decode heap of an export request of `signal`.
pub fn decode_estimate(signal: Signal, buf: &[u8]) -> Result<u64, EstimateError> {
    let root = match signal {
        Signal::Logs => M::LogsReq,
        Signal::Traces => M::TraceReq,
        Signal::Metrics => M::MetricsReq,
    };
    walk(root, buf, 0)
}

const MAX_DEPTH: usize = 100;
const SCALAR: u64 = 16;

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, EstimateError> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let Some(&b) = buf.get(*pos) else {
            return Err(EstimateError("truncated varint".into()));
        };
        *pos += 1;
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(EstimateError("varint too long".into()))
}

fn walk(m: M, buf: &[u8], depth: usize) -> Result<u64, EstimateError> {
    if depth > MAX_DEPTH {
        return Err(EstimateError("message nested too deeply".into()));
    }
    let mut pos = 0;
    let mut total: u64 = 0;
    while pos < buf.len() {
        let key = varint(buf, &mut pos)?;
        let n = u32::try_from(key >> 3).map_err(|_| EstimateError("bad field number".into()))?;
        let wire = key & 7;
        let f = field(m, n);
        match wire {
            0 => {
                varint(buf, &mut pos)?;
                if let F::Scalars = f {
                    total += SCALAR;
                }
            }
            1 | 5 => {
                let w = if wire == 1 { 8 } else { 4 };
                if pos + w > buf.len() {
                    return Err(EstimateError("truncated fixed field".into()));
                }
                pos += w;
                if let F::Scalars = f {
                    total += SCALAR;
                }
            }
            2 => {
                let len = usize::try_from(varint(buf, &mut pos)?)
                    .map_err(|_| EstimateError("bad length".into()))?;
                let end = pos
                    .checked_add(len)
                    .filter(|e| *e <= buf.len())
                    .ok_or_else(|| EstimateError("truncated length-delimited field".into()))?;
                let body = &buf[pos..end];
                pos = end;
                total += match f {
                    F::Msg(child, repeated) => {
                        let own = if repeated { 2 * size(child) } else { 0 };
                        own + walk(child, body, depth + 1)?
                    }
                    F::Bytes(repeated) => len as u64 + if repeated { 48 } else { 0 },
                    F::Scalars => (len as u64).max(1) * SCALAR,
                    F::Other => 0,
                };
            }
            _ => return Err(EstimateError(format!("unsupported wire type {wire}"))),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use prost::Message;

    #[test]
    fn the_reviewers_bomb_is_estimated_above_its_real_cost() {
        let buf: Vec<u8> = std::iter::repeat_n([0x0au8, 0x00], 512 * 1024)
            .flatten()
            .collect();
        let est = decode_estimate(Signal::Logs, &buf).unwrap();
        assert!(est >= 78 * buf.len() as u64, "{est}");
    }

    #[test]
    fn ordinary_requests_are_estimated_modestly() {
        let json = br#"{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"h1"}}]},
          "scopeLogs":[{"logRecords":[{"timeUnixNano":"1765519200000000000","body":{"stringValue":"hello world"},
          "attributes":[{"key":"a","value":{"stringValue":"b"}},{"key":"c","value":{"intValue":"3"}}]}]}]}]}"#;
        let req: ExportLogsServiceRequest = serde_json::from_slice(json).unwrap();
        let wire = req.encode_to_vec();
        let est = decode_estimate(Signal::Logs, &wire).unwrap();
        assert!(est < 4096, "{est} for {} wire bytes", wire.len());
    }

    #[test]
    fn malformed_input_is_reported() {
        assert!(decode_estimate(Signal::Logs, &[0x0a, 0x05, 0x00]).is_err());
    }
}
