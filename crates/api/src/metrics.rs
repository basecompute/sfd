//! API metrics and the Prometheus text renderer for `GET /metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::control::{MetricFamily, MetricKind, MetricSample};

/// Counters of the API itself.
#[derive(Debug, Default)]
pub struct ApiMetrics {
    pub requests_2xx: AtomicU64,
    pub requests_3xx: AtomicU64,
    pub requests_4xx: AtomicU64,
    pub requests_5xx: AtomicU64,
    pub requests_429: AtomicU64,
    pub denied: AtomicU64,
    pub logins_succeeded: AtomicU64,
    pub logins_failed: AtomicU64,
    pub streams_active: AtomicU64,
    pub streams_slow_disconnected: AtomicU64,
    pub tail_active: AtomicU64,
    pub tail_max_pending: AtomicU64,
}

impl ApiMetrics {
    pub fn record(&self, status: u16) {
        let c = match status {
            200..=299 => &self.requests_2xx,
            300..=399 => &self.requests_3xx,
            400..=499 => &self.requests_4xx,
            _ => &self.requests_5xx,
        };
        c.fetch_add(1, Ordering::Relaxed);
        if status == 429 {
            self.requests_429.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn denied(&self) {
        self.denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn families(&self) -> Vec<MetricFamily> {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed) as f64;
        let by_class = MetricFamily {
            name: "sfd_api_requests_total".into(),
            help: "API responses by status class.".into(),
            kind: MetricKind::Counter,
            samples: [
                ("2xx", &self.requests_2xx),
                ("3xx", &self.requests_3xx),
                ("4xx", &self.requests_4xx),
                ("5xx", &self.requests_5xx),
            ]
            .into_iter()
            .map(|(c, v)| MetricSample {
                labels: vec![("class".into(), c.into())],
                value: g(v),
            })
            .collect(),
        };
        vec![
            by_class,
            MetricFamily::single(
                "sfd_api_rate_limited_total",
                "Requests refused with 429.",
                MetricKind::Counter,
                g(&self.requests_429),
            ),
            MetricFamily::single(
                "sfd_api_denied_total",
                "Requests refused by authentication or authorisation.",
                MetricKind::Counter,
                g(&self.denied),
            ),
            MetricFamily::single(
                "sfd_api_logins_succeeded_total",
                "Successful logins.",
                MetricKind::Counter,
                g(&self.logins_succeeded),
            ),
            MetricFamily::single(
                "sfd_api_logins_failed_total",
                "Failed logins.",
                MetricKind::Counter,
                g(&self.logins_failed),
            ),
            MetricFamily::single(
                "sfd_api_streams_active",
                "Open live streams.",
                MetricKind::Gauge,
                g(&self.streams_active),
            ),
            MetricFamily::single(
                "sfd_api_streams_slow_disconnected_total",
                "Live streams closed because the client did not keep up.",
                MetricKind::Counter,
                g(&self.streams_slow_disconnected),
            ),
            MetricFamily::single(
                "sfd_api_event_tails_active",
                "Open live event tails.",
                MetricKind::Gauge,
                g(&self.tail_active),
            ),
            MetricFamily::single(
                "sfd_api_event_tail_max_pending",
                "Most events a tail held between batches.",
                MetricKind::Gauge,
                g(&self.tail_max_pending),
            ),
        ]
    }
}

fn valid_name(n: &str, colon: bool) -> bool {
    let mut chars = n.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || (colon && c == ':'))
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || (colon && c == ':'))
}

fn escape_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

/// Renders families in the Prometheus text format, dropping invalid names and duplicate families.
pub fn render(families: &[MetricFamily]) -> String {
    let mut out = String::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in families {
        if !valid_name(&f.name, true) || !seen.insert(f.name.clone()) {
            continue;
        }
        let kind = match f.kind {
            MetricKind::Counter => "counter",
            MetricKind::Gauge => "gauge",
        };
        let _ = writeln!(out, "# HELP {} {}", f.name, escape_help(&f.help));
        let _ = writeln!(out, "# TYPE {} {kind}", f.name);
        for s in &f.samples {
            let labels: Vec<String> = s
                .labels
                .iter()
                .filter(|(k, _)| valid_name(k, false))
                .map(|(k, v)| format!("{k}=\"{}\"", escape_label(v)))
                .collect();
            let value = if s.value.is_finite() {
                format!("{}", s.value)
            } else if s.value.is_nan() {
                "NaN".into()
            } else if s.value > 0.0 {
                "+Inf".into()
            } else {
                "-Inf".into()
            };
            if labels.is_empty() {
                let _ = writeln!(out, "{} {value}", f.name);
            } else {
                let _ = writeln!(out, "{}{{{}}} {value}", f.name, labels.join(","));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_escapes() {
        let f = MetricFamily {
            name: "sfd_x_total".into(),
            help: "x".into(),
            kind: MetricKind::Counter,
            samples: vec![MetricSample {
                labels: vec![
                    ("source".into(), "a\"b\nc".into()),
                    ("bad-name".into(), "z".into()),
                ],
                value: 3.0,
            }],
        };
        let bad = MetricFamily::single("bad name", "x", MetricKind::Gauge, 1.0);
        let text = render(&[f, bad]);
        assert!(text.contains("sfd_x_total{source=\"a\\\"b\\nc\"} 3"));
        assert!(!text.contains("bad name"));
    }
}
