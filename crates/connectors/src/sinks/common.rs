//! Shared machinery of the vendor sinks (PagerDuty, Splunk, Teams, Opsgenie, Elasticsearch, ...)

use chrono::{DateTime, Utc};
use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use http::{Method, StatusCode};
use serde_json::Value;
use sfd_contracts::{FindingStatus, SinkId};
use sfd_plugins::{DeliveryRequest, FindingEventType, SinkError};
use url::Url;

use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::http::{HttpResponse, StatusClass, classify_status, printable};
use crate::outbound::{
    Endpoint, HttpSettings, SinkDeps, check_addressed, payload_error, resolve_secret_for,
};
use crate::payload::{PreparedFinding, RedactionPolicy, prepare_finding};
use crate::secret::{SecretBytes, SecretRef, SecretUse};

macro_rules! http_sink_config {
    (
        $(#[$smeta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                pub $field:ident : $fty:ty,
            )*
        }
    ) => {
        #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        $(#[$smeta])*
        pub struct $name {
            #[schemars(schema_with = "crate::schema::sink_id")]
            pub id: sfd_contracts::SinkId,
            #[serde(rename = "type")]
            #[schemars(schema_with = "type_schema")]
            pub kind: String,
            $(
                $(#[$fmeta])*
                pub $field: $fty,
            )*
            /// Only findings at or above this severity are routed here (applied by the
            /// routing policy, not by the output).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[schemars(title = "Minimum severity")]
            pub min_severity: Option<sfd_contracts::Severity>,
            /// Deadline for one request: connect, send and read the response. 100ms to 300s.
            #[serde(default = "crate::outbound::default_timeout")]
            #[schemars(title = "Timeout")]
            pub timeout: crate::config::ConfigDuration,
            /// Deadline for opening the connection. Positive and at most the timeout.
            #[serde(default = "crate::outbound::default_connect_timeout")]
            #[schemars(title = "Connect timeout")]
            pub connect_timeout: crate::config::ConfigDuration,
            /// Requests in flight at once.
            #[serde(default = "crate::outbound::default_max_concurrency")]
            #[schemars(title = "Concurrent requests", range(min = 1, max = 256))]
            pub max_concurrency: u32,
            /// Request rate limit; null disables it.
            #[serde(default = "default_rate_limit")]
            #[schemars(title = "Rate limit")]
            pub rate_limit: Option<crate::limits::RateLimitConfig>,
            /// Longest wait for a free slot or rate token before the delivery is retried
            /// later. Defaults to the timeout; at most 600s.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[schemars(title = "Queue timeout")]
            pub queue_timeout: Option<crate::config::ConfigDuration>,
            /// Largest response body read, in bytes.
            #[serde(default = "crate::outbound::default_max_response_bytes")]
            #[schemars(title = "Maximum response size", range(min = 1, max = 16_777_216))]
            pub max_response_bytes: usize,
            /// Largest request body, in bytes; a bigger request fails permanently before
            /// anything is sent.
            #[serde(default = "default_max_body_bytes")]
            #[schemars(title = "Maximum request size", range(min = 1024, max = 33_554_432))]
            pub max_body_bytes: usize,
            /// Upper bound on the Retry-After the destination may ask for. At most 24h.
            #[serde(default = "crate::outbound::default_max_retry_after")]
            #[schemars(title = "Maximum Retry-After")]
            pub max_retry_after: crate::config::ConfigDuration,
            /// Path to a PEM bundle of the only CAs trusted for this destination, instead of
            /// the operating system's store. Only with an https URL.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[schemars(title = "CA bundle file")]
            pub ca_file: Option<std::path::PathBuf>,
            /// What this output may receive.
            #[serde(default = "default_redaction")]
            #[schemars(title = "Redaction")]
            pub redaction: crate::payload::RedactionPolicy,
        }

        impl $name {
            /// `outputs[<id>]`, for configuration errors.
            pub fn section(&self) -> String {
                format!("outputs[{}]", self.id)
            }

            /// The transport settings, for [`crate::outbound::Endpoint`].
            pub fn http_settings(&self) -> crate::outbound::HttpSettings {
                crate::outbound::HttpSettings {
                    timeout: self.timeout.0,
                    connect_timeout: self.connect_timeout.0,
                    max_concurrency: self.max_concurrency,
                    rate_limit: self.rate_limit,
                    queue_timeout: self.queue_timeout.map(|q| q.0),
                    max_response_bytes: self.max_response_bytes,
                    max_retry_after: self.max_retry_after.0,
                    ca_file: self.ca_file.clone(),
                }
            }

            /// Validates `type` and the shared fields.
            pub(crate) fn validate_common(&self, kind: &str) -> Result<(), crate::config::ConfigError> {
                let section = self.section();
                if self.kind != kind {
                    return Err(crate::config::ConfigError::new(
                        &section,
                        "type",
                        format!("must be {kind:?} for this adapter"),
                    ));
                }
                self.http_settings().validate(&section)?;
                if !(1024..=32 * 1024 * 1024).contains(&self.max_body_bytes) {
                    return Err(crate::config::ConfigError::new(
                        &section,
                        "max_body_bytes",
                        "must be between 1024 and 33554432",
                    ));
                }
                Ok(())
            }
        }
    };
}
pub(crate) use http_sink_config;

/// Validates a base URL field: http(s), no credentials, no query, no fragment.
pub(crate) fn parse_base_url(section: &str, field: &str, raw: &str) -> Result<Url, ConfigError> {
    let url = crate::outbound::parse_endpoint(section, field, raw)?;
    if url.query().is_some() {
        return Err(ConfigError::new(
            section,
            field,
            "must not contain a query string (credentials go in secret references)",
        ));
    }
    Ok(url)
}

/// Checks a plain configured string: 1..=max characters, no control characters.
pub(crate) fn check_text(
    section: &str,
    field: &str,
    value: &str,
    max: usize,
) -> Result<(), ConfigError> {
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(ConfigError::new(
            section,
            field,
            format!("must be 1-{max} characters without control characters"),
        ));
    }
    Ok(())
}

/// What a delivery does to the destination's object for the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Open,
    Resolve,
}

pub fn lifecycle(req: &DeliveryRequest) -> Lifecycle {
    if req.event_type == FindingEventType::Resolved || req.finding.status.is_closed() {
        Lifecycle::Resolve
    } else {
        Lifecycle::Open
    }
}

/// True for an operator acknowledgement (acknowledged or investigating, not closed).
pub fn is_acknowledged(req: &DeliveryRequest) -> bool {
    matches!(
        req.finding.status,
        FindingStatus::Acknowledged | FindingStatus::Investigating
    )
}

pub fn finding_key(req: &DeliveryRequest) -> String {
    format!("sfd-{}", req.finding.finding_id)
}

/// A secret value as a sensitive header value, `prefix` + value.
pub(crate) fn sensitive_header(
    prefix: &str,
    value: &[u8],
    reference: &SecretRef,
    field: &str,
) -> Result<HeaderValue, SinkError> {
    if value.is_empty() || !value.iter().all(|b| (0x20..0x7f).contains(b)) {
        return Err(SinkError::Permanent(format!(
            "{field}: secret {reference} cannot be sent in an HTTP header (printable ASCII only)"
        )));
    }
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(prefix.len() + value.len()));
    raw.extend_from_slice(prefix.as_bytes());
    raw.extend_from_slice(value);
    let mut h = HeaderValue::from_bytes(&raw)
        .map_err(|_| SinkError::Permanent(format!("{field}: invalid header value")))?;
    h.set_sensitive(true);
    Ok(h)
}

pub(crate) fn scrub(text: &str, secrets: &[&SecretBytes]) -> String {
    let mut out = text.to_owned();
    for s in secrets {
        if let Ok(v) = std::str::from_utf8(s.expose())
            && v.len() >= 4
        {
            out = out.replace(v, "REDACTED");
        }
    }
    out
}

/// One vendor sink's connection and shared behaviour.
pub(crate) struct HttpSinkCore {
    pub id: SinkId,
    pub kind: &'static str,
    pub vendor: &'static str,
    pub endpoint: Endpoint,
    pub deps: SinkDeps,
    pub redaction: RedactionPolicy,
    pub max_body_bytes: usize,
    pub saas: bool,
}

impl std::fmt::Debug for HttpSinkCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSinkCore")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("destination", &self.endpoint.destination().origin())
            .finish_non_exhaustive()
    }
}

/// Builder arguments for [`HttpSinkCore::new`].
pub(crate) struct CoreArgs<'a> {
    pub section: &'a str,
    pub endpoint_field: &'a str,
    pub id: &'a SinkId,
    pub kind: &'static str,
    pub vendor: &'static str,
    pub url: Url,
    pub settings: HttpSettings,
    pub redaction: RedactionPolicy,
    pub max_body_bytes: usize,
    pub saas: bool,
}

impl HttpSinkCore {
    pub fn new(a: CoreArgs<'_>, deps: SinkDeps) -> Result<Self, ConfigError> {
        let endpoint = Endpoint::new(
            a.section,
            a.endpoint_field,
            a.id.as_str(),
            a.url,
            a.settings,
            &deps.egress,
        )?;
        Ok(Self {
            id: a.id.clone(),
            kind: a.kind,
            vendor: a.vendor,
            endpoint,
            deps,
            redaction: a.redaction,
            max_body_bytes: a.max_body_bytes,
            saas: a.saas,
        })
    }

    pub fn describe(&self, signed: bool) -> SinkDescription {
        let d = self.endpoint.destination();
        SinkDescription {
            id: self.id.clone(),
            kind: self.kind,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: self.saas || d.leaves_trust_boundary(),
            max_classification: self.redaction.max_classification,
            on_exceed: self.redaction.on_exceed,
            signed,
        }
    }

    fn secret_use(&self) -> SecretUse {
        SecretUse::new(
            "output",
            self.id.as_str(),
            Some(self.endpoint.destination().origin()),
        )
    }

    pub async fn secret(
        &self,
        reference: &SecretRef,
        field: &str,
    ) -> Result<SecretBytes, SinkError> {
        self.endpoint.check_health().await?;
        resolve_secret_for(&*self.deps.secrets, reference, field, &self.secret_use()).await
    }

    /// Resolves and egress-checks the destination and resolves `secrets`; sends nothing.
    pub async fn check_health(&self, secrets: &[(&SecretRef, &str)]) -> Result<(), SinkError> {
        self.endpoint.check_health().await?;
        for (r, field) in secrets {
            resolve_secret_for(&*self.deps.secrets, r, field, &self.secret_use()).await?;
        }
        Ok(())
    }

    /// Request checks and the shared preparation step (redaction, neutralised text, per-field cut).
    pub fn prepare(
        &self,
        req: &DeliveryRequest,
        max_field_chars: usize,
    ) -> Result<PreparedFinding, SinkError> {
        self.check_request(req)?;
        prepare_finding(req, &self.redaction, max_field_chars).map_err(payload_error)
    }

    pub fn check_request(&self, req: &DeliveryRequest) -> Result<(), SinkError> {
        check_addressed(req, &self.id)?;
        crate::payload::validate_request(req).map_err(payload_error)?;
        if self.endpoint.is_cancelled() {
            return Err(SinkError::Retryable {
                message: "delivery cancelled (shutdown)".into(),
                retry_after: None,
            });
        }
        Ok(())
    }

    /// The configured base URL with `path` appended (and `query`, form-encoded).
    pub fn url(&self, path: &str, query: &[(&str, &str)]) -> Url {
        let mut u = self.endpoint.pinned().url_for(path);
        if !query.is_empty() {
            u.query_pairs_mut().extend_pairs(query);
        }
        u
    }

    pub fn url_segments(&self, segments: &[&str], query: &[(&str, &str)]) -> Url {
        let mut u = self.endpoint.url().clone();
        u.set_query(None);
        if let Ok(mut p) = u.path_segments_mut() {
            p.pop_if_empty();
            p.extend(segments);
        }
        if !query.is_empty() {
            u.query_pairs_mut().extend_pairs(query);
        }
        u
    }

    pub async fn send_json(
        &self,
        method: Method,
        url: &Url,
        mut headers: HeaderMap,
        body: &Value,
    ) -> Result<HttpResponse, SinkError> {
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(body)
                .map_err(|e| SinkError::Permanent(format!("request does not serialise: {e}")))?
        };
        self.send_bytes(method, url, &mut headers, bytes, "application/json")
            .await
    }

    pub fn check_size(&self, body: &Value) -> Result<(), SinkError> {
        let n = serde_json::to_vec(body)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if n > self.max_body_bytes {
            return Err(SinkError::Permanent(format!(
                "the {} request is {n} bytes, over this output's max_body_bytes ({})",
                self.vendor, self.max_body_bytes
            )));
        }
        Ok(())
    }

    pub async fn send_bytes(
        &self,
        method: Method,
        url: &Url,
        headers: &mut HeaderMap,
        bytes: Vec<u8>,
        content_type: &'static str,
    ) -> Result<HttpResponse, SinkError> {
        if bytes.len() > self.max_body_bytes {
            return Err(SinkError::Permanent(format!(
                "the {} request is {} bytes, over this output's max_body_bytes ({})",
                self.vendor,
                bytes.len(),
                self.max_body_bytes
            )));
        }
        if !bytes.is_empty() {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static(concat!("sfd-connectors/", env!("CARGO_PKG_VERSION"))),
        );
        let resp = self
            .endpoint
            .send(method, url, std::mem::take(headers), bytes)
            .await?;
        tracing::debug!(
            output = %self.id,
            kind = self.kind,
            status = resp.status.as_u16(),
            "vendor sink request"
        );
        Ok(resp)
    }

    pub fn check(
        &self,
        resp: &HttpResponse,
        now: DateTime<Utc>,
        reason: impl Fn(&Value) -> Option<String>,
        secrets: &[&SecretBytes],
    ) -> Result<(), SinkError> {
        let status = resp.status;
        let class = classify_status(status);
        if class == StatusClass::Success {
            return Ok(());
        }
        let why = response_reason(resp, &reason)
            .map(|r| format!(": {}", printable(&scrub(&r, secrets), 300)))
            .unwrap_or_default();
        let code = status_label(status);
        match class {
            StatusClass::Success => Ok(()),
            StatusClass::Redirect => Err(SinkError::Permanent(format!(
                "{} answered {code} (a redirect); redirects are not followed: configure the final URL",
                self.vendor
            ))),
            StatusClass::Retryable => Err(SinkError::Retryable {
                message: format!("{} answered {code}{why}", self.vendor),
                retry_after: self.endpoint.retry_after(resp, now),
            }),
            StatusClass::Permanent => Err(SinkError::Permanent(format!(
                "{} rejected the request: {code}{why}",
                self.vendor
            ))),
        }
    }
}

fn status_label(status: StatusCode) -> String {
    format!(
        "HTTP {} {}",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    )
    .trim_end()
    .to_owned()
}

fn response_reason(
    resp: &HttpResponse,
    reason: &impl Fn(&Value) -> Option<String>,
) -> Option<String> {
    if resp.body.is_empty() {
        return None;
    }
    match serde_json::from_slice::<Value>(&resp.body) {
        Ok(v) => reason(&v).or_else(|| Some(printable(&String::from_utf8_lossy(&resp.body), 300))),
        Err(_) => Some(printable(&String::from_utf8_lossy(&resp.body), 300)),
    }
}

/// A response body parsed as JSON, if it is.
pub(crate) fn json_body(resp: &HttpResponse) -> Option<Value> {
    if resp.over_limit {
        return None;
    }
    serde_json::from_slice(&resp.body).ok()
}

pub(crate) fn plain_text(
    req: &DeliveryRequest,
    prepared: &PreparedFinding,
    max_items: usize,
) -> String {
    use std::fmt::Write;
    let f = &req.finding;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Severity: {} | Confidence: {} | Status: {} | Analysis: {}",
        f.severity.as_str(),
        f.confidence.level.as_str(),
        f.status.as_str(),
        serde_json::to_value(f.analysis_state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
    );
    if let Some(n) = crate::slack::analysis_notice(f.analysis_state, req.event_type) {
        let _ = writeln!(out, "WARNING: {n}");
    }
    if let Some(s) = prepared.str_field("summary") {
        let _ = writeln!(out, "\n{s}");
    }
    let list = |out: &mut String, title: &str, items: Vec<String>| {
        if items.is_empty() {
            return;
        }
        let _ = writeln!(out, "\n{title}");
        for i in items.iter().take(max_items) {
            let _ = writeln!(out, "- {i}");
        }
        if items.len() > max_items {
            let _ = writeln!(out, "- ... and {} more", items.len() - max_items);
        }
    };
    let claim = |v: &Value| {
        v.get("claim")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    list(
        &mut out,
        "Facts (backed by evidence):",
        prepared.array_field("facts").iter().map(claim).collect(),
    );
    list(
        &mut out,
        "Hypotheses (not established facts):",
        prepared
            .array_field("hypotheses")
            .iter()
            .map(|v| {
                let status = v
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unconfirmed");
                format!("[{}] {}", status.to_ascii_uppercase(), claim(v))
            })
            .collect(),
    );
    list(
        &mut out,
        "Entities:",
        prepared
            .array_field("entities")
            .iter()
            .map(|v| {
                let t = v.get("type").and_then(Value::as_str).unwrap_or("?");
                let id = v.get("id").and_then(Value::as_str).unwrap_or("?");
                crate::text::sanitize(&format!("{t} {id}"), false)
            })
            .collect(),
    );
    let _ = writeln!(
        out,
        "\nEvidence items: {} | Finding {} revision {} | Pack {} | Type {}",
        f.evidence_refs.len(),
        f.finding_id,
        f.revision,
        f.pack_id,
        f.finding_type
    );
    if let Some(r) = prepared.redaction.reason() {
        let _ = writeln!(
            out,
            "Some content was withheld by this output's redaction policy: {r}."
        );
    }
    if !prepared.truncated_fields.is_empty() {
        let _ = writeln!(out, "Some text was truncated.");
    }
    out.trim_end().to_owned()
}

/// The finding's title from the prepared finding (already neutralised, one line).
pub(crate) fn title(prepared: &PreparedFinding) -> String {
    prepared
        .str_field("title")
        .unwrap_or("(no title)")
        .to_owned()
}

/// Cuts text to `max` characters with a visible marker (total at most `max`).
pub(crate) fn cut(text: &str, max: usize) -> String {
    crate::text::truncate(text, max).0
}

/// `<base>/findings/<finding id>` when a dashboard base URL is configured.
pub(crate) fn dashboard_link(base: Option<&Url>, req: &DeliveryRequest) -> Option<String> {
    base.map(|b| {
        format!(
            "{}/findings/{}",
            b.as_str().trim_end_matches('/'),
            req.finding.finding_id
        )
    })
}
