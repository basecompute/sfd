//! HTTP webhook sink (spec 8.2 "HTTP webhook / event API", 15 "signed webhooks").

use async_trait::async_trait;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use sfd_contracts::{Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use std::fmt;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::http::{StatusClass, classify_status, percent_encode_header, printable, token_header};
use crate::limits::RateLimitConfig;
pub use crate::outbound::SinkDeps;
use crate::outbound::{
    Endpoint, HttpSettings, check_addressed, default_connect_timeout, default_max_body_bytes,
    default_max_concurrency, default_max_field_chars, default_max_response_bytes,
    default_max_retry_after, default_timeout, origin_of, parse_endpoint, parse_output,
    payload_error, resolve_secret_for,
};
use crate::payload::{self, PayloadLimits, RedactionPolicy, encode_finding_event};
use crate::secret::SecretRef;
use crate::signing::{self, SigningKey};

pub const KIND: &str = "webhook";

pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";
pub const HEADER_EVENT_TYPE: &str = "sfd-event-type";
pub const HEADER_ATTEMPT: &str = "sfd-attempt";
pub const HEADER_TEST: &str = "sfd-test";

const USER_AGENT_VALUE: &str = concat!("sfd-webhook/", env!("CARGO_PKG_VERSION"));

fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 600,
        burst: 20,
    })
}

/// One `outputs` entry with `type: webhook`. Holds only secret references.
///
/// ```yaml
/// - id: local-workflow
///   type: webhook
///   endpoint: http://workflows.internal/findings
///   min_severity: medium            # routing: applied by the policy engine, not the sink
///   signing_secrets: [secret://local-workflow-signing]
///   timeout: 10s
///   ca_file: /etc/sfd/internal-ca.pem   # https only: trust only these CAs
///   redaction: {max_classification: confidential, on_exceed: mark}
/// ```
///
/// `Debug` shows only the endpoint's origin (paths and queries can carry tokens).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "HTTP webhook output",
    description = "Signed finding events (CloudEvents JSON) POSTed to an HTTP endpoint."
)]
pub struct WebhookSinkConfig {
    #[schemars(schema_with = "crate::schema::sink_id")]
    pub id: SinkId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::type_webhook")]
    pub kind: String,
    /// The http(s) URL to POST to. The egress policy must allow it, and plain http off
    /// loopback needs an allow rule that permits it. No user:password@ and no #fragment.
    #[schemars(title = "Endpoint URL", length(min = 1), example = &"https://hooks.example.com/sfd")]
    pub endpoint: String,
    /// Only findings at or above this severity are routed here (applied by the routing
    /// policy, not by the output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Minimum severity")]
    pub min_severity: Option<Severity>,
    /// One secret reference, or two while rotating: every request is signed with each
    /// (Standard Webhooks, HMAC-SHA256). Secrets must be at least 16 bytes.
    #[schemars(
        title = "Signing secrets",
        length(min = 1, max = 2),
        extend("uniqueItems" = true)
    )]
    pub signing_secrets: Vec<SecretRef>,
    /// Deadline for one delivery: connect, send and read the response. 100ms to 300s.
    #[serde(default = "default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    /// Deadline for opening the connection. Positive and at most the timeout.
    #[serde(default = "default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    /// Deliveries in flight at once.
    #[serde(default = "default_max_concurrency")]
    #[schemars(title = "Concurrent deliveries", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    /// Delivery rate limit; null disables it.
    #[serde(default = "default_rate_limit")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    /// Longest wait for a free slot or rate token before the delivery is retried later.
    /// Defaults to the timeout; at most 600s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// Largest response body read from the endpoint, in bytes.
    #[serde(default = "default_max_response_bytes")]
    #[schemars(title = "Maximum response size", range(min = 1, max = 16_777_216))]
    pub max_response_bytes: usize,
    /// Largest request body, in bytes; a bigger finding event fails permanently.
    #[serde(default = "default_max_body_bytes")]
    #[schemars(title = "Maximum request size", range(min = 4096, max = 33_554_432))]
    pub max_body_bytes: usize,
    /// Longer text fields of a finding are cut to this many characters, and the payload
    /// lists them.
    #[serde(default = "default_max_field_chars")]
    #[schemars(title = "Maximum field length", range(min = 1024, max = 1_048_576))]
    pub max_field_chars: usize,
    /// Upper bound on the Retry-After the endpoint may ask for. At most 24h.
    #[serde(default = "default_max_retry_after")]
    #[schemars(title = "Maximum Retry-After")]
    pub max_retry_after: ConfigDuration,
    /// Path to a PEM bundle of the only CAs trusted for this endpoint, instead of the
    /// operating system's store. Only with an https endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<PathBuf>,
    /// What this output may receive.
    #[serde(default)]
    #[schemars(title = "Redaction")]
    pub redaction: RedactionPolicy,
}

impl fmt::Debug for WebhookSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSinkConfig")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field(
                "endpoint",
                &format_args!("{} (path redacted)", origin_of(&self.endpoint)),
            )
            .field("min_severity", &self.min_severity)
            .field("signing_secrets", &self.signing_secrets)
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_concurrency", &self.max_concurrency)
            .field("rate_limit", &self.rate_limit)
            .field("queue_timeout", &self.queue_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_field_chars", &self.max_field_chars)
            .field("max_retry_after", &self.max_retry_after)
            .field("ca_file", &self.ca_file)
            .field("redaction", &self.redaction)
            .finish()
    }
}

impl WebhookSinkConfig {
    /// A config with defaults for everything but the essentials.
    pub fn new(id: SinkId, endpoint: impl Into<String>, signing_secret: SecretRef) -> Self {
        Self {
            id,
            kind: KIND.to_owned(),
            endpoint: endpoint.into(),
            min_severity: None,
            signing_secrets: vec![signing_secret],
            timeout: default_timeout(),
            connect_timeout: default_connect_timeout(),
            max_concurrency: default_max_concurrency(),
            rate_limit: default_rate_limit(),
            queue_timeout: None,
            max_response_bytes: default_max_response_bytes(),
            max_body_bytes: default_max_body_bytes(),
            max_field_chars: default_max_field_chars(),
            max_retry_after: default_max_retry_after(),
            ca_file: None,
            redaction: RedactionPolicy::default(),
        }
    }

    fn section(&self) -> String {
        format!("outputs[{}]", self.id)
    }

    /// The transport settings, for [`Endpoint`].
    pub fn http_settings(&self) -> HttpSettings {
        HttpSettings {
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

    /// Checks everything that does not need the egress policy.
    pub fn validate(&self) -> Result<Url, ConfigError> {
        let section = self.section();
        let err = |field: &str, msg: &str| ConfigError::new(&section, field, msg);
        if self.kind != KIND {
            return Err(err("type", "must be \"webhook\" for this adapter"));
        }
        let url = parse_endpoint(&section, "endpoint", &self.endpoint)?;
        if self.signing_secrets.is_empty() {
            return Err(err(
                "signing_secrets",
                "at least one signing secret reference is required (spec 15: signed webhooks)",
            ));
        }
        if self.signing_secrets.len() > 2 {
            return Err(err(
                "signing_secrets",
                "at most two secrets (current and next, during rotation)",
            ));
        }
        if self.signing_secrets.len() == 2 && self.signing_secrets[0] == self.signing_secrets[1] {
            return Err(err("signing_secrets", "the two secrets must differ"));
        }
        self.http_settings().validate(&section)?;
        if !(4 * 1024..=32 * 1024 * 1024).contains(&self.max_body_bytes) {
            return Err(err("max_body_bytes", "must be between 4096 and 33554432"));
        }
        if !(1024..=1024 * 1024).contains(&self.max_field_chars) {
            return Err(err(
                "max_field_chars",
                "must be between 1024 and 1048576 (identifiers are never truncated)",
            ));
        }
        Ok(url)
    }
}

pub struct WebhookSink {
    config: WebhookSinkConfig,
    endpoint: Endpoint,
    deps: SinkDeps,
}

impl fmt::Debug for WebhookSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSink")
            .field("config", &self.config)
            .field("destination", &self.endpoint.destination().origin())
            .finish_non_exhaustive()
    }
}

impl WebhookSink {
    pub fn new(config: WebhookSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let url = config.validate()?;
        let endpoint = Endpoint::new(
            &config.section(),
            "endpoint",
            config.id.as_str(),
            url,
            config.http_settings(),
            &deps.egress,
        )?;
        Ok(Self {
            config,
            endpoint,
            deps,
        })
    }

    /// Deserialises an `outputs` entry (e.g. from YAML converted to JSON) and builds the sink.
    pub fn from_value(value: serde_json::Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &WebhookSinkConfig {
        &self.config
    }

    /// Static description for the dashboard and the egress audit.
    pub fn describe(&self) -> SinkDescription {
        let d = self.endpoint.destination();
        SinkDescription {
            id: self.config.id.clone(),
            kind: KIND,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: d.leaves_trust_boundary(),
            max_classification: self.config.redaction.max_classification,
            on_exceed: self.config.redaction.on_exceed,
            signed: true,
        }
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.endpoint.check_health().await?;
        self.signing_keys().await.map(|_| ())
    }

    fn secret_use(&self) -> crate::secret::SecretUse {
        crate::secret::SecretUse::new(
            "output",
            self.config.id.as_str(),
            Some(self.endpoint.destination().origin()),
        )
    }

    async fn signing_keys(&self) -> Result<Vec<SigningKey>, SinkError> {
        let mut keys = Vec::with_capacity(self.config.signing_secrets.len());
        for r in &self.config.signing_secrets {
            let value = resolve_secret_for(
                &*self.deps.secrets,
                r,
                "signing_secrets",
                &self.secret_use(),
            )
            .await?;
            let key = SigningKey::from_secret(value.expose()).map_err(|e| {
                SinkError::Permanent(format!("signing_secrets: secret {r} is unusable: {e}"))
            })?;
            keys.push(key);
        }
        Ok(keys)
    }

    fn headers(
        &self,
        req: &DeliveryRequest,
        timestamp: i64,
        signature: &str,
    ) -> Result<HeaderMap, SinkError> {
        let mut h = HeaderMap::new();
        let event_id = token_header(&req.event_id).ok_or_else(|| {
            SinkError::Permanent("invalid delivery request: event_id is not header-safe".into())
        })?;
        let sig = HeaderValue::from_str(signature)
            .map_err(|_| SinkError::Permanent("signature is not a valid header value".into()))?;
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(payload::CONTENT_TYPE),
        );
        h.insert(ACCEPT, HeaderValue::from_static("*/*"));
        h.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        h.insert(HeaderName::from_static(signing::HEADER_ID), event_id);
        h.insert(
            HeaderName::from_static(signing::HEADER_TIMESTAMP),
            HeaderValue::from(timestamp),
        );
        h.insert(HeaderName::from_static(signing::HEADER_SIGNATURE), sig);
        h.insert(
            HeaderName::from_static(HEADER_IDEMPOTENCY_KEY),
            percent_encode_header(req.idempotency_key.as_str()),
        );
        h.insert(
            HeaderName::from_static(HEADER_EVENT_TYPE),
            HeaderValue::from_static(payload::event_type_name(req.event_type)),
        );
        h.insert(
            HeaderName::from_static(HEADER_ATTEMPT),
            HeaderValue::from(req.attempt),
        );
        h.insert(
            HeaderName::from_static(HEADER_TEST),
            HeaderValue::from_static(if req.synthetic_test { "true" } else { "false" }),
        );
        Ok(h)
    }

    async fn send(
        &self,
        req: &DeliveryRequest,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<DeliveryReceipt, SinkError> {
        let resp = self
            .endpoint
            .post(self.endpoint.url(), headers, body)
            .await?;
        let status = resp.status;
        let code = status.as_u16();
        let reason = status.canonical_reason().unwrap_or("");
        match classify_status(status) {
            StatusClass::Success => {
                let mut receipt = parse_receipt(&resp.body, resp.over_limit);
                let mut detail = format!("HTTP {code}");
                if resp.over_limit {
                    detail.push_str("; response body over max_response_bytes, ignored");
                }
                receipt.detail = Some(detail);
                Ok(receipt)
            }
            StatusClass::Redirect => Err(SinkError::Permanent(format!(
                "destination answered HTTP {code} {reason} (a redirect); redirects are not \
                 followed: configure the final URL as the endpoint"
            ))),
            StatusClass::Retryable => Err(SinkError::Retryable {
                message: format!(
                    "destination answered HTTP {code} {reason}{}",
                    snippet(&resp.body)
                ),
                retry_after: self.endpoint.retry_after(&resp, req.now),
            }),
            StatusClass::Permanent => Err(SinkError::Permanent(format!(
                "destination rejected the delivery: HTTP {code} {reason}{}",
                snippet(&resp.body)
            ))),
        }
    }
}

pub(crate) fn snippet(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    format!(": {}", printable(&String::from_utf8_lossy(bytes), 200))
}

/// Reads `{"id"|"external_id": ..., "url"|"external_url": ...}` from an untrusted 2xx body.
fn parse_receipt(bytes: &[u8], over_limit: bool) -> DeliveryReceipt {
    let mut receipt = DeliveryReceipt {
        external_id: None,
        external_url: None,
        detail: None,
    };
    if over_limit || bytes.is_empty() {
        return receipt;
    }
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice::<serde_json::Value>(bytes)
    else {
        return receipt;
    };
    let pick = |keys: [&str; 2]| {
        keys.iter().find_map(|k| match obj.get(*k) {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            _ => None,
        })
    };
    receipt.external_id = pick(["external_id", "id"])
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control));
    receipt.external_url = pick(["external_url", "url"]).filter(|s| {
        s.len() <= 2048
            && Url::parse(s).is_ok_and(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.username().is_empty()
                    && u.password().is_none()
            })
    });
    receipt
}

#[async_trait]
impl Sink for WebhookSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        check_addressed(request, &self.config.id)?;
        if self.endpoint.is_cancelled() {
            return Err(SinkError::Retryable {
                message: "delivery cancelled (shutdown)".into(),
                retry_after: None,
            });
        }
        let limits = PayloadLimits {
            max_field_chars: self.config.max_field_chars,
            max_body_bytes: self.config.max_body_bytes,
        };
        let encoded = encode_finding_event(request, &self.config.redaction, &limits)
            .map_err(payload_error)?;
        let keys = self.signing_keys().await?;
        let timestamp = request.now.timestamp();
        let signature =
            signing::signature_header(&keys, &request.event_id, timestamp, &encoded.body);
        drop(keys);
        let headers = self.headers(request, timestamp, &signature)?;

        let result = self.send(request, headers, encoded.body).await;
        match &result {
            Ok(r) => tracing::debug!(
                output = %self.config.id,
                event_id = %request.event_id,
                attempt = request.attempt,
                redacted = encoded.redacted,
                detail = r.detail.as_deref().unwrap_or(""),
                "webhook delivered"
            ),
            Err(e) => tracing::debug!(
                output = %self.config.id,
                event_id = %request.event_id,
                attempt = request.attempt,
                error = %e,
                "webhook delivery failed"
            ),
        }
        result
    }
}
