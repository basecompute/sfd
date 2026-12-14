//! Splunk sink: HTTP Event Collector
//! (<https://docs.splunk.com/Documentation/Splunk/latest/Data/HECRESTendpoints>).

use async_trait::async_trait;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::{Value, json};
use sfd_contracts::{EffectiveClassification, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, check_text, http_sink_config, json_body, parse_base_url,
    sensitive_header,
};
use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{RedactionAction, RedactionPolicy, event_data};
use crate::secret::SecretRef;

pub const KIND: &str = "splunk";
pub const EVENT_PATH: &str = "/services/collector/event";
pub const ACK_PATH: &str = "/services/collector/ack";
pub const CHANNEL_HEADER: &str = "x-splunk-request-channel";

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "splunk", "title": "Type"})
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 600,
        burst: 50,
    })
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Internal,
        on_exceed: RedactionAction::Omit,
    }
}
fn default_max_body_bytes() -> usize {
    1024 * 1024
}
fn default_source() -> String {
    "sfd".into()
}
fn default_sourcetype() -> String {
    "sfd:finding".into()
}
fn default_ack_timeout() -> ConfigDuration {
    ConfigDuration::secs(10)
}

http_sink_config! {
    /// One `outputs` entry with `type: splunk`.
    ///
    /// ```yaml
    /// - id: siem
    ///   type: splunk
    ///   endpoint: https://splunk.internal:8088
    ///   token: secret://splunk-hec-token
    ///   index: security
    /// ```
    #[schemars(
        title = "Splunk HTTP Event Collector output",
        description = "One event per finding revision into a Splunk index through the HTTP Event Collector."
    )]
    pub struct SplunkSinkConfig {
        /// HEC base URL (scheme, host, port; usually port 8088). The egress policy must allow it.
        #[schemars(title = "HEC URL", length(min = 1), example = &"https://splunk.internal:8088")]
        pub endpoint: String,
        /// Reference to the HEC token.
        #[schemars(title = "HEC token")]
        pub token: SecretRef,
        /// Target index (the token's default index if omitted; the token must allow it).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Index", regex(pattern = r"^[a-z0-9_][a-z0-9_-]{0,79}$"))]
        pub index: Option<String>,
        /// Event source.
        #[serde(default = "default_source")]
        #[schemars(title = "Source", length(min = 1, max = 255))]
        pub source: String,
        /// Event sourcetype.
        #[serde(default = "default_sourcetype")]
        #[schemars(title = "Sourcetype", length(min = 1, max = 255))]
        pub sourcetype: String,
        /// Event host (default: the SFD deployment id).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Host", length(min = 1, max = 255))]
        pub host: Option<String>,
        /// Wait for indexer acknowledgement (the token must have it enabled).
        #[serde(default)]
        #[schemars(title = "Indexer acknowledgement")]
        pub indexer_ack: bool,
        /// Request channel (a GUID) for indexer acknowledgement; required with indexer_ack.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(
            title = "Acknowledgement channel",
            regex(pattern = r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
        )]
        pub ack_channel: Option<String>,
        /// How long to wait for indexer acknowledgement before retrying the delivery.
        #[serde(default = "default_ack_timeout")]
        #[schemars(title = "Acknowledgement timeout")]
        pub ack_timeout: ConfigDuration,
    }
}

fn valid_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl SplunkSinkConfig {
    pub fn validate(&self) -> Result<Url, ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let url = parse_base_url(&section, "endpoint", &self.endpoint)?;
        if let Some(i) = &self.index {
            let ok = !i.is_empty()
                && i.len() <= 80
                && !i.starts_with('-')
                && i.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                });
            if !ok {
                return Err(ConfigError::new(
                    &section,
                    "index",
                    "must be a Splunk index name: lower-case letters, digits, _ and -",
                ));
            }
        }
        check_text(&section, "source", &self.source, 255)?;
        check_text(&section, "sourcetype", &self.sourcetype, 255)?;
        if let Some(h) = &self.host {
            check_text(&section, "host", h, 255)?;
        }
        match (&self.ack_channel, self.indexer_ack) {
            (Some(c), _) if !valid_guid(c) => {
                return Err(ConfigError::new(&section, "ack_channel", "must be a GUID"));
            }
            (None, true) => {
                return Err(ConfigError::new(
                    &section,
                    "ack_channel",
                    "is required when indexer_ack is true",
                ));
            }
            _ => {}
        }
        if self.ack_timeout.0 < Duration::from_millis(100)
            || self.ack_timeout.0 > Duration::from_secs(300)
        {
            return Err(ConfigError::new(
                &section,
                "ack_timeout",
                "must be between 100ms and 300s",
            ));
        }
        Ok(url)
    }
}

#[derive(Debug)]
pub struct SplunkSink {
    config: SplunkSinkConfig,
    core: HttpSinkCore,
}

fn reason(v: &Value) -> Option<String> {
    let text = v.get("text").and_then(Value::as_str)?;
    Some(match v.get("code").and_then(Value::as_i64) {
        Some(c) => format!("{text} (code {c})"),
        None => text.to_owned(),
    })
}

impl SplunkSink {
    pub fn new(config: SplunkSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let url = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "endpoint",
                id: &config.id,
                kind: KIND,
                vendor: "Splunk",
                url,
                settings: config.http_settings(),
                redaction: config.redaction,
                max_body_bytes: config.max_body_bytes,
                saas: false,
            },
            deps,
        )?;
        Ok(Self { config, core })
    }

    pub fn from_value(value: Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.core.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &SplunkSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.core
            .check_health(&[(&self.config.token, "token")])
            .await
    }

    /// The HEC event for a delivery.
    pub fn render(&self, req: &DeliveryRequest) -> Result<Value, SinkError> {
        let prepared = self.core.prepare(req, 8 * 1024)?;
        let f = &req.finding;
        let at = f.updated_at.unwrap_or(f.created_at);
        let time = at.timestamp_millis() as f64 / 1000.0;
        let mut event = json!({
            "time": time,
            "source": self.config.source,
            "sourcetype": self.config.sourcetype,
            "host": self.config.host.clone().unwrap_or_else(|| req.origin.deployment_id.clone()),
            "event": event_data(req, prepared),
            "fields": {
                "sfd_event_id": req.event_id,
                "sfd_event_type": crate::payload::event_type_name(req.event_type),
                "sfd_finding_id": f.finding_id.as_str(),
                "sfd_revision": f.revision.to_string(),
                "sfd_severity": f.severity.as_str(),
                "sfd_status": f.status.as_str(),
                "sfd_test": req.synthetic_test.to_string(),
            },
        });
        if let (Some(i), Some(obj)) = (&self.config.index, event.as_object_mut()) {
            obj.insert("index".into(), json!(i));
        }
        Ok(event)
    }

    async fn wait_for_ack(
        &self,
        ack_id: u64,
        headers: &HeaderMap,
        req: &DeliveryRequest,
        token: &crate::secret::SecretBytes,
    ) -> Result<(), SinkError> {
        let channel = self.config.ack_channel.as_deref().unwrap_or_default();
        let url = self.core.url(ACK_PATH, &[("channel", channel)]);
        let deadline = tokio::time::Instant::now() + self.config.ack_timeout.0;
        loop {
            let resp = self
                .core
                .send_json(
                    Method::POST,
                    &url,
                    headers.clone(),
                    &json!({"acks": [ack_id]}),
                )
                .await?;
            self.core.check(&resp, req.now, reason, &[token])?;
            let acked = json_body(&resp)
                .and_then(|v| {
                    v.pointer(&format!("/acks/{ack_id}"))
                        .and_then(Value::as_bool)
                })
                .unwrap_or(false);
            if acked {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SinkError::Retryable {
                    message: format!(
                        "Splunk did not acknowledge indexing (ackId {ack_id}) within {}",
                        self.config.ack_timeout
                    ),
                    retry_after: None,
                });
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[async_trait]
impl Sink for SplunkSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let event = self.render(req)?;
        let token = self.core.secret(&self.config.token, "token").await?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            sensitive_header("Splunk ", token.expose(), &self.config.token, "token")?,
        );
        if self.config.indexer_ack
            && let Some(c) = &self.config.ack_channel
        {
            headers.insert(
                HeaderName::from_static(CHANNEL_HEADER),
                HeaderValue::from_str(c)
                    .map_err(|_| SinkError::Permanent("invalid ack_channel".into()))?,
            );
        }
        let url = self.core.url(EVENT_PATH, &[]);
        let resp = self
            .core
            .send_json(Method::POST, &url, headers.clone(), &event)
            .await?;
        self.core.check(&resp, req.now, reason, &[&token])?;
        let body = json_body(&resp);
        if let Some(v) = &body
            && v.get("code")
                .and_then(Value::as_i64)
                .is_some_and(|c| c != 0)
        {
            return Err(SinkError::Permanent(format!(
                "Splunk rejected the event: {}",
                crate::http::printable(&reason(v).unwrap_or_default(), 300)
            )));
        }
        let mut detail = format!("indexed (HTTP {})", resp.status.as_u16());
        if self.config.indexer_ack {
            let ack_id = body
                .as_ref()
                .and_then(|v| v.get("ackId").and_then(Value::as_u64))
                .ok_or_else(|| SinkError::Retryable {
                    message: "Splunk returned no ackId although indexer_ack is on".into(),
                    retry_after: None,
                })?;
            self.wait_for_ack(ack_id, &headers, req, &token).await?;
            detail = format!("indexed and acknowledged (ackId {ack_id})");
        }
        Ok(DeliveryReceipt {
            external_id: None,
            external_url: None,
            detail: Some(detail),
        })
    }
}
