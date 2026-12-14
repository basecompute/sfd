//! Syslog output: RFC 5424 messages over TLS (RFC 5425), TCP (RFC 6587) or UDP (RFC 5426), with a
//! JSON or CEF body, so QRadar, ArcSight or any SIEM can take findings.

use async_trait::async_trait;
use chrono::SecondsFormat;
use serde_json::Value;
use sfd_contracts::{Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::common::{Lifecycle, cut, lifecycle};
use super::socket::{SocketEndpoint, SocketSettings, io_error};
use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::egress::Transport;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, check_addressed, parse_output, payload_error};
use crate::payload::{PreparedFinding, RedactionPolicy, event_data, prepare_finding};

pub const KIND: &str = "syslog";
/// RFC 5612 documentation enterprise number, the conventional default for private SD-IDs.
pub const DEFAULT_SD_ID: &str = "sfd@32473";
pub const CEF_VENDOR: &str = "Superfluid Defence";
pub const CEF_PRODUCT: &str = "SFD";

/// How messages travel.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SyslogTransport {
    /// TLS over TCP (RFC 5425), port 6514 by default.
    #[default]
    Tls,
    /// Plain TCP (RFC 6587), port 601 by default. Needs allow_plaintext off loopback.
    Tcp,
    /// UDP (RFC 5426), port 514 by default; no delivery guarantee. Needs allow_plaintext off
    /// loopback.
    Udp,
}

/// The message body.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFormat {
    /// The versioned finding event as one line of JSON.
    #[default]
    Json,
    /// ArcSight Common Event Format.
    Cef,
}

/// Syslog facility (RFC 5424 §6.2.1).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    Kern,
    User,
    Mail,
    Daemon,
    Auth,
    Syslog,
    Lpr,
    News,
    Uucp,
    Cron,
    Authpriv,
    Ftp,
    Ntp,
    Audit,
    Alert,
    Clock,
    Local0,
    Local1,
    Local2,
    Local3,
    #[default]
    Local4,
    Local5,
    Local6,
    Local7,
}

impl SyslogFacility {
    pub fn code(self) -> u8 {
        self as u8
    }
}

fn default_true_tls() -> SyslogTransport {
    SyslogTransport::Tls
}
fn default_app_name() -> String {
    "sfd".into()
}
fn default_sd_id() -> String {
    DEFAULT_SD_ID.into()
}
fn default_max_message_bytes() -> usize {
    8192
}
fn default_max_field_chars() -> usize {
    2048
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 6000,
        burst: 100,
    })
}

/// One `outputs` entry with `type: syslog`.
///
/// ```yaml
/// - id: siem-syslog
///   type: syslog
///   host: siem.internal
///   transport: tls        # tls (default, 6514), tcp (601) or udp (514)
///   format: cef           # json (default) or cef
/// ```
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Syslog output",
    description = "One RFC 5424 syslog message per finding revision, JSON or CEF, over TLS, TCP or UDP, for QRadar, ArcSight or any SIEM."
)]
pub struct SyslogSinkConfig {
    #[schemars(schema_with = "crate::schema::sink_id")]
    pub id: SinkId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "type_schema")]
    pub kind: String,
    /// Collector host name or IP address. The egress policy must allow it for transport
    /// syslog on the port.
    #[schemars(title = "Host", length(min = 1, max = 253), example = &"siem.internal")]
    pub host: String,
    /// Port (default 6514 for tls, 601 for tcp, 514 for udp).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Port", range(min = 1, max = 65535))]
    pub port: Option<u16>,
    /// tls (default), tcp or udp.
    #[serde(default = "default_true_tls")]
    #[schemars(title = "Transport")]
    pub transport: SyslogTransport,
    /// json (default) or cef.
    #[serde(default)]
    #[schemars(title = "Format")]
    pub format: SyslogFormat,
    /// Facility (default local4).
    #[serde(default)]
    #[schemars(title = "Facility")]
    pub facility: SyslogFacility,
    /// HOSTNAME field (default: the SFD deployment id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Hostname", length(min = 1, max = 255))]
    pub hostname: Option<String>,
    /// APP-NAME field.
    #[serde(default = "default_app_name")]
    #[schemars(title = "App name", length(min = 1, max = 48))]
    pub app_name: String,
    /// Structured-data ID (name@private-enterprise-number).
    #[serde(default = "default_sd_id")]
    #[schemars(title = "Structured data ID", length(min = 1, max = 32))]
    pub sd_id: String,
    /// Largest message (bytes, before framing); a larger one fails permanently.
    #[serde(default = "default_max_message_bytes")]
    #[schemars(title = "Maximum message size", range(min = 480, max = 1_048_576))]
    pub max_message_bytes: usize,
    /// Longest text field before it is cut.
    #[serde(default = "default_max_field_chars")]
    #[schemars(title = "Maximum field length", range(min = 64, max = 65536))]
    pub max_field_chars: usize,
    /// PEM bundle of the only CAs trusted for this collector (tls only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<std::path::PathBuf>,
    /// Only findings at or above this severity are routed here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Minimum severity")]
    pub min_severity: Option<Severity>,
    #[serde(default = "crate::outbound::default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    #[serde(default = "crate::outbound::default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    #[serde(default = "crate::outbound::default_max_concurrency")]
    #[schemars(title = "Concurrent connections", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    #[serde(default = "default_rate_limit")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// What this output may receive.
    #[serde(default)]
    #[schemars(title = "Redaction")]
    pub redaction: RedactionPolicy,
}

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "syslog", "title": "Type"})
}

fn printusascii(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (33..=126).contains(&b))
}

fn sd_name(s: &str) -> bool {
    printusascii(s, 32) && !s.contains(['=', ']', '"'])
}

impl SyslogSinkConfig {
    pub fn section(&self) -> String {
        format!("outputs[{}]", self.id)
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or(match self.transport {
            SyslogTransport::Tls => 6514,
            SyslogTransport::Tcp => 601,
            SyslogTransport::Udp => 514,
        })
    }

    fn settings(&self) -> SocketSettings {
        SocketSettings {
            timeout: self.timeout.0,
            connect_timeout: self.connect_timeout.0,
            max_concurrency: self.max_concurrency,
            rate_limit: self.rate_limit,
            queue_timeout: self.queue_timeout.map(|q| q.0),
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let section = self.section();
        if self.kind != KIND {
            return Err(ConfigError::new(
                &section,
                "type",
                "must be \"syslog\" for this adapter",
            ));
        }
        if self.port == Some(0) {
            return Err(ConfigError::new(&section, "port", "must be 1-65535"));
        }
        if let Some(h) = &self.hostname
            && !printusascii(h, 255)
        {
            return Err(ConfigError::new(
                &section,
                "hostname",
                "must be 1-255 printable ASCII characters without spaces",
            ));
        }
        if !printusascii(&self.app_name, 48) {
            return Err(ConfigError::new(
                &section,
                "app_name",
                "must be 1-48 printable ASCII characters without spaces",
            ));
        }
        let sd_ok = match self.sd_id.split_once('@') {
            Some((name, pen)) => {
                sd_name(&self.sd_id)
                    && !name.is_empty()
                    && !pen.is_empty()
                    && pen
                        .split('.')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            }
            None => false,
        };
        if !sd_ok {
            return Err(ConfigError::new(
                &section,
                "sd_id",
                "must be name@enterprise-number, e.g. sfd@32473",
            ));
        }
        if !(480..=1_048_576).contains(&self.max_message_bytes) {
            return Err(ConfigError::new(
                &section,
                "max_message_bytes",
                "must be between 480 and 1048576",
            ));
        }
        if self.transport == SyslogTransport::Udp && self.max_message_bytes > 65_000 {
            return Err(ConfigError::new(
                &section,
                "max_message_bytes",
                "must be at most 65000 over udp",
            ));
        }
        if !(64..=65536).contains(&self.max_field_chars) {
            return Err(ConfigError::new(
                &section,
                "max_field_chars",
                "must be between 64 and 65536",
            ));
        }
        Ok(())
    }
}

/// Syslog severity for a delivery.
pub fn syslog_severity(req: &DeliveryRequest) -> u8 {
    if lifecycle(req) == Lifecycle::Resolve {
        return 6;
    }
    match req.finding.severity {
        Severity::Critical => 2,
        Severity::High => 3,
        Severity::Medium => 4,
        Severity::Low => 5,
        Severity::Info => 6,
    }
}

/// CEF severity (0-10) for a finding severity.
pub fn cef_severity(s: Severity) -> u8 {
    match s {
        Severity::Critical => 10,
        Severity::High => 8,
        Severity::Medium => 5,
        Severity::Low => 3,
        Severity::Info => 1,
    }
}

/// An RFC 5424 PARAM-VALUE: `"`, `\` and `]` escaped; neutralised to one line.
pub fn sd_value(s: &str) -> String {
    let clean = crate::text::sanitize(s, false);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        if matches!(c, '"' | '\\' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A CEF header field: `\` and `|` escaped; one line.
pub fn cef_header(s: &str) -> String {
    let clean = crate::text::sanitize(s, false);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A CEF extension value: `\` and `=` escaped, line breaks written as `\n` and `\r`.
pub fn cef_value(s: &str) -> String {
    let clean = crate::text::sanitize(s, true);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn printable_id(s: &str, max: usize) -> String {
    let p: String = s
        .chars()
        .filter(|c| (' '..='~').contains(c) && *c != ' ')
        .take(max)
        .collect();
    if p.is_empty() { "-".into() } else { p }
}

#[derive(Debug)]
pub struct SyslogSink {
    config: SyslogSinkConfig,
    endpoint: SocketEndpoint,
}

impl SyslogSink {
    pub fn new(config: SyslogSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        config.validate()?;
        let section = config.section();
        let tls = config.transport == SyslogTransport::Tls;
        let endpoint = SocketEndpoint::new(
            &section,
            "host",
            &config.id,
            KIND,
            &config.host,
            config.port(),
            Transport::syslog(tls),
            tls,
            config.ca_file.as_deref(),
            config.settings(),
            &deps.egress,
        )?;
        Ok(Self { config, endpoint })
    }

    pub fn from_value(value: Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &SyslogSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.endpoint.describe(
            self.config.redaction.max_classification,
            self.config.redaction.on_exceed,
            false,
        )
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.endpoint.approve().await.map(drop)
    }

    fn prepare(&self, req: &DeliveryRequest) -> Result<PreparedFinding, SinkError> {
        check_addressed(req, &self.config.id)?;
        if self.endpoint.is_cancelled() {
            return Err(SinkError::Retryable {
                message: "delivery cancelled (shutdown)".into(),
                retry_after: None,
            });
        }
        prepare_finding(req, &self.config.redaction, self.config.max_field_chars)
            .map_err(payload_error)
    }

    /// The RFC 5424 message for a delivery (without framing).
    pub fn render(&self, req: &DeliveryRequest) -> Result<String, SinkError> {
        let prepared = self.prepare(req)?;
        let f = &req.finding;
        let pri = u16::from(self.config.facility.code()) * 8 + u16::from(syslog_severity(req));
        let at = f.updated_at.unwrap_or(f.created_at);
        let timestamp = at.to_rfc3339_opts(SecondsFormat::Millis, true);
        let hostname = match &self.config.hostname {
            Some(h) => h.clone(),
            None => printable_id(&req.origin.deployment_id, 255),
        };
        let msgid = crate::payload::event_type_name(req.event_type);
        let sd = format!(
            "[{} event_id=\"{}\" finding_id=\"{}\" revision=\"{}\" severity=\"{}\" status=\"{}\" tenant=\"{}\" test=\"{}\"]",
            self.config.sd_id,
            sd_value(&req.event_id),
            sd_value(f.finding_id.as_str()),
            f.revision,
            f.severity.as_str(),
            f.status.as_str(),
            sd_value(req.tenant.as_str()),
            req.synthetic_test,
        );
        let body = match self.config.format {
            SyslogFormat::Json => serde_json::to_string(&event_data(req, prepared))
                .map_err(|e| SinkError::Permanent(format!("event does not serialise: {e}")))?,
            SyslogFormat::Cef => self.cef(req, &prepared),
        };
        let msg = format!(
            "<{pri}>1 {timestamp} {hostname} {} - {msgid} {sd} {body}",
            self.config.app_name
        );
        if msg.len() > self.config.max_message_bytes {
            return Err(SinkError::Permanent(format!(
                "the syslog message is {} bytes, over this output's max_message_bytes ({})",
                msg.len(),
                self.config.max_message_bytes
            )));
        }
        Ok(msg)
    }

    fn cef(&self, req: &DeliveryRequest, prepared: &PreparedFinding) -> String {
        let f = &req.finding;
        let max = self.config.max_field_chars;
        let title = prepared.str_field("title").unwrap_or("(no title)");
        let header = [
            "CEF:0".to_owned(),
            cef_header(CEF_VENDOR),
            cef_header(CEF_PRODUCT),
            cef_header(env!("CARGO_PKG_VERSION")),
            cef_header(f.finding_type.as_str()),
            cef_header(&cut(title, 512)),
            cef_severity(f.severity).to_string(),
        ]
        .join("|");
        let at = f.updated_at.unwrap_or(f.created_at);
        let entities: Vec<String> = prepared
            .array_field("entities")
            .iter()
            .take(20)
            .map(|e| {
                format!(
                    "{}:{}",
                    e.get("type").and_then(Value::as_str).unwrap_or("?"),
                    e.get("id").and_then(Value::as_str).unwrap_or("?")
                )
            })
            .collect();
        let mut ext: Vec<(&str, String)> = vec![
            ("rt", at.timestamp_millis().to_string()),
            ("externalId", f.finding_id.to_string()),
            ("cat", f.pack_id.to_string()),
            (
                "act",
                crate::payload::event_type_name(req.event_type).to_owned(),
            ),
            ("cn1Label", "revision".into()),
            ("cn1", f.revision.to_string()),
            ("cs1Label", "status".into()),
            ("cs1", f.status.as_str().into()),
            ("cs2Label", "confidence".into()),
            ("cs2", f.confidence.level.as_str().into()),
            ("cs3Label", "analysisState".into()),
            (
                "cs3",
                prepared
                    .finding
                    .get("analysis_state")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into(),
            ),
            ("cs4Label", "eventId".into()),
            ("cs4", req.event_id.clone()),
            ("cs5Label", "entities".into()),
            ("cs5", cut(&entities.join(", "), max)),
            ("cs6Label", "deployment".into()),
            ("cs6", req.origin.deployment_id.clone()),
        ];
        if let Some(s) = prepared.str_field("summary") {
            ext.push(("msg", cut(s, max)));
        }
        if let Some(r) = prepared.redaction.reason() {
            ext.push(("reason", format!("redacted: {r}")));
        }
        let ext: Vec<String> = ext
            .into_iter()
            .map(|(k, v)| format!("{k}={}", cef_value(&v)))
            .collect();
        format!("{header}|{}", ext.join(" "))
    }

    async fn send(&self, msg: &str) -> Result<(), SinkError> {
        let origin = self.endpoint.destination().origin();
        match self.config.transport {
            SyslogTransport::Udp => {
                let sock = self.endpoint.connect_udp().await?;
                sock.send(msg.as_bytes())
                    .await
                    .map_err(|e| io_error(&format!("sending to {origin}"), &e))?;
            }
            t => {
                let mut stream = self.endpoint.connect(t == SyslogTransport::Tls).await?;
                let frame = format!("{} {msg}", msg.len());
                stream
                    .write_all(frame.as_bytes())
                    .await
                    .map_err(|e| io_error(&format!("writing to {origin}"), &e))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| io_error(&format!("writing to {origin}"), &e))?;
                let _ = stream.shutdown().await;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Sink for SyslogSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let msg = self.render(req)?;
        let _permit = self.endpoint.permit().await?;
        let origin = self.endpoint.destination().origin();
        tokio::time::timeout(self.config.timeout.0, self.send(&msg))
            .await
            .map_err(|_| SinkError::Retryable {
                message: format!(
                    "sending to {origin} timed out after {}",
                    self.config.timeout
                ),
                retry_after: None,
            })??;
        tracing::debug!(output = %self.config.id, kind = KIND, bytes = msg.len(), "syslog message sent");
        Ok(DeliveryReceipt {
            external_id: None,
            external_url: None,
            detail: Some(format!(
                "{} bytes sent to {origin} ({})",
                msg.len(),
                match self.config.format {
                    SyslogFormat::Json => "json",
                    SyslogFormat::Cef => "cef",
                }
            )),
        })
    }
}
