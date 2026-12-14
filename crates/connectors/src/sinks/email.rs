//! Email output: SMTP (RFC 5321) with STARTTLS (RFC 3207, the default) or implicit TLS (RFC 8314),
//! through the crate's own pinned socket and rustls (ring) config, certificate verification on.

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, FindingEventType, Sink, SinkError};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{cut, dashboard_link, parse_base_url, plain_text, scrub};
use super::socket::{SocketEndpoint, SocketSettings, Stream, io_error};
use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::egress::{AddressClass, Transport};
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, check_addressed, parse_output, payload_error};
use crate::payload::{PreparedFinding, RedactionAction, RedactionPolicy, prepare_finding};
use crate::secret::{SecretBytes, SecretRef, SecretUse};

pub const KIND: &str = "email";
const MAX_REPLY_LINES: usize = 200;
const MAX_LINE: usize = 4096;

/// How the connection is protected.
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
pub enum SmtpTls {
    /// Plain connection upgraded with STARTTLS (required, no fallback); port 587 by default.
    #[default]
    Starttls,
    /// TLS from the first byte (SMTPS); port 465 by default.
    Implicit,
    /// No TLS (port 25). Needs allow_plaintext off loopback; no credentials are sent.
    None,
}

/// SASL mechanism.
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
pub enum SmtpAuthMechanism {
    /// PLAIN if the server offers it, else LOGIN.
    #[default]
    Auto,
    Plain,
    Login,
}

fn default_subject_prefix() -> String {
    "[SFD]".into()
}
fn default_timeout() -> ConfigDuration {
    ConfigDuration::secs(30)
}
fn default_max_concurrency() -> u32 {
    2
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 60,
        burst: 10,
    })
}
fn default_max_message_bytes() -> usize {
    256 * 1024
}
fn default_max_field_chars() -> usize {
    4000
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Public,
        on_exceed: RedactionAction::Omit,
    }
}

/// One `outputs` entry with `type: email`.
///
/// ```yaml
/// - id: soc-mail
///   type: email
///   host: smtp.internal
///   from: sfd@acme.example
///   to: [soc@acme.example]
///   username: sfd@acme.example
///   password: secret://smtp-password
/// ```
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Email output",
    description = "Findings as email through an SMTP relay (STARTTLS or implicit TLS), one threaded message per event, to recipients fixed in configuration."
)]
pub struct EmailSinkConfig {
    #[schemars(schema_with = "crate::schema::sink_id")]
    pub id: SinkId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "type_schema")]
    pub kind: String,
    /// SMTP relay host. The egress policy must allow it for transport smtp on the port.
    #[schemars(title = "SMTP host", length(min = 1, max = 253), example = &"smtp.internal")]
    pub host: String,
    /// Port (default 587 for starttls, 465 for implicit, 25 for none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Port", range(min = 1, max = 65535))]
    pub port: Option<u16>,
    /// starttls (default), implicit or none.
    #[serde(default)]
    #[schemars(title = "TLS")]
    pub tls: SmtpTls,
    /// Sender address (envelope and From).
    #[schemars(title = "From", length(min = 3, max = 254), example = &"sfd@acme.example")]
    pub from: String,
    /// Sender display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "From name", length(min = 1, max = 64))]
    pub from_name: Option<String>,
    /// Recipients.
    #[schemars(
        title = "To",
        length(min = 1, max = 50),
        inner(length(min = 3, max = 254)),
        example = &["soc@acme.example"]
    )]
    pub to: Vec<String>,
    /// Copy recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(title = "Cc", length(max = 50), inner(length(min = 3, max = 254)))]
    pub cc: Vec<String>,
    /// SMTP AUTH user (with password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Username", length(min = 1, max = 256))]
    pub username: Option<String>,
    /// Reference to the SMTP AUTH password (with username).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Password")]
    pub password: Option<SecretRef>,
    /// auto (default), plain or login.
    #[serde(default)]
    #[schemars(title = "AUTH mechanism")]
    pub auth_mechanism: SmtpAuthMechanism,
    /// Name sent in EHLO (default: the sender's domain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "EHLO name", length(min = 1, max = 253))]
    pub helo_name: Option<String>,
    /// Subject prefix.
    #[serde(default = "default_subject_prefix")]
    #[schemars(title = "Subject prefix", length(max = 32))]
    pub subject_prefix: String,
    /// Base URL of the SFD dashboard; messages link to <base>/findings/<finding id>.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Dashboard URL", length(min = 1))]
    pub dashboard_base_url: Option<String>,
    /// Largest message in bytes; a larger one fails permanently before connecting.
    #[serde(default = "default_max_message_bytes")]
    #[schemars(title = "Maximum message size", range(min = 4096, max = 10_485_760))]
    pub max_message_bytes: usize,
    /// Longest text field before it is cut.
    #[serde(default = "default_max_field_chars")]
    #[schemars(title = "Maximum field length", range(min = 64, max = 65536))]
    pub max_field_chars: usize,
    /// PEM bundle of the only CAs trusted for the relay (with TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Minimum severity")]
    pub min_severity: Option<Severity>,
    /// Deadline for the whole SMTP session.
    #[serde(default = "default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    #[serde(default = "crate::outbound::default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    #[serde(default = "default_max_concurrency")]
    #[schemars(title = "Concurrent sessions", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    #[serde(default = "default_rate_limit")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// What this output may receive.
    #[serde(default = "default_redaction")]
    #[schemars(title = "Redaction")]
    pub redaction: RedactionPolicy,
}

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "email", "title": "Type"})
}

/// A strict addr-spec: dot-atom local part, LDH domain, ASCII, at most 254 characters.
pub fn valid_address(a: &str) -> bool {
    let Some((local, domain)) = a.rsplit_once('@') else {
        return false;
    };
    let atext = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(c);
    a.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && local
            .split('.')
            .all(|p| !p.is_empty() && p.chars().all(atext))
        && valid_domain(domain)
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

impl EmailSinkConfig {
    pub fn section(&self) -> String {
        format!("outputs[{}]", self.id)
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or(match self.tls {
            SmtpTls::Starttls => 587,
            SmtpTls::Implicit => 465,
            SmtpTls::None => 25,
        })
    }

    fn sender_domain(&self) -> &str {
        self.from
            .rsplit_once('@')
            .map(|(_, d)| d)
            .unwrap_or("invalid")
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

    pub fn validate(&self) -> Result<Option<Url>, ConfigError> {
        let section = self.section();
        let err = |f: &str, m: &str| ConfigError::new(&section, f, m.to_owned());
        if self.kind != KIND {
            return Err(err("type", "must be \"email\" for this adapter"));
        }
        if self.port == Some(0) {
            return Err(err("port", "must be 1-65535"));
        }
        if !valid_address(&self.from) {
            return Err(err("from", "must be a plain address like sfd@example.com"));
        }
        if self.to.is_empty() || self.to.len() > 50 || self.cc.len() > 50 {
            return Err(err("to", "1-50 recipients (and at most 50 cc)"));
        }
        for (f, list) in [("to", &self.to), ("cc", &self.cc)] {
            if let Some(bad) = list.iter().find(|a| !valid_address(a)) {
                return Err(ConfigError::new(
                    &section,
                    f,
                    format!(
                        "{:?} is not a plain address like soc@example.com",
                        crate::http::printable(bad, 64)
                    ),
                ));
            }
        }
        if let Some(n) = &self.from_name
            && (n.is_empty()
                || n.chars().count() > 64
                || n.chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '\\' | '<' | '>')))
        {
            return Err(err(
                "from_name",
                "must be 1-64 characters without control characters, quotes, \\ or <>",
            ));
        }
        if self.subject_prefix.chars().count() > 32
            || self.subject_prefix.chars().any(|c| c.is_control())
        {
            return Err(err(
                "subject_prefix",
                "must be at most 32 characters without control characters",
            ));
        }
        if let Some(h) = &self.helo_name
            && !valid_domain(h)
        {
            return Err(err("helo_name", "must be a domain name"));
        }
        match (&self.username, &self.password) {
            (Some(u), Some(_)) => {
                if u.is_empty() || u.len() > 256 || u.chars().any(|c| c.is_control()) {
                    return Err(err(
                        "username",
                        "must be 1-256 characters without control characters",
                    ));
                }
            }
            (None, None) => {}
            _ => return Err(err("password", "username and password are given together")),
        }
        if self.password.is_some() && self.tls == SmtpTls::None {
            return Err(err(
                "tls",
                "credentials are only sent over TLS: use starttls or implicit",
            ));
        }
        if !(4096..=10_485_760).contains(&self.max_message_bytes) {
            return Err(err(
                "max_message_bytes",
                "must be between 4096 and 10485760",
            ));
        }
        if !(64..=65536).contains(&self.max_field_chars) {
            return Err(err("max_field_chars", "must be between 64 and 65536"));
        }
        match &self.dashboard_base_url {
            None => Ok(None),
            Some(d) => Ok(Some(parse_base_url(&section, "dashboard_base_url", d)?)),
        }
    }
}

#[derive(Debug, Clone)]
struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        crate::http::printable(&self.lines.join(" "), 300)
    }
}

struct Session {
    stream: Option<Stream>,
    buf: Vec<u8>,
    origin: String,
    scrub: Vec<SecretBytes>,
}

impl Session {
    fn stream(&mut self) -> Result<&mut Stream, SinkError> {
        self.stream
            .as_mut()
            .ok_or_else(|| SinkError::Permanent("internal error: SMTP stream missing".into()))
    }

    async fn read_line(&mut self) -> Result<String, SinkError> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=i).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buf.len() > MAX_LINE {
                return Err(SinkError::Permanent(format!(
                    "SMTP server {} sent a reply line over {MAX_LINE} bytes",
                    self.origin
                )));
            }
            let mut tmp = [0u8; 2048];
            let origin = self.origin.clone();
            let n = self
                .stream()?
                .read(&mut tmp)
                .await
                .map_err(|e| io_error(&format!("reading from {origin}"), &e))?;
            if n == 0 {
                return Err(SinkError::Retryable {
                    message: format!("SMTP server {} closed the connection", self.origin),
                    retry_after: None,
                });
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn reply(&mut self) -> Result<Reply, SinkError> {
        let mut lines = vec![];
        loop {
            let line = self.read_line().await?;
            let bad = || {
                SinkError::Permanent(format!(
                    "SMTP server {} sent a malformed reply",
                    self.origin
                ))
            };
            if line.len() < 3 || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                return Err(bad());
            }
            let code: u16 = line[..3].parse().map_err(|_| bad())?;
            let sep = line.as_bytes().get(3).copied();
            lines.push(line.get(4..).unwrap_or("").to_owned());
            if lines.len() > MAX_REPLY_LINES {
                return Err(bad());
            }
            match sep {
                Some(b'-') => continue,
                None | Some(b' ') => return Ok(Reply { code, lines }),
                _ => return Err(bad()),
            }
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        let origin = self.origin.clone();
        let s = self.stream()?;
        s.write_all(bytes)
            .await
            .map_err(|e| io_error(&format!("writing to {origin}"), &e))?;
        s.flush()
            .await
            .map_err(|e| io_error(&format!("writing to {origin}"), &e))
    }

    async fn command(&mut self, line: &str) -> Result<Reply, SinkError> {
        if line.contains(['\r', '\n']) {
            return Err(SinkError::Permanent(
                "internal error: CR/LF in an SMTP command".into(),
            ));
        }
        self.send_raw(format!("{line}\r\n").as_bytes()).await?;
        self.reply().await
    }

    /// Fails unless the reply code is in `ok`: 4xx retryable, anything else permanent.
    fn expect(&self, r: &Reply, ok: &[u16], step: &str) -> Result<(), SinkError> {
        if ok.contains(&r.code) {
            return Ok(());
        }
        let scrub_refs: Vec<&SecretBytes> = self.scrub.iter().collect();
        let msg = format!(
            "SMTP server {} answered {} to {step}: {}",
            self.origin,
            r.code,
            crate::http::printable(&scrub(&r.text(), &scrub_refs), 300)
        );
        if (400..500).contains(&r.code) {
            Err(SinkError::Retryable {
                message: msg,
                retry_after: None,
            })
        } else {
            Err(SinkError::Permanent(msg))
        }
    }
}

fn extensions(r: &Reply) -> Vec<(String, Vec<String>)> {
    r.lines
        .iter()
        .skip(1)
        .map(|l| {
            let mut parts = l.split_whitespace();
            let kw = parts.next().unwrap_or("").to_ascii_uppercase();
            (kw, parts.map(|p| p.to_ascii_uppercase()).collect())
        })
        .collect()
}

fn has_ext(ext: &[(String, Vec<String>)], kw: &str) -> bool {
    ext.iter().any(|(k, _)| k == kw)
}

/// Text from a finding for an email body: neutralised, link schemes defanged.
pub fn mail_text(s: &str, keep_newlines: bool) -> String {
    crate::slack::defang(&crate::text::sanitize(s, keep_newlines))
}

/// HTML-escapes everything (`& < > " '`).
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn encode_header_text(s: &str) -> String {
    if s.len() <= 900 && s.chars().all(|c| (' '..='~').contains(&c)) && !s.contains("=?") {
        return s.to_owned();
    }
    let mut words = vec![];
    let mut chunk = String::new();
    for c in s.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", B64.encode(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", B64.encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

fn base64_lines(bytes: &[u8]) -> String {
    let enc = B64.encode(bytes);
    let mut out = String::with_capacity(enc.len() + enc.len() / 76 * 2 + 2);
    for (i, ch) in enc.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(ch).unwrap_or_default());
    }
    out
}

fn id_safe(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect();
    if t.is_empty() { "_".into() } else { t }
}

fn dot_stuff(msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 16);
    for line in msg.split("\r\n") {
        if line.starts_with('.') {
            out.push(b'.');
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[derive(Debug, Clone)]
pub struct RenderedEmail {
    pub headers: Vec<(String, String)>,
    pub text: String,
    pub html: String,
    pub message: String,
    pub thread_id: String,
}

#[derive(Debug)]
pub struct EmailSink {
    config: EmailSinkConfig,
    endpoint: SocketEndpoint,
    dashboard: Option<Url>,
    deps: SinkDeps,
}

impl EmailSink {
    pub fn new(config: EmailSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let dashboard = config.validate()?;
        let section = config.section();
        let tls = config.tls != SmtpTls::None;
        let endpoint = SocketEndpoint::new(
            &section,
            "host",
            &config.id,
            KIND,
            &config.host,
            config.port(),
            Transport::smtp(tls),
            tls,
            config.ca_file.as_deref(),
            config.settings(),
            &deps.egress,
        )?;
        Ok(Self {
            config,
            endpoint,
            dashboard,
            deps,
        })
    }

    pub fn from_value(value: Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &EmailSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.endpoint.describe(
            self.config.redaction.max_classification,
            self.config.redaction.on_exceed,
            true,
        )
    }

    fn secret_use(&self) -> SecretUse {
        SecretUse::new(
            "output",
            self.config.id.as_str(),
            Some(self.endpoint.destination().origin()),
        )
    }

    async fn password(&self) -> Result<Option<SecretBytes>, SinkError> {
        match &self.config.password {
            None => Ok(None),
            Some(r) => {
                self.endpoint.approve().await?;
                crate::outbound::resolve_secret_for(
                    &*self.deps.secrets,
                    r,
                    "password",
                    &self.secret_use(),
                )
                .await
                .map(Some)
            }
        }
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.endpoint.approve().await?;
        self.password().await.map(drop)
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

    /// The thread id of a finding: `<sfd.<finding id>@<sender domain>>`.
    pub fn thread_id(&self, req: &DeliveryRequest) -> String {
        format!(
            "<sfd.{}@{}>",
            id_safe(req.finding.finding_id.as_str(), 100),
            self.config.sender_domain()
        )
    }

    /// The email for a delivery.
    pub fn render(&self, req: &DeliveryRequest) -> Result<RenderedEmail, SinkError> {
        let prepared = self.prepare(req)?;
        let f = &req.finding;
        let thread = self.thread_id(req);
        let message_id = if req.event_type == FindingEventType::Created {
            thread.clone()
        } else {
            let h = sha2::Sha256::digest(req.event_id.as_bytes());
            let hex: String = h.iter().take(8).map(|b| format!("{b:02x}")).collect();
            format!(
                "<sfd.{}.{}.{hex}@{}>",
                id_safe(f.finding_id.as_str(), 100),
                f.revision,
                self.config.sender_domain()
            )
        };
        let state = match (super::common::lifecycle(req), req.event_type) {
            (super::common::Lifecycle::Resolve, _) => "Resolved",
            (_, FindingEventType::Created) => "New",
            _ => "Updated",
        };
        let title = prepared.str_field("title").unwrap_or("(no title)");
        let title = mail_text(
            title.trim_start_matches(crate::payload::TEST_TITLE_PREFIX),
            false,
        );
        let test = if req.synthetic_test {
            "[SFD TEST] "
        } else {
            ""
        };
        let prefix = if self.config.subject_prefix.is_empty() {
            String::new()
        } else {
            format!("{} ", self.config.subject_prefix)
        };
        let subject = cut(
            &format!(
                "{prefix}{test}{state}: [{}] {title}",
                f.severity.as_str().to_ascii_uppercase()
            ),
            250,
        );

        let mut text = format!(
            "{state} finding{}\n\n{title}\n\n",
            if req.synthetic_test {
                " (test notification)"
            } else {
                ""
            }
        );
        text.push_str(&mail_text(&plain_text(req, &prepared, 10), true));
        if let Some(l) = dashboard_link(self.dashboard.as_ref(), req) {
            text.push_str(&format!("\n\nOpen in SFD: {l}"));
        }
        text.push_str(
            "\n\n-- \nSent by Superfluid Defence. Recipients are set in the SFD configuration.\n",
        );
        let text = text.replace('\n', "\r\n");

        let mut html = String::from("<!DOCTYPE html><html><body>");
        html.push_str(&format!(
            "<h2>{}</h2>",
            html_escape(&format!("{test}{state}: {title}"))
        ));
        html.push_str(&format!(
            "<pre style=\"white-space:pre-wrap;font-family:sans-serif\">{}</pre>",
            html_escape(&mail_text(&plain_text(req, &prepared, 10), true))
        ));
        if let Some(l) = dashboard_link(self.dashboard.as_ref(), req) {
            html.push_str(&format!("<p><a href=\"{0}\">{0}</a></p>", html_escape(&l)));
        }
        html.push_str("</body></html>");

        let from = match &self.config.from_name {
            Some(n) if n.is_ascii() => format!("\"{n}\" <{}>", self.config.from),
            Some(n) => format!("{} <{}>", encode_header_text(n), self.config.from),
            None => self.config.from.clone(),
        };
        let boundary = {
            let h = sha2::Sha256::digest(format!("{}{}", req.event_id, f.revision).as_bytes());
            let hex: String = h.iter().take(12).map(|b| format!("{b:02x}")).collect();
            format!("sfd-alt-{hex}")
        };
        let mut headers: Vec<(String, String)> = vec![
            ("Date".into(), req.now.to_rfc2822()),
            ("From".into(), from),
            ("To".into(), self.config.to.join(", ")),
        ];
        if !self.config.cc.is_empty() {
            headers.push(("Cc".into(), self.config.cc.join(", ")));
        }
        headers.push(("Subject".into(), encode_header_text(&subject)));
        headers.push(("Message-ID".into(), message_id));
        if req.event_type != FindingEventType::Created {
            headers.push(("In-Reply-To".into(), thread.clone()));
            headers.push(("References".into(), thread.clone()));
        }
        headers.extend([
            ("MIME-Version".into(), "1.0".into()),
            ("Auto-Submitted".into(), "auto-generated".into()),
            (
                "X-SFD-Finding-Id".into(),
                id_safe(f.finding_id.as_str(), 100),
            ),
            (
                "X-SFD-Event".into(),
                crate::payload::event_type_name(req.event_type).into(),
            ),
            ("X-SFD-Severity".into(), f.severity.as_str().into()),
            (
                "Content-Type".into(),
                format!("multipart/alternative; boundary=\"{boundary}\""),
            ),
        ]);
        // Header injection is impossible by construction; check anyway.
        for (k, v) in &headers {
            let unfolded = v.replace("\r\n ", " ");
            if unfolded.contains(['\r', '\n']) || k.contains(['\r', '\n', ':']) {
                return Err(SinkError::Permanent(format!(
                    "internal error: header {k} would contain a line break"
                )));
            }
        }
        let mut message = String::new();
        for (k, v) in &headers {
            message.push_str(&format!("{k}: {v}\r\n"));
        }
        message.push_str("\r\n");
        for (ctype, body) in [("text/plain", &text), ("text/html", &html)] {
            message.push_str(&format!(
                "--{boundary}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                base64_lines(body.as_bytes())
            ));
        }
        message.push_str(&format!("--{boundary}--\r\n"));
        if message.len() > self.config.max_message_bytes {
            return Err(SinkError::Permanent(format!(
                "the email is {} bytes, over this output's max_message_bytes ({})",
                message.len(),
                self.config.max_message_bytes
            )));
        }
        Ok(RenderedEmail {
            headers,
            text,
            html,
            message,
            thread_id: thread,
        })
    }

    async fn session(
        &self,
        email: &RenderedEmail,
        password: Option<SecretBytes>,
    ) -> Result<String, SinkError> {
        let origin = self.endpoint.destination().origin();
        let implicit = self.config.tls == SmtpTls::Implicit;
        let stream = self.endpoint.connect(implicit).await?;
        let mut scrub = vec![];
        let mut auth_lines: Vec<Vec<u8>> = vec![];
        if let (Some(user), Some(pw)) = (&self.config.username, &password) {
            let mut plain = zeroize::Zeroizing::new(vec![0u8]);
            plain.extend_from_slice(user.as_bytes());
            plain.push(0);
            plain.extend_from_slice(pw.expose());
            auth_lines.push(B64.encode(&*plain).into_bytes());
            auth_lines.push(B64.encode(user.as_bytes()).into_bytes());
            auth_lines.push(B64.encode(pw.expose()).into_bytes());
            scrub.push(SecretBytes::new(pw.expose().to_vec()));
            scrub.push(SecretBytes::new(auth_lines[0].clone()));
            scrub.push(SecretBytes::new(auth_lines[2].clone()));
        }
        let mut s = Session {
            stream: Some(stream),
            buf: vec![],
            origin: origin.clone(),
            scrub,
        };
        let greeting = s.reply().await?;
        s.expect(&greeting, &[220], "the greeting")?;
        let helo = self
            .config
            .helo_name
            .clone()
            .unwrap_or_else(|| self.config.sender_domain().to_owned());
        let mut ehlo = s.command(&format!("EHLO {helo}")).await?;
        s.expect(&ehlo, &[250], "EHLO")?;
        let mut tls_active = implicit;
        if self.config.tls == SmtpTls::Starttls {
            if !has_ext(&extensions(&ehlo), "STARTTLS") {
                return Err(SinkError::Permanent(format!(
                    "SMTP server {origin} does not offer STARTTLS; refusing to continue without TLS"
                )));
            }
            let r = s.command("STARTTLS").await?;
            s.expect(&r, &[220], "STARTTLS")?;
            if !s.buf.is_empty() {
                return Err(SinkError::Permanent(format!(
                    "SMTP server {origin} sent data after its STARTTLS answer (possible injection); aborted"
                )));
            }
            let Some(Stream::Plain(tcp)) = s.stream.take() else {
                return Err(SinkError::Permanent(
                    "internal error: STARTTLS on a TLS stream".into(),
                ));
            };
            s.stream = Some(self.endpoint.start_tls(tcp).await?);
            tls_active = true;
            ehlo = s.command(&format!("EHLO {helo}")).await?;
            s.expect(&ehlo, &[250], "EHLO after STARTTLS")?;
        }
        let ext = extensions(&ehlo);
        if let Some((_, p)) = ext.iter().find(|(k, _)| k == "SIZE")
            && let Some(max) = p.first().and_then(|v| v.parse::<usize>().ok())
            && max > 0
            && email.message.len() > max
        {
            return Err(SinkError::Permanent(format!(
                "the email ({} bytes) is over the SMTP server's SIZE limit ({max})",
                email.message.len()
            )));
        }
        if !auth_lines.is_empty() {
            let loopback = self.endpoint.destination().class == AddressClass::Loopback;
            if !tls_active && !loopback {
                return Err(SinkError::Permanent(
                    "refusing to send SMTP credentials without TLS".into(),
                ));
            }
            let offered: Vec<String> = ext
                .iter()
                .find(|(k, _)| k == "AUTH")
                .map(|(_, p)| p.clone())
                .unwrap_or_default();
            let mech = match self.config.auth_mechanism {
                SmtpAuthMechanism::Plain => "PLAIN",
                SmtpAuthMechanism::Login => "LOGIN",
                SmtpAuthMechanism::Auto if offered.iter().any(|m| m == "PLAIN") => "PLAIN",
                SmtpAuthMechanism::Auto if offered.iter().any(|m| m == "LOGIN") => "LOGIN",
                SmtpAuthMechanism::Auto => {
                    return Err(SinkError::Permanent(format!(
                        "SMTP server {origin} offers neither AUTH PLAIN nor LOGIN"
                    )));
                }
            };
            let done = if mech == "PLAIN" {
                let mut line = b"AUTH PLAIN ".to_vec();
                line.extend_from_slice(&auth_lines[0]);
                line.extend_from_slice(b"\r\n");
                s.send_raw(&line).await?;
                s.reply().await?
            } else {
                let r = s.command("AUTH LOGIN").await?;
                s.expect(&r, &[334], "AUTH LOGIN")?;
                let mut u = auth_lines[1].clone();
                u.extend_from_slice(b"\r\n");
                s.send_raw(&u).await?;
                let r = s.reply().await?;
                s.expect(&r, &[334], "AUTH LOGIN username")?;
                let mut p = auth_lines[2].clone();
                p.extend_from_slice(b"\r\n");
                s.send_raw(&p).await?;
                s.reply().await?
            };
            s.expect(&done, &[235], "AUTH")?;
        }
        let r = s
            .command(&format!("MAIL FROM:<{}>", self.config.from))
            .await?;
        s.expect(&r, &[250], "MAIL FROM")?;
        for rcpt in self.config.to.iter().chain(&self.config.cc) {
            let r = s.command(&format!("RCPT TO:<{rcpt}>")).await?;
            s.expect(&r, &[250, 251], &format!("RCPT TO {rcpt}"))?;
        }
        let r = s.command("DATA").await?;
        s.expect(&r, &[354], "DATA")?;
        s.send_raw(&dot_stuff(email.message.trim_end_matches("\r\n")))
            .await?;
        let r = s.reply().await?;
        s.expect(&r, &[250], "the message")?;
        let accepted = r.text();
        if s.send_raw(b"QUIT\r\n").await.is_ok() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.reply()).await;
        }
        if let Some(mut st) = s.stream.take() {
            let _ = st.shutdown().await;
        }
        Ok(accepted)
    }
}

#[async_trait]
impl Sink for EmailSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let email = self.render(req)?;
        let _permit = self.endpoint.permit().await?;
        let password = self.password().await?;
        let origin = self.endpoint.destination().origin();
        let accepted = tokio::time::timeout(self.config.timeout.0, self.session(&email, password))
            .await
            .map_err(|_| SinkError::Retryable {
                message: format!(
                    "SMTP session with {origin} timed out after {}",
                    self.config.timeout
                ),
                retry_after: None,
            })??;
        tracing::debug!(output = %self.config.id, kind = KIND, bytes = email.message.len(), "email accepted");
        Ok(DeliveryReceipt {
            external_id: Some(email.thread_id),
            external_url: None,
            detail: Some(format!(
                "accepted by {origin}: {}",
                crate::http::printable(&accepted, 120)
            )),
        })
    }
}
