//! Slack sink.

use async_trait::async_trait;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::{AnalysisState, EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, FindingEventType, Sink, SinkError};
use std::fmt;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ConfigDuration, ConfigError};
use crate::description::SinkDescription;
use crate::http::{StatusClass, classify_status};
use crate::limits::RateLimitConfig;
use crate::outbound::{
    Endpoint, HttpSettings, SinkDeps, check_addressed, default_connect_timeout,
    default_max_concurrency, default_max_response_bytes, default_max_retry_after, default_timeout,
    origin_of, parse_endpoint, parse_output, payload_error, resolve_secret_for,
};
use crate::payload::{
    PreparedFinding, RedactionAction, RedactionPolicy, event_type_name, prepare_finding,
};
use crate::secret::SecretRef;
use crate::text::{TRUNCATION_MARKER, sanitize};
use crate::webhook::snippet;

pub const KIND: &str = "slack";
pub const DEFAULT_API_BASE: &str = "https://slack.com/api";
/// Slack message metadata event type carrying the origin marker.
pub const METADATA_EVENT_TYPE: &str = crate::origin::slack::METADATA_EVENT_TYPE;

/// Slack limits (characters).
pub const HEADER_MAX: usize = 150;
pub const SECTION_MAX: usize = 3000;
pub const CONTEXT_MAX: usize = 2000;
pub const FALLBACK_TEXT_MAX: usize = 3000;
/// Items listed per facts / hypotheses / entities section.
pub const MAX_ITEMS: usize = 10;
const PREPARE_FIELD_CHARS: usize = 4000;

const USER_AGENT_VALUE: &str = concat!("sfd-slack/", env!("CARGO_PKG_VERSION"));

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_owned()
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 60,
        burst: 5,
    })
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Public,
        on_exceed: RedactionAction::Omit,
    }
}

/// One `outputs` entry with `type: slack`.
///
/// ```yaml
/// - id: secops-slack
///   type: slack
///   token: secret://secops-slack-bot-token   # xoxb- bot token, scope chat:write
///   channel: C0123456789                      # channel ID (names can be renamed)
///   dashboard_base_url: https://sfd.internal:8081
///   min_severity: high                        # routing: applied by the policy engine
///   redaction: {max_classification: internal, on_exceed: mark}
/// ```
///
/// The egress allowlist must approve `slack.com` (class `public`), and
/// `runtime.network_mode` must be `external`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Slack output",
    description = "Human-readable finding summaries posted to a Slack channel with chat.postMessage. Slack is outside the deployment's trust boundary: the egress policy must allow slack.com as a public destination and the network mode must be external."
)]
pub struct SlackSinkConfig {
    #[schemars(schema_with = "crate::schema::sink_id")]
    pub id: SinkId,
    #[serde(rename = "type")]
    #[schemars(schema_with = "crate::schema::type_slack")]
    pub kind: String,
    /// Reference to the Slack bot token (xoxb-…) with the chat:write scope.
    #[schemars(title = "Bot token")]
    pub token: SecretRef,
    /// The channel ID, such as C0123456789 (not the name: names can change). The app must
    /// be a member of the channel.
    #[schemars(title = "Channel ID", regex(pattern = r"^[CGD][A-Z0-9]{8,31}$"), example = &"C0123456789")]
    pub channel: String,
    /// Slack Web API base URL. Change only for a proxy or a test server.
    #[serde(default = "default_api_base")]
    #[schemars(title = "API base URL", length(min = 1))]
    pub api_base: String,
    /// Base URL of the SFD dashboard; messages link to <base>/findings/<finding id>. Omit to
    /// send no link. No query string and no | < > characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Dashboard URL", length(min = 1), example = &"https://sfd.internal:8081")]
    pub dashboard_base_url: Option<String>,
    /// Only findings at or above this severity are routed here (applied by the routing
    /// policy, not by the output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Minimum severity")]
    pub min_severity: Option<Severity>,
    /// Deadline for one request: connect, send and read the response. 100ms to 300s.
    #[serde(default = "default_timeout")]
    #[schemars(title = "Timeout")]
    pub timeout: ConfigDuration,
    /// Deadline for opening the connection. Positive and at most the timeout.
    #[serde(default = "default_connect_timeout")]
    #[schemars(title = "Connect timeout")]
    pub connect_timeout: ConfigDuration,
    /// Requests in flight at once.
    #[serde(default = "default_max_concurrency")]
    #[schemars(title = "Concurrent requests", range(min = 1, max = 256))]
    pub max_concurrency: u32,
    /// Request rate limit; null disables it.
    #[serde(default = "default_rate_limit")]
    #[schemars(title = "Rate limit")]
    pub rate_limit: Option<RateLimitConfig>,
    /// Longest wait for a free slot or rate token before the delivery is retried later.
    /// Defaults to the timeout; at most 600s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Queue timeout")]
    pub queue_timeout: Option<ConfigDuration>,
    /// Largest response body read, in bytes.
    #[serde(default = "default_max_response_bytes")]
    #[schemars(title = "Maximum response size", range(min = 1, max = 16_777_216))]
    pub max_response_bytes: usize,
    /// Upper bound on the Retry-After the destination may ask for. At most 24h.
    #[serde(default = "default_max_retry_after")]
    #[schemars(title = "Maximum Retry-After")]
    pub max_retry_after: ConfigDuration,
    /// Path to a PEM bundle of the only CAs trusted for this destination, instead of the
    /// operating system's store. Only with an https URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "CA bundle file")]
    pub ca_file: Option<PathBuf>,
    /// What this channel may receive. Defaults to public content only.
    #[serde(default = "default_redaction")]
    #[schemars(title = "Redaction")]
    pub redaction: RedactionPolicy,
}

impl fmt::Debug for SlackSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlackSinkConfig")
            .field("id", &self.id)
            .field("token", &self.token)
            .field("channel", &self.channel)
            .field("api_base", &origin_of(&self.api_base))
            .field(
                "dashboard_base_url",
                &self.dashboard_base_url.as_deref().map(origin_of),
            )
            .field("min_severity", &self.min_severity)
            .field("timeout", &self.timeout)
            .field("max_concurrency", &self.max_concurrency)
            .field("rate_limit", &self.rate_limit)
            .field("ca_file", &self.ca_file)
            .field("redaction", &self.redaction)
            .finish_non_exhaustive()
    }
}

fn valid_channel(c: &str) -> bool {
    (9..=32).contains(&c.len())
        && matches!(c.as_bytes()[0], b'C' | b'G' | b'D')
        && c.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn valid_ts(ts: &str) -> bool {
    ts.split_once('.').is_some_and(|(s, f)| {
        (1..=12).contains(&s.len())
            && (1..=8).contains(&f.len())
            && s.bytes().all(|b| b.is_ascii_digit())
            && f.bytes().all(|b| b.is_ascii_digit())
    })
}

impl SlackSinkConfig {
    pub fn new(id: SinkId, token: SecretRef, channel: impl Into<String>) -> Self {
        Self {
            id,
            kind: KIND.to_owned(),
            token,
            channel: channel.into(),
            api_base: default_api_base(),
            dashboard_base_url: None,
            min_severity: None,
            timeout: default_timeout(),
            connect_timeout: default_connect_timeout(),
            max_concurrency: default_max_concurrency(),
            rate_limit: default_rate_limit(),
            queue_timeout: None,
            max_response_bytes: default_max_response_bytes(),
            max_retry_after: default_max_retry_after(),
            ca_file: None,
            redaction: default_redaction(),
        }
    }

    fn section(&self) -> String {
        format!("outputs[{}]", self.id)
    }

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

    /// Validates the config; returns the `chat.postMessage` URL and the dashboard base.
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        let section = self.section();
        let err = |field: &str, msg: &str| ConfigError::new(&section, field, msg);
        if self.kind != KIND {
            return Err(err("type", "must be \"slack\" for this adapter"));
        }
        if !valid_channel(&self.channel) {
            return Err(err(
                "channel",
                "must be a Slack channel ID such as C0123456789 (channel names can change)",
            ));
        }
        let base = parse_endpoint(&section, "api_base", &self.api_base)?;
        if base.query().is_some() {
            return Err(err("api_base", "must not contain a query"));
        }
        let post_url = parse_endpoint(
            &section,
            "api_base",
            &format!("{}/chat.postMessage", base.as_str().trim_end_matches('/')),
        )?;
        let dashboard = match &self.dashboard_base_url {
            None => None,
            Some(raw) => {
                let u = parse_endpoint(&section, "dashboard_base_url", raw)?;
                if u.query().is_some() || u.as_str().contains(['|', '<', '>']) {
                    return Err(err(
                        "dashboard_base_url",
                        "must be a plain base URL without a query or the characters | < >",
                    ));
                }
                Some(u)
            }
        };
        self.http_settings().validate(&section)?;
        Ok((post_url, dashboard))
    }
}

pub fn slack_text(text: &str, max_chars: usize, keep_newlines: bool) -> String {
    let clean = defang(&sanitize(text, keep_newlines));
    let piece = |c: char| -> std::borrow::Cow<'static, str> {
        match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            c => c.to_string().into(),
        }
    };
    let total: usize = clean.chars().map(|c| piece(c).chars().count()).sum();
    if total <= max_chars {
        return clean.chars().map(piece).collect();
    }
    let budget = max_chars.saturating_sub(TRUNCATION_MARKER.chars().count());
    let mut out = String::new();
    let mut used = 0;
    for c in clean.chars() {
        let p = piece(c);
        let n = p.chars().count();
        if used + n > budget {
            break;
        }
        out.push_str(&p);
        used += n;
    }
    out.push_str(TRUNCATION_MARKER);
    out
}

pub(crate) fn defang(text: &str) -> String {
    let mut out = text.replace("://", "[:]//");
    let lower = out.to_ascii_lowercase();
    let mut cuts: Vec<usize> = lower.match_indices("mailto:").map(|(i, _)| i + 6).collect();
    cuts.reverse();
    for i in cuts {
        out.replace_range(i..i + 1, "[:]");
    }
    out
}

fn plain(text: String) -> Value {
    json!({"type": "plain_text", "text": text, "emoji": false})
}

fn section(text: String) -> Value {
    json!({"type": "section", "text": plain(text)})
}

fn severity_label(s: Severity) -> String {
    s.as_str().to_ascii_uppercase()
}

/// The analysis notice, for states that must never read as cleared.
pub fn analysis_notice(state: AnalysisState, event: FindingEventType) -> Option<&'static str> {
    let resolved = event == FindingEventType::Resolved;
    match (state, resolved) {
        (AnalysisState::Pending, false) => Some(
            "ANALYSIS PENDING: automated analysis has not finished. Do not treat this finding as cleared or safe.",
        ),
        (AnalysisState::Pending, true) => Some(
            "ANALYSIS PENDING: resolved by an operator while automated analysis is still running. This is not a confirmation that the activity was safe.",
        ),
        (AnalysisState::Incomplete, _) => Some(
            "ANALYSIS INCOMPLETE: automated analysis could not finish. Do not treat this finding as cleared or safe.",
        ),
        (AnalysisState::Denied, _) => Some(
            "ANALYSIS DENIED: automated analysis was not permitted by policy. Do not treat this finding as cleared or safe.",
        ),
        (AnalysisState::NotRequested | AnalysisState::Complete, _) => None,
    }
}

fn analysis_str(s: AnalysisState) -> &'static str {
    match s {
        AnalysisState::NotRequested => "not requested",
        AnalysisState::Pending => "pending",
        AnalysisState::Complete => "complete",
        AnalysisState::Incomplete => "incomplete",
        AnalysisState::Denied => "denied",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRef {
    pub channel: String,
    pub ts: String,
}

impl ThreadRef {
    /// Parses `<channel>:<ts>`; `None` if malformed.
    pub fn parse(external_id: &str) -> Option<Self> {
        let (channel, ts) = external_id.split_once(':')?;
        (valid_channel(channel) && valid_ts(ts)).then(|| Self {
            channel: channel.to_owned(),
            ts: ts.to_owned(),
        })
    }

    pub fn external_id(&self) -> String {
        format!("{}:{}", self.channel, self.ts)
    }
}

/// Inputs to [`render`] that come from configuration.
#[derive(Debug, Clone)]
pub struct RenderOptions {
    pub channel: String,
    pub dashboard_base_url: Option<Url>,
    pub thread: Option<ThreadRef>,
}

fn item_list(title: &str, items: Vec<String>) -> Option<Value> {
    if items.is_empty() {
        return None;
    }
    let total = items.len();
    let mut text = format!("{title}\n");
    for item in items.iter().take(MAX_ITEMS) {
        text.push_str("• ");
        text.push_str(item);
        text.push('\n');
    }
    if total > MAX_ITEMS {
        text.push_str(&format!("… and {} more", total - MAX_ITEMS));
    }
    Some(section(bound(text.trim_end(), SECTION_MAX)))
}

fn bound(escaped: &str, max_chars: usize) -> String {
    if escaped.chars().count() <= max_chars {
        return escaped.to_owned();
    }
    let budget = max_chars.saturating_sub(TRUNCATION_MARKER.chars().count());
    let mut out: String = escaped.chars().take(budget).collect();
    if let Some(amp) = out.rfind('&')
        && !out[amp..].contains(';')
    {
        out.truncate(amp);
    }
    out.push_str(TRUNCATION_MARKER);
    out
}

/// Builds the `chat.postMessage` request body.
pub fn render(req: &DeliveryRequest, prepared: &PreparedFinding, opts: &RenderOptions) -> Value {
    let f = &req.finding;
    let state_label = match req.event_type {
        FindingEventType::Created => "",
        FindingEventType::Updated => "[UPDATED] ",
        FindingEventType::Resolved => "[RESOLVED] ",
    };
    let test = if req.synthetic_test {
        "[SFD TEST] "
    } else {
        ""
    };
    let title_raw = prepared.str_field("title").unwrap_or("(no title)");
    let title_raw = title_raw
        .strip_prefix(crate::payload::TEST_TITLE_PREFIX)
        .unwrap_or(title_raw);
    let prefix = format!("{test}{state_label}[{}] ", severity_label(f.severity));
    let header = format!(
        "{prefix}{}",
        slack_text(
            title_raw,
            HEADER_MAX.saturating_sub(prefix.chars().count()),
            false
        )
    );

    let mut blocks = vec![json!({"type": "header", "text": plain(header.clone())})];

    let confidence = format!(
        "{}{}",
        f.confidence.level.as_str(),
        if f.confidence.calibrated {
            " (calibrated)"
        } else {
            " (uncalibrated)"
        }
    );
    blocks.push(section(format!(
        "Severity: {} | Confidence: {confidence} | Status: {} | Priority: {} | Analysis: {} | Event: {}",
        severity_label(f.severity),
        f.status.as_str(),
        slack_text(prepared.priority(), 16, false),
        analysis_str(f.analysis_state),
        event_type_name(req.event_type),
    )));
    if let Some(d) = prepared.disposition_line() {
        blocks.push(section(format!(
            "Disposition: {}",
            slack_text(&d, 400, false)
        )));
    }
    if let Some(notice) = analysis_notice(f.analysis_state, req.event_type) {
        blocks.push(section(format!("⚠ {notice}")));
    }
    if let Some(summary) = prepared.str_field("summary") {
        blocks.push(section(slack_text(summary, SECTION_MAX, true)));
    }

    fn claim(v: &Value) -> &str {
        v.get("claim").and_then(Value::as_str).unwrap_or("")
    }
    let refs = |v: &Value| {
        v.get("evidence_refs")
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    let facts: Vec<String> = prepared
        .array_field("facts")
        .iter()
        .map(|v| {
            format!(
                "{} ({} evidence item{})",
                slack_text(claim(v), 500, false),
                refs(v),
                if refs(v) == 1 { "" } else { "s" }
            )
        })
        .collect();
    blocks.extend(item_list("Facts (backed by evidence):", facts));
    let hypotheses: Vec<String> = prepared
        .array_field("hypotheses")
        .iter()
        .map(|v| {
            let status = v
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unconfirmed");
            format!(
                "[{}] {}",
                slack_text(status, 20, false).to_ascii_uppercase(),
                slack_text(claim(v), 500, false)
            )
        })
        .collect();
    blocks.extend(item_list("Hypotheses (not established facts):", hypotheses));
    let entities: Vec<String> = prepared
        .array_field("entities")
        .iter()
        .map(|v| {
            let t = v.get("type").and_then(Value::as_str).unwrap_or("?");
            let id = v.get("id").and_then(Value::as_str).unwrap_or("?");
            format!(
                "{} {}",
                slack_text(t, 64, false),
                slack_text(id, 200, false)
            )
        })
        .collect();
    blocks.extend(item_list("Entities:", entities));

    let mut context = vec![format!(
        "Evidence items: {} · Finding {} revision {} · Pack {} · Type {}",
        f.evidence_refs.len(),
        f.finding_id,
        f.revision,
        f.pack_id,
        f.finding_type
    )];
    if let Some(reason) = prepared.redaction.reason() {
        context.push(format!(
            "Some content was withheld by this channel's redaction policy: {}.",
            slack_text(&reason, 500, false)
        ));
    }
    if !prepared.truncated_fields.is_empty() {
        context.push("Some text was truncated.".to_owned());
    }
    blocks.push(json!({
        "type": "context",
        "elements": context.into_iter().map(|t| plain(bound(&t, CONTEXT_MAX))).collect::<Vec<_>>(),
    }));

    if let Some(base) = &opts.dashboard_base_url {
        let url = format!(
            "{}/findings/{}",
            base.as_str().trim_end_matches('/'),
            f.finding_id
        );
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": format!("<{url}|Open finding {} in SFD>", f.finding_id), "verbatim": true},
        }));
    }

    let fallback = {
        let mut t = header.clone();
        if analysis_notice(f.analysis_state, req.event_type).is_some() {
            t.push_str(" (analysis ");
            t.push_str(analysis_str(f.analysis_state));
            t.push_str(": not cleared)");
        }
        bound(&t, FALLBACK_TEXT_MAX)
    };

    let mut body = json!({
        "channel": opts.channel,
        "text": fallback,
        "blocks": blocks,
        "mrkdwn": false,
        "parse": "none",
        "link_names": false,
        "unfurl_links": false,
        "unfurl_media": false,
        "metadata": {
            "event_type": METADATA_EVENT_TYPE,
            "event_payload": {
                "deployment_id": req.origin.deployment_id,
                "finding_id": req.origin.finding_id.as_str(),
                "revision": req.origin.revision,
                "event_id": req.event_id,
                "test": req.synthetic_test,
            },
        },
    });
    if let (Some(thread), Some(obj)) = (&opts.thread, body.as_object_mut()) {
        obj.insert("thread_ts".into(), Value::String(thread.ts.clone()));
        if req.event_type == FindingEventType::Resolved {
            obj.insert("reply_broadcast".into(), Value::Bool(true));
        }
    }
    body
}

const RETRYABLE_ERRORS: &[&str] = &[
    "ratelimited",
    "rate_limited",
    "internal_error",
    "fatal_error",
    "service_unavailable",
    "request_timeout",
];

fn error_hint(code: &str) -> &'static str {
    match code {
        "invalid_auth" | "not_authed" | "token_revoked" | "token_expired" | "account_inactive" => {
            ": the bot token referenced by `token` is invalid or revoked"
        }
        "missing_scope" | "no_permission" => ": the bot token needs the chat:write scope",
        "channel_not_found" => ": check `channel` (a channel ID the bot can see)",
        "not_in_channel" => ": invite the app to the channel",
        "is_archived" => ": the channel is archived",
        "msg_too_long" | "invalid_blocks" | "invalid_arguments" | "invalid_metadata_format" => {
            ": Slack rejected the message format"
        }
        _ => "",
    }
}

pub struct SlackSink {
    config: SlackSinkConfig,
    endpoint: Endpoint,
    dashboard: Option<Url>,
    deps: SinkDeps,
}

impl fmt::Debug for SlackSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlackSink")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SlackSink {
    pub fn new(config: SlackSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (url, dashboard) = config.validate()?;
        let endpoint = Endpoint::new(
            &config.section(),
            "api_base",
            config.id.as_str(),
            url,
            config.http_settings(),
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

    pub fn config(&self) -> &SlackSinkConfig {
        &self.config
    }

    /// A Slack workspace is always outside the deployment's trust boundary.
    pub fn describe(&self) -> SinkDescription {
        let d = self.endpoint.destination();
        SinkDescription {
            id: self.config.id.clone(),
            kind: KIND,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: true,
            max_classification: self.config.redaction.max_classification,
            on_exceed: self.config.redaction.on_exceed,
            signed: false,
        }
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.endpoint.check_health().await?;
        self.auth_header().await.map(|_| ())
    }

    async fn auth_header(&self) -> Result<HeaderValue, SinkError> {
        // The destination must pass egress (DNS included) before the token is even read.
        self.endpoint.check_health().await?;
        let use_ = crate::secret::SecretUse::new(
            "output",
            self.config.id.as_str(),
            Some(self.endpoint.destination().origin()),
        );
        let token =
            resolve_secret_for(&*self.deps.secrets, &self.config.token, "token", &use_).await?;
        let t = token.expose();
        let ok = (10..=512).contains(&t.len())
            && t.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
        if !ok {
            return Err(SinkError::Permanent(format!(
                "token: secret {} is not a Slack token (expected xoxb-…)",
                self.config.token
            )));
        }
        let mut v = Vec::with_capacity(t.len() + 7);
        v.extend_from_slice(b"Bearer ");
        v.extend_from_slice(t);
        let mut h = HeaderValue::from_bytes(&v)
            .map_err(|_| SinkError::Permanent("token: not a valid header value".into()))?;
        zeroize::Zeroize::zeroize(&mut v);
        h.set_sensitive(true);
        Ok(h)
    }

    fn thread_for(&self, req: &DeliveryRequest) -> Option<ThreadRef> {
        req.external_id
            .as_deref()
            .and_then(ThreadRef::parse)
            .filter(|t| t.channel == self.config.channel)
    }
}

#[async_trait]
impl Sink for SlackSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        check_addressed(request, &self.config.id)?;
        let prepared = prepare_finding(request, &self.config.redaction, PREPARE_FIELD_CHARS)
            .map_err(payload_error)?;
        let thread = self.thread_for(request);
        let body = render(
            request,
            &prepared,
            &RenderOptions {
                channel: self.config.channel.clone(),
                dashboard_base_url: self.dashboard.clone(),
                thread: thread.clone(),
            },
        );
        let body = serde_json::to_vec(&body)
            .map_err(|e| SinkError::Permanent(format!("message does not serialise: {e}")))?;

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        headers.insert(AUTHORIZATION, self.auth_header().await?);

        let resp = self
            .endpoint
            .post(self.endpoint.url(), headers, body)
            .await?;
        let status = resp.status;
        match classify_status(status) {
            StatusClass::Success => {}
            StatusClass::Retryable => {
                return Err(SinkError::Retryable {
                    message: format!(
                        "Slack answered HTTP {}{}",
                        status.as_u16(),
                        snippet(&resp.body)
                    ),
                    retry_after: self.endpoint.retry_after(&resp, request.now),
                });
            }
            StatusClass::Redirect | StatusClass::Permanent => {
                return Err(SinkError::Permanent(format!(
                    "Slack rejected the request: HTTP {}{}",
                    status.as_u16(),
                    snippet(&resp.body)
                )));
            }
        }
        let parsed: Option<serde_json::Map<String, Value>> = if resp.over_limit {
            None
        } else {
            serde_json::from_slice(&resp.body).ok()
        };
        let Some(obj) = parsed else {
            return Err(SinkError::Retryable {
                message: "Slack answered HTTP 200 with an unreadable body".into(),
                retry_after: None,
            });
        };
        if obj.get("ok") != Some(&Value::Bool(true)) {
            let raw = obj
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown_error");
            let code: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(64)
                .collect();
            let message = format!("Slack rejected the message: {code}{}", error_hint(&code));
            return Err(if RETRYABLE_ERRORS.contains(&code.as_str()) {
                SinkError::Retryable {
                    message,
                    retry_after: self.endpoint.retry_after(&resp, request.now),
                }
            } else {
                SinkError::Permanent(message)
            });
        }
        let posted = match (
            obj.get("channel").and_then(Value::as_str),
            obj.get("ts").and_then(Value::as_str),
        ) {
            (Some(c), Some(ts)) if valid_channel(c) && valid_ts(ts) => Some(ThreadRef {
                channel: c.to_owned(),
                ts: ts.to_owned(),
            }),
            _ => None,
        };
        let (external_id, detail) = match (&thread, &posted) {
            (Some(root), _) => (Some(root.external_id()), "posted as a thread reply"),
            (None, Some(p)) => (Some(p.external_id()), "posted"),
            (None, None) => (None, "posted (Slack returned no message id)"),
        };
        tracing::debug!(output = %self.config.id, event_id = %request.event_id, detail, "slack delivered");
        Ok(DeliveryReceipt {
            external_id,
            external_url: None,
            detail: Some(detail.to_owned()),
        })
    }
}
