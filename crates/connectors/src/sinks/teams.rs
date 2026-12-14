use async_trait::async_trait;
use http::{HeaderMap, Method};
use serde_json::{Value, json};
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, FindingEventType, Sink, SinkError};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, Lifecycle, cut, dashboard_link, http_sink_config, lifecycle,
    parse_base_url, title,
};
use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{RedactionAction, RedactionPolicy};
use crate::secret::SecretRef;

pub const KIND: &str = "teams";
pub const CARD_CONTENT_TYPE: &str = "application/vnd.microsoft.card.adaptive";
const TEXT_MAX: usize = 2000;

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "teams", "title": "Type"})
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 60,
        burst: 4,
    })
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Public,
        on_exceed: RedactionAction::Omit,
    }
}
fn default_max_body_bytes() -> usize {
    28 * 1024
}

http_sink_config! {
    /// One `outputs` entry with `type: teams`.
    ///
    /// ```yaml
    /// - id: soc-channel
    ///   type: teams
    ///   endpoint: https://prod-12.westus.logic.azure.com
    ///   webhook_url: secret://teams-soc-webhook
    /// ```
    #[schemars(
        title = "Microsoft Teams output",
        description = "Findings as Adaptive Cards posted to a Microsoft Teams channel through a Workflows (or incoming) webhook. Teams is outside the deployment's trust boundary."
    )]
    pub struct TeamsSinkConfig {
        /// Origin of the webhook URL (scheme, host and port only, no path), e.g.
        /// https://prod-12.westus.logic.azure.com. This is what the egress policy approves;
        /// the secret URL must be on it.
        #[schemars(title = "Webhook origin", length(min = 1), example = &"https://prod-12.westus.logic.azure.com")]
        pub endpoint: String,
        /// Reference to the full webhook URL (it carries the credential).
        #[schemars(title = "Webhook URL")]
        pub webhook_url: SecretRef,
        /// Base URL of the SFD dashboard; cards link to <base>/findings/<finding id>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Dashboard URL", length(min = 1))]
        pub dashboard_base_url: Option<String>,
        /// Maximum facts, hypotheses and entities listed on a card (each).
        #[serde(default = "default_max_items")]
        #[schemars(title = "Items per list", range(min = 1, max = 50))]
        pub max_items: usize,
    }
}

fn default_max_items() -> usize {
    5
}

impl TeamsSinkConfig {
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let url = parse_base_url(&section, "endpoint", &self.endpoint)?;
        if url.path() != "/" {
            return Err(ConfigError::new(
                &section,
                "endpoint",
                "must be the webhook URL's origin only (scheme, host, port); the full URL goes in webhook_url",
            ));
        }
        if !(1..=50).contains(&self.max_items) {
            return Err(ConfigError::new(
                &section,
                "max_items",
                "must be between 1 and 50",
            ));
        }
        let dashboard = match &self.dashboard_base_url {
            None => None,
            Some(d) => Some(parse_base_url(&section, "dashboard_base_url", d)?),
        };
        Ok((url, dashboard))
    }
}

pub fn card_text(text: &str, max_chars: usize, keep_newlines: bool) -> String {
    let clean = crate::text::sanitize(text, keep_newlines);
    cut(&crate::slack::defang(&clean), max_chars)
}

fn run(text: String) -> Value {
    json!({"type": "TextRun", "text": text})
}

fn rich(text: String) -> Value {
    json!({"type": "RichTextBlock", "inlines": [run(text)]})
}

fn heading(label: &'static str) -> Value {
    json!({"type": "TextBlock", "text": label, "weight": "Bolder", "wrap": true, "spacing": "Medium"})
}

fn color(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "Attention",
        Severity::Medium => "Warning",
        Severity::Low | Severity::Info => "Default",
    }
}

#[derive(Debug)]
pub struct TeamsSink {
    config: TeamsSinkConfig,
    core: HttpSinkCore,
    dashboard: Option<Url>,
}

impl TeamsSink {
    pub fn new(config: TeamsSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (url, dashboard) = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "endpoint",
                id: &config.id,
                kind: KIND,
                vendor: "Microsoft Teams",
                url,
                settings: config.http_settings(),
                redaction: config.redaction,
                max_body_bytes: config.max_body_bytes,
                saas: true,
            },
            deps,
        )?;
        Ok(Self {
            config,
            core,
            dashboard,
        })
    }

    pub fn from_value(value: Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        Self::new(parse_output(value)?, deps)
    }

    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.core.endpoint.set_cancellation(token);
        self
    }

    pub fn config(&self) -> &TeamsSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.core
            .check_health(&[(&self.config.webhook_url, "webhook_url")])
            .await?;
        self.webhook_url().await.map(drop)
    }

    async fn webhook_url(&self) -> Result<(Url, Vec<crate::secret::SecretBytes>), SinkError> {
        let raw = self
            .core
            .secret(&self.config.webhook_url, "webhook_url")
            .await?;
        let bad = || {
            SinkError::Permanent(format!(
                "webhook_url: secret {} is not an http(s) URL on the configured endpoint {}",
                self.config.webhook_url,
                self.core.endpoint.destination().origin()
            ))
        };
        let s = std::str::from_utf8(raw.expose()).map_err(|_| bad())?;
        let url = Url::parse(s.trim()).map_err(|_| bad())?;
        let base = self.core.endpoint.url();
        let same = url.scheme() == base.scheme()
            && url.host_str() == base.host_str()
            && url.port_or_known_default() == base.port_or_known_default()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none();
        if !same {
            return Err(bad());
        }
        Ok((url.clone(), credential_parts(&url, raw)))
    }

    /// The message (with its Adaptive Card) for a delivery.
    pub fn render(&self, req: &DeliveryRequest) -> Result<Value, SinkError> {
        let prepared = self.core.prepare(req, TEXT_MAX)?;
        let f = &req.finding;
        let max = self.config.max_items;
        let state = match (lifecycle(req), req.event_type) {
            (Lifecycle::Resolve, _) => "Resolved",
            (_, FindingEventType::Created) => "New finding",
            _ => "Updated",
        };
        let test = if req.synthetic_test {
            " (test notification)"
        } else {
            ""
        };
        let mut body = vec![
            json!({
                "type": "TextBlock",
                "text": format!("{state}{test}: {} severity", f.severity.as_str()),
                "weight": "Bolder",
                "size": "Medium",
                "color": color(f.severity),
                "wrap": true,
            }),
            json!({"type": "RichTextBlock", "inlines": [
                {"type": "TextRun", "text": card_text(&title(&prepared), 300, false), "weight": "Bolder", "size": "Large"}
            ]}),
            json!({"type": "FactSet", "facts": [
                {"title": "Severity", "value": f.severity.as_str()},
                {"title": "Confidence", "value": f.confidence.level.as_str()},
                {"title": "Status", "value": f.status.as_str()},
                {"title": "Priority", "value": card_text(prepared.priority(), 16, false)},
                {"title": "Revision", "value": f.revision.to_string()},
            ]}),
        ];
        if let Some(d) = prepared.disposition_line() {
            body.push(heading("Disposition"));
            body.push(rich(card_text(&d, 400, false)));
        }
        if let Some(n) = crate::slack::analysis_notice(f.analysis_state, req.event_type) {
            body.push(json!({"type": "TextBlock", "text": n, "wrap": true, "isSubtle": true}));
        }
        if let Some(s) = prepared.str_field("summary") {
            body.push(rich(card_text(s, TEXT_MAX, true)));
        }
        let claim = |v: &Value| {
            v.get("claim")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let mut list = |label: &'static str, items: Vec<String>| {
            if items.is_empty() {
                return;
            }
            body.push(heading(label));
            for i in items.iter().take(max) {
                body.push(rich(format!("• {}", card_text(i, 500, false))));
            }
            if items.len() > max {
                body.push(rich(format!("… and {} more", items.len() - max)));
            }
        };
        list(
            "Facts (backed by evidence)",
            prepared.array_field("facts").iter().map(claim).collect(),
        );
        list(
            "Hypotheses (not established facts)",
            prepared
                .array_field("hypotheses")
                .iter()
                .map(|v| {
                    let st = v
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("unconfirmed");
                    format!("[{}] {}", st.to_ascii_uppercase(), claim(v))
                })
                .collect(),
        );
        list(
            "Entities",
            prepared
                .array_field("entities")
                .iter()
                .map(|v| {
                    format!(
                        "{} {}",
                        v.get("type").and_then(Value::as_str).unwrap_or("?"),
                        v.get("id").and_then(Value::as_str).unwrap_or("?")
                    )
                })
                .collect(),
        );
        if let Some(r) = prepared.redaction.reason() {
            body.push(rich(card_text(
                &format!("Some content was withheld by this output's redaction policy: {r}."),
                500,
                false,
            )));
        }
        body.push(json!({
            "type": "TextBlock",
            "text": format!("Finding {} · event {}", f.finding_id, req.event_id),
            "isSubtle": true,
            "size": "Small",
            "wrap": true,
        }));
        let mut card = json!({
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": body,
        });
        if let Some(link) = dashboard_link(self.dashboard.as_ref(), req)
            && let Some(obj) = card.as_object_mut()
        {
            obj.insert(
                "actions".into(),
                json!([{"type": "Action.OpenUrl", "title": "Open in SFD", "url": link}]),
            );
        }
        Ok(json!({
            "type": "message",
            "attachments": [{"contentType": CARD_CONTENT_TYPE, "contentUrl": null, "content": card}],
        }))
    }
}

fn credential_parts(url: &Url, raw: crate::secret::SecretBytes) -> Vec<crate::secret::SecretBytes> {
    let mut parts: Vec<String> = vec![url.as_str().to_owned()];
    if let Some(q) = url.query() {
        parts.push(q.to_owned());
    }
    parts.extend(url.query_pairs().map(|(_, v)| v.into_owned()));
    if let Some(segs) = url.path_segments() {
        parts.extend(segs.filter(|s| s.len() >= 8).map(str::to_owned));
    }
    parts.retain(|p| p.len() >= 4);
    parts.sort_by_key(|p| std::cmp::Reverse(p.len()));
    let mut out = vec![raw];
    out.extend(
        parts
            .into_iter()
            .map(|p| crate::secret::SecretBytes::new(p.into_bytes())),
    );
    out
}

fn scrub_error(e: SinkError, secrets: &[&crate::secret::SecretBytes]) -> SinkError {
    match e {
        SinkError::Retryable {
            message,
            retry_after,
        } => SinkError::Retryable {
            message: super::common::scrub(&message, secrets),
            retry_after,
        },
        SinkError::Permanent(m) => SinkError::Permanent(super::common::scrub(&m, secrets)),
    }
}

fn reason(v: &Value) -> Option<String> {
    v.pointer("/error/message")
        .or_else(|| v.get("message"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[async_trait]
impl Sink for TeamsSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let message = self.render(req)?;
        let (url, parts) = self.webhook_url().await?;
        let secrets: Vec<&crate::secret::SecretBytes> = parts.iter().collect();
        let resp = self
            .core
            .send_json(Method::POST, &url, HeaderMap::new(), &message)
            .await
            .map_err(|e| scrub_error(e, &secrets))?;
        self.core.check(&resp, req.now, reason, &secrets)?;
        let text = String::from_utf8_lossy(&resp.body);
        let text = text.trim();
        if !text.is_empty() && text != "1" && text.to_ascii_lowercase().contains("error") {
            let msg = format!(
                "Microsoft Teams: {}",
                crate::http::printable(&super::common::scrub(text, &secrets), 300)
            );
            return Err(if text.contains("429") {
                SinkError::Retryable {
                    message: msg,
                    retry_after: None,
                }
            } else {
                SinkError::Permanent(msg)
            });
        }
        Ok(DeliveryReceipt {
            external_id: None,
            external_url: None,
            detail: Some(format!("card posted (HTTP {})", resp.status.as_u16())),
        })
    }
}
