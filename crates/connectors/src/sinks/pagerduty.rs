//! PagerDuty sink: Events API v2 (<https://developer.pagerduty.com/docs/events-api-v2/overview/>).

use async_trait::async_trait;
use http::{HeaderMap, Method};
use serde_json::{Value, json};
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, Lifecycle, check_text, cut, dashboard_link, finding_key,
    http_sink_config, is_acknowledged, lifecycle, parse_base_url, plain_text, title,
};
use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{RedactionAction, RedactionPolicy, revision_time};
use crate::secret::SecretRef;

pub const KIND: &str = "pagerduty";
pub const DEFAULT_API_BASE: &str = "https://events.pagerduty.com";
pub const EU_API_BASE: &str = "https://events.eu.pagerduty.com";
pub const ENQUEUE_PATH: &str = "/v2/enqueue";
const SUMMARY_MAX: usize = 1024;
const DETAILS_MAX: usize = 8000;

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "pagerduty", "title": "Type"})
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 120,
        burst: 10,
    })
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Public,
        on_exceed: RedactionAction::Omit,
    }
}
fn default_max_body_bytes() -> usize {
    256 * 1024
}
fn default_api_base() -> String {
    DEFAULT_API_BASE.to_owned()
}

http_sink_config! {
    /// One `outputs` entry with `type: pagerduty`.
    ///
    /// ```yaml
    /// - id: oncall
    ///   type: pagerduty
    ///   routing_key: secret://pagerduty-routing-key
    /// ```
    #[schemars(
        title = "PagerDuty output",
        description = "Findings as PagerDuty alerts through the Events API v2: one alert per finding (dedup key sfd-<finding id>), triggered while open and resolved when the finding closes. PagerDuty is outside the deployment's trust boundary."
    )]
    pub struct PagerDutySinkConfig {
        /// Reference to the Events API v2 integration (routing) key of the PagerDuty service.
        #[schemars(title = "Routing key")]
        pub routing_key: SecretRef,
        /// Events API base URL: https://events.pagerduty.com, or
        /// https://events.eu.pagerduty.com for the EU service region.
        #[serde(default = "default_api_base")]
        #[schemars(title = "API base URL", length(min = 1))]
        pub api_base: String,
        /// Send an acknowledge event when a finding is acknowledged or under investigation.
        #[serde(default)]
        #[schemars(title = "Send acknowledgements")]
        pub send_acknowledge: bool,
        /// payload.source: what is affected (default: the finding's first entity, else "sfd").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Source", length(min = 1, max = 255))]
        pub source: Option<String>,
        /// payload.component.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Component", length(min = 1, max = 255))]
        pub component: Option<String>,
        /// payload.group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Group", length(min = 1, max = 255))]
        pub group: Option<String>,
        /// Base URL of the SFD dashboard; alerts link to <base>/findings/<finding id>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Dashboard URL", length(min = 1))]
        pub dashboard_base_url: Option<String>,
    }
}

impl PagerDutySinkConfig {
    pub fn new(id: SinkId, routing_key: SecretRef) -> Self {
        serde_json::from_value(json!({"id": id, "type": KIND, "routing_key": routing_key}))
            .unwrap_or_else(|_| unreachable!("minimal config is valid"))
    }

    /// Validates; returns the enqueue URL and the dashboard base.
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let base = parse_base_url(&section, "api_base", &self.api_base)?;
        for (field, v) in [
            ("source", &self.source),
            ("component", &self.component),
            ("group", &self.group),
        ] {
            if let Some(v) = v {
                check_text(&section, field, v, 255)?;
            }
        }
        let dashboard = match &self.dashboard_base_url {
            None => None,
            Some(d) => Some(parse_base_url(&section, "dashboard_base_url", d)?),
        };
        Ok((base, dashboard))
    }
}

/// PagerDuty's severity for an SFD severity.
pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low | Severity::Medium => "warning",
        Severity::High => "error",
        Severity::Critical => "critical",
    }
}

#[derive(Debug)]
pub struct PagerDutySink {
    config: PagerDutySinkConfig,
    core: HttpSinkCore,
    dashboard: Option<Url>,
}

impl PagerDutySink {
    pub fn new(config: PagerDutySinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (base, dashboard) = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "api_base",
                id: &config.id,
                kind: KIND,
                vendor: "PagerDuty",
                url: base,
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

    pub fn config(&self) -> &PagerDutySinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.core
            .check_health(&[(&self.config.routing_key, "routing_key")])
            .await
    }

    /// The event for a delivery (without the routing key), for tests and the dashboard.
    pub fn render(&self, req: &DeliveryRequest) -> Result<Value, SinkError> {
        self.core.check_request(req)?;
        let key = finding_key(req);
        let action = match lifecycle(req) {
            Lifecycle::Resolve => "resolve",
            Lifecycle::Open if self.config.send_acknowledge && is_acknowledged(req) => {
                "acknowledge"
            }
            Lifecycle::Open => "trigger",
        };
        if action != "trigger" {
            return Ok(json!({"event_action": action, "dedup_key": key}));
        }
        let prepared = self.core.prepare(req, 4000)?;
        let f = &req.finding;
        let test = if req.synthetic_test {
            "[SFD TEST] "
        } else {
            ""
        };
        let summary = cut(
            &format!(
                "{test}[{}] {}",
                f.severity.as_str().to_ascii_uppercase(),
                title(&prepared).trim_start_matches(crate::payload::TEST_TITLE_PREFIX)
            ),
            SUMMARY_MAX,
        );
        let source = self.config.source.clone().unwrap_or_else(|| {
            prepared
                .array_field("entities")
                .first()
                .and_then(|e| e.get("id").and_then(Value::as_str))
                .map(|id| cut(&crate::text::sanitize(id, false), 255))
                .unwrap_or_else(|| "sfd".into())
        });
        let mut payload = json!({
            "summary": summary,
            "source": source,
            "severity": severity(f.severity),
            "timestamp": revision_time(req),
            "class": f.finding_type.as_str(),
            "custom_details": {
                "details": cut(&plain_text(req, &prepared, 10), DETAILS_MAX),
                "finding_id": f.finding_id.as_str(),
                "revision": f.revision,
                "status": f.status.as_str(),
                "analysis_state": prepared.finding.get("analysis_state"),
                "pack_id": f.pack_id.as_str(),
                "event_id": req.event_id,
                "deployment_id": req.origin.deployment_id,
                "test": req.synthetic_test,
                "redacted": prepared.redaction.applied,
            },
        });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(c) = &self.config.component {
                obj.insert("component".into(), json!(c));
            }
            if let Some(g) = &self.config.group {
                obj.insert("group".into(), json!(g));
            }
        }
        let mut event = json!({
            "event_action": "trigger",
            "dedup_key": key,
            "payload": payload,
            "client": "Superfluid Defence",
        });
        if let Some(link) = dashboard_link(self.dashboard.as_ref(), req)
            && let Some(obj) = event.as_object_mut()
        {
            obj.insert("client_url".into(), json!(link));
            obj.insert(
                "links".into(),
                json!([{"href": link, "text": "Open in SFD"}]),
            );
        }
        Ok(event)
    }
}

fn reason(v: &Value) -> Option<String> {
    let msg = v.get("message").and_then(Value::as_str)?;
    let errors: Vec<&str> = v
        .get("errors")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).take(5).collect())
        .unwrap_or_default();
    Some(if errors.is_empty() {
        msg.to_owned()
    } else {
        format!("{msg} ({})", errors.join("; "))
    })
}

#[async_trait]
impl Sink for PagerDutySink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let mut event = self.render(req)?;
        let key = self
            .core
            .secret(&self.config.routing_key, "routing_key")
            .await?;
        let key_str = std::str::from_utf8(key.expose())
            .ok()
            .filter(|k| {
                !k.is_empty() && k.len() <= 64 && k.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .ok_or_else(|| {
                SinkError::Permanent(format!(
                    "routing_key: secret {} is not a PagerDuty integration key",
                    self.config.routing_key
                ))
            })?;
        if let Some(obj) = event.as_object_mut() {
            obj.insert("routing_key".into(), json!(key_str));
        }
        let url = self.core.url(ENQUEUE_PATH, &[]);
        let resp = self
            .core
            .send_json(Method::POST, &url, HeaderMap::new(), &event)
            .await?;
        self.core.check(&resp, req.now, reason, &[&key])?;
        let mut action = event["event_action"]
            .as_str()
            .unwrap_or("trigger")
            .to_owned();
        // A test notification ("send test notification", the synthetic check) must not leave an
        // incident open on the on-call schedule: resolve it at once.
        if req.synthetic_test && action == "trigger" {
            let resolve = json!({
                "routing_key": key_str,
                "event_action": "resolve",
                "dedup_key": finding_key(req),
            });
            let resp = self
                .core
                .send_json(Method::POST, &url, HeaderMap::new(), &resolve)
                .await?;
            self.core.check(&resp, req.now, reason, &[&key])?;
            action = "trigger and resolve (test)".into();
        }
        Ok(DeliveryReceipt {
            external_id: Some(finding_key(req)),
            external_url: None,
            detail: Some(format!("{action} accepted (HTTP {})", resp.status.as_u16())),
        })
    }
}
