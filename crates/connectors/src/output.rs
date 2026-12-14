//! One entry point for every configured output: dispatch on `type`.

use async_trait::async_trait;
use sfd_contracts::SinkId;
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use tokio_util::sync::CancellationToken;

use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::otlp::OtlpSink;
use crate::outbound::{SinkDeps, output_id};
use crate::sinks::elasticsearch::ElasticsearchSink;
use crate::sinks::email::EmailSink;
use crate::sinks::jira::JiraSink;
use crate::sinks::opsgenie::OpsgenieSink;
use crate::sinks::pagerduty::PagerDutySink;
use crate::sinks::servicenow::ServiceNowSink;
use crate::sinks::splunk::SplunkSink;
use crate::sinks::syslog::SyslogSink;
use crate::sinks::teams::TeamsSink;
use crate::slack::SlackSink;
use crate::webhook::WebhookSink;

/// Output types this crate implements (a slice, so adding a type changes no signature).
pub const SUPPORTED_TYPES: &[&str] = &[
    crate::webhook::KIND,
    crate::slack::KIND,
    crate::otlp::KIND,
    crate::sinks::pagerduty::KIND,
    crate::sinks::splunk::KIND,
    crate::sinks::teams::KIND,
    crate::sinks::opsgenie::KIND,
    crate::sinks::elasticsearch::KIND,
    crate::sinks::jira::KIND,
    crate::sinks::servicenow::KIND,
    crate::sinks::syslog::KIND,
    crate::sinks::email::KIND,
];

/// Any configured output.
#[derive(Debug)]
pub enum OutputSink {
    Webhook(WebhookSink),
    Slack(SlackSink),
    Otlp(OtlpSink),
    PagerDuty(PagerDutySink),
    Splunk(SplunkSink),
    Teams(TeamsSink),
    Opsgenie(OpsgenieSink),
    Elasticsearch(ElasticsearchSink),
    Jira(JiraSink),
    ServiceNow(ServiceNowSink),
    Syslog(SyslogSink),
    Email(EmailSink),
}

impl OutputSink {
    /// Builds the output described by one `outputs` entry (YAML converted to JSON).
    pub fn from_value(value: serde_json::Value, deps: SinkDeps) -> Result<Self, ConfigError> {
        let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            crate::webhook::KIND => WebhookSink::from_value(value, deps).map(Self::Webhook),
            crate::slack::KIND => SlackSink::from_value(value, deps).map(Self::Slack),
            crate::otlp::KIND => OtlpSink::from_value(value, deps).map(Self::Otlp),
            crate::sinks::pagerduty::KIND => {
                PagerDutySink::from_value(value, deps).map(Self::PagerDuty)
            }
            crate::sinks::splunk::KIND => SplunkSink::from_value(value, deps).map(Self::Splunk),
            crate::sinks::teams::KIND => TeamsSink::from_value(value, deps).map(Self::Teams),
            crate::sinks::opsgenie::KIND => {
                OpsgenieSink::from_value(value, deps).map(Self::Opsgenie)
            }
            crate::sinks::elasticsearch::KIND => {
                ElasticsearchSink::from_value(value, deps).map(Self::Elasticsearch)
            }
            crate::sinks::jira::KIND => JiraSink::from_value(value, deps).map(Self::Jira),
            crate::sinks::syslog::KIND => SyslogSink::from_value(value, deps).map(Self::Syslog),
            crate::sinks::email::KIND => EmailSink::from_value(value, deps).map(Self::Email),
            crate::sinks::servicenow::KIND => {
                ServiceNowSink::from_value(value, deps).map(Self::ServiceNow)
            }
            _ => Err(ConfigError::new(
                format!("outputs[{}]", output_id(&value)),
                "type",
                format!("must be one of {}", SUPPORTED_TYPES.join(", ")),
            )),
        }
    }

    pub fn describe(&self) -> SinkDescription {
        match self {
            Self::Webhook(s) => s.describe(),
            Self::Slack(s) => s.describe(),
            Self::Otlp(s) => s.describe(),
            Self::PagerDuty(s) => s.describe(),
            Self::Splunk(s) => s.describe(),
            Self::Teams(s) => s.describe(),
            Self::Opsgenie(s) => s.describe(),
            Self::Elasticsearch(s) => s.describe(),
            Self::Jira(s) => s.describe(),
            Self::Syslog(s) => s.describe(),
            Self::Email(s) => s.describe(),
            Self::ServiceNow(s) => s.describe(),
        }
    }

    /// Resolves and egress-checks the destination and resolves secrets; sends nothing.
    pub async fn check_health(&self) -> Result<(), SinkError> {
        match self {
            Self::Webhook(s) => s.check_health().await,
            Self::Slack(s) => s.check_health().await,
            Self::Otlp(s) => s.check_health().await,
            Self::PagerDuty(s) => s.check_health().await,
            Self::Splunk(s) => s.check_health().await,
            Self::Teams(s) => s.check_health().await,
            Self::Opsgenie(s) => s.check_health().await,
            Self::Elasticsearch(s) => s.check_health().await,
            Self::Jira(s) => s.check_health().await,
            Self::Syslog(s) => s.check_health().await,
            Self::Email(s) => s.check_health().await,
            Self::ServiceNow(s) => s.check_health().await,
        }
    }

    pub fn with_cancellation(self, token: CancellationToken) -> Self {
        match self {
            Self::Webhook(s) => Self::Webhook(s.with_cancellation(token)),
            Self::Slack(s) => Self::Slack(s.with_cancellation(token)),
            Self::Otlp(s) => Self::Otlp(s.with_cancellation(token)),
            Self::PagerDuty(s) => Self::PagerDuty(s.with_cancellation(token)),
            Self::Splunk(s) => Self::Splunk(s.with_cancellation(token)),
            Self::Teams(s) => Self::Teams(s.with_cancellation(token)),
            Self::Opsgenie(s) => Self::Opsgenie(s.with_cancellation(token)),
            Self::Elasticsearch(s) => Self::Elasticsearch(s.with_cancellation(token)),
            Self::Jira(s) => Self::Jira(s.with_cancellation(token)),
            Self::Syslog(s) => Self::Syslog(s.with_cancellation(token)),
            Self::Email(s) => Self::Email(s.with_cancellation(token)),
            Self::ServiceNow(s) => Self::ServiceNow(s.with_cancellation(token)),
        }
    }
}

#[async_trait]
impl Sink for OutputSink {
    fn id(&self) -> &SinkId {
        match self {
            Self::Webhook(s) => s.id(),
            Self::Slack(s) => s.id(),
            Self::Otlp(s) => s.id(),
            Self::PagerDuty(s) => s.id(),
            Self::Splunk(s) => s.id(),
            Self::Teams(s) => s.id(),
            Self::Opsgenie(s) => s.id(),
            Self::Elasticsearch(s) => s.id(),
            Self::Jira(s) => s.id(),
            Self::Syslog(s) => s.id(),
            Self::Email(s) => s.id(),
            Self::ServiceNow(s) => s.id(),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Webhook(s) => s.kind(),
            Self::Slack(s) => s.kind(),
            Self::Otlp(s) => s.kind(),
            Self::PagerDuty(s) => s.kind(),
            Self::Splunk(s) => s.kind(),
            Self::Teams(s) => s.kind(),
            Self::Opsgenie(s) => s.kind(),
            Self::Elasticsearch(s) => s.kind(),
            Self::Jira(s) => s.kind(),
            Self::Syslog(s) => s.kind(),
            Self::Email(s) => s.kind(),
            Self::ServiceNow(s) => s.kind(),
        }
    }

    async fn deliver(&self, request: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        match self {
            Self::Webhook(s) => s.deliver(request).await,
            Self::Slack(s) => s.deliver(request).await,
            Self::Otlp(s) => s.deliver(request).await,
            Self::PagerDuty(s) => s.deliver(request).await,
            Self::Splunk(s) => s.deliver(request).await,
            Self::Teams(s) => s.deliver(request).await,
            Self::Opsgenie(s) => s.deliver(request).await,
            Self::Elasticsearch(s) => s.deliver(request).await,
            Self::Jira(s) => s.deliver(request).await,
            Self::Syslog(s) => s.deliver(request).await,
            Self::Email(s) => s.deliver(request).await,
            Self::ServiceNow(s) => s.deliver(request).await,
        }
    }
}

pub fn default_redaction(kind: &str) -> Option<crate::payload::RedactionPolicy> {
    use crate::payload::{RedactionAction, RedactionPolicy};
    use sfd_contracts::EffectiveClassification;
    let max = match kind {
        crate::slack::KIND
        | crate::sinks::pagerduty::KIND
        | crate::sinks::teams::KIND
        | crate::sinks::opsgenie::KIND
        | crate::sinks::jira::KIND
        | crate::sinks::servicenow::KIND
        | crate::sinks::email::KIND => EffectiveClassification::Public,
        crate::webhook::KIND
        | crate::otlp::KIND
        | crate::sinks::splunk::KIND
        | crate::sinks::elasticsearch::KIND
        | crate::sinks::syslog::KIND => EffectiveClassification::Internal,
        _ => return None,
    };
    Some(RedactionPolicy {
        max_classification: max,
        on_exceed: RedactionAction::Omit,
    })
}

pub fn destination_of(def: &serde_json::Value) -> Option<String> {
    let s = |k: &str| def.get(k).and_then(serde_json::Value::as_str);
    let kind = s("type")?;
    let port = |k: &str| def.get(k).and_then(serde_json::Value::as_u64);
    match kind {
        crate::sinks::syslog::KIND => {
            let tls = s("transport").unwrap_or("tls");
            let default = match tls {
                "tcp" => 601,
                "udp" => 514,
                _ => 6514,
            };
            return Some(format!(
                "syslog://{}:{}",
                s("host")?.to_ascii_lowercase(),
                port("port").unwrap_or(default)
            ));
        }
        crate::sinks::email::KIND => {
            let default = match s("tls").unwrap_or("starttls") {
                "implicit" => 465,
                "none" => 25,
                _ => 587,
            };
            return Some(format!(
                "smtp://{}:{}",
                s("host")?.to_ascii_lowercase(),
                port("port").unwrap_or(default)
            ));
        }
        _ => {}
    }
    let url = match kind {
        crate::webhook::KIND
        | crate::otlp::KIND
        | crate::sinks::splunk::KIND
        | crate::sinks::teams::KIND
        | crate::sinks::elasticsearch::KIND => s("endpoint")?,
        crate::slack::KIND => s("api_base").unwrap_or(crate::slack::DEFAULT_API_BASE),
        crate::sinks::jira::KIND => s("base_url")?,
        crate::sinks::servicenow::KIND => s("instance_url")?,
        crate::sinks::pagerduty::KIND => {
            s("api_base").unwrap_or(crate::sinks::pagerduty::DEFAULT_API_BASE)
        }
        crate::sinks::opsgenie::KIND => s("api_base").unwrap_or(match s("region") {
            Some("eu") => crate::sinks::opsgenie::EU_API_BASE,
            _ => crate::sinks::opsgenie::US_API_BASE,
        }),
        _ => return None,
    };
    Some(crate::outbound::origin_of(url))
}

pub fn destination_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        crate::webhook::KIND => &["/endpoint", "/ca_file"],
        crate::slack::KIND => &["/api_base", "/channel", "/ca_file"],
        crate::otlp::KIND => &["/endpoint", "/ca_file"],
        crate::sinks::pagerduty::KIND => &["/api_base", "/routing_key", "/ca_file"],
        crate::sinks::splunk::KIND => &["/endpoint", "/token", "/index", "/ca_file"],
        crate::sinks::teams::KIND => &["/endpoint", "/webhook_url", "/ca_file"],
        crate::sinks::opsgenie::KIND => &["/region", "/api_base", "/api_key", "/ca_file"],
        crate::sinks::elasticsearch::KIND => &["/endpoint", "/index", "/auth", "/ca_file"],
        crate::sinks::jira::KIND => &[
            "/base_url",
            "/deployment",
            "/project_key",
            "/auth",
            "/ca_file",
        ],
        crate::sinks::servicenow::KIND => &["/instance_url", "/table", "/auth", "/ca_file"],
        crate::sinks::syslog::KIND => &["/host", "/port", "/transport", "/ca_file"],
        crate::sinks::email::KIND => &["/host", "/port", "/tls", "/from", "/to", "/cc", "/ca_file"],
        _ => &[],
    }
}
