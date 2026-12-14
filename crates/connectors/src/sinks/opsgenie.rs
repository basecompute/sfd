//! Opsgenie sink: Alert API v2 (<https://docs.opsgenie.com/docs/alert-api>).

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Map, Value, json};
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, Lifecycle, check_text, cut, dashboard_link, finding_key,
    http_sink_config, json_body, lifecycle, parse_base_url, plain_text, sensitive_header, title,
};
use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{RedactionAction, RedactionPolicy};
use crate::secret::{SecretBytes, SecretRef};

pub const KIND: &str = "opsgenie";
pub const US_API_BASE: &str = "https://api.opsgenie.com";
pub const EU_API_BASE: &str = "https://api.eu.opsgenie.com";
const MESSAGE_MAX: usize = 130;
const DESCRIPTION_MAX: usize = 15000;
const DETAILS_TOTAL_MAX: usize = 8000;

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "opsgenie", "title": "Type"})
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 300,
        burst: 20,
    })
}
fn default_redaction() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: EffectiveClassification::Public,
        on_exceed: RedactionAction::Omit,
    }
}
fn default_max_body_bytes() -> usize {
    64 * 1024
}

/// Opsgenie's service region.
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
pub enum OpsgenieRegion {
    /// api.opsgenie.com
    #[default]
    Us,
    /// api.eu.opsgenie.com
    Eu,
}

http_sink_config! {
    /// One `outputs` entry with `type: opsgenie`.
    ///
    /// ```yaml
    /// - id: oncall
    ///   type: opsgenie
    ///   api_key: secret://opsgenie-api-key
    ///   region: eu
    /// ```
    #[schemars(
        title = "Opsgenie output",
        description = "Findings as Opsgenie alerts (alias sfd-<finding id>): created while open, kept up to date on new revisions and closed when the finding closes. Opsgenie is outside the deployment's trust boundary."
    )]
    pub struct OpsgenieSinkConfig {
        /// Reference to the API integration key (GenieKey) with create and update access.
        #[schemars(title = "API key")]
        pub api_key: SecretRef,
        /// Service region: us (api.opsgenie.com) or eu (api.eu.opsgenie.com).
        #[serde(default)]
        #[schemars(title = "Region")]
        pub region: OpsgenieRegion,
        /// Overrides the region's API URL (for a proxy or a test double).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "API base URL", length(min = 1))]
        pub api_base: Option<String>,
        /// Extra tags on every alert (besides sfd, the severity and the pack).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(title = "Tags", length(max = 10))]
        pub tags: Vec<String>,
        /// Alert source (default "Superfluid Defence").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Source", length(min = 1, max = 100))]
        pub source: Option<String>,
        /// Base URL of the SFD dashboard; alerts carry <base>/findings/<finding id>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Dashboard URL", length(min = 1))]
        pub dashboard_base_url: Option<String>,
    }
}

impl OpsgenieSinkConfig {
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let base = match (&self.api_base, self.region) {
            (Some(b), _) => b.as_str(),
            (None, OpsgenieRegion::Us) => US_API_BASE,
            (None, OpsgenieRegion::Eu) => EU_API_BASE,
        };
        let url = parse_base_url(&section, "api_base", base)?;
        if self.tags.len() > 10 {
            return Err(ConfigError::new(&section, "tags", "at most 10 tags"));
        }
        for t in &self.tags {
            check_text(&section, "tags", t, 50)?;
            if t.contains(',') {
                return Err(ConfigError::new(
                    &section,
                    "tags",
                    "a tag must not contain a comma",
                ));
            }
        }
        if let Some(s) = &self.source {
            check_text(&section, "source", s, 100)?;
        }
        let dashboard = match &self.dashboard_base_url {
            None => None,
            Some(d) => Some(parse_base_url(&section, "dashboard_base_url", d)?),
        };
        Ok((url, dashboard))
    }
}

/// Opsgenie's priority for an SFD severity.
pub fn priority(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "P1",
        Severity::High => "P2",
        Severity::Medium => "P3",
        Severity::Low => "P4",
        Severity::Info => "P5",
    }
}

/// The requests a delivery makes, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct OpsgenieCall {
    pub method: Method,
    pub segments: Vec<String>,
    pub query: Vec<(&'static str, &'static str)>,
    pub body: Value,
}

#[derive(Debug)]
pub struct OpsgenieSink {
    config: OpsgenieSinkConfig,
    core: HttpSinkCore,
    dashboard: Option<Url>,
}

fn reason(v: &Value) -> Option<String> {
    v.get("message").and_then(Value::as_str).map(str::to_owned)
}

impl OpsgenieSink {
    pub fn new(config: OpsgenieSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (url, dashboard) = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "api_base",
                id: &config.id,
                kind: KIND,
                vendor: "Opsgenie",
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

    pub fn config(&self) -> &OpsgenieSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.core
            .check_health(&[(&self.config.api_key, "api_key")])
            .await
    }

    fn source(&self) -> String {
        self.config
            .source
            .clone()
            .unwrap_or_else(|| "Superfluid Defence".into())
    }

    /// The requests for a delivery.
    pub fn plan(&self, req: &DeliveryRequest) -> Result<Vec<OpsgenieCall>, SinkError> {
        let alias = finding_key(req);
        let by_alias = vec![("identifierType", "alias")];
        if lifecycle(req) == Lifecycle::Resolve {
            self.core.check_request(req)?;
            return Ok(vec![OpsgenieCall {
                method: Method::POST,
                segments: vec!["v2".into(), "alerts".into(), alias, "close".into()],
                query: by_alias,
                body: json!({"source": self.source(), "user": "sfd"}),
            }]);
        }
        let prepared = self.core.prepare(req, 4000)?;
        let f = &req.finding;
        let test = if req.synthetic_test {
            "[SFD TEST] "
        } else {
            ""
        };
        let message = cut(
            &format!(
                "{test}{}",
                title(&prepared).trim_start_matches(crate::payload::TEST_TITLE_PREFIX)
            ),
            MESSAGE_MAX,
        );
        let mut description = plain_text(req, &prepared, 10);
        if let Some(link) = dashboard_link(self.dashboard.as_ref(), req) {
            description.push_str(&format!("\n\nOpen in SFD: {link}"));
        }
        let description = cut(&description, DESCRIPTION_MAX);
        let mut tags = vec![
            "sfd".to_owned(),
            format!("severity:{}", f.severity.as_str()),
            cut(&format!("pack:{}", f.pack_id), 50),
        ];
        if req.synthetic_test {
            tags.push("test".into());
        }
        tags.extend(self.config.tags.iter().cloned());
        let mut details = Map::new();
        let mut budget = DETAILS_TOTAL_MAX;
        for (k, v) in [
            ("finding_id", f.finding_id.to_string()),
            ("revision", f.revision.to_string()),
            ("status", f.status.as_str().to_owned()),
            ("type", f.finding_type.to_string()),
            ("event_id", req.event_id.clone()),
            (
                "deployment_id",
                crate::text::sanitize(&req.origin.deployment_id, false),
            ),
            ("redacted", prepared.redaction.applied.to_string()),
        ] {
            let v = cut(&v, budget.min(1000));
            budget = budget.saturating_sub(k.len() + v.chars().count());
            details.insert(k.into(), Value::String(v));
        }
        let entity = prepared
            .array_field("entities")
            .first()
            .and_then(|e| e.get("id").and_then(Value::as_str))
            .map(|id| cut(&crate::text::sanitize(id, false), 512))
            .unwrap_or_default();
        let pri = priority(f.severity);
        let mut create = json!({
            "message": message,
            "alias": alias,
            "description": description,
            "tags": tags,
            "details": details,
            "source": self.source(),
            "priority": pri,
        });
        if !entity.is_empty()
            && let Some(o) = create.as_object_mut()
        {
            o.insert("entity".into(), json!(entity));
        }
        let mut calls = vec![OpsgenieCall {
            method: Method::POST,
            segments: vec!["v2".into(), "alerts".into()],
            query: vec![],
            body: create,
        }];
        if req.event_type != sfd_plugins::FindingEventType::Created {
            for (field, value) in [
                ("message", json!({"message": message})),
                ("description", json!({"description": description})),
                ("priority", json!({"priority": pri})),
            ] {
                calls.push(OpsgenieCall {
                    method: Method::PUT,
                    segments: vec!["v2".into(), "alerts".into(), alias.clone(), field.into()],
                    query: by_alias.clone(),
                    body: value,
                });
            }
        }
        Ok(calls)
    }

    async fn call(
        &self,
        c: &OpsgenieCall,
        key: &SecretBytes,
        req: &DeliveryRequest,
    ) -> Result<Option<String>, SinkError> {
        let segs: Vec<&str> = c.segments.iter().map(String::as_str).collect();
        let url = self.core.url_segments(&segs, &c.query);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            sensitive_header("GenieKey ", key.expose(), &self.config.api_key, "api_key")?,
        );
        let resp = self
            .core
            .send_json(c.method.clone(), &url, headers, &c.body)
            .await?;
        if resp.status == StatusCode::NOT_FOUND && c.method == Method::PUT {
            return Err(SinkError::Retryable {
                message: "Opsgenie has not created the alert yet (HTTP 404 on update); retrying"
                    .into(),
                retry_after: None,
            });
        }
        self.core.check(&resp, req.now, reason, &[key])?;
        Ok(json_body(&resp).and_then(|v| {
            v.get("requestId")
                .and_then(Value::as_str)
                .map(str::to_owned)
        }))
    }
}

#[async_trait]
impl Sink for OpsgenieSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let mut calls = self.plan(req)?;
        // A test notification must not leave an alert open: close it at once.
        if req.synthetic_test && lifecycle(req) == Lifecycle::Open {
            calls.push(OpsgenieCall {
                method: Method::POST,
                segments: vec!["v2".into(), "alerts".into(), finding_key(req), "close".into()],
                query: vec![("identifierType", "alias")],
                body: json!({"source": self.source(), "user": "sfd", "note": "SFD test notification"}),
            });
        }
        let key = self.core.secret(&self.config.api_key, "api_key").await?;
        let mut request_id = None;
        for c in &calls {
            request_id = self.call(c, &key, req).await?.or(request_id);
        }
        let what = if req.synthetic_test && lifecycle(req) == Lifecycle::Open {
            "create and close (test)"
        } else if lifecycle(req) == Lifecycle::Resolve {
            "close"
        } else if calls.len() > 1 {
            "create-or-update"
        } else {
            "create"
        };
        Ok(DeliveryReceipt {
            external_id: Some(finding_key(req)),
            external_url: None,
            detail: Some(match request_id {
                Some(r) => format!(
                    "{what} accepted (requestId {})",
                    crate::http::printable(&r, 64)
                ),
                None => format!("{what} accepted"),
            }),
        })
    }
}
