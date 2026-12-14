use async_trait::async_trait;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Map, Value, json};
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use std::collections::BTreeMap;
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
use crate::payload::{PreparedFinding, RedactionAction, RedactionPolicy};
use crate::secret::{SecretBytes, SecretRef};

pub const KIND: &str = "servicenow";
const SHORT_MAX: usize = 160;
const DESCRIPTION_MAX: usize = 4000;
const RETURN_FIELDS: &str = "sys_id,number,state";

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "servicenow", "title": "Type"})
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
    128 * 1024
}
fn default_table() -> String {
    "incident".into()
}
fn default_close_state() -> String {
    "6".into()
}
fn default_close_code() -> String {
    "Solution provided".into()
}
fn default_reopen_state() -> String {
    "2".into()
}

/// How the sink authenticates.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServiceNowAuth {
    /// HTTP basic with an integration user.
    #[schemars(title = "Username and password")]
    Basic {
        #[schemars(title = "Username", length(min = 1, max = 256), example = &"sfd.integration")]
        username: String,
        #[schemars(title = "Password")]
        password: SecretRef,
    },
    /// `Authorization: Bearer <OAuth access token>`.
    #[schemars(title = "OAuth bearer token")]
    Bearer {
        #[schemars(title = "Access token")]
        token: SecretRef,
    },
}

/// Impact and urgency (1 high, 2 medium, 3 low) for one severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct ImpactUrgency {
    #[schemars(range(min = 1, max = 3))]
    pub impact: u8,
    #[schemars(range(min = 1, max = 3))]
    pub urgency: u8,
}

fn default_severity_map() -> BTreeMap<Severity, ImpactUrgency> {
    let iu = |impact, urgency| ImpactUrgency { impact, urgency };
    [
        (Severity::Critical, iu(1, 1)),
        (Severity::High, iu(1, 2)),
        (Severity::Medium, iu(2, 2)),
        (Severity::Low, iu(3, 2)),
        (Severity::Info, iu(3, 3)),
    ]
    .into_iter()
    .collect()
}

/// Fields the sink manages; `fields` may not set them.
pub const MANAGED_FIELDS: [&str; 12] = [
    "short_description",
    "description",
    "correlation_id",
    "correlation_display",
    "impact",
    "urgency",
    "priority",
    "state",
    "close_code",
    "close_notes",
    "work_notes",
    "comments",
];

http_sink_config! {
    /// One `outputs` entry with `type: servicenow`.
    ///
    /// ```yaml
    /// - id: itsm
    ///   type: servicenow
    ///   instance_url: https://acme.service-now.com
    ///   auth: {type: basic, username: sfd.integration, password: secret://snow-password}
    ///   fields: {assignment_group: Security Operations, category: security}
    /// ```
    #[schemars(
        title = "ServiceNow output",
        description = "One ServiceNow incident per finding (correlation id sfd-<finding id>): created, updated with work notes on new revisions and resolved when the finding closes. ServiceNow is outside the deployment's trust boundary."
    )]
    pub struct ServiceNowSinkConfig {
        /// Instance URL, e.g. https://acme.service-now.com.
        #[schemars(title = "Instance URL", length(min = 1), example = &"https://acme.service-now.com")]
        pub instance_url: String,
        /// Credentials.
        #[schemars(title = "Authentication")]
        pub auth: ServiceNowAuth,
        /// Table (incident, or a table extending it with the same state model).
        #[serde(default = "default_table")]
        #[schemars(title = "Table", regex(pattern = r"^[a-z][a-z0-9_]{0,79}$"))]
        pub table: String,
        /// Static values for other incident fields (e.g. assignment_group, category,
        /// caller_id). Names the sink manages (short_description, description, state,
        /// correlation_id, impact, urgency, work_notes...) and sys_ fields are refused.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[schemars(title = "Static fields")]
        pub fields: BTreeMap<String, String>,
        /// Impact and urgency per severity.
        #[serde(default = "default_severity_map")]
        #[schemars(title = "Impact and urgency per severity")]
        pub severity_map: BTreeMap<Severity, ImpactUrgency>,
        /// State value set when the finding is resolved (6 Resolved, 7 Closed).
        #[serde(default = "default_close_state")]
        #[schemars(title = "Close state", regex(pattern = r"^-?[0-9]{1,4}$"))]
        pub close_state: String,
        /// close_code set when resolving (a choice of the instance's close_code field).
        #[serde(default = "default_close_code")]
        #[schemars(title = "Close code", length(min = 1, max = 100))]
        pub close_code: String,
        /// State value set when a resolved finding is reopened (default 2, In Progress).
        #[serde(default = "default_reopen_state")]
        #[schemars(title = "Reopen state", regex(pattern = r"^-?[0-9]{1,4}$"))]
        pub reopen_state: String,
        /// Base URL of the SFD dashboard; incidents link to <base>/findings/<finding id>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Dashboard URL", length(min = 1))]
        pub dashboard_base_url: Option<String>,
    }
}

fn valid_field_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 80
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_state(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty() && d.len() <= 4 && d.bytes().all(|b| b.is_ascii_digit())
}

/// A ServiceNow sys_id: 32 hex digits.
pub fn valid_sys_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ServiceNowSinkConfig {
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let url = parse_base_url(&section, "instance_url", &self.instance_url)?;
        if !valid_field_name(&self.table) {
            return Err(ConfigError::new(
                &section,
                "table",
                "must be a table name: a-z, 0-9, _",
            ));
        }
        if self.fields.len() > 30 {
            return Err(ConfigError::new(
                &section,
                "fields",
                "at most 30 static fields",
            ));
        }
        for (k, v) in &self.fields {
            if !valid_field_name(k) || k.starts_with("sys_") || MANAGED_FIELDS.contains(&k.as_str())
            {
                return Err(ConfigError::new(
                    &section,
                    format!("fields.{k}"),
                    "must be a field name (a-z, 0-9, _) that is not managed by SFD and not a sys_ field",
                ));
            }
            check_text(&section, &format!("fields.{k}"), v, 1000)?;
        }
        for (sev, iu) in &self.severity_map {
            if !(1..=3).contains(&iu.impact) || !(1..=3).contains(&iu.urgency) {
                return Err(ConfigError::new(
                    &section,
                    format!("severity_map.{}", sev.as_str()),
                    "impact and urgency must be 1, 2 or 3",
                ));
            }
        }
        for (f, v) in [
            ("close_state", &self.close_state),
            ("reopen_state", &self.reopen_state),
        ] {
            if !valid_state(v) {
                return Err(ConfigError::new(
                    &section,
                    f,
                    "must be a state number, e.g. 6",
                ));
            }
        }
        check_text(&section, "close_code", &self.close_code, 100)?;
        if let ServiceNowAuth::Basic { username, .. } = &self.auth {
            check_text(&section, "auth.username", username, 256)?;
            if username.contains(':') {
                return Err(ConfigError::new(
                    &section,
                    "auth.username",
                    "must not contain ':'",
                ));
            }
        }
        let dashboard = match &self.dashboard_base_url {
            None => None,
            Some(d) => Some(parse_base_url(&section, "dashboard_base_url", d)?),
        };
        Ok((url, dashboard))
    }

    fn secret(&self) -> (&SecretRef, &'static str) {
        match &self.auth {
            ServiceNowAuth::Basic { password, .. } => (password, "auth.password"),
            ServiceNowAuth::Bearer { token } => (token, "auth.token"),
        }
    }
}

/// An incident the sink addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub sys_id: String,
    pub number: String,
    pub state: String,
}

impl Incident {
    fn from_value(v: &Value) -> Option<Self> {
        let s = |k: &str| {
            v.get(k).and_then(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Object(o) => o.get("value").and_then(Value::as_str).map(str::to_owned),
                _ => None,
            })
        };
        let sys_id = s("sys_id").filter(|i| valid_sys_id(i))?;
        Some(Self {
            sys_id,
            number: s("number")
                .map(|n| crate::http::printable(&n, 40))
                .unwrap_or_default(),
            state: s("state").unwrap_or_default(),
        })
    }

    fn is_resolved(&self) -> bool {
        matches!(self.state.as_str(), "6" | "7" | "8")
    }

    fn is_closed_final(&self) -> bool {
        matches!(self.state.as_str(), "7" | "8")
    }
}

#[derive(Debug)]
pub struct ServiceNowSink {
    config: ServiceNowSinkConfig,
    core: HttpSinkCore,
    dashboard: Option<Url>,
}

struct Auth {
    header: HeaderValue,
    scrub: Vec<SecretBytes>,
}

fn reason(v: &Value) -> Option<String> {
    let e = v.get("error")?;
    let m = e.get("message").and_then(Value::as_str).unwrap_or("");
    Some(match e.get("detail").and_then(Value::as_str) {
        Some(d) if !d.is_empty() => format!("{m} ({d})"),
        _ => m.to_owned(),
    })
}

impl ServiceNowSink {
    pub fn new(config: ServiceNowSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (url, dashboard) = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "instance_url",
                id: &config.id,
                kind: KIND,
                vendor: "ServiceNow",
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

    pub fn config(&self) -> &ServiceNowSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        let (r, f) = self.config.secret();
        self.core.check_health(&[(r, f)]).await
    }

    fn table_url(&self, sys_id: Option<&str>, query: &[(&str, &str)]) -> Url {
        let mut segs = vec!["api", "now", "table", self.config.table.as_str()];
        if let Some(s) = sys_id {
            segs.push(s);
        }
        self.core.url_segments(&segs, query)
    }

    fn link(&self, sys_id: &str) -> String {
        format!(
            "{}/{}.do?sys_id={sys_id}",
            self.core.endpoint.url().as_str().trim_end_matches('/'),
            self.config.table
        )
    }

    /// The content fields of a revision: short description, description, impact, urgency.
    pub fn content_fields(
        &self,
        req: &DeliveryRequest,
        prepared: &PreparedFinding,
    ) -> Map<String, Value> {
        let t = title(prepared);
        let t = t.trim_start_matches(crate::payload::TEST_TITLE_PREFIX);
        let test = if req.synthetic_test {
            "[SFD TEST] "
        } else {
            ""
        };
        let mut description = plain_text(req, prepared, 10);
        if let Some(l) = dashboard_link(self.dashboard.as_ref(), req) {
            description.push_str(&format!("\n\nOpen in SFD: {l}"));
        }
        let mut m = Map::new();
        m.insert(
            "short_description".into(),
            json!(cut(
                &format!(
                    "{test}[{}] {}",
                    req.finding.severity.as_str().to_ascii_uppercase(),
                    crate::slack::defang(t)
                ),
                SHORT_MAX
            )),
        );
        m.insert(
            "description".into(),
            json!(cut(&crate::slack::defang(&description), DESCRIPTION_MAX)),
        );
        if let Some(iu) = self.config.severity_map.get(&req.finding.severity) {
            m.insert("impact".into(), json!(iu.impact.to_string()));
            m.insert("urgency".into(), json!(iu.urgency.to_string()));
        }
        m
    }

    /// The body of a new incident.
    pub fn create_body(&self, req: &DeliveryRequest, prepared: &PreparedFinding) -> Value {
        let mut m: Map<String, Value> = self
            .config
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        m.extend(self.content_fields(req, prepared));
        m.insert("correlation_id".into(), json!(finding_key(req)));
        m.insert("correlation_display".into(), json!("SFD"));
        m.insert(
            "work_notes".into(),
            json!(Self::note("Created by SFD.", req)),
        );
        Value::Object(m)
    }

    fn note(text: &str, req: &DeliveryRequest) -> String {
        format!("{text}\n{}", Self::marker(req))
    }

    fn marker(req: &DeliveryRequest) -> String {
        format!("sfd-event: {}", crate::http::printable(&req.event_id, 100))
    }

    async fn auth(&self) -> Result<Auth, SinkError> {
        let (r, field) = self.config.secret();
        let secret = self.core.secret(r, field).await?;
        let header = match &self.config.auth {
            ServiceNowAuth::Bearer { token } => {
                sensitive_header("Bearer ", secret.expose(), token, field)?
            }
            ServiceNowAuth::Basic { username, password } => {
                let mut raw = zeroize::Zeroizing::new(Vec::new());
                raw.extend_from_slice(username.as_bytes());
                raw.push(b':');
                raw.extend_from_slice(secret.expose());
                let enc = zeroize::Zeroizing::new(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    &*raw,
                ));
                sensitive_header("Basic ", enc.as_bytes(), password, field)?
            }
        };
        let sent = SecretBytes::new(
            header
                .as_bytes()
                .splitn(2, |b| *b == b' ')
                .nth(1)
                .unwrap_or_default()
                .to_vec(),
        );
        Ok(Auth {
            header,
            scrub: vec![sent, secret],
        })
    }

    async fn call(
        &self,
        auth: &Auth,
        method: Method,
        url: &Url,
        body: &Value,
        req: &DeliveryRequest,
    ) -> Result<(StatusCode, Option<Value>), SinkError> {
        let mut h = HeaderMap::new();
        h.insert(http::header::AUTHORIZATION, auth.header.clone());
        let resp = self.core.send_json(method, url, h, body).await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok((resp.status, json_body(&resp)));
        }
        let scrub: Vec<&SecretBytes> = auth.scrub.iter().collect();
        self.core.check(&resp, req.now, reason, &scrub)?;
        Ok((resp.status, json_body(&resp)))
    }

    async fn find(
        &self,
        auth: &Auth,
        req: &DeliveryRequest,
    ) -> Result<Option<Incident>, SinkError> {
        let fields = [("sysparm_fields", RETURN_FIELDS)];
        if let Some(id) = req.external_id.as_deref().filter(|i| valid_sys_id(i)) {
            let (status, body) = self
                .call(
                    auth,
                    Method::GET,
                    &self.table_url(Some(id), &fields),
                    &Value::Null,
                    req,
                )
                .await?;
            if status != StatusCode::NOT_FOUND
                && let Some(i) = body
                    .as_ref()
                    .and_then(|b| b.get("result"))
                    .and_then(Incident::from_value)
            {
                return Ok(Some(i));
            }
        }
        let q = format!(
            "correlation_id={}^ORDERBYDESCsys_created_on",
            finding_key(req)
        );
        let url = self.table_url(
            None,
            &[
                ("sysparm_query", q.as_str()),
                ("sysparm_fields", RETURN_FIELDS),
                ("sysparm_limit", "1"),
            ],
        );
        let (status, body) = self
            .call(auth, Method::GET, &url, &Value::Null, req)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(SinkError::Permanent(format!(
                "ServiceNow table {} not found: check instance_url and table",
                self.config.table
            )));
        }
        Ok(body
            .as_ref()
            .and_then(|b| b.get("result"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Incident::from_value))
    }

    async fn noted(&self, auth: &Auth, incident: &Incident, req: &DeliveryRequest) -> bool {
        let q = format!(
            "element_id={}^element=work_notes^valueLIKE{}",
            incident.sys_id,
            Self::marker(req).replace('^', "")
        );
        let url = self.core.url_segments(
            &["api", "now", "table", "sys_journal_field"],
            &[
                ("sysparm_query", q.as_str()),
                ("sysparm_fields", "sys_id"),
                ("sysparm_limit", "1"),
            ],
        );
        match self.call(auth, Method::GET, &url, &Value::Null, req).await {
            Ok((StatusCode::OK, Some(b))) => b
                .get("result")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty()),
            _ => false,
        }
    }

    async fn create(
        &self,
        auth: &Auth,
        req: &DeliveryRequest,
        prepared: &PreparedFinding,
    ) -> Result<Incident, SinkError> {
        let url = self.table_url(None, &[("sysparm_fields", RETURN_FIELDS)]);
        let (_, body) = self
            .call(
                auth,
                Method::POST,
                &url,
                &self.create_body(req, prepared),
                req,
            )
            .await?;
        body.as_ref()
            .and_then(|b| b.get("result"))
            .and_then(Incident::from_value)
            .ok_or_else(|| SinkError::Retryable {
                message: "ServiceNow returned no sys_id for the new incident".into(),
                retry_after: None,
            })
    }

    async fn patch(
        &self,
        auth: &Auth,
        incident: &Incident,
        mut fields: Map<String, Value>,
        note: String,
        req: &DeliveryRequest,
    ) -> Result<(), SinkError> {
        if !self.noted(auth, incident, req).await {
            fields.insert("work_notes".into(), json!(note));
        }
        let url = self.table_url(Some(&incident.sys_id), &[("sysparm_fields", RETURN_FIELDS)]);
        let (status, _) = self
            .call(auth, Method::PATCH, &url, &Value::Object(fields), req)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(SinkError::Retryable {
                message: format!(
                    "ServiceNow incident {} disappeared; retrying",
                    incident.number
                ),
                retry_after: None,
            });
        }
        Ok(())
    }

    fn receipt(&self, i: &Incident, what: &str) -> DeliveryReceipt {
        DeliveryReceipt {
            external_id: Some(i.sys_id.clone()),
            external_url: Some(self.link(&i.sys_id)),
            detail: Some(format!("incident {} {what}", i.number)),
        }
    }
}

#[async_trait]
impl Sink for ServiceNowSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let stage = lifecycle(req);
        let prepared = match stage {
            Lifecycle::Open => Some(self.core.prepare(req, 4000)?),
            Lifecycle::Resolve => {
                self.core.check_request(req)?;
                None
            }
        };
        if let Some(p) = &prepared {
            self.core.check_size(&self.create_body(req, p))?;
        }
        let auth = self.auth().await?;
        let existing = self.find(&auth, req).await?;
        match (stage, existing, prepared) {
            (Lifecycle::Open, Some(i), Some(_))
                if req.event_type == sfd_plugins::FindingEventType::Created
                    && !i.is_closed_final() =>
            {
                Ok(self.receipt(&i, "already exists"))
            }
            (Lifecycle::Open, Some(i), Some(p)) if !i.is_closed_final() => {
                let mut fields = self.content_fields(req, &p);
                let text = if i.is_resolved() {
                    fields.insert("state".into(), json!(self.config.reopen_state));
                    format!(
                        "The finding was reopened in SFD (revision {}).",
                        req.finding.revision
                    )
                } else {
                    format!(
                        "The finding was updated in SFD (revision {}, status {}, severity {}).",
                        req.finding.revision,
                        req.finding.status.as_str(),
                        req.finding.severity.as_str()
                    )
                };
                self.patch(&auth, &i, fields, Self::note(&text, req), req)
                    .await?;
                Ok(self.receipt(
                    &i,
                    if i.is_resolved() {
                        "reopened"
                    } else {
                        "updated"
                    },
                ))
            }
            (Lifecycle::Open, _, Some(p)) => {
                let i = self.create(&auth, req, &p).await?;
                Ok(self.receipt(&i, "created"))
            }
            (Lifecycle::Resolve, Some(i), _) => {
                if i.is_resolved() {
                    return Ok(self.receipt(&i, "already resolved"));
                }
                let mut fields = Map::new();
                fields.insert("state".into(), json!(self.config.close_state));
                fields.insert("close_code".into(), json!(self.config.close_code));
                let text = format!(
                    "The finding was closed in SFD as {} (revision {}).",
                    req.finding.status.as_str(),
                    req.finding.revision
                );
                fields.insert("close_notes".into(), json!(text));
                self.patch(&auth, &i, fields, Self::note(&text, req), req)
                    .await?;
                Ok(self.receipt(&i, "resolved"))
            }
            (Lifecycle::Resolve, None, _) => Ok(DeliveryReceipt {
                external_id: None,
                external_url: None,
                detail: Some(
                    "no ServiceNow incident exists for this finding; nothing to resolve".into(),
                ),
            }),
            (Lifecycle::Open, _, None) => unreachable!("open deliveries are prepared"),
        }
    }
}
