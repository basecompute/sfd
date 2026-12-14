use async_trait::async_trait;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};
use sfd_contracts::{EffectiveClassification, Severity, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, FindingEventType, Sink, SinkError};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, Lifecycle, check_text, cut, dashboard_link, http_sink_config,
    json_body, lifecycle, parse_base_url, sensitive_header, title,
};
use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{PreparedFinding, RedactionAction, RedactionPolicy};
use crate::secret::{SecretBytes, SecretRef};

pub const KIND: &str = "jira";
const SUMMARY_MAX: usize = 255;
const DESCRIPTION_MAX: usize = 30_000;
const COMMENT_MAX: usize = 10_000;

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "jira", "title": "Type"})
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
fn default_issue_type() -> String {
    "Task".into()
}
fn default_resolve_transition() -> String {
    "Done".into()
}
fn default_true() -> bool {
    true
}
fn default_priority_map() -> BTreeMap<Severity, String> {
    [
        (Severity::Critical, "Highest"),
        (Severity::High, "High"),
        (Severity::Medium, "Medium"),
        (Severity::Low, "Low"),
        (Severity::Info, "Lowest"),
    ]
    .into_iter()
    .map(|(s, p)| (s, p.to_owned()))
    .collect()
}

/// Jira Cloud or Data Center / Server.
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
#[serde(rename_all = "snake_case")]
pub enum JiraDeployment {
    /// Jira Cloud: REST v3, Atlassian Document Format.
    #[default]
    Cloud,
    /// Jira Data Center or Server: REST v2, wiki text.
    DataCenter,
}

/// How the sink authenticates.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum JiraAuth {
    /// HTTP basic: the account email and an API token (Cloud), or a username and password
    /// (Data Center).
    #[schemars(title = "Email (or username) and API token")]
    Basic {
        #[schemars(title = "Email or username", length(min = 1, max = 256), example = &"sfd-bot@example.com")]
        username: String,
        #[schemars(title = "API token or password")]
        token: SecretRef,
    },
    /// `Authorization: Bearer <personal access token>` (Data Center).
    #[schemars(title = "Personal access token")]
    Bearer {
        #[schemars(title = "Personal access token")]
        token: SecretRef,
    },
}

http_sink_config! {
    /// One `outputs` entry with `type: jira`.
    ///
    /// ```yaml
    /// - id: tickets
    ///   type: jira
    ///   base_url: https://acme.atlassian.net
    ///   project_key: SEC
    ///   auth: {type: basic, username: sfd-bot@acme.example, token: secret://jira-api-token}
    /// ```
    #[schemars(
        title = "Jira output",
        description = "One Jira issue per finding: created, commented and updated on new revisions, transitioned when the finding is resolved. Jira Cloud is outside the deployment's trust boundary."
    )]
    pub struct JiraSinkConfig {
        /// Jira site URL, e.g. https://acme.atlassian.net or https://jira.internal (with any
        /// context path).
        #[schemars(title = "Jira URL", length(min = 1), example = &"https://acme.atlassian.net")]
        pub base_url: String,
        /// cloud (REST v3, ADF) or data_center (REST v2, wiki text; also Jira Server).
        #[serde(default)]
        #[schemars(title = "Deployment")]
        pub deployment: JiraDeployment,
        /// Credentials.
        #[schemars(title = "Authentication")]
        pub auth: JiraAuth,
        /// Project key, e.g. SEC.
        #[schemars(title = "Project key", regex(pattern = r"^[A-Z][A-Z0-9_]{1,19}$"), example = &"SEC")]
        pub project_key: String,
        /// Issue type name.
        #[serde(default = "default_issue_type")]
        #[schemars(title = "Issue type", length(min = 1, max = 100))]
        pub issue_type: String,
        /// Extra labels (besides sfd and sfd-<finding id>).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schemars(title = "Labels", length(max = 10))]
        pub labels: Vec<String>,
        /// Set the issue priority from the finding severity.
        #[serde(default = "default_true")]
        #[schemars(title = "Set priority")]
        pub set_priority: bool,
        /// Jira priority name per severity.
        #[serde(default = "default_priority_map")]
        #[schemars(title = "Priority per severity")]
        pub priority_map: BTreeMap<Severity, String>,
        /// Transition (id or name) run when the finding is resolved.
        #[serde(default = "default_resolve_transition")]
        #[schemars(title = "Resolve transition", length(min = 1, max = 100))]
        pub resolve_transition: String,
        /// Resolution name to set with the resolve transition, if its screen requires one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Resolution", length(min = 1, max = 100))]
        pub resolution: Option<String>,
        /// Transition (id or name) run when a finding is reopened and its issue is done;
        /// without it the issue gets a comment only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Reopen transition", length(min = 1, max = 100))]
        pub reopen_transition: Option<String>,
        /// Base URL of the SFD dashboard; issues link to <base>/findings/<finding id>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Dashboard URL", length(min = 1))]
        pub dashboard_base_url: Option<String>,
    }
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 255
        && l.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// A Jira issue key: `PROJ-123`.
pub fn valid_issue_key(k: &str) -> bool {
    let Some((p, n)) = k.rsplit_once('-') else {
        return false;
    };
    let mut pc = p.chars();
    pc.next().is_some_and(|c| c.is_ascii_uppercase())
        && pc.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && p.len() <= 20
        && !n.is_empty()
        && n.len() <= 12
        && n.bytes().all(|b| b.is_ascii_digit())
}

impl JiraSinkConfig {
    pub fn validate(&self) -> Result<(Url, Option<Url>), ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let url = parse_base_url(&section, "base_url", &self.base_url)?;
        let key_ok = self.project_key.len() >= 2
            && self.project_key.len() <= 20
            && self
                .project_key
                .starts_with(|c: char| c.is_ascii_uppercase())
            && self
                .project_key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !key_ok {
            return Err(ConfigError::new(
                &section,
                "project_key",
                "must be a Jira project key: an upper-case letter, then upper-case letters, digits or _",
            ));
        }
        check_text(&section, "issue_type", &self.issue_type, 100)?;
        check_text(
            &section,
            "resolve_transition",
            &self.resolve_transition,
            100,
        )?;
        for (f, v) in [
            ("resolution", &self.resolution),
            ("reopen_transition", &self.reopen_transition),
        ] {
            if let Some(v) = v {
                check_text(&section, f, v, 100)?;
            }
        }
        if self.labels.len() > 10 || !self.labels.iter().all(|l| valid_label(l)) {
            return Err(ConfigError::new(
                &section,
                "labels",
                "at most 10 labels of letters, digits, - _ . : (no spaces)",
            ));
        }
        for (sev, p) in &self.priority_map {
            check_text(&section, &format!("priority_map.{}", sev.as_str()), p, 100)?;
        }
        if let JiraAuth::Basic { username, .. } = &self.auth {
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
            JiraAuth::Basic { token, .. } => (token, "auth.token"),
            JiraAuth::Bearer { token } => (token, "auth.token"),
        }
    }
}

/// One block of a rendered description: a fixed heading, or finding text.
#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    /// A fixed label (never finding text).
    Heading(&'static str),
    /// A line of fixed labels and enum values (never finding text).
    Meta(String),
    Text(String),
    Bullets(Vec<String>),
}

/// Finding text for a ticket: neutralised (CR/LF normalised), link schemes defanged.
pub fn ticket_text(s: &str, keep_newlines: bool) -> String {
    crate::slack::defang(&crate::text::sanitize(s, keep_newlines))
}

/// The blocks describing a prepared finding.
pub fn blocks(
    req: &DeliveryRequest,
    prepared: &PreparedFinding,
    dashboard: Option<&Url>,
    max_items: usize,
) -> Vec<Block> {
    let f = &req.finding;
    let mut out = vec![Block::Meta(format!(
        "Severity: {} | Confidence: {} | Status: {} | Revision: {}",
        f.severity.as_str(),
        f.confidence.level.as_str(),
        f.status.as_str(),
        f.revision
    ))];
    if req.synthetic_test {
        out.push(Block::Meta("This is a test notification from SFD.".into()));
    }
    if let Some(n) = crate::slack::analysis_notice(f.analysis_state, req.event_type) {
        out.push(Block::Meta(format!("Note: {n}")));
    }
    if let Some(s) = prepared.str_field("summary") {
        out.push(Block::Heading("Summary"));
        out.push(Block::Text(ticket_text(s, true)));
    }
    let claim = |v: &Value| {
        v.get("claim")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut list = |h: &'static str, items: Vec<String>| {
        if items.is_empty() {
            return;
        }
        out.push(Block::Heading(h));
        let mut b: Vec<String> = items
            .iter()
            .take(max_items)
            .map(|i| ticket_text(i, false))
            .collect();
        if items.len() > max_items {
            b.push(format!("... and {} more", items.len() - max_items));
        }
        out.push(Block::Bullets(b));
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
        "Recommended actions",
        prepared
            .array_field("recommended_actions")
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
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
        out.push(Block::Meta(format!(
            "Some content was withheld by this output's redaction policy: {}.",
            crate::text::sanitize(&r, false)
        )));
    }
    let mut ids = format!(
        "SFD finding {} | pack {} | type {} | evidence items {}",
        f.finding_id,
        f.pack_id,
        f.finding_type,
        f.evidence_refs.len()
    );
    if let Some(l) = dashboard_link(dashboard, req) {
        ids.push_str(&format!(" | {l}"));
    }
    out.push(Block::Meta(ids));
    out
}

fn adf_text(t: &str) -> Value {
    json!({"type": "text", "text": t})
}

fn adf_paragraphs(text: &str) -> Vec<Value> {
    text.split('\n')
        .filter(|l| !l.trim().is_empty())
        .map(|l| json!({"type": "paragraph", "content": [adf_text(l)]}))
        .collect()
}

/// Atlassian Document Format for `blocks`, cut to `max` characters of text in total.
pub fn to_adf(blocks: &[Block], max: usize) -> Value {
    let budget = std::cell::Cell::new(max);
    let take = |s: &str| -> String {
        let t = cut(s, budget.get().max(1));
        budget.set(budget.get().saturating_sub(t.chars().count()));
        t
    };
    let mut content = vec![];
    for b in blocks {
        if budget.get() == 0 {
            break;
        }
        match b {
            Block::Heading(h) => content.push(json!({
                "type": "heading", "attrs": {"level": 3}, "content": [adf_text(&take(h))]
            })),
            Block::Meta(m) | Block::Text(m) => content.extend(adf_paragraphs(&take(m))),
            Block::Bullets(items) => {
                let li: Vec<Value> = items
                    .iter()
                    .map(|i| take(i))
                    .filter(|i| !i.trim().is_empty())
                    .map(|i| json!({"type": "listItem", "content": [{"type": "paragraph", "content": [adf_text(&i)]}]}))
                    .collect();
                if !li.is_empty() {
                    content.push(json!({"type": "bulletList", "content": li}));
                }
            }
        }
    }
    if content.is_empty() {
        content.extend(adf_paragraphs("(no content)"));
    }
    json!({"type": "doc", "version": 1, "content": content})
}

pub fn noformat_safe(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if !lower.contains("{noformat") {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut i = 0;
    while i < s.len() {
        if lower[i..].starts_with("{noformat") {
            out.push_str("{ ");
            i += 1;
        } else {
            let c = s[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

pub fn to_wiki(blocks: &[Block], max: usize) -> String {
    let mut out = String::new();
    for b in blocks {
        match b {
            Block::Heading(h) => out.push_str(&format!("h3. {h}\n")),
            // Meta lines hold only fixed text, enum values, identifiers and our dashboard URL; they
            // still go inside noformat so an identifier cannot become markup.
            Block::Meta(m) | Block::Text(m) => {
                out.push_str(&format!(
                    "{{noformat}}\n{}\n{{noformat}}\n",
                    noformat_safe(m)
                ));
            }
            Block::Bullets(items) => {
                let body: Vec<String> = items
                    .iter()
                    .map(|i| format!("- {}", noformat_safe(i)))
                    .collect();
                out.push_str(&format!(
                    "{{noformat}}\n{}\n{{noformat}}\n",
                    body.join("\n")
                ));
            }
        }
    }
    if out.chars().count() > max {
        let mut t = cut(&out, max.saturating_sub(12));
        if t.matches("{noformat}").count() % 2 == 1 {
            t.push_str("\n{noformat}");
        }
        t
    } else {
        out
    }
}

/// An issue the sink addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub key: String,
    pub done: bool,
}

#[derive(Debug)]
pub struct JiraSink {
    config: JiraSinkConfig,
    core: HttpSinkCore,
    dashboard: Option<Url>,
}

struct Auth {
    header: HeaderValue,
    scrub: Vec<SecretBytes>,
}

fn reason(v: &Value) -> Option<String> {
    let mut parts: Vec<String> = v
        .get("errorMessages")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(5)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if let Some(o) = v.get("errors").and_then(Value::as_object) {
        parts.extend(
            o.iter()
                .take(5)
                .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or(""))),
        );
    }
    if parts.is_empty() {
        v.get("message").and_then(Value::as_str).map(str::to_owned)
    } else {
        Some(parts.join("; "))
    }
}

fn done(issue: &Value) -> bool {
    issue
        .pointer("/fields/status/statusCategory/key")
        .and_then(Value::as_str)
        == Some("done")
}

impl JiraSink {
    pub fn new(config: JiraSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let (url, dashboard) = config.validate()?;
        let section = config.section();
        let saas = config.deployment == JiraDeployment::Cloud;
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "base_url",
                id: &config.id,
                kind: KIND,
                vendor: "Jira",
                url,
                settings: config.http_settings(),
                redaction: config.redaction,
                max_body_bytes: config.max_body_bytes,
                saas,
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

    pub fn config(&self) -> &JiraSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        let (r, f) = self.config.secret();
        self.core.check_health(&[(r, f)]).await
    }

    fn cloud(&self) -> bool {
        self.config.deployment == JiraDeployment::Cloud
    }

    fn api(&self, rest: &[&str], query: &[(&str, &str)]) -> Url {
        let mut segs = vec!["rest", "api", if self.cloud() { "3" } else { "2" }];
        segs.extend_from_slice(rest);
        self.core.url_segments(&segs, query)
    }

    /// The finding's label, `sfd-<finding id>` (characters Jira labels refuse replaced).
    pub fn finding_label(req: &DeliveryRequest) -> String {
        let id: String = req
            .finding
            .finding_id
            .as_str()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("sfd-{id}")
    }

    fn browse(&self, key: &str) -> String {
        format!(
            "{}/browse/{key}",
            self.core.endpoint.url().as_str().trim_end_matches('/')
        )
    }

    /// The description document (ADF on Cloud, wiki text on Data Center).
    pub fn description(&self, req: &DeliveryRequest, prepared: &PreparedFinding) -> Value {
        let b = blocks(req, prepared, self.dashboard.as_ref(), 10);
        if self.cloud() {
            to_adf(&b, DESCRIPTION_MAX)
        } else {
            Value::String(to_wiki(&b, DESCRIPTION_MAX))
        }
    }

    fn summary(&self, req: &DeliveryRequest, prepared: &PreparedFinding) -> String {
        let t = title(prepared);
        let t = t.trim_start_matches(crate::payload::TEST_TITLE_PREFIX);
        let test = if req.synthetic_test {
            "[SFD TEST] "
        } else {
            ""
        };
        cut(
            &format!(
                "{test}[{}] {}",
                req.finding.severity.as_str().to_ascii_uppercase(),
                ticket_text(t, false)
            ),
            SUMMARY_MAX,
        )
    }

    /// The fields of a new issue.
    pub fn create_fields(&self, req: &DeliveryRequest, prepared: &PreparedFinding) -> Value {
        let mut labels = vec!["sfd".to_owned(), Self::finding_label(req)];
        if req.synthetic_test {
            labels.push("sfd-test".into());
        }
        labels.extend(self.config.labels.iter().cloned());
        let mut fields = json!({
            "project": {"key": self.config.project_key},
            "issuetype": {"name": self.config.issue_type},
            "summary": self.summary(req, prepared),
            "description": self.description(req, prepared),
            "labels": labels,
        });
        self.add_priority(&mut fields, req);
        fields
    }

    fn add_priority(&self, fields: &mut Value, req: &DeliveryRequest) {
        if self.config.set_priority
            && let Some(p) = self.config.priority_map.get(&req.finding.severity)
            && let Some(o) = fields.as_object_mut()
        {
            o.insert("priority".into(), json!({"name": p}));
        }
    }

    fn comment_body(&self, text: &str, marker: &str) -> Value {
        if self.cloud() {
            let mut b = vec![Block::Text(text.to_owned())];
            b.push(Block::Meta(marker.to_owned()));
            json!({"body": to_adf(&b, COMMENT_MAX)})
        } else {
            json!({"body": to_wiki(&[Block::Text(text.to_owned()), Block::Meta(marker.to_owned())], COMMENT_MAX)})
        }
    }

    async fn auth(&self) -> Result<Auth, SinkError> {
        let (r, field) = self.config.secret();
        let secret = self.core.secret(r, field).await?;
        let header = match &self.config.auth {
            JiraAuth::Bearer { token } => {
                sensitive_header("Bearer ", secret.expose(), token, field)?
            }
            JiraAuth::Basic { username, token } => {
                let mut raw = zeroize::Zeroizing::new(Vec::new());
                raw.extend_from_slice(username.as_bytes());
                raw.push(b':');
                raw.extend_from_slice(secret.expose());
                let enc = zeroize::Zeroizing::new(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    &*raw,
                ));
                sensitive_header("Basic ", enc.as_bytes(), token, field)?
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
        let scrub: Vec<&SecretBytes> = auth.scrub.iter().collect();
        if resp.status == StatusCode::NOT_FOUND {
            return Ok((resp.status, None));
        }
        self.core.check(&resp, req.now, reason, &scrub)?;
        Ok((resp.status, json_body(&resp)))
    }

    async fn find(&self, auth: &Auth, req: &DeliveryRequest) -> Result<Option<Issue>, SinkError> {
        if let Some(k) = req.external_id.as_deref().filter(|k| valid_issue_key(k)) {
            let url = self.api(&["issue", k], &[("fields", "status")]);
            let (status, body) = self
                .call(auth, Method::GET, &url, &Value::Null, req)
                .await?;
            if status != StatusCode::NOT_FOUND
                && let Some(b) = body
            {
                return Ok(Some(Issue {
                    key: k.to_owned(),
                    done: done(&b),
                }));
            }
        }
        let jql = format!(
            "project = \"{}\" AND labels = \"{}\" ORDER BY created ASC",
            self.config.project_key,
            Self::finding_label(req)
        );
        let q = [
            ("jql", jql.as_str()),
            ("fields", "status"),
            ("maxResults", "1"),
        ];
        let url = if self.cloud() {
            self.api(&["search", "jql"], &q)
        } else {
            self.api(&["search"], &q)
        };
        let (status, body) = self
            .call(auth, Method::GET, &url, &Value::Null, req)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(SinkError::Permanent(
                "Jira search endpoint not found: check base_url and deployment (cloud or data_center)".into(),
            ));
        }
        let first = body
            .as_ref()
            .and_then(|b| b.get("issues"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned();
        Ok(first.and_then(|i| {
            let key = i.get("key").and_then(Value::as_str)?;
            valid_issue_key(key).then(|| Issue {
                key: key.to_owned(),
                done: done(&i),
            })
        }))
    }

    /// Posts a comment unless one with `marker` is among the latest comments.
    async fn comment_once(
        &self,
        auth: &Auth,
        key: &str,
        text: &str,
        marker: &str,
        req: &DeliveryRequest,
    ) -> Result<bool, SinkError> {
        let url = self.api(
            &["issue", key, "comment"],
            &[("orderBy", "-created"), ("maxResults", "20")],
        );
        let (_, body) = self
            .call(auth, Method::GET, &url, &Value::Null, req)
            .await?;
        let Some(body) = body else {
            return Err(SinkError::Permanent(format!(
                "Jira comments of {key} could not be read (missing, or over max_response_bytes); \
                 not commenting to avoid duplicates"
            )));
        };
        let seen = body
            .get("comments")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|c| c.to_string().contains(marker)));
        if seen {
            return Ok(false);
        }
        let url = self.api(&["issue", key, "comment"], &[]);
        self.call(
            auth,
            Method::POST,
            &url,
            &self.comment_body(text, marker),
            req,
        )
        .await?;
        Ok(true)
    }

    async fn transition(
        &self,
        auth: &Auth,
        key: &str,
        wanted: &str,
        resolution: Option<&str>,
        req: &DeliveryRequest,
    ) -> Result<(), SinkError> {
        let url = self.api(&["issue", key, "transitions"], &[]);
        let (_, body) = self
            .call(auth, Method::GET, &url, &Value::Null, req)
            .await?;
        let list: Vec<(String, String)> = body
            .as_ref()
            .and_then(|b| b.get("transitions"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|t| {
                        Some((
                            t.get("id")?.as_str()?.to_owned(),
                            t.get("name")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let Some((id, _)) = list
            .iter()
            .find(|(id, name)| id == wanted || name.eq_ignore_ascii_case(wanted))
        else {
            let names: Vec<String> = list
                .iter()
                .take(10)
                .map(|(i, n)| format!("{} ({i})", crate::http::printable(n, 50)))
                .collect();
            return Err(SinkError::Permanent(format!(
                "Jira transition {wanted:?} is not available for {key}; available: {}",
                if names.is_empty() {
                    "none".into()
                } else {
                    names.join(", ")
                }
            )));
        };
        let mut body = json!({"transition": {"id": id}});
        if let Some(r) = resolution {
            body["fields"] = json!({"resolution": {"name": r}});
        }
        self.call(auth, Method::POST, &url, &body, req).await?;
        Ok(())
    }

    fn marker(req: &DeliveryRequest) -> String {
        format!("sfd-event: {}", crate::http::printable(&req.event_id, 100))
    }

    fn receipt(&self, key: &str, detail: String) -> DeliveryReceipt {
        DeliveryReceipt {
            external_id: Some(key.to_owned()),
            external_url: Some(self.browse(key)),
            detail: Some(detail),
        }
    }
}

#[async_trait]
impl Sink for JiraSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let stage = lifecycle(req);
        let prepared = match stage {
            Lifecycle::Open => Some(self.core.prepare(req, 8000)?),
            Lifecycle::Resolve => {
                self.core.check_request(req)?;
                None
            }
        };
        if let Some(p) = &prepared {
            self.core
                .check_size(&json!({"fields": self.create_fields(req, p)}))?;
        }
        let auth = self.auth().await?;
        let existing = self.find(&auth, req).await?;
        let marker = Self::marker(req);
        match (stage, existing, prepared) {
            (Lifecycle::Open, None, Some(p)) => {
                let url = self.api(&["issue"], &[]);
                let (_, body) = self
                    .call(
                        &auth,
                        Method::POST,
                        &url,
                        &json!({"fields": self.create_fields(req, &p)}),
                        req,
                    )
                    .await?;
                let key = body
                    .as_ref()
                    .and_then(|b| b.get("key"))
                    .and_then(Value::as_str)
                    .filter(|k| valid_issue_key(k))
                    .ok_or_else(|| SinkError::Retryable {
                        message: "Jira created no issue key in its answer".into(),
                        retry_after: None,
                    })?
                    .to_owned();
                Ok(self.receipt(&key, format!("issue {key} created")))
            }
            (Lifecycle::Open, Some(issue), Some(_))
                if req.event_type == FindingEventType::Created =>
            {
                Ok(self.receipt(&issue.key, format!("issue {} already exists", issue.key)))
            }
            (Lifecycle::Open, Some(issue), Some(p)) => {
                let mut fields = json!({
                    "summary": self.summary(req, &p),
                    "description": self.description(req, &p),
                });
                self.add_priority(&mut fields, req);
                let url = self.api(&["issue", &issue.key], &[]);
                self.call(&auth, Method::PUT, &url, &json!({"fields": fields}), req)
                    .await?;
                let reopened = issue.done;
                let text = if reopened {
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
                self.comment_once(&auth, &issue.key, &text, &marker, req)
                    .await?;
                if reopened && let Some(t) = &self.config.reopen_transition {
                    self.transition(&auth, &issue.key, t, None, req).await?;
                }
                Ok(self.receipt(&issue.key, format!("issue {} updated", issue.key)))
            }
            (Lifecycle::Resolve, Some(issue), _) => {
                let text = format!(
                    "The finding was closed in SFD as {} (revision {}).",
                    req.finding.status.as_str(),
                    req.finding.revision
                );
                self.comment_once(&auth, &issue.key, &text, &marker, req)
                    .await?;
                if !issue.done {
                    self.transition(
                        &auth,
                        &issue.key,
                        &self.config.resolve_transition,
                        self.config.resolution.as_deref(),
                        req,
                    )
                    .await?;
                }
                Ok(self.receipt(&issue.key, format!("issue {} resolved", issue.key)))
            }
            (Lifecycle::Resolve, None, _) => Ok(DeliveryReceipt {
                external_id: None,
                external_url: None,
                detail: Some("no Jira issue exists for this finding; nothing to resolve".into()),
            }),
            (Lifecycle::Open, _, None) => unreachable!("open deliveries are prepared"),
        }
    }
}
