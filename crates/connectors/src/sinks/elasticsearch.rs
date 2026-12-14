use async_trait::async_trait;
use base64::Engine;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};
use sfd_contracts::{EffectiveClassification, SinkId};
use sfd_plugins::{DeliveryReceipt, DeliveryRequest, Sink, SinkError};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::common::{
    CoreArgs, HttpSinkCore, check_text, http_sink_config, json_body, parse_base_url,
    sensitive_header,
};
use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::limits::RateLimitConfig;
use crate::outbound::{SinkDeps, parse_output};
use crate::payload::{RedactionAction, RedactionPolicy, event_data, revision_time};
use crate::secret::{SecretBytes, SecretRef};

pub const KIND: &str = "elasticsearch";

fn type_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "string", "const": "elasticsearch", "title": "Type"})
}
fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig {
        per_minute: 1200,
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

/// How the sink authenticates.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ElasticsearchAuth {
    /// `Authorization: ApiKey <key>`: the base64 `encoded` value Elasticsearch returns when
    /// the key is created (or `id:api_key`, which is encoded here).
    #[schemars(title = "API key")]
    ApiKey {
        #[schemars(title = "API key")]
        api_key: SecretRef,
    },
    /// HTTP basic authentication.
    #[schemars(title = "Username and password")]
    Basic {
        #[schemars(title = "Username", length(min = 1, max = 256), example = &"sfd_writer")]
        username: String,
        #[schemars(title = "Password")]
        password: SecretRef,
    },
}

http_sink_config! {
    /// One `outputs` entry with `type: elasticsearch`.
    ///
    /// ```yaml
    /// - id: es
    ///   type: elasticsearch
    ///   endpoint: https://es.internal:9200
    ///   index: sfd-findings
    ///   auth: {type: api_key, api_key: secret://es-api-key}
    /// ```
    #[schemars(
        title = "Elasticsearch / OpenSearch output",
        description = "One document per finding revision, with _id = the delivery's idempotency key, in an Elasticsearch or OpenSearch index or data stream."
    )]
    pub struct ElasticsearchSinkConfig {
        /// Cluster URL (scheme, host, port, optional path prefix).
        #[schemars(title = "Cluster URL", length(min = 1), example = &"https://es.internal:9200")]
        pub endpoint: String,
        /// Target index, alias or data stream (lower case; a data stream needs a matching index
        /// template).
        #[schemars(title = "Index or data stream", length(min = 1, max = 255), example = &"sfd-findings")]
        pub index: String,
        /// Credentials.
        #[schemars(title = "Authentication")]
        pub auth: ElasticsearchAuth,
        /// Optional ingest pipeline to run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(title = "Ingest pipeline", length(min = 1, max = 255))]
        pub pipeline: Option<String>,
    }
}

pub fn valid_index(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with(['-', '_', '+'])
        && name.chars().all(|c| {
            !c.is_uppercase()
                && !c.is_control()
                && !c.is_whitespace()
                && !matches!(
                    c,
                    '\\' | '/' | '*' | '?' | '"' | '<' | '>' | '|' | ',' | '#' | ':'
                )
        })
}

impl ElasticsearchSinkConfig {
    pub fn validate(&self) -> Result<Url, ConfigError> {
        self.validate_common(KIND)?;
        let section = self.section();
        let url = parse_base_url(&section, "endpoint", &self.endpoint)?;
        if !valid_index(&self.index) {
            return Err(ConfigError::new(
                &section,
                "index",
                "must be an index name: lower case, no spaces or \\ / * ? \" < > | , # :, not starting with - _ +",
            ));
        }
        if let ElasticsearchAuth::Basic { username, .. } = &self.auth {
            check_text(&section, "auth.username", username, 256)?;
            if username.contains(':') {
                return Err(ConfigError::new(
                    &section,
                    "auth.username",
                    "must not contain ':'",
                ));
            }
        }
        if let Some(p) = &self.pipeline {
            check_text(&section, "pipeline", p, 255)?;
            if p.contains(['/', '?', '#', '&', ' ']) {
                return Err(ConfigError::new(
                    &section,
                    "pipeline",
                    "must not contain / ? # & or spaces",
                ));
            }
        }
        Ok(url)
    }

    fn secret(&self) -> (&SecretRef, &'static str) {
        match &self.auth {
            ElasticsearchAuth::ApiKey { api_key } => (api_key, "auth.api_key"),
            ElasticsearchAuth::Basic { password, .. } => (password, "auth.password"),
        }
    }
}

#[derive(Debug)]
pub struct ElasticsearchSink {
    config: ElasticsearchSinkConfig,
    core: HttpSinkCore,
}

fn reason(v: &Value) -> Option<String> {
    let e = v.get("error")?;
    if let Some(s) = e.as_str() {
        return Some(s.to_owned());
    }
    let t = e.get("type").and_then(Value::as_str).unwrap_or("error");
    let r = e.get("reason").and_then(Value::as_str).unwrap_or("");
    Some(format!("{t}: {r}"))
}

impl ElasticsearchSink {
    pub fn new(config: ElasticsearchSinkConfig, deps: SinkDeps) -> Result<Self, ConfigError> {
        let url = config.validate()?;
        let section = config.section();
        let core = HttpSinkCore::new(
            CoreArgs {
                section: &section,
                endpoint_field: "endpoint",
                id: &config.id,
                kind: KIND,
                vendor: "Elasticsearch",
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

    pub fn config(&self) -> &ElasticsearchSinkConfig {
        &self.config
    }

    pub fn describe(&self) -> SinkDescription {
        self.core.describe(false)
    }

    pub async fn check_health(&self) -> Result<(), SinkError> {
        let (r, field) = self.config.secret();
        self.core.check_health(&[(r, field)]).await
    }

    /// The document for a delivery.
    pub fn render(&self, req: &DeliveryRequest) -> Result<Value, SinkError> {
        let prepared = self.core.prepare(req, 16 * 1024)?;
        let f = &req.finding;
        let mut doc = event_data(req, prepared);
        if let Some(o) = doc.as_object_mut() {
            o.insert("@timestamp".into(), json!(revision_time(req)));
            o.insert(
                "sfd".into(),
                json!({
                    "finding_id": f.finding_id.as_str(),
                    "revision": f.revision,
                    "severity": f.severity.as_str(),
                    "status": f.status.as_str(),
                    "event_type": crate::payload::event_type_name(req.event_type),
                    "deployment_id": req.origin.deployment_id,
                }),
            );
        }
        Ok(doc)
    }

    /// The document URL: `<endpoint>/<index>/_create/<idempotency key>`.
    pub fn document_url(&self, req: &DeliveryRequest) -> Url {
        let mut query = vec![];
        if let Some(p) = &self.config.pipeline {
            query.push(("pipeline", p.as_str()));
        }
        self.core.url_segments(
            &[&self.config.index, "_create", req.idempotency_key.as_str()],
            &query,
        )
    }

    fn auth_header(&self, secret: &SecretBytes) -> Result<http::HeaderValue, SinkError> {
        match &self.config.auth {
            ElasticsearchAuth::ApiKey { api_key } => {
                let v = secret.expose();
                if v.contains(&b':') {
                    let enc = zeroize::Zeroizing::new(
                        base64::engine::general_purpose::STANDARD.encode(v),
                    );
                    sensitive_header("ApiKey ", enc.as_bytes(), api_key, "auth.api_key")
                } else {
                    sensitive_header("ApiKey ", v, api_key, "auth.api_key")
                }
            }
            ElasticsearchAuth::Basic { username, password } => {
                let mut raw = zeroize::Zeroizing::new(Vec::new());
                raw.extend_from_slice(username.as_bytes());
                raw.push(b':');
                raw.extend_from_slice(secret.expose());
                let enc = zeroize::Zeroizing::new(
                    base64::engine::general_purpose::STANDARD.encode(&*raw),
                );
                sensitive_header("Basic ", enc.as_bytes(), password, "auth.password")
            }
        }
    }
}

#[async_trait]
impl Sink for ElasticsearchSink {
    fn id(&self) -> &SinkId {
        &self.config.id
    }

    fn kind(&self) -> &'static str {
        KIND
    }

    async fn deliver(&self, req: &DeliveryRequest) -> Result<DeliveryReceipt, SinkError> {
        let doc = self.render(req)?;
        let (r, field) = self.config.secret();
        let secret = self.core.secret(r, field).await?;
        let auth = self.auth_header(&secret)?;
        let sent = SecretBytes::new(
            auth.as_bytes()
                .splitn(2, |b| *b == b' ')
                .nth(1)
                .unwrap_or_default()
                .to_vec(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(http::header::AUTHORIZATION, auth);
        let url = self.document_url(req);
        let resp = self
            .core
            .send_json(Method::PUT, &url, headers, &doc)
            .await?;
        let body = json_body(&resp);
        if resp.status == StatusCode::CONFLICT {
            let conflict = body
                .as_ref()
                .and_then(|v| v.pointer("/error/type").and_then(Value::as_str))
                .is_some_and(|t| t == "version_conflict_engine_exception");
            if conflict {
                return Ok(DeliveryReceipt {
                    external_id: Some(req.idempotency_key.as_str().to_owned()),
                    external_url: None,
                    detail: Some("document already indexed (an earlier attempt stored it)".into()),
                });
            }
        }
        self.core.check(&resp, req.now, reason, &[&sent, &secret])?;
        let result = body
            .as_ref()
            .and_then(|v| v.get("result").and_then(Value::as_str))
            .map(|r| crate::http::printable(r, 32))
            .unwrap_or_else(|| "indexed".into());
        Ok(DeliveryReceipt {
            external_id: Some(req.idempotency_key.as_str().to_owned()),
            external_url: None,
            detail: Some(format!("{result} (HTTP {})", resp.status.as_u16())),
        })
    }
}
