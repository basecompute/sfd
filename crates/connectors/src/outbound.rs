use http::header::HeaderMap;
use http::{Method, StatusCode};
use sfd_plugins::SinkError;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ConfigDuration, ConfigError};
use crate::egress::{Destination, EgressGuard};
use crate::endpoint::{EndpointError, EndpointOptions, EndpointSetupError, PinnedEndpoint};
use crate::http::{HttpResponse, denial_to_sink_error};
use crate::limits::RateLimitConfig;

pub(crate) fn default_timeout() -> ConfigDuration {
    ConfigDuration::secs(10)
}
pub(crate) fn default_connect_timeout() -> ConfigDuration {
    ConfigDuration::secs(5)
}
pub(crate) fn default_max_concurrency() -> u32 {
    4
}
pub(crate) fn default_max_response_bytes() -> usize {
    64 * 1024
}
pub(crate) fn default_max_body_bytes() -> usize {
    1024 * 1024
}
pub(crate) fn default_max_field_chars() -> usize {
    8 * 1024
}
pub(crate) fn default_max_retry_after() -> ConfigDuration {
    ConfigDuration::secs(15 * 60)
}

/// Transport settings of one HTTP sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSettings {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_concurrency: u32,
    pub rate_limit: Option<RateLimitConfig>,
    pub queue_timeout: Option<Duration>,
    pub max_response_bytes: usize,
    pub max_retry_after: Duration,
    pub ca_file: Option<PathBuf>,
}

impl HttpSettings {
    /// Validates the settings; errors name the config key under `section`.
    pub fn validate(&self, section: &str) -> Result<(), ConfigError> {
        let err = |field: &str, msg: &str| ConfigError::new(section, field, msg);
        let t = self.timeout;
        if t < Duration::from_millis(100) || t > Duration::from_secs(300) {
            return Err(err("timeout", "must be between 100ms and 300s"));
        }
        if self.connect_timeout.is_zero() || self.connect_timeout > t {
            return Err(err(
                "connect_timeout",
                "must be positive and at most timeout",
            ));
        }
        if !(1..=256).contains(&self.max_concurrency) {
            return Err(err("max_concurrency", "must be between 1 and 256"));
        }
        if let Some(r) = &self.rate_limit {
            if r.per_minute == 0 {
                return Err(err("rate_limit.per_minute", "must be at least 1"));
            }
            if r.burst == 0 {
                return Err(err("rate_limit.burst", "must be at least 1"));
            }
        }
        if let Some(q) = self.queue_timeout
            && q > Duration::from_secs(600)
        {
            return Err(err("queue_timeout", "must be at most 600s"));
        }
        if !(1..=16 * 1024 * 1024).contains(&self.max_response_bytes) {
            return Err(err("max_response_bytes", "must be between 1 and 16777216"));
        }
        if self.max_retry_after > Duration::from_secs(24 * 3600) {
            return Err(err("max_retry_after", "must be at most 24h"));
        }
        Ok(())
    }
}

/// Validates an endpoint URL string: absolute `http`/`https`, no credentials, no fragment.
pub fn parse_endpoint(section: &str, field: &str, raw: &str) -> Result<Url, ConfigError> {
    let err = |msg: &str| ConfigError::new(section, field, msg);
    let url = Url::parse(raw.trim()).map_err(|_| err("is not a valid absolute URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(err("must be an http or https URL"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(err(
            "must not contain credentials (user@host); use the output's secret reference",
        ));
    }
    if url.fragment().is_some() {
        return Err(err("must not contain a #fragment"));
    }
    Ok(url)
}

/// `scheme://host:port` of a URL string, or a placeholder.
pub fn origin_of(endpoint: &str) -> String {
    match Url::parse(endpoint) {
        Ok(u) => match (u.host_str(), u.port_or_known_default()) {
            (Some(h), Some(p)) => format!("{}://{h}:{p}", u.scheme()),
            _ => "<invalid endpoint>".into(),
        },
        Err(_) => "<invalid endpoint>".into(),
    }
}

pub struct Endpoint {
    output: String,
    inner: PinnedEndpoint,
    settings: HttpSettings,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("output", &self.output)
            .field("destination", &self.inner.destination().origin())
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    pub fn new(
        section: &str,
        endpoint_field: &str,
        output: &str,
        url: Url,
        settings: HttpSettings,
        guard: &Arc<EgressGuard>,
    ) -> Result<Self, ConfigError> {
        settings.validate(section)?;
        let options = EndpointOptions {
            timeout: settings.timeout,
            connect_timeout: settings.connect_timeout,
            max_concurrency: settings.max_concurrency,
            rate_limit: settings.rate_limit,
            queue_timeout: settings.queue_timeout,
            max_response_bytes: settings.max_response_bytes,
            ca_file: settings.ca_file.clone(),
            require_tls_off_loopback: false,
            pool_idle_timeout: Duration::from_secs(60),
        };
        let inner = PinnedEndpoint::new(url, options, guard).map_err(|e| match e {
            EndpointSetupError::Egress(d) => {
                ConfigError::new(section, endpoint_field, d.to_string())
            }
            EndpointSetupError::CaFileWithoutTls => ConfigError::new(
                section,
                "ca_file",
                format!("has no effect: {endpoint_field} is not https"),
            ),
            EndpointSetupError::CaFile(m) => ConfigError::new(section, "ca_file", m),
            e @ (EndpointSetupError::Client(_)
            | EndpointSetupError::PlaintextOffLoopback { .. }) => {
                ConfigError::new(section, endpoint_field, e.to_string())
            }
        })?;
        Ok(Self {
            output: output.to_owned(),
            inner,
            settings,
        })
    }

    pub fn set_cancellation(&mut self, token: CancellationToken) {
        self.inner.set_cancellation(token);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    pub fn url(&self) -> &Url {
        self.inner.url()
    }

    pub fn destination(&self) -> &Destination {
        self.inner.destination()
    }

    pub fn settings(&self) -> &HttpSettings {
        &self.settings
    }

    /// The underlying endpoint.
    pub fn pinned(&self) -> &PinnedEndpoint {
        &self.inner
    }

    /// Resolves and egress-checks the destination without sending anything.
    pub async fn check_health(&self) -> Result<(), SinkError> {
        self.inner
            .check_health()
            .await
            .map_err(|d| denial_to_sink_error(&d))
    }

    pub async fn post(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<HttpResponse, SinkError> {
        self.send(Method::POST, url, headers, body).await
    }

    /// [`Self::post`] with any method.
    pub async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<HttpResponse, SinkError> {
        self.inner
            .send(method, url, headers, body, None)
            .await
            .map_err(|e| match e {
                EndpointError::WrongOrigin => SinkError::Permanent(
                    "internal error: request URL is not on the configured endpoint".into(),
                ),
                EndpointError::Busy { retry_after } => SinkError::Retryable {
                    message: format!("output {} is at its concurrency or rate limit", self.output),
                    retry_after: Some(retry_after),
                },
                EndpointError::Transport(t) => t.into(),
            })
    }

    /// `Retry-After` of a response, relative to the injected clock, bounded.
    pub fn retry_after(
        &self,
        resp: &HttpResponse,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<Duration> {
        crate::http::parse_retry_after(&resp.headers, now, self.settings.max_retry_after)
    }
}

/// A short, sanitised description of an HTTP status for messages.
pub fn status_text(status: StatusCode) -> String {
    let reason = status.canonical_reason().unwrap_or("");
    format!("HTTP {} {reason}", status.as_u16())
        .trim_end()
        .to_owned()
}

/// Shared services a sink is built with.
#[derive(Clone)]
pub struct SinkDeps {
    pub egress: Arc<EgressGuard>,
    pub secrets: Arc<dyn crate::secret::SecretResolver>,
}

impl std::fmt::Debug for SinkDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkDeps")
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

pub async fn resolve_secret(
    secrets: &dyn crate::secret::SecretResolver,
    reference: &crate::secret::SecretRef,
    field: &str,
) -> Result<crate::secret::SecretBytes, SinkError> {
    secrets.resolve(reference).await.map_err(|e| {
        if e.is_retryable() {
            SinkError::Retryable {
                message: e.to_string(),
                retry_after: None,
            }
        } else {
            SinkError::Permanent(format!("{field}: {e}"))
        }
    })
}

pub async fn resolve_secret_for(
    secrets: &dyn crate::secret::SecretResolver,
    reference: &crate::secret::SecretRef,
    field: &str,
    use_: &crate::secret::SecretUse,
) -> Result<crate::secret::SecretBytes, SinkError> {
    secrets.resolve_for(reference, use_).await.map_err(|e| {
        if e.is_retryable() {
            SinkError::Retryable {
                message: e.to_string(),
                retry_after: None,
            }
        } else {
            SinkError::Permanent(format!("{field}: {e}"))
        }
    })
}

pub fn redact_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw.trim()) else {
        return "<invalid URL>".into();
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_password(None);
        let _ = url.set_username("REDACTED");
    }
    if url.query().is_some() {
        let keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        url.set_query(None);
        if !keys.is_empty() {
            let mut q = url.query_pairs_mut();
            for k in keys {
                q.append_pair(&k, "REDACTED");
            }
        }
    }
    url.set_fragment(None);
    url.to_string()
}

/// Deserialises one `outputs` entry; serde errors are reported against `outputs[<id>]`.
pub fn parse_output<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
) -> Result<T, ConfigError> {
    let id = output_id(&value);
    serde_json::from_value(value)
        .map_err(|e| ConfigError::new(format!("outputs[{id}]"), "", e.to_string()))
}

pub(crate) fn output_id(value: &serde_json::Value) -> String {
    value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

/// Maps the shared payload errors (blocked, too large, invalid request) to permanent failures.
pub fn payload_error(e: crate::payload::PayloadError) -> SinkError {
    SinkError::Permanent(e.to_string())
}

/// Checks the request is addressed to this output.
pub fn check_addressed(
    request: &sfd_plugins::DeliveryRequest,
    id: &sfd_contracts::SinkId,
) -> Result<(), SinkError> {
    if &request.sink_id != id {
        return Err(SinkError::Permanent(format!(
            "invalid delivery request: addressed to output {}, not {id}",
            request.sink_id
        )));
    }
    Ok(())
}
