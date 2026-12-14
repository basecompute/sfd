use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use serde_json::Value;
use sfd_connectors::egress::{AddressClass, Destination, EgressGuard, Scheme};
use sfd_connectors::endpoint::{
    EndpointError, EndpointOptions, EndpointSetupError, LineReader, PinnedEndpoint, StreamError,
    StreamLimits, StreamRequest,
};
use sfd_connectors::http::{HttpResponse, TransportError, parse_retry_after, printable};
use sfd_connectors::secret::SecretUse;
use sfd_connectors::{SecretRef, SecretResolver};
use sfd_contracts::{ProviderId, SharedClock};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::{ProviderConfig, endpoint_base};
use crate::provider::ProviderError;

/// How a credential is presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthStyle {
    Bearer,
    XApiKey,
}

const MAX_RETRY_AFTER: Duration = Duration::from_secs(600);

/// Streaming bounds of one provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamSettings {
    pub enabled: bool,
    pub idle_timeout: Duration,
    pub max_total_bytes: usize,
    pub max_line_bytes: usize,
}

pub(crate) struct HttpEndpoint {
    pub(crate) provider: ProviderId,
    endpoint: PinnedEndpoint,
    credential: Option<SecretRef>,
    secret_use: SecretUse,
    secrets: Arc<dyn SecretResolver>,
    auth: AuthStyle,
    pub(crate) max_response_bytes: usize,
    pub(crate) timeout: Duration,
    pub(crate) stream: StreamSettings,
    clock: SharedClock,
}

impl std::fmt::Debug for HttpEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpEndpoint")
            .field("provider", &self.provider)
            .field("endpoint", &self.endpoint)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// Checks that a non-loopback destination uses TLS.
pub(crate) fn require_tls(dest: &Destination) -> Result<(), String> {
    if dest.class != AddressClass::Loopback && dest.scheme != Scheme::Https {
        Err(format!(
            "{} is not a loopback address; inference endpoints off this host require https",
            dest.origin()
        ))
    } else {
        Ok(())
    }
}

fn map_endpoint(e: EndpointError) -> ProviderError {
    match e {
        EndpointError::Transport(t) => map_transport(t),
        EndpointError::Busy { retry_after } => ProviderError::LocalBusy {
            retry_after: Some(retry_after),
        },
        EndpointError::WrongOrigin => {
            ProviderError::Other("request URL is not on the configured endpoint".into())
        }
    }
}

pub(crate) fn map_stream(e: StreamError) -> ProviderError {
    match e {
        StreamError::Transport(t) => map_transport(t),
        StreamError::Idle(d) => ProviderError::Timeout(d),
        StreamError::TooLarge { limit } | StreamError::LineTooLong { limit } => {
            ProviderError::ResponseTooLarge { limit }
        }
    }
}

impl HttpEndpoint {
    pub(crate) fn new(
        provider: ProviderId,
        cfg: &ProviderConfig,
        guard: &Arc<EgressGuard>,
        secrets: Arc<dyn SecretResolver>,
        auth: AuthStyle,
        clock: SharedClock,
    ) -> Result<Self, String> {
        let base = endpoint_base(&cfg.endpoint)?;
        let options = EndpointOptions {
            timeout: cfg.timeout(),
            connect_timeout: cfg.connect_timeout(),
            // The gateway enforces per-provider concurrency and rate; the endpoint's own limiter is
            // only a backstop.
            max_concurrency: cfg.max_concurrency.unwrap_or(256),
            rate_limit: None,
            queue_timeout: Some(Duration::from_secs(1)),
            max_response_bytes: cfg.max_response_bytes(),
            ca_file: cfg.ca_file.clone(),
            require_tls_off_loopback: true,
            pool_idle_timeout: Duration::from_secs(60),
        };
        let endpoint = PinnedEndpoint::new(base, options, guard).map_err(|e| match e {
            EndpointSetupError::Egress(d) => d.to_string(),
            other => other.to_string(),
        })?;
        let secret_use = SecretUse::new(
            "inference-provider",
            provider.as_str(),
            Some(endpoint.destination().origin()),
        );
        Ok(Self {
            provider,
            endpoint,
            secret_use,
            credential: cfg.credential_ref.clone(),
            secrets,
            auth,
            max_response_bytes: cfg.max_response_bytes(),
            timeout: cfg.timeout(),
            stream: StreamSettings {
                enabled: cfg.stream(),
                idle_timeout: cfg.stream_idle_timeout(),
                max_total_bytes: cfg.max_stream_bytes(),
                max_line_bytes: cfg.max_line_bytes(),
            },
            clock,
        })
    }

    pub(crate) fn url(&self, path: &str) -> Url {
        self.endpoint.url_for(path)
    }

    async fn prepare(
        &self,
        mut headers: HeaderMap,
        path: &str,
        body: Option<&Value>,
        accept: &'static str,
    ) -> Result<(HeaderMap, Vec<u8>), ProviderError> {
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        let bytes = match body {
            Some(v) => {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                serde_json::to_vec(v).map_err(|e| ProviderError::Other(e.to_string()))?
            }
            None => Vec::new(),
        };
        if let Some(base) = headers.remove(IDEMPOTENCY_BASE_MARKER)
            && let Ok(base) = base.to_str()
            && let Ok(v) = HeaderValue::from_str(&wire_idempotency_key(base, path, &bytes))
        {
            headers.insert(HeaderName::from_static(IDEMPOTENCY_HEADER), v);
        }
        if let Some(r) = &self.credential {
            // Never resolved for a destination the egress guard refuses: resolve and check the
            // endpoint's addresses first (the connection checks them again when it dials).
            if let Err(d) = self.endpoint.check_health().await {
                return Err(if d.reason.is_retryable() {
                    ProviderError::Connect(d.to_string())
                } else {
                    ProviderError::EgressDenied(d.to_string())
                });
            }
            let secret = self
                .secrets
                .resolve_for(r, &self.secret_use)
                .await
                .map_err(|e| ProviderError::Credential(e.to_string()))?;
            let (name, value) = match self.auth {
                AuthStyle::Bearer => {
                    let mut v = b"Bearer ".to_vec();
                    v.extend_from_slice(secret.expose());
                    (http::header::AUTHORIZATION, v)
                }
                AuthStyle::XApiKey => (
                    HeaderName::from_static("x-api-key"),
                    secret.expose().to_vec(),
                ),
            };
            let mut hv = HeaderValue::from_bytes(&value).map_err(|_| {
                ProviderError::Credential(format!(
                    "secret {r} contains characters that cannot be sent in an HTTP header"
                ))
            })?;
            hv.set_sensitive(true);
            headers.insert(name, hv);
        }
        Ok((headers, bytes))
    }

    /// One buffered exchange.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Option<&Value>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<HttpResponse, ProviderError> {
        let (headers, bytes) = self
            .prepare(headers, path, body, "application/json")
            .await?;
        let url = self.url(path);
        let exchange = self
            .endpoint
            .send(method, &url, headers, bytes, Some(timeout));
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProviderError::Cancelled),
            r = exchange => r.map_err(map_endpoint)?,
        };
        if resp.over_limit {
            return Err(ProviderError::ResponseTooLarge {
                limit: self.max_response_bytes,
            });
        }
        Ok(resp)
    }

    /// A streamed POST.
    pub(crate) async fn send_streaming(
        &self,
        path: &str,
        headers: HeaderMap,
        body: &Value,
        deadline: Duration,
        cancel: &CancellationToken,
    ) -> Result<Streamed, ProviderError> {
        let (headers, bytes) = self
            .prepare(headers, path, Some(body), "text/event-stream")
            .await?;
        let url = self.url(path);
        let limits = StreamLimits {
            deadline,
            idle_timeout: Some(self.stream.idle_timeout),
            max_total_bytes: self.stream.max_total_bytes,
        };
        let resp = self
            .endpoint
            .send_streaming(
                StreamRequest {
                    method: Method::POST,
                    url: &url,
                    headers,
                    body: bytes,
                },
                limits,
                cancel,
            )
            .await
            .map_err(map_endpoint)?;
        let is_sse = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if resp.status.is_success() && is_sse {
            return Ok(Streamed::Events(resp.lines(self.stream.max_line_bytes)));
        }
        let (status, headers) = (resp.status, resp.headers.clone());
        let limit = self.max_response_bytes;
        let body = resp.collect().await.map_err(map_stream)?;
        if body.len() > limit {
            return Err(ProviderError::ResponseTooLarge { limit });
        }
        let r = HttpResponse {
            status,
            headers,
            body,
            over_limit: false,
        };
        if status.is_success() {
            Ok(Streamed::Buffered(r))
        } else {
            Err(self.status_error(&r))
        }
    }

    pub(crate) fn status_error(&self, resp: &HttpResponse) -> ProviderError {
        let now = self.clock.now();
        let retry_after = parse_retry_after(&resp.headers, now, MAX_RETRY_AFTER);
        let info = ErrorInfo::parse(&resp.body);
        let code = info.code.clone().or_else(|| info.etype.clone());
        let status = resp.status.as_u16();
        match status {
            429 => ProviderError::RateLimited { retry_after, code },
            529 => ProviderError::Overloaded { retry_after },
            503 => ProviderError::Overloaded { retry_after },
            401 | 403 => ProviderError::Auth { status, code },
            404 => ProviderError::NotFound,
            400 | 413 | 422 => {
                let c = info.code.as_deref();
                if c == Some("idempotency_key") {
                    ProviderError::IdempotencyConflict
                } else if c == Some("context_length_exceeded") {
                    ProviderError::ContextLengthExceeded
                } else if matches!(
                    c,
                    Some("unsupported_model" | "unsupported_input" | "unsupported_parameter")
                ) {
                    ProviderError::UnsupportedByModel { code }
                } else if info
                    .message
                    .starts_with("response_format grammar did not compile")
                    || info.message.starts_with("constraint unsatisfiable")
                {
                    // Superfluid's documented refusal of a schema it cannot compile.
                    ProviderError::SchemaRejected
                } else {
                    ProviderError::BadRequest {
                        status,
                        code,
                        message: printable(&info.message, 300),
                    }
                }
            }
            s if (500..600).contains(&s) => ProviderError::Server { status, code },
            s if (300..400).contains(&s) => ProviderError::BadRequest {
                status,
                code: None,
                message: "redirects are not followed; configure the final endpoint URL".into(),
            },
            _ => ProviderError::BadRequest {
                status,
                code,
                message: printable(&info.message, 300),
            },
        }
    }
}

/// The error body fields both envelopes share.
#[derive(Debug, Default)]
pub(crate) struct ErrorInfo {
    pub code: Option<String>,
    pub etype: Option<String>,
    pub message: String,
}

impl ErrorInfo {
    pub(crate) fn parse(body: &[u8]) -> Self {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return Self::default();
        };
        let Some(e) = v.get("error") else {
            return Self::default();
        };
        if let Some(s) = e.as_str() {
            return Self {
                message: s.to_owned(),
                ..Self::default()
            };
        }
        let code = match e.get("code") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        };
        Self {
            code: code.map(|c| printable(&c, 64)),
            etype: e
                .get("type")
                .and_then(Value::as_str)
                .map(|s| printable(s, 64)),
            message: e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        }
    }
}

/// The header carrying the idempotency key on the wire.
pub(crate) const IDEMPOTENCY_HEADER: &str = "idempotency-key";
const IDEMPOTENCY_BASE_MARKER: &str = "x-sfd-idempotency-base";
/// Response header Superfluid sets on a cached replay (observed; not in its docs).
pub(crate) const REPLAYED_HEADER: &str = "idempotent-replayed";

pub(crate) fn with_idempotency(
    mut h: HeaderMap,
    key: Option<&sfd_contracts::IdempotencyKey>,
) -> HeaderMap {
    if let Some(k) = key
        && let Ok(v) =
            HeaderValue::from_str(&sfd_contracts::canonical::sha256_hex(k.as_str().as_bytes()))
    {
        h.insert(HeaderName::from_static(IDEMPOTENCY_BASE_MARKER), v);
    }
    h
}

/// The wire key for a base-key digest, path and body (see [`with_idempotency`]).
pub(crate) fn wire_idempotency_key(base_digest: &str, path: &str, body: &[u8]) -> String {
    let mut buf = Vec::with_capacity(base_digest.len() + path.len() + body.len() + 2);
    buf.extend_from_slice(base_digest.as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(path.as_bytes());
    buf.push(b'\n');
    buf.extend_from_slice(body);
    format!("sfd1-{}", &sfd_contracts::canonical::sha256_hex(&buf)[..40])
}

pub(crate) fn is_replay(h: &HeaderMap) -> bool {
    h.get(REPLAYED_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// What a streamed request returned.
pub(crate) enum Streamed {
    Events(LineReader),
    Buffered(HttpResponse),
}

pub(crate) fn map_transport(e: TransportError) -> ProviderError {
    match e {
        TransportError::Denied(d) => ProviderError::EgressDenied(d.to_string()),
        TransportError::Timeout(t) => ProviderError::Timeout(t),
        TransportError::Cancelled => ProviderError::Cancelled,
        TransportError::Connect(m) => ProviderError::Connect(m),
        TransportError::Request(m) | TransportError::Body(m) => ProviderError::Transport(m),
    }
}

/// Parses a JSON response body; never echoes the body in the error.
pub(crate) fn json_body(resp: &HttpResponse) -> Result<Value, ProviderError> {
    serde_json::from_slice(&resp.body).map_err(|e| {
        ProviderError::MalformedResponse(format!(
            "the response body is not valid JSON (line {}, column {})",
            e.line(),
            e.column()
        ))
    })
}

pub(crate) fn ok_status(s: StatusCode) -> bool {
    s.is_success()
}

pub(crate) fn header_str(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| printable(s, 128))
}

/// Reads a JSON number as u64.
pub(crate) fn as_u64(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64)
}
