use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::header::{HeaderMap, HeaderValue, RETRY_AFTER};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use sfd_plugins::SinkError;
use std::error::Error as StdError;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::egress::{Destination, EgressDenial, EgressGuard, PinnedResolver};
use crate::tls::{Trust, client_config};

/// Options for [`PinnedClient::new`].
#[derive(Debug, Clone)]
pub struct HttpClientOptions {
    pub connect_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub max_idle_per_host: usize,
    pub trust: Trust,
}

impl Default for HttpClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            pool_idle_timeout: Duration::from_secs(60),
            max_idle_per_host: 4,
            trust: Trust::Platform,
        }
    }
}

type Connector = HttpsConnector<HttpConnector<PinnedResolver>>;

/// An HTTP client that can only reach one egress-checked [`Destination`].
#[derive(Clone)]
pub struct PinnedClient {
    client: Client<Connector, Full<Bytes>>,
}

impl std::fmt::Debug for PinnedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinnedClient")
    }
}

/// One request to send with [`PinnedClient::exchange`].
#[derive(Debug)]
pub struct OutboundRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// A response whose body was read up to a limit.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub over_limit: bool,
}

/// A failure before a complete response was read.
#[derive(Debug, Clone, thiserror::Error)]
pub enum TransportError {
    #[error(transparent)]
    Denied(EgressDenial),
    #[error("request timed out after {0:?}")]
    Timeout(Duration),
    #[error("delivery cancelled (shutdown)")]
    Cancelled,
    #[error("connection failed: {0}")]
    Connect(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("reading the response failed: {0}")]
    Body(String),
}

impl From<TransportError> for SinkError {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Denied(d) => denial_to_sink_error(&d),
            other => SinkError::Retryable {
                message: other.to_string(),
                retry_after: None,
            },
        }
    }
}

/// The innermost cause's message, sanitised (e.g. "Connection refused (os error 61)").
pub(crate) fn root_cause(err: &(dyn StdError + 'static)) -> String {
    let mut msg = err.to_string();
    let mut next = err.source();
    while let Some(e) = next {
        msg = e.to_string();
        next = e.source();
    }
    printable(&msg, 200)
}

impl PinnedClient {
    pub fn new(
        guard: &Arc<EgressGuard>,
        dest: &Destination,
        opts: &HttpClientOptions,
    ) -> Result<Self, String> {
        let mut http = HttpConnector::new_with_resolver(guard.pinned_resolver(dest.clone()));
        http.enforce_http(false);
        http.set_connect_timeout(Some(opts.connect_timeout));
        http.set_nodelay(true);
        let tls = client_config(&opts.trust)?;
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(opts.pool_idle_timeout)
            .pool_max_idle_per_host(opts.max_idle_per_host)
            .build(https);
        Ok(Self { client })
    }

    /// Sends a request and returns the response with its body unread.
    pub async fn start(
        &self,
        request: OutboundRequest<'_>,
    ) -> Result<http::Response<hyper::body::Incoming>, TransportError> {
        let mut builder = Request::builder()
            .method(request.method)
            .uri(request.url.as_str());
        if let Some(h) = builder.headers_mut() {
            *h = request.headers;
        }
        let request = builder
            .body(Full::new(Bytes::from(request.body)))
            .map_err(|e| TransportError::Request(printable(&e.to_string(), 200)))?;
        self.client.request(request).await.map_err(|e| {
            if let Some(d) = find_denial(&e) {
                TransportError::Denied(d.clone())
            } else if e.is_connect() {
                TransportError::Connect(root_cause(&e))
            } else {
                TransportError::Request(root_cause(&e))
            }
        })
    }

    pub async fn exchange(
        &self,
        request: OutboundRequest<'_>,
        max_response_bytes: usize,
        deadline: Duration,
        cancel: &CancellationToken,
    ) -> Result<HttpResponse, TransportError> {
        let work = async {
            let response = self.start(request).await?;
            let (parts, incoming) = response.into_parts();
            let (body, over_limit) =
                read_body_limited(incoming, &parts.headers, max_response_bytes)
                    .await
                    .map_err(|e| TransportError::Body(root_cause(&e)))?;
            Ok(HttpResponse {
                status: parts.status,
                headers: parts.headers,
                body,
                over_limit,
            })
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(TransportError::Cancelled),
            r = tokio::time::timeout(deadline, work) => match r {
                Err(_) => Err(TransportError::Timeout(deadline)),
                Ok(r) => r,
            },
        }
    }
}

pub fn find_denial<'a>(err: &'a (dyn StdError + 'static)) -> Option<&'a EgressDenial> {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(d) = e.downcast_ref::<EgressDenial>() {
            return Some(d);
        }
        cur = e.source();
    }
    None
}

/// Maps an egress denial to a sink error: permanent unless it is a resolution failure.
pub fn denial_to_sink_error(d: &EgressDenial) -> SinkError {
    if d.reason.is_retryable() {
        SinkError::Retryable {
            message: d.to_string(),
            retry_after: None,
        }
    } else {
        SinkError::Permanent(d.to_string())
    }
}

/// How a status code should be treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusClass {
    Success,
    Redirect,
    Retryable,
    Permanent,
}

pub fn classify_status(status: StatusCode) -> StatusClass {
    let code = status.as_u16();
    if status.is_success() {
        StatusClass::Success
    } else if status.is_redirection() {
        StatusClass::Redirect
    } else if matches!(code, 408 | 425 | 429) || status.is_server_error() {
        StatusClass::Retryable
    } else {
        StatusClass::Permanent
    }
}

pub fn parse_retry_after(
    headers: &HeaderMap,
    now: DateTime<Utc>,
    max: Duration,
) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let wait = if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        // Saturate absurdly long digit strings instead of failing.
        Duration::from_secs(raw.parse::<u64>().unwrap_or(u64::MAX))
    } else {
        let at = DateTime::parse_from_rfc2822(raw).ok()?.with_timezone(&Utc);
        (at - now).to_std().ok()?
    };
    Some(wait.min(max))
}

/// Reads at most `limit` bytes of a response body.
pub async fn read_body_limited<B>(
    mut body: B,
    headers: &HeaderMap,
    limit: usize,
) -> Result<(Vec<u8>, bool), B::Error>
where
    B: http_body::Body + Unpin,
    B::Data: bytes::Buf,
{
    use bytes::Buf;
    let declared = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|len| len > limit as u64) {
        return Ok((Vec::new(), true));
    }
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(mut data) = frame?.into_data() else {
            continue;
        };
        while data.has_remaining() {
            let chunk = data.chunk();
            if buf.len() + chunk.len() > limit {
                let room = limit - buf.len();
                buf.extend_from_slice(&chunk[..room]);
                return Ok((buf, true));
            }
            buf.extend_from_slice(chunk);
            let n = chunk.len();
            data.advance(n);
        }
    }
    Ok((buf, false))
}

pub fn printable(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == max_chars {
            out.push('…');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

pub fn token_header(value: &str) -> Option<HeaderValue> {
    let ok = !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b':' | b'~' | b'+' | b'/' | b'=' | b'@' | b'-'
                )
        });
    if ok {
        HeaderValue::from_str(value).ok()
    } else {
        None
    }
}

const HEADER_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b':');

pub fn percent_encode_header(value: &str) -> HeaderValue {
    let encoded = percent_encoding::utf8_percent_encode(value, HEADER_ENCODE_SET).to_string();
    HeaderValue::from_str(&encoded).unwrap_or_else(|_| HeaderValue::from_static("invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn retry_after_forms_and_bounds() {
        let now = Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap();
        let max = Duration::from_secs(600);
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(RETRY_AFTER, HeaderValue::from_str(v).unwrap());
            m
        };
        assert_eq!(
            parse_retry_after(&h("30"), now, max),
            Some(Duration::from_secs(30))
        );
        assert_eq!(parse_retry_after(&h("86400"), now, max), Some(max));
        assert_eq!(
            parse_retry_after(&h("99999999999999999999999"), now, max),
            Some(max)
        );
        assert_eq!(
            parse_retry_after(&h("Sat, 12 Dec 2026 06:02:00 GMT"), now, max),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after(&h("Sat, 12 Dec 2026 05:00:00 GMT"), now, max),
            None
        );
        assert_eq!(parse_retry_after(&h("soon"), now, max), None);
        assert_eq!(parse_retry_after(&HeaderMap::new(), now, max), None);
    }

    #[test]
    fn status_classes() {
        let c = |n| classify_status(StatusCode::from_u16(n).unwrap());
        assert_eq!(c(200), StatusClass::Success);
        assert_eq!(c(204), StatusClass::Success);
        assert_eq!(c(301), StatusClass::Redirect);
        assert_eq!(c(308), StatusClass::Redirect);
        assert_eq!(c(408), StatusClass::Retryable);
        assert_eq!(c(429), StatusClass::Retryable);
        assert_eq!(c(500), StatusClass::Retryable);
        assert_eq!(c(503), StatusClass::Retryable);
        assert_eq!(c(400), StatusClass::Permanent);
        assert_eq!(c(401), StatusClass::Permanent);
        assert_eq!(c(404), StatusClass::Permanent);
        assert_eq!(c(409), StatusClass::Permanent);
        assert_eq!(c(422), StatusClass::Permanent);
    }

    #[test]
    fn header_helpers() {
        assert!(token_header("evt_0123:abc").is_some());
        assert!(token_header("a\r\nX-Injected: 1").is_none());
        assert!(token_header("a b").is_none());
        assert!(token_header("").is_none());
        assert_eq!(
            percent_encode_header("delivery:t:fnd_1:3"),
            "delivery:t:fnd_1:3"
        );
        assert_eq!(percent_encode_header("a b;c,ü"), "a%20b%3Bc%2C%C3%BC");
        assert_eq!(printable("a\r\nb\u{7}", 10), "a  b ");
        assert_eq!(printable("abcdef", 3), "abc…");
    }
}
