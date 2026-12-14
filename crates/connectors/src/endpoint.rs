//! A pinned, egress-checked HTTP endpoint for any outbound connector (sinks, query providers,
//! inference adapters).

use bytes::Bytes;
use http::header::HeaderMap;
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::egress::{AddressClass, Destination, EgressDenial, EgressGuard, Scheme};
use crate::http::{
    HttpClientOptions, HttpResponse, OutboundRequest, PinnedClient, TransportError, root_cause,
};
use crate::limits::{DeliveryLimiter, DeliveryPermit, RateLimitConfig};
use crate::tls::{Trust, load_ca_bundle};

/// Settings of a [`PinnedEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointOptions {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_concurrency: u32,
    pub rate_limit: Option<RateLimitConfig>,
    pub queue_timeout: Option<Duration>,
    pub max_response_bytes: usize,
    pub ca_file: Option<PathBuf>,
    pub require_tls_off_loopback: bool,
    pub pool_idle_timeout: Duration,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
            max_concurrency: 4,
            rate_limit: None,
            queue_timeout: None,
            max_response_bytes: 64 * 1024,
            ca_file: None,
            require_tls_off_loopback: false,
            pool_idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Why an endpoint could not be built.
#[derive(Debug, Clone, thiserror::Error)]
pub enum EndpointSetupError {
    #[error(transparent)]
    Egress(EgressDenial),
    #[error("{origin} is not a loopback address; plain http is not permitted, use https")]
    PlaintextOffLoopback { origin: String },
    #[error("ca_file has no effect on a plain http endpoint")]
    CaFileWithoutTls,
    #[error("{0}")]
    CaFile(String),
    #[error("{0}")]
    Client(String),
}

/// A request that did not produce a response.
#[derive(Debug, Clone, thiserror::Error)]
pub enum EndpointError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("the endpoint is at its concurrency or rate limit")]
    Busy { retry_after: Duration },
    #[error("request URL is not on the configured endpoint")]
    WrongOrigin,
}

pub struct PinnedEndpoint {
    url: Url,
    destination: Destination,
    client: PinnedClient,
    limiter: DeliveryLimiter,
    guard: Arc<EgressGuard>,
    options: EndpointOptions,
    cancel: CancellationToken,
}

impl std::fmt::Debug for PinnedEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedEndpoint")
            .field("destination", &self.destination.origin())
            .finish_non_exhaustive()
    }
}

impl PinnedEndpoint {
    pub fn new(
        url: Url,
        options: EndpointOptions,
        guard: &Arc<EgressGuard>,
    ) -> Result<Self, EndpointSetupError> {
        let destination = guard.check_url(&url).map_err(EndpointSetupError::Egress)?;
        if options.require_tls_off_loopback
            && destination.scheme != Scheme::Https
            && destination.class != AddressClass::Loopback
        {
            return Err(EndpointSetupError::PlaintextOffLoopback {
                origin: destination.origin(),
            });
        }
        let trust = match &options.ca_file {
            None => Trust::Platform,
            Some(path) => {
                if url.scheme() != "https" {
                    return Err(EndpointSetupError::CaFileWithoutTls);
                }
                Trust::Bundle(load_ca_bundle(path).map_err(EndpointSetupError::CaFile)?)
            }
        };
        let client = PinnedClient::new(
            guard,
            &destination,
            &HttpClientOptions {
                connect_timeout: options.connect_timeout,
                pool_idle_timeout: options.pool_idle_timeout,
                max_idle_per_host: options.max_concurrency as usize,
                trust,
            },
        )
        .map_err(EndpointSetupError::Client)?;
        let limiter = DeliveryLimiter::new(options.max_concurrency, options.rate_limit);
        Ok(Self {
            url,
            destination,
            client,
            limiter,
            guard: guard.clone(),
            options,
            cancel: CancellationToken::new(),
        })
    }

    /// Requests fail with [`TransportError::Cancelled`] once `token` is cancelled.
    pub fn set_cancellation(&mut self, token: CancellationToken) {
        self.cancel = token;
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// The configured URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn url_for(&self, path: &str) -> Url {
        let mut u = self.url.clone();
        let p = format!(
            "{}/{}",
            self.url.path().trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        u.set_path(&p);
        u.set_query(None);
        u
    }

    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    pub fn options(&self) -> &EndpointOptions {
        &self.options
    }

    /// Resolves and egress-checks the destination; sends nothing.
    pub async fn check_health(&self) -> Result<(), EgressDenial> {
        self.guard.resolve(&self.destination).await.map(|_| ())
    }

    fn same_origin(&self, url: &Url) -> bool {
        url.scheme() == self.url.scheme()
            && url.host_str() == self.url.host_str()
            && url.port_or_known_default() == self.url.port_or_known_default()
    }

    async fn admit(&self, url: &Url) -> Result<DeliveryPermit, EndpointError> {
        if !self.same_origin(url) {
            return Err(EndpointError::WrongOrigin);
        }
        if self.cancel.is_cancelled() {
            return Err(TransportError::Cancelled.into());
        }
        let queue_timeout = self.options.queue_timeout.unwrap_or(self.options.timeout);
        self.limiter
            .acquire(queue_timeout)
            .await
            .map_err(|wait| EndpointError::Busy { retry_after: wait })
    }

    pub async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: HeaderMap,
        body: Vec<u8>,
        deadline: Option<Duration>,
    ) -> Result<HttpResponse, EndpointError> {
        let _permit = self.admit(url).await?;
        Ok(self
            .client
            .exchange(
                OutboundRequest {
                    method,
                    url,
                    headers,
                    body,
                },
                self.options.max_response_bytes,
                deadline.unwrap_or(self.options.timeout),
                &self.cancel,
            )
            .await?)
    }

    pub async fn send_streaming(
        &self,
        request: StreamRequest<'_>,
        limits: StreamLimits,
        cancel: &CancellationToken,
    ) -> Result<StreamingResponse, EndpointError> {
        let permit = self.admit(request.url).await?;
        let deadline = Instant::now() + limits.deadline;
        let cancel = combine(&self.cancel, cancel);
        let guard = cancel.clone().drop_guard();
        let start = self.client.start(OutboundRequest {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: request.body,
        });
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(TransportError::Cancelled.into()),
            r = tokio::time::timeout_at(deadline, start) => match r {
                Err(_) => return Err(TransportError::Timeout(limits.deadline).into()),
                Ok(r) => r?,
            },
        };
        let (parts, body) = response.into_parts();
        guard.disarm();
        Ok(StreamingResponse {
            status: parts.status,
            headers: parts.headers,
            body: Some(body),
            received: 0,
            limits,
            deadline,
            cancel,
            _permit: permit,
        })
    }
}

fn combine(a: &CancellationToken, b: &CancellationToken) -> CancellationToken {
    let out = CancellationToken::new();
    let (a, b, o) = (a.clone(), b.clone(), out.clone());
    tokio::spawn(async move {
        tokio::select! {
            _ = a.cancelled() => {}
            _ = b.cancelled() => {}
            _ = o.cancelled() => {}
        }
        o.cancel();
    });
    out
}

/// A request for [`PinnedEndpoint::send_streaming`].
#[derive(Debug)]
pub struct StreamRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Bounds of a streamed response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    pub deadline: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_total_bytes: usize,
}

/// A failure while reading a streamed body.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StreamError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("no data for {0:?}")]
    Idle(Duration),
    #[error("the response body exceeded {limit} bytes")]
    TooLarge { limit: usize },
    #[error("a line of the response exceeded {limit} bytes")]
    LineTooLong { limit: usize },
}

/// A response whose body is read incrementally.
pub struct StreamingResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Option<hyper::body::Incoming>,
    received: usize,
    limits: StreamLimits,
    deadline: Instant,
    cancel: CancellationToken,
    _permit: DeliveryPermit,
}

impl std::fmt::Debug for StreamingResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingResponse")
            .field("status", &self.status)
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl Drop for StreamingResponse {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl StreamingResponse {
    /// Bytes of body received so far.
    pub fn received(&self) -> usize {
        self.received
    }

    /// Closes the connection now (also done on drop and on any error).
    pub fn close(&mut self) {
        self.body = None;
    }

    fn fail(&mut self, e: StreamError) -> StreamError {
        self.close();
        e
    }

    /// The next non-empty chunk of the body, `None` at the end.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, StreamError> {
        loop {
            let Some(body) = self.body.as_mut() else {
                return Ok(None);
            };
            let frame = async {
                match self.limits.idle_timeout {
                    Some(idle) => tokio::time::timeout(idle, body.frame())
                        .await
                        .map_err(|_| StreamError::Idle(idle)),
                    None => Ok(body.frame().await),
                }
            };
            let next = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Err(StreamError::Transport(TransportError::Cancelled)),
                r = tokio::time::timeout_at(self.deadline, frame) => match r {
                    Err(_) => Err(StreamError::Transport(TransportError::Timeout(self.limits.deadline))),
                    Ok(r) => r,
                },
            };
            let frame = match next {
                Err(e) => return Err(self.fail(e)),
                Ok(None) => {
                    self.body = None;
                    return Ok(None);
                }
                Ok(Some(Err(e))) => {
                    let e = StreamError::Transport(TransportError::Body(root_cause(&e)));
                    return Err(self.fail(e));
                }
                Ok(Some(Ok(frame))) => frame,
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            self.received = self.received.saturating_add(data.len());
            if self.received > self.limits.max_total_bytes {
                let limit = self.limits.max_total_bytes;
                return Err(self.fail(StreamError::TooLarge { limit }));
            }
            return Ok(Some(data));
        }
    }

    /// Reads the rest of the body into memory (bounded by `max_total_bytes`).
    pub async fn collect(mut self) -> Result<Vec<u8>, StreamError> {
        let mut out = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Splits the body into lines (terminated by `\n`, `\r\n` or `\r`, terminator removed).
    pub fn lines(self, max_line_bytes: usize) -> LineReader {
        LineReader {
            inner: self,
            buf: Vec::new(),
            pending: Bytes::new(),
            skip_lf: false,
            max_line_bytes,
            eof: false,
        }
    }
}

/// Line-by-line reader over a [`StreamingResponse`]; see [`StreamingResponse::lines`].
#[derive(Debug)]
pub struct LineReader {
    inner: StreamingResponse,
    buf: Vec<u8>,
    pending: Bytes,
    skip_lf: bool,
    max_line_bytes: usize,
    eof: bool,
}

impl LineReader {
    pub fn response(&self) -> &StreamingResponse {
        &self.inner
    }

    /// Closes the connection now.
    pub fn close(&mut self) {
        self.inner.close();
    }

    /// The next line as raw bytes (callers decode; SSE is UTF-8), `None` at the end.
    pub async fn next_line(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
        loop {
            while !self.pending.is_empty() {
                if self.skip_lf {
                    self.skip_lf = false;
                    if self.pending[0] == b'\n' {
                        let _ = self.pending.split_to(1);
                        continue;
                    }
                }
                match self.pending.iter().position(|b| *b == b'\n' || *b == b'\r') {
                    Some(i) => {
                        if self.buf.len() + i > self.max_line_bytes {
                            return Err(self.too_long());
                        }
                        let piece = self.pending.split_to(i + 1);
                        self.buf.extend_from_slice(&piece[..i]);
                        self.skip_lf = piece[i] == b'\r';
                        return Ok(Some(std::mem::take(&mut self.buf)));
                    }
                    None => {
                        if self.buf.len() + self.pending.len() > self.max_line_bytes {
                            return Err(self.too_long());
                        }
                        self.buf.extend_from_slice(&self.pending);
                        self.pending = Bytes::new();
                    }
                }
            }
            if self.eof {
                return Ok(if self.buf.is_empty() {
                    None
                } else {
                    Some(std::mem::take(&mut self.buf))
                });
            }
            match self.inner.next_chunk().await? {
                Some(chunk) => self.pending = chunk,
                None => self.eof = true,
            }
        }
    }

    fn too_long(&mut self) -> StreamError {
        self.buf = Vec::new();
        self.pending = Bytes::new();
        let limit = self.max_line_bytes;
        self.inner.fail(StreamError::LineTooLong { limit })
    }
}
