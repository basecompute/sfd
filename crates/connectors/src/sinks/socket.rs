use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use sfd_contracts::{EffectiveClassification, SinkId};
use sfd_plugins::SinkError;
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::config::ConfigError;
use crate::description::SinkDescription;
use crate::egress::{DestHost, EgressGuard, HostDestination, Transport};
use crate::http::denial_to_sink_error;
use crate::limits::{DeliveryLimiter, DeliveryPermit, RateLimitConfig};
use crate::payload::RedactionAction;
use crate::tls::{Trust, client_config, load_ca_bundle};

/// Timeouts and limits of a socket output.
#[derive(Debug, Clone)]
pub(crate) struct SocketSettings {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_concurrency: u32,
    pub rate_limit: Option<RateLimitConfig>,
    pub queue_timeout: Option<Duration>,
}

impl SocketSettings {
    pub fn validate(&self, section: &str) -> Result<(), ConfigError> {
        if self.timeout < Duration::from_millis(100) || self.timeout > Duration::from_secs(300) {
            return Err(ConfigError::new(
                section,
                "timeout",
                "must be between 100ms and 300s",
            ));
        }
        if self.connect_timeout.is_zero() || self.connect_timeout > self.timeout {
            return Err(ConfigError::new(
                section,
                "connect_timeout",
                "must be positive and at most timeout",
            ));
        }
        if !(1..=256).contains(&self.max_concurrency) {
            return Err(ConfigError::new(
                section,
                "max_concurrency",
                "must be between 1 and 256",
            ));
        }
        if let Some(r) = self.rate_limit
            && (r.per_minute == 0 || r.burst == 0)
        {
            return Err(ConfigError::new(
                section,
                "rate_limit",
                "per_minute and burst must be positive",
            ));
        }
        if let Some(q) = self.queue_timeout
            && q > Duration::from_secs(600)
        {
            return Err(ConfigError::new(
                section,
                "queue_timeout",
                "must be at most 600s",
            ));
        }
        Ok(())
    }
}

/// Validates a host name or IP address field (no scheme, port, path, user info or spaces).
pub(crate) fn check_host_field(section: &str, field: &str, host: &str) -> Result<(), ConfigError> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'));
    if !ok {
        return Err(ConfigError::new(
            section,
            field,
            "must be a host name or IP address (no scheme, port or path)",
        ));
    }
    Ok(())
}

/// One output's pinned socket destination.
pub(crate) struct SocketEndpoint {
    output: SinkId,
    kind: &'static str,
    guard: Arc<EgressGuard>,
    destination: HostDestination,
    server_name: ServerName<'static>,
    tls: Option<TlsConnector>,
    limiter: DeliveryLimiter,
    pub settings: SocketSettings,
    cancel: CancellationToken,
}

impl std::fmt::Debug for SocketEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketEndpoint")
            .field("output", &self.output)
            .field("destination", &self.destination.origin())
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

/// A connected stream: plain TCP or TLS over TCP.
pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl tokio::io::AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Retryable I/O failure.
pub(crate) fn io_error(what: &str, e: &std::io::Error) -> SinkError {
    SinkError::Retryable {
        message: format!("{what}: {}", crate::http::printable(&e.to_string(), 200)),
        retry_after: None,
    }
}

impl SocketEndpoint {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        section: &str,
        host_field: &str,
        output: &SinkId,
        kind: &'static str,
        host: &str,
        port: u16,
        transport: Transport,
        tls: bool,
        ca_file: Option<&std::path::Path>,
        settings: SocketSettings,
        egress: &Arc<EgressGuard>,
    ) -> Result<Self, ConfigError> {
        settings.validate(section)?;
        check_host_field(section, host_field, host)?;
        let destination = egress
            .check_host(host, port, &transport)
            .map_err(|d| ConfigError::new(section, host_field, d.to_string()))?;
        let server_name = match &destination.host {
            DestHost::Domain(d) => ServerName::try_from(d.clone()).map_err(|_| {
                ConfigError::new(section, host_field, "is not a valid TLS server name")
            })?,
            DestHost::Ip(ip) => ServerName::IpAddress((*ip).into()),
        };
        if ca_file.is_some() && !tls {
            return Err(ConfigError::new(
                section,
                "ca_file",
                "only applies with TLS",
            ));
        }
        let tls = if tls {
            let trust = match ca_file {
                Some(p) => Trust::Bundle(
                    load_ca_bundle(p).map_err(|e| ConfigError::new(section, "ca_file", e))?,
                ),
                None => Trust::Platform,
            };
            let cfg = client_config(&trust).map_err(|e| ConfigError::new(section, "ca_file", e))?;
            Some(TlsConnector::from(Arc::new(cfg)))
        } else {
            None
        };
        Ok(Self {
            output: output.clone(),
            kind,
            guard: egress.clone(),
            destination,
            server_name,
            tls,
            limiter: DeliveryLimiter::new(settings.max_concurrency, settings.rate_limit),
            settings,
            cancel: CancellationToken::new(),
        })
    }

    pub fn set_cancellation(&mut self, token: CancellationToken) {
        self.cancel = token;
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn destination(&self) -> &HostDestination {
        &self.destination
    }

    pub fn describe(
        &self,
        max: EffectiveClassification,
        on_exceed: RedactionAction,
        saas: bool,
    ) -> SinkDescription {
        let d = &self.destination;
        SinkDescription {
            id: self.output.clone(),
            kind: self.kind,
            destination: d.origin(),
            address_class: d.class,
            leaves_trust_boundary: saas || d.leaves_trust_boundary(),
            max_classification: max,
            on_exceed,
            signed: false,
        }
    }

    /// Resolves and checks the destination now; connects to nothing.
    pub async fn approve(&self) -> Result<Vec<SocketAddr>, SinkError> {
        self.guard
            .resolve_host(&self.destination)
            .await
            .map_err(|d| denial_to_sink_error(&d))
    }

    /// A concurrency slot and rate token, within `queue_timeout` (default: the timeout).
    pub async fn permit(&self) -> Result<DeliveryPermit, SinkError> {
        if self.cancel.is_cancelled() {
            return Err(SinkError::Retryable {
                message: "delivery cancelled (shutdown)".into(),
                retry_after: None,
            });
        }
        let wait = self.settings.queue_timeout.unwrap_or(self.settings.timeout);
        self.limiter
            .acquire(wait)
            .await
            .map_err(|retry_after| SinkError::Retryable {
                message: format!("output {} is at its concurrency or rate limit", self.output),
                retry_after: Some(retry_after),
            })
    }

    /// A TCP connection to the first checked address that answers within `connect_timeout`.
    pub async fn connect_tcp(&self) -> Result<TcpStream, SinkError> {
        let addrs = self.approve().await?;
        let mut last = None;
        for a in addrs {
            match tokio::time::timeout(self.settings.connect_timeout, TcpStream::connect(a)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Ok(Err(e)) => {
                    last = Some(io_error(
                        &format!("connecting to {}", self.destination.origin()),
                        &e,
                    ))
                }
                Err(_) => {
                    last = Some(SinkError::Retryable {
                        message: format!("connecting to {} timed out", self.destination.origin()),
                        retry_after: None,
                    })
                }
            }
        }
        Err(last.unwrap_or_else(|| SinkError::Retryable {
            message: format!("{} resolved to no address", self.destination.origin()),
            retry_after: None,
        }))
    }

    /// TLS over an established connection, verifying the configured host name.
    pub async fn start_tls(&self, tcp: TcpStream) -> Result<Stream, SinkError> {
        let Some(tls) = &self.tls else {
            return Err(SinkError::Permanent(
                "internal error: TLS is not configured".into(),
            ));
        };
        match tokio::time::timeout(
            self.settings.connect_timeout,
            tls.connect(self.server_name.clone(), tcp),
        )
        .await
        {
            Ok(Ok(s)) => Ok(Stream::Tls(Box::new(s))),
            Ok(Err(e)) => Err(SinkError::Retryable {
                message: format!(
                    "TLS handshake with {} failed: {}",
                    self.destination.origin(),
                    crate::http::printable(&crate::http::root_cause(&e), 200)
                ),
                retry_after: None,
            }),
            Err(_) => Err(SinkError::Retryable {
                message: format!("TLS handshake with {} timed out", self.destination.origin()),
                retry_after: None,
            }),
        }
    }

    /// A stream: TCP, then TLS at once if TLS is configured (`implicit`).
    pub async fn connect(&self, implicit_tls: bool) -> Result<Stream, SinkError> {
        let tcp = self.connect_tcp().await?;
        if implicit_tls {
            self.start_tls(tcp).await
        } else {
            Ok(Stream::Plain(tcp))
        }
    }

    /// A UDP socket connected to the first checked address.
    pub async fn connect_udp(&self) -> Result<UdpSocket, SinkError> {
        let addrs = self.approve().await?;
        let a = *addrs.first().ok_or_else(|| SinkError::Retryable {
            message: format!("{} resolved to no address", self.destination.origin()),
            retry_after: None,
        })?;
        let bind: SocketAddr = if a.is_ipv4() {
            "0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!())
        } else {
            "[::]:0".parse().unwrap_or_else(|_| unreachable!())
        };
        let sock = UdpSocket::bind(bind)
            .await
            .map_err(|e| io_error("binding a UDP socket", &e))?;
        sock.connect(a)
            .await
            .map_err(|e| io_error(&format!("connecting to {}", self.destination.origin()), &e))?;
        Ok(sock)
    }
}
