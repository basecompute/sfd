//! Network policy hooks for the streaming sources.

use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use ipnet::IpNet;
use sfd_contracts::SourceId;

/// What a connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPurpose {
    KafkaBroker,
    NatsServer,
}

/// One dial a source is about to make.
#[derive(Debug, Clone)]
pub struct ConnectRequest<'a> {
    pub source_id: &'a SourceId,
    pub purpose: ConnectPurpose,
    pub host: &'a str,
    pub port: u16,
}

/// A refused dial.
#[derive(Debug, Clone, thiserror::Error)]
#[error("connection to {target} not approved: {reason}")]
pub struct ConnectDenied {
    pub target: String,
    pub reason: String,
    pub retryable: bool,
}

/// HOOK: egress approval.
#[async_trait]
pub trait ConnectionApprover: Send + Sync + 'static {
    async fn approve(&self, request: &ConnectRequest<'_>)
    -> Result<Vec<SocketAddr>, ConnectDenied>;
}

/// Approves loopback destinations only (resolving names first).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoopbackOnlyApprover;

#[async_trait]
impl ConnectionApprover for LoopbackOnlyApprover {
    async fn approve(&self, r: &ConnectRequest<'_>) -> Result<Vec<SocketAddr>, ConnectDenied> {
        let target = format!("{}:{}", r.host, r.port);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((r.host, r.port))
            .await
            .map_err(|e| ConnectDenied {
                target: target.clone(),
                reason: format!("cannot resolve: {}", e.kind()),
                retryable: true,
            })?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|a| !a.ip().is_loopback()) {
            return Err(ConnectDenied {
                target,
                reason: "only loopback destinations are approved without an egress policy".into(),
                retryable: false,
            });
        }
        Ok(addrs)
    }
}

/// Syslog listener transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    Udp,
    Tcp,
    Tls,
}

/// A listener about to bind.
#[derive(Debug, Clone)]
pub struct BindRequest<'a> {
    pub source_id: &'a SourceId,
    pub transport: SyslogTransport,
    pub addr: SocketAddr,
    pub client_cert_required: bool,
    pub peer_allowlist: bool,
    pub insecure_accept_any_peer: bool,
}

/// One peer: a TCP/TLS connection or a UDP datagram's sender.
#[derive(Debug, Clone)]
pub struct PeerInfo<'a> {
    pub source_id: &'a SourceId,
    pub transport: SyslogTransport,
    pub addr: SocketAddr,
    pub client_cert_sha256: Option<&'a str>,
}

/// HOOK: inbound policy for syslog listeners.
pub trait PeerAuthorizer: Send + Sync + 'static {
    /// Whether a listener may bind.
    fn check_bind(&self, request: &BindRequest<'_>) -> Result<(), String>;
    fn admit(&self, peer: &PeerInfo<'_>) -> bool;

    fn may_admit_address(&self, peer: &PeerInfo<'_>) -> bool {
        let _ = peer;
        true
    }
}

/// The built-in bind rule.
pub fn default_bind_rule(r: &BindRequest<'_>) -> Result<(), String> {
    if r.addr.ip().is_loopback()
        || r.client_cert_required
        || r.peer_allowlist
        || r.insecure_accept_any_peer
    {
        if r.insecure_accept_any_peer && !r.addr.ip().is_loopback() {
            tracing::warn!(source_id = %r.source_id, addr = %r.addr, transport = ?r.transport,
                "syslog listener accepts unauthenticated messages from ANY peer \
                 (insecure_accept_any_peer: true)");
        }
        Ok(())
    } else {
        Err(format!(
            "refusing to bind syslog {:?} listener on non-loopback {}: configure TLS with \
             required client certificates, a peer allowlist (allow_peers), or set \
             insecure_accept_any_peer: true",
            r.transport, r.addr
        ))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConfiguredPeerPolicy {
    allow: Vec<IpNet>,
}

impl ConfiguredPeerPolicy {
    pub fn new(allow: Vec<IpNet>) -> Self {
        Self { allow }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.allow.is_empty() || self.allow.iter().any(|n| n.contains(&ip))
    }
}

impl PeerAuthorizer for ConfiguredPeerPolicy {
    fn check_bind(&self, request: &BindRequest<'_>) -> Result<(), String> {
        default_bind_rule(request)
    }

    fn admit(&self, peer: &PeerInfo<'_>) -> bool {
        self.allows(peer.addr.ip())
    }

    fn may_admit_address(&self, peer: &PeerInfo<'_>) -> bool {
        self.allows(peer.addr.ip())
    }
}

/// IPv4-mapped IPv6 addresses compare as IPv4.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(addr: &str) -> BindRequest<'static> {
        static ID: std::sync::OnceLock<SourceId> = std::sync::OnceLock::new();
        BindRequest {
            source_id: ID.get_or_init(|| SourceId::new("s").unwrap()),
            transport: SyslogTransport::Udp,
            addr: addr.parse().unwrap(),
            client_cert_required: false,
            peer_allowlist: false,
            insecure_accept_any_peer: false,
        }
    }

    #[test]
    fn bind_rule() {
        assert!(default_bind_rule(&req("127.0.0.1:514")).is_ok());
        assert!(default_bind_rule(&req("[::1]:514")).is_ok());
        assert!(default_bind_rule(&req("0.0.0.0:514")).is_err());
        assert!(
            default_bind_rule(&BindRequest {
                peer_allowlist: true,
                ..req("0.0.0.0:514")
            })
            .is_ok()
        );
        assert!(
            default_bind_rule(&BindRequest {
                client_cert_required: true,
                ..req("0.0.0.0:6514")
            })
            .is_ok()
        );
        assert!(
            default_bind_rule(&BindRequest {
                insecure_accept_any_peer: true,
                ..req("0.0.0.0:514")
            })
            .is_ok()
        );
    }

    #[test]
    fn allowlist_matches_mapped_addresses() {
        let p = ConfiguredPeerPolicy::new(vec!["10.0.0.0/8".parse().unwrap()]);
        assert!(p.allows("10.1.2.3".parse().unwrap()));
        assert!(p.allows("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!p.allows("192.168.0.1".parse().unwrap()));
        assert!(ConfiguredPeerPolicy::default().allows("8.8.8.8".parse().unwrap()));
    }
}
