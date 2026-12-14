//! The egress gate: a loopback SOCKS5 endpoint (RFC 1928, username/password RFC 1929) that the
//! Kafka client is configured to use for **every** broker connection.

use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sfd_contracts::SourceId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::health::SourceHealth;
use crate::netpolicy::{ConnectPurpose, ConnectRequest, ConnectionApprover};

pub(crate) struct Gate {
    pub addr: SocketAddr,
    pub username: String,
    pub password: String,
}

/// Time allowed for a client's SOCKS greeting, credentials and request.
pub(crate) const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Concurrent gate connections (a Kafka client keeps one per broker); more are closed.
pub(crate) const MAX_CONNECTIONS: usize = 64;

/// 32 random bytes from the operating system's CSPRNG (through *ring*), as hex.
pub(crate) fn random_token() -> String {
    let mut b = [0u8; 32];
    if sfd_connectors::tls::crypto_provider()
        .secure_random
        .fill(&mut b)
        .is_err()
    {
        // Never reached on supported platforms; fall back to per-process random hashing so the gate
        // still has unguessable-in-practice credentials.
        for (i, chunk) in b.chunks_mut(8).enumerate() {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_usize(i);
            chunk.copy_from_slice(&h.finish().to_le_bytes());
        }
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Compares without an early exit on the first differing byte.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `kafka://host:port`, normalised as secret grants write destinations.
pub(crate) fn broker_origin(host: &str, port: u16) -> Result<String, String> {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    sfd_connectors::egress::normalize_origin(&format!("kafka://{host}:{port}"))
        .map_err(|e| format!("broker {host}:{port}: {e}"))
}

pub(crate) struct CredentialGrant {
    pub secrets: Arc<dyn sfd_connectors::secret::SecretResolver>,
    pub refs: Vec<sfd_connectors::secret::SecretRef>,
    pub source_id: SourceId,
}

impl CredentialGrant {
    async fn check(&self, host: &str, port: u16) -> Result<(), String> {
        let origin = broker_origin(host, port)?;
        for r in &self.refs {
            let use_ = sfd_connectors::secret::SecretUse::new(
                "source",
                self.source_id.as_str(),
                Some(origin.clone()),
            );
            self.secrets
                .resolve_for(r, &use_)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Starts the gate on 127.0.0.1:0.
pub(crate) async fn start(
    source_id: SourceId,
    approver: Arc<dyn ConnectionApprover>,
    health: Arc<SourceHealth>,
    connect_timeout: Duration,
    credentials: Option<Arc<CredentialGrant>>,
    stop: CancellationToken,
) -> std::io::Result<Gate> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let gate = Gate {
        addr: listener.local_addr()?,
        username: random_token(),
        password: random_token(),
    };
    let (user, pass) = (gate.username.clone(), gate.password.clone());
    tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        loop {
            let stream = tokio::select! {
                _ = stop.cancelled() => break,
                r = listener.accept() => match r {
                    Ok((s, peer)) if peer.ip().is_loopback() => s,
                    Ok(_) => continue,
                    Err(_) => continue,
                },
                Some(_) = conns.join_next(), if !conns.is_empty() => continue,
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                tracing::debug!(source_id = %source_id, "kafka egress gate full; closing a connection");
                drop(stream);
                continue;
            };
            let (id, approver, health, user, pass, stop, creds) = (
                source_id.clone(),
                approver.clone(),
                health.clone(),
                user.clone(),
                pass.clone(),
                stop.clone(),
                credentials.clone(),
            );
            conns.spawn(async move {
                let _slot = slot;
                tokio::select! {
                    _ = stop.cancelled() => {}
                    r = serve(stream, &id, &*approver, &health, &user, &pass, connect_timeout, creds.as_deref()) => {
                        if let Err(e) = r {
                            tracing::debug!(source_id = %id, error = %e, "kafka egress gate connection ended");
                        }
                    }
                }
            });
        }
        conns.shutdown().await;
    });
    Ok(gate)
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    mut s: TcpStream,
    id: &SourceId,
    approver: &dyn ConnectionApprover,
    health: &SourceHealth,
    user: &str,
    pass: &str,
    connect_timeout: Duration,
    credentials: Option<&CredentialGrant>,
) -> Result<(), String> {
    let (host, port) = tokio::time::timeout(HANDSHAKE_DEADLINE, handshake(&mut s, user, pass))
        .await
        .map_err(|_| "SOCKS handshake timed out".to_string())??;
    connect(
        s,
        id,
        approver,
        health,
        &host,
        port,
        connect_timeout,
        credentials,
    )
    .await
}

async fn handshake(s: &mut TcpStream, user: &str, pass: &str) -> Result<(String, u16), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await.map_err(io)?;
    if head[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await.map_err(io)?;
    if !methods.contains(&2) {
        s.write_all(&[5, 0xFF]).await.map_err(io)?;
        return Err("client offered no username/password method".into());
    }
    s.write_all(&[5, 2]).await.map_err(io)?;
    let mut ver = [0u8; 2];
    s.read_exact(&mut ver).await.map_err(io)?;
    let mut u = vec![0u8; ver[1] as usize];
    s.read_exact(&mut u).await.map_err(io)?;
    let mut plen = [0u8; 1];
    s.read_exact(&mut plen).await.map_err(io)?;
    let mut p = vec![0u8; plen[0] as usize];
    s.read_exact(&mut p).await.map_err(io)?;
    let ok = constant_time_eq(&u, user.as_bytes()) & constant_time_eq(&p, pass.as_bytes());
    if ver[0] != 1 || !ok {
        s.write_all(&[1, 1]).await.map_err(io)?;
        return Err("bad gate credentials".into());
    }
    s.write_all(&[1, 0]).await.map_err(io)?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await.map_err(io)?;
    if req[0] != 5 || req[1] != 1 {
        reply(s, 7).await;
        return Err("only CONNECT is supported".into());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await.map_err(io)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await.map_err(io)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await.map_err(io)?;
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name).await.map_err(io)?;
            String::from_utf8(name).map_err(|_| "non-UTF-8 host".to_string())?
        }
        _ => {
            reply(s, 8).await;
            return Err("unsupported address type".into());
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await.map_err(io)?;
    Ok((host, u16::from_be_bytes(port)))
}

#[allow(clippy::too_many_arguments)]
async fn connect(
    mut s: TcpStream,
    id: &SourceId,
    approver: &dyn ConnectionApprover,
    health: &SourceHealth,
    host: &str,
    port: u16,
    connect_timeout: Duration,
    credentials: Option<&CredentialGrant>,
) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let target = format!("{host}:{port}");
    let addrs = match approver
        .approve(&ConnectRequest {
            source_id: id,
            purpose: ConnectPurpose::KafkaBroker,
            host,
            port,
        })
        .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(source_id = %id, %target, reason = %e.reason,
                "kafka broker connection not approved");
            health.degraded(e.to_string());
            reply(&mut s, 2).await;
            return Err(e.to_string());
        }
    };
    // Egress approved: the credentials must also be granted for this broker.
    if let Some(c) = credentials
        && let Err(e) = c.check(host, port).await
    {
        tracing::warn!(source_id = %id, %target, reason = %e,
            "kafka broker connection refused: credentials not granted for it");
        health.degraded(format!("credentials for {target}: {e}"));
        reply(&mut s, 2).await;
        return Err(e);
    }
    let mut upstream = None;
    for a in addrs {
        if let Ok(Ok(c)) = tokio::time::timeout(connect_timeout, TcpStream::connect(a)).await {
            upstream = Some(c);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        reply(&mut s, 5).await;
        return Err(format!("cannot connect to {target}"));
    };
    health.add_endpoint(format!("kafka://{target}"));
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(io)?;
    tokio::io::copy_bidirectional(&mut s, &mut upstream)
        .await
        .map_err(io)?;
    Ok(())
}

async fn reply(s: &mut TcpStream, code: u8) {
    let _ = s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
}
