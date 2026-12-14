//! DNS resolution for the egress guard, and the pinned resolver installed in HTTP clients.

use async_trait::async_trait;
use hyper_util::client::legacy::connect::dns::Name;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use super::{DenialReason, DestHost, Destination, EgressDenial, EgressGuard, normalize_domain};

/// Name resolution used by the guard.
#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The operating system resolver (`getaddrinfo` via tokio).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

#[async_trait]
impl DnsResolver for SystemResolver {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|sa| sa.ip()).collect())
    }
}

#[derive(Debug, Default)]
pub struct StaticResolver {
    inner: Mutex<StaticInner>,
}

#[derive(Debug, Default)]
struct StaticInner {
    answers: HashMap<String, VecDeque<Vec<IpAddr>>>,
    lookups: HashMap<String, usize>,
}

fn key(host: &str) -> String {
    normalize_domain(host).unwrap_or_else(|| host.to_ascii_lowercase())
}

impl StaticResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Always answer `addrs` for `host`.
    pub fn set(&self, host: &str, addrs: Vec<IpAddr>) {
        self.set_sequence(host, vec![addrs]);
    }

    /// Answer each lookup of `host` with the next entry; the last entry repeats.
    pub fn set_sequence(&self, host: &str, answers: Vec<Vec<IpAddr>>) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.answers.insert(key(host), answers.into());
    }

    /// How many lookups of `host` have been made.
    pub fn lookups(&self, host: &str) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.lookups.get(&key(host)).copied().unwrap_or(0)
    }
}

#[async_trait]
impl DnsResolver for StaticResolver {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let k = key(host);
        *inner.lookups.entry(k.clone()).or_default() += 1;
        let Some(queue) = inner.answers.get_mut(&k) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such host",
            ));
        };
        let answer = if queue.len() > 1 {
            queue.pop_front().unwrap_or_default()
        } else {
            queue.front().cloned().unwrap_or_default()
        };
        Ok(answer)
    }
}

#[derive(Clone)]
pub struct PinnedResolver {
    guard: Arc<EgressGuard>,
    dest: Destination,
}

impl std::fmt::Debug for PinnedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedResolver")
            .field("destination", &self.dest.origin())
            .finish()
    }
}

impl PinnedResolver {
    pub fn new(guard: Arc<EgressGuard>, dest: Destination) -> Self {
        Self { guard, dest }
    }
}

type Resolving = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<std::vec::IntoIter<SocketAddr>, EgressDenial>>
            + Send,
    >,
>;

/// The resolver interface of `hyper_util`'s `HttpConnector`.
impl tower_service::Service<Name> for PinnedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = EgressDenial;
    type Future = Resolving;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let guard = self.guard.clone();
        let dest = self.dest.clone();
        let asked = name.as_str().to_owned();
        Box::pin(async move {
            let expected = match &dest.host {
                DestHost::Domain(d) => Some(d.as_str()),
                DestHost::Ip(_) => None,
            };
            if normalize_domain(&asked).as_deref() != expected {
                return Err(EgressDenial {
                    destination: dest.origin(),
                    reason: DenialReason::UnexpectedHost {
                        host: asked.chars().take(255).collect(),
                    },
                });
            }
            let addrs = guard.resolve(&dest).await?;
            tracing::debug!(destination = %dest.origin(), ?addrs, "egress: resolved and checked");
            Ok(addrs.into_iter())
        })
    }
}
