//! The authentication hook for push sources (HTTP `/v1/events`, OTLP/HTTP, OTLP/gRPC).

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::http::HeaderMap;
use sfd_contracts::{SourceId, TenantId};

/// Which push protocol a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushTransport {
    HttpJson,
    OtlpHttp,
    OtlpGrpc,
}

/// What an authorizer may look at.
pub struct PushRequestInfo<'a> {
    pub transport: PushTransport,
    pub tenant_id: &'a TenantId,
    pub source_id: &'a SourceId,
    pub headers: &'a HeaderMap,
}

impl PushRequestInfo<'_> {
    pub fn bearer_token(&self) -> Option<&str> {
        let mut values = self
            .headers
            .get_all(axum::http::header::AUTHORIZATION)
            .iter();
        let v = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let v = v.to_str().ok()?.trim();
        let (scheme, token) = v.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        let token = token.trim();
        (!token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic())).then_some(token)
    }
}

impl std::fmt::Debug for PushRequestInfo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.keys().map(|k| k.as_str()).collect();
        f.debug_struct("PushRequestInfo")
            .field("transport", &self.transport)
            .field("tenant_id", &self.tenant_id)
            .field("source_id", &self.source_id)
            .field("header_names", &names)
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Authenticated;

/// Why a request was refused.
#[derive(Debug, Clone, thiserror::Error)]
#[error("unauthenticated: {0}")]
pub struct AuthRejection(pub String);

/// HOOK: the service-token check is implemented behind this trait.
#[async_trait]
pub trait IngestAuthorizer: Send + Sync + 'static {
    async fn authorize(&self, request: &PushRequestInfo<'_>) -> Result<(), AuthRejection>;

    /// True when `authorize` actually authenticates callers.
    fn authenticates(&self) -> bool;
}

pub type SharedAuthorizer = Arc<dyn IngestAuthorizer>;

#[derive(Debug, Clone, Copy, Default)]
pub struct LoopbackOnly;

#[async_trait]
impl IngestAuthorizer for LoopbackOnly {
    async fn authorize(&self, _request: &PushRequestInfo<'_>) -> Result<(), AuthRejection> {
        Ok(())
    }

    fn authenticates(&self) -> bool {
        false
    }
}

/// Errors unless `addr` is loopback or the authorizer authenticates.
pub(crate) fn check_bind(
    authorizer: &dyn IngestAuthorizer,
    addr: SocketAddr,
) -> Result<(), sfd_core::source::SourceError> {
    if authorizer.authenticates() || addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(sfd_core::source::SourceError::Config(format!(
            "refusing to listen on non-loopback address {addr} without an authenticating \
             authorizer"
        )))
    }
}
