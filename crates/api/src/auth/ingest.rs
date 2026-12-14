//! Service-token authorizer for push ingestion (spec 14: "The OTLP endpoint requires a token unless
//! it is bound to loopback").

use async_trait::async_trait;
use axum::http::header;
use sfd_contracts::TenantId;
use sfd_ingest::auth::{AuthRejection, IngestAuthorizer, PushRequestInfo};
use sfd_state::{ServiceTokens, SourcePermit, Store, TokenScope};

use super::secrets::{SERVICE_TOKEN_PREFIX, hash_secret, well_formed};

/// Accepts service tokens with the `ingest` scope.
#[derive(Clone)]
pub struct ServiceTokenAuthorizer {
    store: Store,
    tenant: TenantId,
}

impl ServiceTokenAuthorizer {
    pub fn new(store: Store, tenant: TenantId) -> Self {
        Self { store, tenant }
    }
}

impl std::fmt::Debug for ServiceTokenAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceTokenAuthorizer")
            .field("tenant", &self.tenant)
            .finish()
    }
}

#[async_trait]
impl IngestAuthorizer for ServiceTokenAuthorizer {
    async fn authorize(&self, request: &PushRequestInfo<'_>) -> Result<(), AuthRejection> {
        // The push source's tenant comes from its configuration; it must be ours.
        if request.tenant_id != &self.tenant {
            return Err(AuthRejection("tenant mismatch".into()));
        }
        let reject = || AuthRejection("a service token with the ingest scope is required".into());
        let secret = request
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(str::trim)
            .ok_or_else(reject)?;
        if !well_formed(secret, SERVICE_TOKEN_PREFIX) {
            return Err(reject());
        }
        let hash = hash_secret(secret);
        let mut db = self.store.read().await.map_err(|_| reject())?;
        let (token, details) =
            match ServiceTokens::lookup_valid_with_details(&mut db, &self.tenant, &hash).await {
                Ok(Some((t, d))) if t.has_scope(TokenScope::Ingest) => (t, d),
                _ => return Err(reject()),
            };
        match details.permits(request.source_id.as_str()) {
            SourcePermit::Allowed => Ok(()),
            SourcePermit::NotListed => Err(AuthRejection(
                "this token is not bound to this source".into(),
            )),
            SourcePermit::Unbound { legacy: true } => {
                tracing::warn!(target: "sfd_api", token_id = %token.token_id, source = %request.source_id,
                    "legacy unbound ingest token used; bind it to its sources");
                Ok(())
            }
            SourcePermit::Unbound { legacy: false } => Err(AuthRejection(
                "this ingest token is not bound to any source".into(),
            )),
        }
    }

    fn authenticates(&self) -> bool {
        true
    }
}
