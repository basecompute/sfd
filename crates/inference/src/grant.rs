//! Gate-only roles and escalation grants.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{InvestigationId, StageId, TenantId};
use std::sync::Arc;

/// Role names starting with this are reserved for synthesised escalation-stage roles.
pub const RESERVED_ROLE_PREFIX: &str = "sfd-esc-";

/// Whether a role name (or the role segment of `<pack>/<role>`) is in the reserved namespace.
pub fn is_reserved_role(name: &str) -> bool {
    let role = name.rsplit_once('/').map_or(name, |(_, r)| r);
    role.starts_with(RESERVED_ROLE_PREFIX)
}

/// Who may call a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleAccess {
    #[default]
    Open,
    GateOnly,
}

/// The issuer identity: compared by pointer, never serialised.
#[derive(Debug)]
pub(crate) struct IssuerKey;

/// Makes [`EscalationGrant`]s for one gateway.
#[derive(Clone)]
pub struct GrantIssuer {
    pub(crate) key: Arc<IssuerKey>,
}

impl std::fmt::Debug for GrantIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrantIssuer")
    }
}

impl GrantIssuer {
    pub fn issue(
        &self,
        tenant: &TenantId,
        investigation: &InvestigationId,
        stage: &StageId,
        role: &str,
        expires_at: DateTime<Utc>,
    ) -> EscalationGrant {
        EscalationGrant {
            key: self.key.clone(),
            tenant: tenant.clone(),
            investigation: investigation.clone(),
            stage: stage.clone(),
            role: role.to_owned(),
            expires_at,
        }
    }
}

/// Proof that the escalation gate approved a call on a gate-only role.
#[derive(Clone)]
pub struct EscalationGrant {
    key: Arc<IssuerKey>,
    tenant: TenantId,
    investigation: InvestigationId,
    stage: StageId,
    role: String,
    expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for EscalationGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscalationGrant")
            .field("tenant", &self.tenant)
            .field("investigation", &self.investigation)
            .field("stage", &self.stage)
            .field("role", &self.role)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl EscalationGrant {
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }
    pub fn investigation(&self) -> &InvestigationId {
        &self.investigation
    }
    pub fn stage(&self) -> &StageId {
        &self.stage
    }
    pub fn role(&self) -> &str {
        &self.role
    }
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// `Ok` when this grant, from `issuer`, covers a call on `role` for `tenant` at `now`.
    pub(crate) fn check(
        &self,
        issuer: &Arc<IssuerKey>,
        tenant: &TenantId,
        role: &str,
        now: DateTime<Utc>,
    ) -> Result<GrantRef, String> {
        if !Arc::ptr_eq(&self.key, issuer) {
            return Err("the grant was not issued by this gateway".into());
        }
        if &self.tenant != tenant {
            return Err("the grant is for another tenant".into());
        }
        if self.role != role {
            return Err(format!("the grant is for role {:?}", self.role));
        }
        if now >= self.expires_at {
            return Err(format!("the grant expired at {}", self.expires_at));
        }
        Ok(GrantRef {
            investigation: self.investigation.clone(),
            stage: self.stage.clone(),
            expires_at: self.expires_at,
        })
    }
}

/// What a usage record keeps of the grant an attempt ran under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRef {
    pub investigation: InvestigationId,
    pub stage: StageId,
    pub expires_at: DateTime<Utc>,
}
