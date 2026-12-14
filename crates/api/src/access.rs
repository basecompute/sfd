//! Who may call a route.

use sfd_state::{Role, TokenScope};

/// The requirement of one route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Public,
    Principal {
        role: Role,
        scopes: &'static [TokenScope],
    },
    Session,
    Ingest,
    Approver,
    Tail,
}

/// The configurable parts of access decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configured {
    pub approval: Role,
    pub tail: Role,
}

impl Configured {
    /// The access decisions configured for `config`.
    pub fn of(config: &crate::ApiConfig) -> Self {
        Self {
            approval: config.approval_role,
            tail: config.tail.role,
        }
    }
}

/// Who is asking: a session user's role, or a service token's scopes.
#[derive(Debug, Clone, Copy)]
pub enum Caller<'a> {
    Role(Role),
    Scopes(&'a std::collections::BTreeSet<TokenScope>),
}

impl Default for Configured {
    fn default() -> Self {
        Self {
            approval: Role::Administrator,
            tail: Role::Operator,
        }
    }
}

/// Token scopes of the event tail.
pub const TAIL: &[TokenScope] = &[ReadAll, Operate, Admin];

use TokenScope::*;

/// Findings and their evidence, revisions, feedback and deliveries.
pub const FINDINGS_READ: &[TokenScope] = &[ReadFindings, ReadAll, Operate, Admin];
/// Everything else a viewer reads (overview, entities, observations, health, deliveries).
pub const VIEW_READ: &[TokenScope] = &[ReadAll, Operate, Admin];
/// Operator writes.
pub const OPERATE: &[TokenScope] = &[Operate, Admin];
/// Configuration reads (sources, outputs, packs, monitors, revisions, metrics).
pub const CONFIG_READ: &[TokenScope] = &[ReadAll, Admin];
/// `GET /metrics`: the dedicated `metrics` scope, or `read_all` / `admin`.
pub const METRICS_READ: &[TokenScope] = &[Metrics, ReadAll, Admin];
/// Administrative actions and administrative reads (users, tokens, audit).
pub const ADMIN: &[TokenScope] = &[Admin];

impl Access {
    pub const fn viewer(scopes: &'static [TokenScope]) -> Self {
        Access::Principal {
            role: Role::Viewer,
            scopes,
        }
    }
    pub const fn operator() -> Self {
        Access::Principal {
            role: Role::Operator,
            scopes: OPERATE,
        }
    }
    pub const fn admin_read() -> Self {
        Access::Principal {
            role: Role::Administrator,
            scopes: CONFIG_READ,
        }
    }
    pub const fn admin() -> Self {
        Access::Principal {
            role: Role::Administrator,
            scopes: ADMIN,
        }
    }

    /// Whether a session user with `role` may call the route.
    pub fn allows_role(&self, role: Role) -> bool {
        match self {
            Access::Public | Access::Session => true,
            Access::Principal { role: need, .. } => role.satisfies(*need),
            Access::Ingest => false,
            Access::Approver => role.satisfies(Role::Administrator),
            Access::Tail => role.satisfies(Role::Operator),
        }
    }

    /// [`Access::allows_role`] with the configured approval role.
    pub fn allows_role_with(&self, role: Role, configured: Configured) -> bool {
        match self {
            Access::Approver => role.satisfies(configured.approval),
            Access::Tail => role.satisfies(configured.tail),
            other => other.allows_role(role),
        }
    }

    /// [`Access::allows_scopes`] with the configured approval role.
    pub fn allows_scopes_with<'a>(
        &self,
        mut scopes: impl Iterator<Item = &'a TokenScope>,
        configured: Configured,
    ) -> bool {
        match self {
            Access::Approver => scopes.any(|s| {
                *s == TokenScope::Admin
                    || (configured.approval == Role::Operator && *s == TokenScope::Operate)
            }),
            other => other.allows_scopes(scopes),
        }
    }

    /// Whether a service token with `scopes` may call the route.
    pub fn allows_scopes<'a>(&self, mut scopes: impl Iterator<Item = &'a TokenScope>) -> bool {
        match self {
            Access::Public => true,
            Access::Principal {
                scopes: accepted, ..
            } => scopes.any(|s| accepted.contains(s)),
            Access::Session => false,
            Access::Ingest => scopes.any(|s| *s == TokenScope::Ingest),
            Access::Approver => scopes.any(|s| *s == TokenScope::Admin),
            Access::Tail => scopes.any(|s| TAIL.contains(s)),
        }
    }

    /// The one access decision: the middleware and the per-caller permissions both use it.
    pub fn allows(&self, caller: Caller<'_>, configured: Configured) -> bool {
        match caller {
            Caller::Role(role) => self.allows_role_with(role, configured),
            Caller::Scopes(scopes) => self.allows_scopes_with(scopes.iter(), configured),
        }
    }

    pub fn is_public(&self) -> bool {
        matches!(self, Access::Public)
    }
}
