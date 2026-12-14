//! Federated evidence retrieval (spec 5 "Federated", 7 `QueryProvider`, 8.1, 9.3): query providers
//! that answer typed, bounded, read-only evidence queries against existing systems.

pub mod prometheus;
pub mod promql;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http::HeaderValue;
use serde::{Deserialize, Serialize};
use sfd_contracts::SharedClock;
use sfd_plugins::QueryError;
use std::sync::Arc;

use crate::egress::EgressGuard;
use crate::endpoint::EndpointError;
use crate::http::TransportError;
use crate::secret::{SecretRef, SecretResolver};

/// Shared services a query provider is built with.
#[derive(Clone)]
pub struct QueryDeps {
    pub egress: Arc<EgressGuard>,
    pub secrets: Arc<dyn SecretResolver>,
    pub clock: SharedClock,
}

impl std::fmt::Debug for QueryDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryDeps")
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

/// A read-only credential for a query source (spec 14: least privilege). Only references.
///
/// ```yaml
/// credential: {bearer: secret://prom-token}
/// credential: {basic: {username: sfd-reader, password: secret://prom-password}}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[schemars(
    title = "Credential",
    description = "How SFD authenticates to the source. Use a read-only account; only secret references are stored."
)]
pub enum QueryCredential {
    /// Sent as Authorization: Bearer <token>.
    #[schemars(title = "Bearer token")]
    Bearer(SecretRef),
    /// HTTP basic authentication.
    #[schemars(title = "Basic authentication")]
    Basic {
        /// The user name (not secret). No ':' and no control characters.
        #[schemars(
            title = "User name",
            length(min = 1, max = 256),
            regex(pattern = r"^[^:\x00-\x1f\x7f]+$")
        )]
        username: String,
        /// Reference to the password.
        #[schemars(title = "Password")]
        password: SecretRef,
    },
}

impl QueryCredential {
    /// Validates the non-secret parts; returns a message for the `credential` field.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Bearer(_) => Ok(()),
            Self::Basic { username, .. } => {
                if username.is_empty()
                    || username.len() > 256
                    || username.contains(':')
                    || username.chars().any(char::is_control)
                {
                    Err(
                        "basic.username must be 1-256 characters without ':' or control characters"
                            .into(),
                    )
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The `Authorization` header value, resolved now.
    pub async fn header(&self, secrets: &dyn SecretResolver) -> Result<HeaderValue, QueryError> {
        self.header_inner(secrets, None).await
    }

    pub async fn header_for(
        &self,
        secrets: &dyn SecretResolver,
        use_: &crate::secret::SecretUse,
    ) -> Result<HeaderValue, QueryError> {
        self.header_inner(secrets, Some(use_)).await
    }

    async fn header_inner(
        &self,
        secrets: &dyn SecretResolver,
        use_: Option<&crate::secret::SecretUse>,
    ) -> Result<HeaderValue, QueryError> {
        let resolve = |r: &SecretRef| {
            let r = r.clone();
            async move {
                let got = match use_ {
                    Some(u) => secrets.resolve_for(&r, u).await,
                    None => secrets.resolve(&r).await,
                };
                got.map_err(|e| {
                    if e.is_retryable() {
                        QueryError::Unavailable(format!("credential: {e}"))
                    } else {
                        QueryError::Rejected(format!("credential: {e}"))
                    }
                })
            }
        };
        let (mut raw, reference) = match self {
            Self::Bearer(r) => {
                let token = resolve(r).await?;
                let mut v = b"Bearer ".to_vec();
                v.extend_from_slice(token.expose());
                (v, r)
            }
            Self::Basic { username, password } => {
                let pw = resolve(password).await?;
                let mut plain = zeroize::Zeroizing::new(format!("{username}:").into_bytes());
                plain.extend_from_slice(pw.expose());
                (
                    format!("Basic {}", B64.encode(&*plain)).into_bytes(),
                    password,
                )
            }
        };
        let ok = raw.iter().all(|b| (0x21..0x7f).contains(b) || *b == b' ');
        let header = if ok {
            HeaderValue::from_bytes(&raw).ok()
        } else {
            None
        };
        zeroize::Zeroize::zeroize(&mut raw);
        let mut h = header.ok_or_else(|| {
            QueryError::Rejected(format!(
                "credential: secret {reference} cannot be sent in an HTTP header"
            ))
        })?;
        h.set_sensitive(true);
        Ok(h)
    }
}

pub fn endpoint_error(e: EndpointError) -> QueryError {
    match e {
        EndpointError::Transport(TransportError::Denied(d)) => {
            if d.reason.is_retryable() {
                QueryError::Unavailable(d.to_string())
            } else {
                QueryError::Rejected(d.to_string())
            }
        }
        EndpointError::Transport(t) => QueryError::Unavailable(t.to_string()),
        EndpointError::Busy { .. } => {
            QueryError::Unavailable("the source is at its concurrency or rate limit".into())
        }
        EndpointError::WrongOrigin => QueryError::Failed(e.to_string()),
    }
}
