//! Authentication: who is calling.

pub mod ingest;
pub mod password;
pub mod secrets;

use async_trait::async_trait;
use axum::http::{HeaderMap, header};
use chrono::Duration;
use sfd_contracts::Classification;
use sfd_state::{Role, ServiceToken, ServiceTokens, Sessions, TokenScope, User};

use crate::state::AppState;
use secrets::{SERVICE_TOKEN_PREFIX, SESSION_TOKEN_PREFIX, hash_secret, well_formed};

/// Session cookie name on a plain-HTTP (loopback) listener.
pub const SESSION_COOKIE: &str = "sfd_session";
/// Session cookie name over TLS (`__Host-` prefix: Secure, Path=/, no Domain).
pub const SESSION_COOKIE_TLS: &str = "__Host-sfd_session";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// An authenticated caller.
#[derive(Clone, Debug)]
pub enum Principal {
    User {
        user: User,
        session_hash: Vec<u8>,
        csrf_secret: Vec<u8>,
        expires_at: chrono::DateTime<chrono::Utc>,
        idle_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    Token {
        token: ServiceToken,
        token_hash: Vec<u8>,
    },
}

impl Principal {
    /// The caller as access decisions see it.
    pub fn caller(&self) -> crate::access::Caller<'_> {
        match self {
            Principal::User { user, .. } => crate::access::Caller::Role(user.role),
            Principal::Token { token, .. } => crate::access::Caller::Scopes(&token.scopes),
        }
    }

    /// Audit actor and revision actor id: `user:<user_id>` or `token:<token_id>`.
    pub fn actor(&self) -> String {
        match self {
            Principal::User { user, .. } => format!("user:{}", user.user_id),
            Principal::Token { token, .. } => format!("token:{}", token.token_id),
        }
    }

    /// Display name: the username or the token name.
    pub fn display_name(&self) -> String {
        match self {
            Principal::User { user, .. } => user.username.clone(),
            Principal::Token { token, .. } => token.name.clone(),
        }
    }

    /// The role for authorisation of role-based things (stream filtering, clearance).
    pub fn effective_role(&self) -> Role {
        match self {
            Principal::User { user, .. } => user.role,
            Principal::Token { token, .. } => {
                if token.has_scope(TokenScope::Admin) {
                    Role::Administrator
                } else if token.has_scope(TokenScope::Operate) {
                    Role::Operator
                } else {
                    Role::Viewer
                }
            }
        }
    }

    /// Whether this is a token that may read findings only (stream filter).
    pub fn findings_only(&self) -> bool {
        match self {
            Principal::User { .. } => false,
            Principal::Token { token, .. } => !token.scopes.iter().any(|s| {
                matches!(
                    s,
                    TokenScope::ReadAll | TokenScope::Operate | TokenScope::Admin
                )
            }),
        }
    }

    /// Highest evidence classification this caller may see.
    pub fn clearance(&self, state: &AppState) -> Classification {
        let c = &state.config.clearance;
        match self {
            Principal::User { user, .. } => match user.role {
                Role::Viewer => c.viewer,
                Role::Operator => c.operator,
                Role::Administrator => c.administrator,
            },
            Principal::Token { token, .. } => {
                let mut best = Classification::Public;
                for s in &token.scopes {
                    let v = match s {
                        TokenScope::ReadFindings | TokenScope::ReadAll => c.read_token,
                        TokenScope::Operate => c.operate_token,
                        TokenScope::Admin => c.admin_token,
                        TokenScope::Ingest | TokenScope::Metrics => Classification::Public,
                    };
                    if v.effective() > best.effective() {
                        best = v;
                    }
                }
                best
            }
        }
    }

    /// Rate-limit and stream-limit key.
    pub fn key(&self) -> String {
        self.actor()
    }

    pub fn is_session(&self) -> bool {
        matches!(self, Principal::User { .. })
    }

    pub async fn still_valid(&self, state: &AppState) -> bool {
        let Ok(mut db) = state.store.read().await else {
            return false;
        };
        match self {
            Principal::User {
                session_hash, user, ..
            } => matches!(
                Sessions::get_valid(&mut db, state.tenant(), session_hash).await,
                Ok(Some(v)) if v.user.role == user.role
            ),
            Principal::Token { token_hash, .. } => matches!(
                ServiceTokens::lookup_valid(&mut db, state.tenant(), token_hash).await,
                Ok(Some(_))
            ),
        }
    }
}

/// Result of one authenticator.
pub enum AuthOutcome {
    NotApplicable,
    Authenticated(Box<Principal>),
    Rejected,
}

/// One way of authenticating requests (the OIDC seam).
#[async_trait]
pub trait Authenticator: Send + Sync + 'static {
    async fn authenticate(&self, state: &AppState, headers: &HeaderMap) -> AuthOutcome;
}

/// Service tokens in `Authorization: Bearer`.
pub struct BearerTokens;

#[async_trait]
impl Authenticator for BearerTokens {
    async fn authenticate(&self, state: &AppState, headers: &HeaderMap) -> AuthOutcome {
        let Some(value) = headers.get(header::AUTHORIZATION) else {
            return AuthOutcome::NotApplicable;
        };
        let Some(secret) = value
            .to_str()
            .ok()
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(str::trim)
        else {
            return AuthOutcome::Rejected;
        };
        if !well_formed(secret, SERVICE_TOKEN_PREFIX) {
            return AuthOutcome::Rejected;
        }
        let hash = hash_secret(secret);
        let token = match state.store.read().await {
            Ok(mut db) => ServiceTokens::lookup_valid(&mut db, state.tenant(), &hash).await,
            Err(e) => Err(e),
        };
        match token {
            Ok(Some(token)) => {
                touch_token(state, &token);
                AuthOutcome::Authenticated(Box::new(Principal::Token {
                    token,
                    token_hash: hash,
                }))
            }
            Ok(None) => AuthOutcome::Rejected,
            Err(e) => {
                tracing::error!(target: "sfd_api", error = %e, "token lookup failed");
                AuthOutcome::Rejected
            }
        }
    }
}

fn touch_token(state: &AppState, token: &ServiceToken) {
    let due = token
        .last_used_at
        .is_none_or(|t| state.now() - t >= Duration::minutes(5));
    if !due {
        return;
    }
    let state = state.clone();
    let id = token.token_id.clone();
    tokio::spawn(async move {
        if let Ok(mut tx) = state.store.begin_write_as("api.auth").await
            && ServiceTokens::touch_last_used(&mut tx, state.tenant(), &id, Duration::minutes(5))
                .await
                .is_ok()
        {
            let _ = tx.commit().await;
        }
    });
}

pub struct SessionCookies;

/// The session token from the request's cookies, if any.
pub fn session_cookie(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let name = if state.config.secure_cookies() {
        SESSION_COOKIE_TLS
    } else {
        SESSION_COOKIE
    };
    for value in headers.get_all(header::COOKIE) {
        let Ok(v) = value.to_str() else { continue };
        for pair in v.split(';') {
            if let Some((k, val)) = pair.trim().split_once('=')
                && k == name
            {
                return Some(val.trim().to_owned());
            }
        }
    }
    None
}

#[async_trait]
impl Authenticator for SessionCookies {
    async fn authenticate(&self, state: &AppState, headers: &HeaderMap) -> AuthOutcome {
        let Some(token) = session_cookie(state, headers) else {
            return AuthOutcome::NotApplicable;
        };
        if !well_formed(&token, SESSION_TOKEN_PREFIX) {
            return AuthOutcome::Rejected;
        }
        let hash = hash_secret(&token);
        let valid = match state.store.read().await {
            Ok(mut db) => Sessions::get_valid(&mut db, state.tenant(), &hash).await,
            Err(e) => Err(e),
        };
        match valid {
            Ok(Some(v)) => {
                let mut idle = v.session.idle_expires_at;
                let interval = state.config.session.touch_interval;
                if state.now() - v.session.last_seen_at >= interval {
                    // Synchronous, so the idle expiry we report is true.
                    if let Ok(mut tx) = state.store.begin_write_as("api.auth").await {
                        match Sessions::touch_with_expiry(&mut tx, state.tenant(), &hash, interval)
                            .await
                        {
                            Ok(sfd_state::TouchOutcome::Touched { idle_expires_at }) => {
                                if tx.commit().await.is_ok() {
                                    idle = idle_expires_at;
                                }
                            }
                            Ok(sfd_state::TouchOutcome::NotDue) => {}
                            Ok(sfd_state::TouchOutcome::Invalid) => return AuthOutcome::Rejected,
                            Err(e) => {
                                tracing::warn!(target: "sfd_api", error = %e, "session touch failed")
                            }
                        }
                    }
                }
                AuthOutcome::Authenticated(Box::new(Principal::User {
                    user: v.user,
                    session_hash: hash,
                    csrf_secret: v.session.csrf_secret,
                    expires_at: v.session.expires_at,
                    idle_expires_at: idle,
                }))
            }
            Ok(None) => AuthOutcome::Rejected,
            Err(e) => {
                tracing::error!(target: "sfd_api", error = %e, "session lookup failed");
                AuthOutcome::Rejected
            }
        }
    }
}

/// The request's authentication result, in request extensions.
#[derive(Clone, Debug)]
pub enum Identity {
    Anonymous,
    Invalid,
    Authenticated(Box<Principal>),
}

impl Identity {
    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Identity::Authenticated(p) => Some(p),
            _ => None,
        }
    }
}

/// Runs the authenticator chain.
pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Identity {
    let chain: [&dyn Authenticator; 2] = [&BearerTokens, &SessionCookies];
    for a in chain {
        match a.authenticate(state, headers).await {
            AuthOutcome::NotApplicable => continue,
            AuthOutcome::Authenticated(p) => return Identity::Authenticated(p),
            AuthOutcome::Rejected => return Identity::Invalid,
        }
    }
    Identity::Anonymous
}

/// `Set-Cookie` value for a new session.
pub fn session_set_cookie(state: &AppState, token: &str, max_age_secs: i64) -> String {
    if state.config.secure_cookies() {
        format!(
            "{SESSION_COOKIE_TLS}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}"
        )
    } else {
        format!(
            "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}"
        )
    }
}

/// `Set-Cookie` value that clears the session cookie.
pub fn session_clear_cookie(state: &AppState) -> String {
    if state.config.secure_cookies() {
        format!("{SESSION_COOKIE_TLS}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    }
}
