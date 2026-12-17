//! Setup, login, logout, session, password change, capabilities.

use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sfd_state::{
    LockoutPolicy, NewSession, Sessions, User, UserChange, Users, WriteTx, validate_username,
};

use crate::auth::password::{MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, check_policy};
use crate::auth::secrets::{SESSION_TOKEN_PREFIX, hash_secret, new_secret, random_bytes};
use crate::auth::{Principal, session_clear_cookie, session_cookie, session_set_cookie};
use crate::dto::{
    Capabilities, Features, LoginRequest, PasswordChangeRequest, PasswordPolicy, SessionInfo,
    SetupRequest, SetupStatus, UserSummary,
};
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::handlers::ApiJson;
use crate::middleware::{RequestCtx, check_limit, json_response};
use crate::state::AppState;
use crate::write::WriteScope;
use sha2::Digest as _;

/// The deployment's capabilities and what `caller` may do with them.
pub fn capabilities_value(state: &AppState, caller: crate::access::Caller<'_>) -> Capabilities {
    let features = features(state);
    Capabilities {
        api_version: 1,
        server_version: state.config.server_version.clone(),
        permissions: crate::permissions::compute(
            caller,
            crate::access::Configured::of(&state.config),
            &features,
        ),
        features,
    }
}

fn features(state: &AppState) -> Features {
    {
        Features {
            findings: true,
            evidence: true,
            entities: true,
            observations: true,
            overview: true,
            sources: true,
            outputs: true,
            packs: true,
            monitors: true,
            monitor_natural_language: false,
            deliveries: true,
            configuration: true,
            audit: true,
            users: true,
            tokens: true,
            live_stream: true,
            event_tail: state.control.event_tail_available(),
            investigations: state
                .analysis()
                .is_some_and(|p| p.investigations_available()),
            escalations: state
                .analysis()
                .is_some_and(|p| p.investigations_available()),
            inference: state.analysis().is_some_and(|p| p.inference_available()),
            replays: false,
            sso: false,
            incidents: true,
            knowledge: true,
            cases: true,
        }
    }
}

pub async fn capabilities(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
) -> Response {
    json_response(
        StatusCode::OK,
        &capabilities_value(&state, principal.caller()),
    )
}

fn password_policy() -> PasswordPolicy {
    PasswordPolicy {
        min_length: MIN_PASSWORD_LEN,
        max_length: MAX_PASSWORD_LEN,
    }
}

async fn setup_complete(state: &AppState) -> ApiResult<bool> {
    let mut db = state.store.read().await?;
    Ok(Users::has_users(&mut db, state.tenant()).await?)
}

pub async fn setup_status(State(state): State<AppState>) -> ApiResult<Response> {
    Ok(json_response(
        StatusCode::OK,
        &SetupStatus {
            setup_complete: setup_complete(&state).await?,
            setup_token_required: true,
            password_policy: password_policy(),
        },
    ))
}

fn session_info(
    state: &AppState,
    user: &User,
    csrf: &[u8],
    expires_at: DateTime<Utc>,
    idle: Option<DateTime<Utc>>,
) -> SessionInfo {
    SessionInfo {
        user: UserSummary {
            user_id: user.user_id.clone(),
            username: user.username.clone(),
            role: user.role,
        },
        tenant_id: state.tenant().to_string(),
        csrf_token: hex::encode(csrf),
        csrf_header: "X-CSRF-Token".into(),
        expires_at,
        idle_expires_at: idle,
        capabilities: capabilities_value(state, crate::access::Caller::Role(user.role)),
    }
}

async fn new_session(
    tx: &mut WriteTx,
    state: &AppState,
    user: &User,
    headers: &HeaderMap,
    ctx: Option<&RequestCtx>,
) -> ApiResult<(String, SessionInfo)> {
    let token = new_secret(SESSION_TOKEN_PREFIX);
    let csrf = random_bytes().to_vec();
    let now = tx.now();
    let cfg = state.config.session;
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let session = Sessions::create(
        tx,
        state.tenant(),
        &NewSession {
            token_hash: hash_secret(&token),
            user_id: user.user_id.clone(),
            expires_at: now + cfg.absolute,
            idle_timeout: Some(cfg.idle),
            csrf_secret: csrf.clone(),
            user_agent,
            client_ip: ctx.map(|c| c.client_ip.to_string()),
        },
    )
    .await?;
    let info = session_info(
        state,
        user,
        &csrf,
        session.expires_at,
        session.idle_expires_at,
    );
    Ok((token, info))
}

fn with_cookie(state: &AppState, status: StatusCode, token: &str, info: &SessionInfo) -> Response {
    let mut resp = json_response(status, info);
    let max_age = (info.expires_at - state.now()).num_seconds().max(0);
    if let Ok(v) = HeaderValue::from_str(&session_set_cookie(state, token, max_age)) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

fn ip_key(ctx: Option<&RequestCtx>) -> String {
    ctx.map(|c| c.client_ip.to_string()).unwrap_or_default()
}

pub async fn setup(
    State(state): State<AppState>,
    ctx: Option<Extension<RequestCtx>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SetupRequest>,
) -> ApiResult<Response> {
    let ctx = ctx.map(|c| c.0);
    check_limit(&state.limiters.auth_per_ip, &ip_key(ctx.as_ref()), &state)?;
    if setup_complete(&state).await? {
        return Err(ApiError::conflict(
            ErrorCode::SetupComplete,
            "setup is already complete",
        ));
    }
    // The one-time setup token is required on every listener, loopback included (a local user or a
    // DNS-rebinding page must not be able to claim the first administrator).
    let refusal = {
        let token = state.setup_token.lock().expect("setup token");
        match (&*token, req.setup_token.as_deref()) {
            (None, _) => Some("no_token_configured"),
            (Some(_), _) if state.now() >= state.setup_token_expires => Some("token_expired"),
            (Some(_), None) => Some("token_missing"),
            (Some(t), Some(given)) if !t.matches(given) => Some("token_mismatch"),
            _ => None,
        }
    };
    if let Some(reason) = refusal {
        // A concurrent setup may have finished and consumed the token since the check above.
        if reason == "no_token_configured" && setup_complete(&state).await? {
            return Err(ApiError::conflict(
                ErrorCode::SetupComplete,
                "setup is already complete",
            ));
        }
        let detail = serde_json::json!({
            "reason": reason,
            "client_ip": ctx.as_ref().map(|c| c.client_ip.to_string()),
            "request_id": ctx.as_ref().map(|c| c.request_id.clone()),
        });
        if let Err(e) =
            crate::audit::append(&state, "anonymous", "auth.setup_refused", "setup", detail).await
        {
            tracing::warn!(target: "sfd_api", error = %e, "setup refusal audit failed");
        }
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorCode::SetupTokenRequired,
            "first-run setup needs the one-time setup token printed by the daemon (or run `sfd users create-admin`)",
        ));
    }
    validate_username(&req.username).map_err(|e| ApiError::from(e).field("username"))?;
    check_policy(&req.password, &req.username)?;
    let hash = state.hasher.hash(&req.password).await?;
    let mut tx = state.store.begin_write_as("api.auth").await?;
    let user =
        Users::create_initial_administrator(&mut tx, state.tenant(), &req.username, &hash).await?;
    let (token, info) = new_session(&mut tx, &state, &user, &headers, ctx.as_ref()).await?;
    tx.commit().await?;
    state.setup_token.lock().expect("setup token").take();
    Ok(with_cookie(&state, StatusCode::CREATED, &token, &info))
}

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthenticated,
        "invalid username or password",
    )
}

pub async fn login(
    State(state): State<AppState>,
    ctx: Option<Extension<RequestCtx>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<LoginRequest>,
) -> ApiResult<Response> {
    let ctx = ctx.map(|c| c.0);
    check_limit(&state.limiters.auth_per_ip, &ip_key(ctx.as_ref()), &state)?;
    let user_key: String = req.username.to_ascii_lowercase().chars().take(64).collect();
    check_limit(&state.limiters.auth_per_username, &user_key, &state)?;
    let password: &str = if req.password.len() > MAX_PASSWORD_LEN {
        // Bounded hashing input; such a password can never match.
        &req.password[..req.password.floor_char_boundary(MAX_PASSWORD_LEN)]
    } else {
        &req.password
    };
    let creds = if validate_username(&req.username).is_ok() {
        let mut db = state.store.read().await?;
        Users::credentials_by_username(&mut db, state.tenant(), &req.username).await?
    } else {
        None
    };
    let now = state.now();
    let client_ip = ctx
        .as_ref()
        .map(|c| c.client_ip.to_string())
        .unwrap_or_default();
    // Lockout is per (account, client address) (L6): another address cannot lock the account out;
    // failures from everywhere only slow responses down.
    let ip_locked = match &creds {
        Some(_) => login_locks::locked(&state, &user_key, &client_ip, now).await?,
        None => false,
    };
    let refused = match &creds {
        None => Some("unknown_user"),
        Some(c) if c.user.disabled => Some("disabled"),
        Some(c) if c.user.is_locked_at(now) || ip_locked => Some("locked"),
        Some(_) => None,
    };
    // The same slow-down for known and unknown names (no enumeration by timing): failed attempts
    // per name in the last hour, from any address.
    login_locks::slow_down(&state, refused_count(&state, &user_key).await?).await;
    if let Some(reason) = refused {
        state.hasher.verify_dummy(password).await?;
        refused_attempt(&state, &user_key, reason, ctx.as_ref()).await?;
        state
            .metrics
            .logins_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Err(invalid_credentials());
    }
    let creds = creds.expect("checked");
    let ok = state.hasher.verify(password, &creds.password_hash).await?;
    let rehash = if ok && needs_rehash(&creds.password_hash, &state.config.password) {
        Some(state.hasher.hash(password).await?)
    } else {
        None
    };
    let mut tx = state.store.begin_write_as("api.auth").await?;
    if !ok {
        // The account-wide counter only drives the slow-down; it never locks the account.
        let policy = LockoutPolicy {
            max_failures: 0,
            lock_for: chrono::Duration::zero(),
        };
        Users::record_login_failure(&mut tx, state.tenant(), &creds.user.user_id, &policy).await?;
        login_locks::record_failure(&mut tx, &state, &user_key, &client_ip, now).await?;
        bump_attempts(&mut tx, &state, &user_key).await?;
        tx.commit().await?;
        state
            .metrics
            .logins_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Err(invalid_credentials());
    }
    let mut user =
        Users::record_login_success(&mut tx, state.tenant(), &creds.user.user_id).await?;
    login_locks::clear(&mut tx, &state, &user_key, &client_ip).await?;
    if let Some(new_hash) = rehash {
        match Users::rehash_password(
            &mut tx,
            state.tenant(),
            &user.user_id,
            creds.user.version,
            &new_hash,
        )
        .await
        {
            Ok(u) => user = u,
            Err(sfd_state::StateError::UserVersionConflict { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(old) = session_cookie(&state, &headers) {
        Sessions::revoke(
            &mut tx,
            state.tenant(),
            &hash_secret(&old),
            &format!("user:{}", user.user_id),
        )
        .await?;
    }
    let (token, info) = new_session(&mut tx, &state, &user, &headers, ctx.as_ref()).await?;
    tx.commit().await?;
    state
        .metrics
        .logins_succeeded
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(with_cookie(&state, StatusCode::OK, &token, &info))
}

pub fn needs_rehash(phc: &str, params: &crate::auth::password::PasswordParams) -> bool {
    let mut parts = phc.split('$');
    let (Some(""), Some(alg)) = (parts.next(), parts.next()) else {
        return false;
    };
    if alg != "argon2id" {
        return true;
    }
    let Some(list) = parts.find(|p| p.contains("m=")) else {
        return false;
    };
    let get = |k: &str| {
        list.split(',')
            .find_map(|kv| kv.strip_prefix(k))
            .and_then(|v| v.parse::<u32>().ok())
    };
    match (get("m="), get("t="), get("p=")) {
        (Some(m), Some(t), Some(p)) => {
            m < params.memory_kib || t < params.iterations || p < params.parallelism
        }
        _ => false,
    }
}

/// Per (account, client address) lockout with backoff, plus an account-wide slow-down.
pub(crate) mod login_locks {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Serialize};
    use sfd_state::{KvExpect, KvState, WriteTx};
    use sha2::Digest as _;

    use crate::error::ApiResult;
    use crate::state::AppState;

    const NAMESPACE: &str = "api.login_locks";

    #[derive(Debug, Default, Serialize, Deserialize)]
    struct Lock {
        failures: u32,
        first_at: Option<DateTime<Utc>>,
        locked_until: Option<DateTime<Utc>>,
    }

    fn h(s: &str) -> String {
        hex::encode(sha2::Sha256::digest(s.as_bytes()))
    }

    fn key(user_key: &str, ip: &str) -> String {
        format!("{}/{}", h(user_key), h(ip))
    }

    fn unlock_key(user_key: &str) -> String {
        format!("unlocked/{}", h(user_key))
    }

    async fn read(
        state: &AppState,
        user_key: &str,
        ip: &str,
    ) -> ApiResult<(Lock, Option<DateTime<Utc>>)> {
        let mut db = state.store.read().await?;
        let lock = KvState::get(&mut db, state.tenant(), NAMESPACE, &key(user_key, ip))
            .await?
            .and_then(|e| serde_json::from_slice(&e.value).ok())
            .unwrap_or_default();
        let unlocked = KvState::get(&mut db, state.tenant(), NAMESPACE, &unlock_key(user_key))
            .await?
            .and_then(|e| serde_json::from_slice(&e.value).ok());
        Ok((lock, unlocked))
    }

    /// Whether this account is locked for this client address.
    pub async fn locked(
        state: &AppState,
        user_key: &str,
        ip: &str,
        now: DateTime<Utc>,
    ) -> ApiResult<bool> {
        let (lock, unlocked) = read(state, user_key, ip).await?;
        let cleared = matches!((lock.first_at, unlocked), (Some(f), Some(u)) if f <= u);
        Ok(!cleared && lock.locked_until.is_some_and(|t| t > now))
    }

    pub async fn record_failure(
        tx: &mut WriteTx,
        state: &AppState,
        user_key: &str,
        ip: &str,
        now: DateTime<Utc>,
    ) -> ApiResult<()> {
        let k = key(user_key, ip);
        let unlocked: Option<DateTime<Utc>> =
            KvState::get(&mut *tx, state.tenant(), NAMESPACE, &unlock_key(user_key))
                .await?
                .and_then(|e| serde_json::from_slice(&e.value).ok());
        let mut lock: Lock = KvState::get(&mut *tx, state.tenant(), NAMESPACE, &k)
            .await?
            .and_then(|e| serde_json::from_slice(&e.value).ok())
            .unwrap_or_default();
        if matches!((lock.first_at, unlocked), (Some(f), Some(u)) if f <= u) {
            lock = Lock::default();
        }
        let cfg = state.config.lockout;
        lock.failures += 1;
        lock.first_at.get_or_insert(now);
        if lock.failures >= cfg.max_failures && cfg.max_failures > 0 {
            let over = (lock.failures - cfg.max_failures).min(16);
            let d = cfg
                .base_lock
                .checked_mul(1i32 << over)
                .unwrap_or(cfg.max_lock)
                .min(cfg.max_lock);
            lock.locked_until = Some(now + d);
        }
        let expires = now + cfg.max_lock + chrono::Duration::hours(1);
        KvState::put_with_expiry(
            tx,
            state.tenant(),
            NAMESPACE,
            &k,
            &serde_json::to_vec(&lock).expect("json"),
            KvExpect::Any,
            expires,
        )
        .await?;
        Ok(())
    }

    pub async fn clear(
        tx: &mut WriteTx,
        state: &AppState,
        user_key: &str,
        ip: &str,
    ) -> ApiResult<()> {
        KvState::delete(
            tx,
            state.tenant(),
            NAMESPACE,
            &key(user_key, ip),
            KvExpect::Any,
        )
        .await?;
        Ok(())
    }

    /// An administrator's unlock clears every address's lock for the account.
    pub async fn unlock_all(
        tx: &mut WriteTx,
        state: &AppState,
        user_key: &str,
        now: DateTime<Utc>,
    ) -> ApiResult<()> {
        KvState::put(
            tx,
            state.tenant(),
            NAMESPACE,
            &unlock_key(user_key),
            &serde_json::to_vec(&now).expect("json"),
            KvExpect::Any,
        )
        .await?;
        Ok(())
    }

    pub async fn slow_down(state: &AppState, failed: u32) {
        let max = state.config.lockout.max_failures;
        if max == 0 || failed < max {
            return;
        }
        let ms = (100u64 << (failed - max).min(5)).min(2000);
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

const REFUSED_NAMESPACE: &str = "api.login_refused";

async fn bump_attempts(tx: &mut WriteTx, state: &AppState, user_key: &str) -> ApiResult<u64> {
    use sfd_state::{KvExpect, KvState};
    let key = hex::encode(sha2::Sha256::digest(user_key.as_bytes()));
    let count = KvState::get(&mut *tx, state.tenant(), REFUSED_NAMESPACE, &key)
        .await?
        .and_then(|e| String::from_utf8(e.value).ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        + 1;
    let expires = tx.now() + chrono::Duration::hours(1);
    KvState::put_with_expiry(
        tx,
        state.tenant(),
        REFUSED_NAMESPACE,
        &key,
        count.to_string().as_bytes(),
        KvExpect::Any,
        expires,
    )
    .await?;
    Ok(count)
}

async fn refused_count(state: &AppState, user_key: &str) -> ApiResult<u32> {
    use sfd_state::KvState;
    let key = hex::encode(sha2::Sha256::digest(user_key.as_bytes()));
    let mut db = state.store.read().await?;
    Ok(
        KvState::get(&mut db, state.tenant(), REFUSED_NAMESPACE, &key)
            .await?
            .and_then(|e| String::from_utf8(e.value).ok())
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0),
    )
}

async fn refused_attempt(
    state: &AppState,
    user_key: &str,
    reason: &str,
    ctx: Option<&RequestCtx>,
) -> ApiResult<()> {
    use sfd_state::{AuditLog, NewAuditRecord};
    let mut tx = state.store.begin_write_as("api.auth").await?;
    let count = bump_attempts(&mut tx, state, user_key).await?;
    // Audited within the denial budget, so unknown-username floods cannot flood the log.
    if state.denials.admit_login(state.limiters.now()) {
        let username: String = user_key
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        AuditLog::append(
            &mut tx,
            state.tenant(),
            NewAuditRecord::new(
                "anonymous",
                "auth.login_refused",
                "user/unknown",
                serde_json::json!({
                    "reason": reason,
                    "username": username,
                    "attempts_last_hour": count,
                    "request_id": ctx.map(|c| c.request_id.clone()),
                    "client_ip": ctx.map(|c| c.client_ip.to_string()),
                }),
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn logout(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
) -> ApiResult<Response> {
    if let Principal::User { session_hash, .. } = &*principal {
        let mut tx = scope.tx().await?;
        Sessions::revoke(&mut tx, state.tenant(), session_hash, &principal.actor()).await?;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&session_clear_cookie(&state)) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

pub async fn session(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
) -> ApiResult<Response> {
    match &*principal {
        Principal::User {
            user,
            csrf_secret,
            expires_at,
            idle_expires_at,
            ..
        } => Ok(json_response(
            StatusCode::OK,
            &session_info(&state, user, csrf_secret, *expires_at, *idle_expires_at),
        )),
        Principal::Token { .. } => Err(ApiError::forbidden()),
    }
}

pub async fn change_password(
    State(state): State<AppState>,
    scope: WriteScope,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PasswordChangeRequest>,
) -> ApiResult<Response> {
    let ctx = ctx.map(|c| c.0);
    let Principal::User { user, .. } = &*principal else {
        return Err(ApiError::forbidden());
    };
    check_limit(&state.limiters.auth_per_ip, &ip_key(ctx.as_ref()), &state)?;
    check_limit(
        &state.limiters.auth_per_username,
        &user.username.to_ascii_lowercase(),
        &state,
    )?;
    let creds = {
        let mut db = state.store.read().await?;
        Users::credentials_by_username(&mut db, state.tenant(), &user.username)
            .await?
            .ok_or_else(ApiError::unauthenticated)?
    };
    let current_ok = req.current_password.len() <= MAX_PASSWORD_LEN
        && state
            .hasher
            .verify(&req.current_password, &creds.password_hash)
            .await?;
    if !current_ok {
        let mut tx = state.store.begin_write_as("api.auth").await?;
        // Counted, never locking (L6).
        let policy = LockoutPolicy {
            max_failures: 0,
            lock_for: chrono::Duration::zero(),
        };
        Users::record_login_failure(&mut tx, state.tenant(), &user.user_id, &policy).await?;
        tx.commit().await?;
        return Err(ApiError::invalid_field(
            "current_password",
            "the current password is incorrect",
        ));
    }
    check_policy(&req.new_password, &user.username)?;
    let hash = state.hasher.hash(&req.new_password).await?;
    let mut tx = scope.tx().await?;
    let updated = Users::update(
        &mut tx,
        state.tenant(),
        &user.user_id,
        creds.user.version,
        &UserChange {
            password_hash: Some(hash),
            ..UserChange::default()
        },
        &principal.actor(),
    )
    .await?;
    let (token, info) = new_session(&mut tx, &state, &updated.user, &headers, ctx.as_ref()).await?;
    drop(tx);
    Ok(with_cookie(&state, StatusCode::OK, &token, &info))
}
