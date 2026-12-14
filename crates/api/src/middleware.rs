//! Request pipeline: request ids, security headers, uniform errors, rate limits, authentication,
//! per-route authorisation and CSRF, timeouts and mutation audit.

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::access::Access;
use crate::auth::{CSRF_HEADER, Identity, Principal, authenticate};
use crate::error::{ApiError, ErrorCode, PendingError};
use crate::limits::{Decision, RateHeaders};
use crate::routes::RouteKind;
use crate::state::AppState;

/// Per-request context, in request extensions.
#[derive(Debug, Clone)]
pub struct RequestCtx {
    pub request_id: String,
    pub client_ip: IpAddr,
}

/// Content-Security-Policy for the dashboard (HTML and static assets).
pub const CSP_DOCUMENT: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; \
base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// Content-Security-Policy for API responses: nothing may load or run.
pub const CSP_API: &str =
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A short random request id: `req_<32 hex>`.
pub fn new_request_id() -> String {
    let b = crate::auth::secrets::random_bytes();
    format!("req_{}", hex::encode(&b[..16]))
}

fn client_ip(req: &Request, trusted: &[IpAddr]) -> IpAddr {
    let peer = req
        .extensions()
        .get::<ConnectInfo<crate::server::ClientAddr>>()
        .map(|c| c.0.0.ip())
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    resolve_client(peer, req.headers(), trusted)
}

/// See [`crate::ApiConfig::trusted_proxies`].
pub fn resolve_client(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    if trusted.is_empty() || !trusted.contains(&peer) {
        return peer;
    }
    let mut hops: Vec<&str> = Vec::new();
    for v in headers.get_all("x-forwarded-for") {
        let Ok(v) = v.to_str() else { return peer };
        hops.extend(v.split(',').map(str::trim));
    }
    let mut client = peer;
    for hop in hops.iter().rev() {
        let Ok(ip) = hop.parse::<IpAddr>() else {
            return client;
        };
        client = ip;
        if !trusted.contains(&ip) {
            return ip;
        }
    }
    client
}

fn is_api_path(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/") || path == "/metrics"
}

/// Outermost layer.
pub async fn finish(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let request_id = new_request_id();
    let ctx = RequestCtx {
        request_id: request_id.clone(),
        client_ip: client_ip(&req, &state.config.trusted_proxies),
    };
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    req.extensions_mut().insert(ctx);
    let mut resp = next.run(req).await;
    let api = is_api_path(&path);

    let pending = resp.extensions().get::<PendingError>().cloned();
    if let Some(PendingError(err)) = pending {
        resp = render_error(&err, &request_id, resp);
    } else if api && resp.status().as_u16() >= 400 && !is_rendered(&resp) {
        let err = ApiError::from_status(resp.status());
        resp = render_error(&err, &request_id, resp);
    }

    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        h.insert("x-request-id", v);
    }
    set_security_headers(h, api, state.config.tls.is_some());
    if let Some(RateHeaders(d)) = resp.extensions().get::<RateHeaders>().copied() {
        write_rate_headers(resp.headers_mut(), &d);
    }
    let status = resp.status();
    if status.is_server_error() {
        tracing::warn!(target: "sfd_api", %method, path = %path, status = status.as_u16(), request_id = %request_id, "request failed");
    } else {
        tracing::debug!(target: "sfd_api", %method, path = %path, status = status.as_u16(), request_id = %request_id, "request");
    }
    state.metrics.record(status.as_u16());
    resp
}

#[derive(Clone, Copy)]
struct Rendered;

fn is_rendered(resp: &Response) -> bool {
    resp.extensions().get::<Rendered>().is_some()
}

fn render_error(err: &ApiError, request_id: &str, old: Response) -> Response {
    let body = err.clone().into_body(request_id.to_owned());
    let mut resp = (
        err.status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    )
        .into_response();
    // Keep headers the handler set deliberately (Retry-After, Set-Cookie clears).
    for name in [header::RETRY_AFTER, header::SET_COOKIE, header::ALLOW] {
        for v in old.headers().get_all(&name) {
            resp.headers_mut().append(name.clone(), v.clone());
        }
    }
    if let Some(r) = old.extensions().get::<RateHeaders>().copied() {
        resp.extensions_mut().insert(r);
    }
    resp.extensions_mut().insert(Rendered);
    resp
}

fn set_security_headers(h: &mut HeaderMap, api: bool, tls: bool) {
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "x-content-type-options", "nosniff");
    set(h, "referrer-policy", "no-referrer");
    set(h, "x-frame-options", "DENY");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    if tls {
        set(h, "strict-transport-security", "max-age=31536000");
    }
    if api {
        set(h, "content-security-policy", CSP_API);
        if !h.contains_key(header::CACHE_CONTROL) {
            set(h, "cache-control", "no-store");
        }
    } else {
        set(h, "content-security-policy", CSP_DOCUMENT);
    }
}

fn write_rate_headers(h: &mut HeaderMap, d: &Decision) {
    let num = |v: u64| HeaderValue::from_str(&v.to_string()).expect("digits");
    h.insert("ratelimit-limit", num(u64::from(d.limit)));
    h.insert("ratelimit-remaining", num(u64::from(d.remaining)));
    h.insert("ratelimit-reset", num(d.reset_secs));
    if !d.allowed {
        h.insert(header::RETRY_AFTER, num(d.retry_after_secs.max(1)));
    }
}

/// Per-IP limit, authentication, per-identity limit.
pub async fn gate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().authority().map(|a| a.to_string()));
    if !host.as_deref().is_some_and(|h| host_allowed(&state, h)) {
        return ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            ErrorCode::HostNotAllowed,
            "this server does not answer to that host name",
        )
        .into_response();
    }
    let ip = req
        .extensions()
        .get::<RequestCtx>()
        .map(|c| c.client_ip)
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let now = state.limiters.now();
    let path = req.uri().path().to_owned();
    let mut decision = None;
    if is_api_path(&path) {
        let d = state.limiters.per_ip.check(&ip.to_string(), now);
        if !d.allowed {
            return limited(d);
        }
        decision = Some(d);
        let identity = authenticate(&state, req.headers()).await;
        if let Identity::Authenticated(p) = &identity {
            let d = state.limiters.per_identity.check(&p.key(), now);
            if !d.allowed {
                return limited(d);
            }
            decision = Some(RateHeaders::tighter(decision, d));
        }
        req.extensions_mut().insert(identity);
    }
    let mut resp = next.run(req).await;
    if let Some(d) = decision {
        let merged = match resp.extensions().get::<RateHeaders>() {
            Some(RateHeaders(inner)) => RateHeaders::tighter(Some(*inner), d),
            None => d,
        };
        resp.extensions_mut().insert(RateHeaders(merged));
    }
    resp
}

fn limited(d: Decision) -> Response {
    let mut r = ApiError::rate_limited(d.retry_after_secs).into_response();
    r.extensions_mut().insert(RateHeaders(d));
    r
}

/// Applies an extra rate limit inside a handler (auth endpoints, expensive operations).
pub fn check_limit(
    limiter: &crate::limits::Limiter,
    key: &str,
    state: &AppState,
) -> Result<Decision, ApiError> {
    let d = limiter.check(key, state.limiters.now());
    if d.allowed {
        Ok(d)
    } else {
        Err(ApiError::rate_limited(d.retry_after_secs))
    }
}

/// Route metadata the per-route middleware needs.
#[derive(Debug, Clone, Copy)]
pub struct RouteMeta {
    pub access: Access,
    pub operation_id: &'static str,
    pub path: &'static str,
    pub kind: RouteKind,
    pub idempotency: crate::routes::Idempotency,
    pub tag: &'static str,
}

fn host_name(authority: &str) -> String {
    let a = authority.trim();
    let host = if let Some(rest) = a.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => a,
        }
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

pub fn host_allowed(state: &AppState, authority: &str) -> bool {
    let h = host_name(authority);
    if h.is_empty() {
        return false;
    }
    if h == "localhost" {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        let listen = state.config.listen.ip();
        return ip.is_loopback() || ip == listen || listen.is_unspecified();
    }
    state.config.allowed_hosts.iter().any(|a| host_name(a) == h)
}

fn url_origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default = if scheme == "https" { 443 } else { 80 };
    let port = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((_, p)) => p.parse().ok()?,
            None => default,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((_, p)) => p.parse().ok()?,
            None => default,
        }
    };
    Some((scheme, host_name(authority), port))
}

fn origin_allowed(state: &AppState, scheme: &str, host: &str, port: u16) -> bool {
    let listen = state.config.listen;
    let own_scheme = if state.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let is_listener = host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip == listen.ip() || listen.ip().is_unspecified());
    if is_listener {
        return scheme == own_scheme && port == listen.port();
    }
    state.config.allowed_hosts.iter().any(|a| {
        if host_name(a) != host {
            return false;
        }
        let explicit = a
            .rsplit_once(':')
            .and_then(|(h, p)| (!h.ends_with('[')).then_some(p))
            .and_then(|p| p.parse::<u16>().ok());
        match explicit {
            Some(p) => port == p,
            None => port == if scheme == "https" { 443 } else { 80 } || port == listen.port(),
        }
    })
}

fn same_origin(state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site.eq_ignore_ascii_case("cross-site")
    {
        return false;
    }
    let claimed = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER));
    let Some(claimed) = claimed else {
        return true;
    };
    let Ok(claimed) = claimed.to_str() else {
        return false;
    };
    if claimed == "null" {
        return false;
    }
    url_origin(claimed)
        .is_some_and(|(scheme, host, port)| origin_allowed(state, &scheme, &host, port))
}

fn csrf_ok(headers: &HeaderMap, secret: &[u8]) -> bool {
    let Some(v) = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(bytes) = hex::decode(v.trim()) else {
        return false;
    };
    crate::auth::secrets::ct_eq(&bytes, secret)
}

/// The per-route access check.
pub async fn authorize(
    State((state, meta)): State<(AppState, RouteMeta)>,
    mut req: Request,
    next: Next,
) -> Response {
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let identity = req
        .extensions()
        .get::<Identity>()
        .cloned()
        .unwrap_or(Identity::Anonymous);
    let ctx = req.extensions().get::<RequestCtx>().cloned();
    let deny = |state: &AppState, err: ApiError, principal: Option<&Principal>, reason: &str| {
        state.denials.record(
            state,
            principal.map(Principal::actor),
            ctx.as_ref(),
            meta.operation_id,
            reason,
        );
        err.into_response()
    };

    match meta.access {
        Access::Public => {
            if unsafe_method && !same_origin(&state, req.headers()) {
                return deny(
                    &state,
                    ApiError::csrf(),
                    identity.principal(),
                    "cross_origin",
                );
            }
        }
        access => {
            let Some(principal) = identity.principal().cloned() else {
                return deny(&state, ApiError::unauthenticated(), None, "unauthenticated");
            };
            let allowed = access.allows(
                principal.caller(),
                crate::access::Configured::of(&state.config),
            );
            if !allowed {
                return deny(&state, ApiError::forbidden(), Some(&principal), "forbidden");
            }
            if unsafe_method && let Principal::User { csrf_secret, .. } = &principal {
                if !same_origin(&state, req.headers()) {
                    return deny(&state, ApiError::csrf(), Some(&principal), "cross_origin");
                }
                if !csrf_ok(req.headers(), csrf_secret) {
                    return deny(&state, ApiError::csrf(), Some(&principal), "csrf");
                }
            }
            req.extensions_mut().insert(Arc::new(principal));
        }
    }

    if meta.kind == RouteKind::Json {
        let fut = next.run(req);
        match tokio::time::timeout(state.config.request_timeout, fut).await {
            Ok(r) => r,
            Err(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                crate::error::ErrorCode::Timeout,
                "request timed out",
            )
            .into_response(),
        }
    } else {
        next.run(req).await
    }
}

/// Serialises a JSON response with an `ETag`.
pub fn with_etag(mut resp: Response, etag: impl std::fmt::Display) -> Response {
    if let Ok(v) = HeaderValue::from_str(&format!("\"{etag}\"")) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp
}

/// Parses `If-Match: "<n>"` (also `W/"<n>"` and bare `<n>`).
pub fn if_match(headers: &HeaderMap) -> Result<Option<u64>, ApiError> {
    let Some(v) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let s = v
        .to_str()
        .map_err(|_| ApiError::bad_request("invalid If-Match"))?
        .trim();
    let s = s.strip_prefix("W/").unwrap_or(s).trim_matches('"');
    s.parse::<u64>()
        .map(Some)
        .map_err(|_| ApiError::bad_request("If-Match must be the ETag you read, e.g. \"3\""))
}

pub fn require_if_match(headers: &HeaderMap) -> Result<u64, ApiError> {
    if_match(headers)?.ok_or_else(ApiError::precondition_required)
}

/// A response body for JSON.
pub fn json_response<T: serde::Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            Body::from(bytes),
        )
            .into_response(),
        Err(e) => ApiError::internal(e).into_response(),
    }
}
