//! The OpenAPI 3.1 document, generated from [`crate::routes::route_table`].

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sfd_state::Role;

use crate::access::Access;
use crate::routes::{Idempotency, RouteDef, RouteKind, SchemaRef, extra_schemas, route_table};

const DESCRIPTION: &str = "Management and findings API of Superfluid Defence.\n\n\
**Authentication.** Browsers sign in with `POST /v1/auth/login`, which sets an HttpOnly, \
SameSite=Strict session cookie (`sfd_session`; `__Host-sfd_session` over TLS). Every \
state-changing request (POST, PUT, PATCH, DELETE) made with the cookie must carry \
`X-CSRF-Token` with the `csrf_token` from the login or `GET /v1/auth/session` response, and \
must not carry a cross-site `Origin`. Machine clients send `Authorization: Bearer <token>` \
with a service token (`sfd_st_...`); token requests need no CSRF token. A request with an \
`Authorization` header is authenticated by it alone.\n\n\
**Authorisation.** Each operation's `x-sfd-access` names the lowest role a session needs and \
the token scopes it accepts. The tenant is always the deployment's own.\n\n\
**Errors.** Every error is an `ErrorBody` with a stable `code` and the `request_id` (also in \
`X-Request-Id`).\n\n\
**Pagination.** Lists return `next_cursor`; pass it back as `cursor`. `limit` is 1-200.\n\n\
**Concurrency.** Finding and user writes need `If-Match` with the `ETag` you read. \
Configuration writes carry `base_revision`.\n\n\
**Idempotency.** Unsafe writes accept `Idempotency-Key` (1-128 printable ASCII characters); a \
retry with the same key and request gets the stored response with `Idempotent-Replayed: true` \
for 24 hours.\n\n\
**Rate limits.** Responses carry `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`; \
429 responses carry `Retry-After`.\n\n\
**Hosts.** Every request must name an allowed host in `Host` (the configured names, \
`localhost` and loopback addresses); others get 421 `host_not_allowed`. Browser writes must \
carry an `Origin` (or `Referer`) naming an allowed host.\n\n\
**Cookies.** Under TLS the session cookie is `__Host-sfd_session` (`Secure`, host-only). On \
a plain-HTTP loopback listener it is `sfd_session`, which browsers also send to other ports \
on the same address: use TLS on shared hosts.\n\n\
**Clearance.** Every response is filtered by the caller's classification clearance: a \
finding, observation or entity above it is returned as metadata only, with `withheld` \
saying why.\n\n\
**Untrusted text.** Finding text, evidence, notes, usernames, error messages from sources and \
anything derived from telemetry or models is untrusted data: render it as text.";

fn schema_name(s: &SchemaRef) -> String {
    (s.name)().into_owned()
}

fn reference(s: &SchemaRef) -> Value {
    json!({"$ref": format!("#/components/schemas/{}", schema_name(s))})
}

fn role_name(r: Role) -> &'static str {
    r.as_str()
}

fn access_extension(route: &RouteDef) -> Value {
    let csrf = route.is_unsafe() && !route.access.is_public();
    match route.access {
        Access::Public => json!({"public": true}),
        Access::Session => {
            json!({"session_only": true, "role": "viewer", "scopes": [], "csrf": csrf})
        }
        Access::Ingest => json!({"token_only": true, "scopes": ["ingest"]}),
        Access::Tail => json!({
            "role": "operator",
            "scopes": ["read_all", "operate", "admin"],
            "csrf": csrf,
            "configurable": "web.tail.role: administrator restricts it, viewer opens it to viewers",
        }),
        Access::Approver => json!({
            "role": "administrator",
            "scopes": ["admin"],
            "csrf": csrf,
            "configurable": "web.approval_role: operator also admits operators and `operate` tokens",
        }),
        Access::Principal { role, scopes } => json!({
            "role": role_name(role),
            "scopes": scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            "csrf": csrf,
        }),
    }
}

fn security(route: &RouteDef) -> Value {
    let session = if route.is_unsafe() {
        json!({"sessionCookie": [], "csrfToken": []})
    } else {
        json!({"sessionCookie": []})
    };
    match route.access {
        Access::Public => json!([{}]),
        Access::Session => json!([session]),
        Access::Ingest => json!([{"bearerToken": []}]),
        Access::Approver | Access::Tail => json!([session, {"bearerToken": []}]),
        Access::Principal { scopes: [], .. } => json!([session]),
        Access::Principal { .. } => json!([session, {"bearerToken": []}]),
    }
}

fn header_param(name: &str, required: bool, description: &str) -> Value {
    json!({"name": name, "in": "header", "required": required, "description": description,
           "schema": {"type": "string"}})
}

fn error_response(description: &str) -> Value {
    json!({"description": description, "content": {"application/json": {"schema":
        {"$ref": "#/components/schemas/ErrorBody"}}}})
}

fn operation(route: &RouteDef) -> Value {
    let mut op = Map::new();
    op.insert("operationId".into(), json!(route.operation_id));
    op.insert("summary".into(), json!(route.summary));
    if !route.description.is_empty() {
        op.insert("description".into(), json!(route.description));
    }
    op.insert("tags".into(), json!([route.tag]));

    let mut params: Vec<Value> = route
        .path_params
        .iter()
        .map(|(name, desc)| {
            json!({"name": name, "in": "path", "required": true, "description": desc,
                   "schema": {"type": "string"}})
        })
        .collect();
    if let Some(q) = route.query {
        for p in q() {
            params.push(serde_json::to_value(p).expect("parameter serialises"));
        }
    }
    if route.if_match {
        params.push(header_param(
            "If-Match",
            true,
            "The `ETag` you read, e.g. `\"3\"`. Required.",
        ));
    }
    if route.kind == RouteKind::Stream && route.operation_id == "streamEvents" {
        params.push(header_param(
            "Last-Event-ID",
            false,
            "Resume after this change sequence number (sent by browsers on reconnect).",
        ));
    }
    if route.idempotency != Idempotency::None {
        params.push(header_param(
            "Idempotency-Key",
            false,
            "Makes a retry of this write safe: 1-128 printable ASCII characters, kept 24 hours.",
        ));
    }
    if route.is_unsafe() && !route.access.is_public() && route.access != Access::Ingest {
        params.push(header_param(
            "X-CSRF-Token",
            false,
            "Required with the session cookie: the `csrf_token` of the session. Not used with bearer tokens.",
        ));
    }
    if !params.is_empty() {
        op.insert("parameters".into(), Value::Array(params));
    }

    if let Some(body) = &route.request {
        op.insert(
            "requestBody".into(),
            json!({"required": true, "content": {"application/json": {"schema": reference(body)}}}),
        );
    }

    let mut responses = BTreeMap::new();
    for r in &route.responses {
        let v = match (&r.schema, r.content_type) {
            (Some(s), ct) => {
                json!({"description": r.description, "content": {ct: {"schema": reference(s)}}})
            }
            (None, "") => json!({"description": r.description}),
            (None, "text/event-stream") => json!({"description": r.description,
                "content": {"text/event-stream": {"schema": {"type": "string"}}}}),
            (None, ct) if ct.starts_with("text/plain") => {
                json!({"description": r.description, "content": {ct: {"schema": {"type": "string"}}}})
            }
            (None, ct) => {
                json!({"description": r.description, "content": {ct: {"schema": {"type": "object"}}}})
            }
        };
        let mut v = v;
        if (r.status == 200 || r.status == 201) && route.if_match {
            v["headers"] = json!({"ETag": {"description": "The new revision/version", "schema": {"type": "string"}}});
        }
        responses.insert(r.status.to_string(), v);
    }
    let mut add = |status: u16, description: &str| {
        responses
            .entry(status.to_string())
            .or_insert_with(|| error_response(description));
    };
    let control = matches!(
        route.tag,
        "sources" | "outputs" | "packs" | "monitors" | "config"
    ) || matches!(route.operation_id, "getCoverage" | "runSyntheticCheck");
    if route.request.is_some()
        || route.query.is_some()
        || !route.path_params.is_empty()
        || route.is_unsafe()
    {
        add(400, "Malformed request, parameters or Idempotency-Key");
    }
    if route.request.is_some() || route.is_unsafe() {
        add(413, "Request body too large");
    }
    if route.request.is_some() {
        add(415, "Content-Type is not application/json");
    }
    if route.request.is_some() || route.query.is_some() || route.idempotency != Idempotency::None {
        add(
            422,
            "Invalid request content or parameters (`validation_failed`), or Idempotency-Key reused",
        );
    }
    if control {
        add(404, "Not found (from the runtime)");
        add(409, "`base_revision` is stale (`config_conflict`)");
        add(
            422,
            "Invalid configuration (`validation_failed`, with `validation`)",
        );
        add(501, "The runtime does not support this (`not_supported`)");
    }
    if !route.access.is_public() {
        add(401, "Not authenticated");
        add(
            403,
            "Role or token scope does not allow this, or CSRF check failed",
        );
    } else if route.is_unsafe() {
        add(403, "Cross-origin request refused");
    }
    if !route.path_params.is_empty() {
        add(404, "Not found");
    }
    if route.if_match {
        add(412, "If-Match is stale (`revision_conflict`)");
        add(428, "If-Match is required");
    }
    if route.idempotency != Idempotency::None {
        add(409, "Conflict (including Idempotency-Key reuse)");
    }
    add(
        421,
        "The `Host` is not one this server answers to (`host_not_allowed`)",
    );
    add(429, "Rate limited");
    add(500, "Internal error");
    if route.kind != RouteKind::Stream {
        add(503, "Runtime unavailable or request timed out");
    }
    op.insert(
        "responses".into(),
        serde_json::to_value(responses).expect("json"),
    );
    op.insert("security".into(), security(route));
    op.insert("x-sfd-access".into(), access_extension(route));
    Value::Object(op)
}

/// Builds the OpenAPI document.
pub fn document() -> Value {
    let routes = route_table();
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut collected = Vec::new();
    for route in &routes {
        let entry = paths.entry(route.path.to_owned()).or_default();
        let method = route.method.as_str().to_ascii_lowercase();
        assert!(
            entry.insert(method, operation(route)).is_none(),
            "duplicate route {} {}",
            route.method,
            route.path
        );
        for s in route
            .request
            .iter()
            .chain(route.responses.iter().filter_map(|r| r.schema.as_ref()))
        {
            (s.collect)(&mut collected);
        }
    }
    (crate::routes::schema_ref::<crate::error::ErrorBody>().collect)(&mut collected);
    for s in extra_schemas() {
        (s.collect)(&mut collected);
    }
    let mut schemas: BTreeMap<String, Value> = BTreeMap::new();
    for (name, schema) in collected {
        let v = serde_json::to_value(schema).expect("schema serialises");
        if let Some(existing) = schemas.get(&name) {
            assert_eq!(existing, &v, "two different schemas named {name}");
        } else {
            schemas.insert(name, v);
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    for r in &routes {
        assert!(
            ids.insert(r.operation_id),
            "duplicate operation id {}",
            r.operation_id
        );
    }
    let tags: std::collections::BTreeSet<&str> = routes.iter().map(|r| r.tag).collect();
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Superfluid Defence API",
            "version": "1.0.0",
            "description": DESCRIPTION,
            "license": {"name": "Proprietary", "identifier": "LicenseRef-Proprietary"}
        },
        "servers": [{"url": "/"}],
        "tags": tags.into_iter().map(|t| json!({"name": t})).collect::<Vec<_>>(),
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "sessionCookie": {"type": "apiKey", "in": "cookie", "name": "sfd_session",
                    "description": "Session cookie set by login. Named `__Host-sfd_session` when served over TLS."},
                "csrfToken": {"type": "apiKey", "in": "header", "name": "X-CSRF-Token",
                    "description": "The session's `csrf_token`; required with the cookie on state-changing requests."},
                "bearerToken": {"type": "http", "scheme": "bearer",
                    "description": "Service token `sfd_st_<64 hex>`."}
            }
        }
    })
}

/// The document as pretty-printed JSON with a trailing newline (the checked-in format).
pub fn document_json() -> String {
    let mut s = serde_json::to_string_pretty(&document()).expect("json");
    s.push('\n');
    s
}
