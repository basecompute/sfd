//! The route table: the single place where routes are declared.

use std::borrow::Cow;

use axum::handler::Handler;
use axum::http::Method;
use axum::routing::{MethodFilter, MethodRouter, on};
use utoipa::openapi::path::{Parameter, ParameterIn};
use utoipa::openapi::{RefOr, schema::Schema};
use utoipa::{IntoParams, ToSchema};

use crate::access::{self, Access};
use crate::control;
use crate::dto;
use crate::error::ErrorBody;
use crate::handlers as h;
use crate::state::AppState;

/// Default body limit for JSON requests.
pub const JSON_BODY_LIMIT: usize = 64 * 1024;
/// Body limit for configuration writes (definitions can be larger).
pub const CONFIG_BODY_LIMIT: usize = 1024 * 1024;

/// Collects a schema and its dependencies.
#[derive(Clone, Copy)]
pub struct SchemaRef {
    pub name: fn() -> Cow<'static, str>,
    pub collect: fn(&mut Vec<(String, RefOr<Schema>)>),
}

pub fn schema_ref<T: ToSchema>() -> SchemaRef {
    SchemaRef {
        name: T::name,
        collect: |out| {
            out.push((T::name().into_owned(), T::schema()));
            T::schemas(out);
        },
    }
}

/// How the route's response is produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Json,
    Stream,
    Metrics,
    Ingest,
}

/// Idempotency-Key handling for unsafe writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idempotency {
    None,
    Replay,
    RecordOnly,
}

#[derive(Clone)]
pub struct ResponseDoc {
    pub status: u16,
    pub description: &'static str,
    pub schema: Option<SchemaRef>,
    pub content_type: &'static str,
}

pub struct RouteDef {
    pub method: Method,
    pub path: &'static str,
    pub operation_id: &'static str,
    pub access: Access,
    pub kind: RouteKind,
    pub body_limit: usize,
    pub idempotency: Idempotency,
    pub if_match: bool,
    pub tag: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    pub path_params: Vec<(&'static str, &'static str)>,
    pub query: Option<fn() -> Vec<Parameter>>,
    pub request: Option<SchemaRef>,
    pub responses: Vec<ResponseDoc>,
    pub(crate) handler: Option<MethodRouter<AppState>>,
}

impl RouteDef {
    /// Declares a route.
    pub fn new<H, T>(
        method: Method,
        path: &'static str,
        operation_id: &'static str,
        access: Access,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let filter = MethodFilter::try_from(method.clone()).expect("supported method");
        let unsafe_method = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
        Self {
            idempotency: if unsafe_method && !access.is_public() {
                Idempotency::Replay
            } else {
                Idempotency::None
            },
            method,
            path,
            operation_id,
            access,
            kind: RouteKind::Json,
            body_limit: JSON_BODY_LIMIT,
            if_match: false,
            tag: "",
            summary: "",
            description: "",
            path_params: Vec::new(),
            query: None,
            request: None,
            responses: Vec::new(),
            handler: Some(on(filter, handler)),
        }
    }

    pub fn is_unsafe(&self) -> bool {
        !matches!(self.method, Method::GET | Method::HEAD | Method::OPTIONS)
    }

    pub(crate) fn tag(mut self, tag: &'static str) -> Self {
        self.tag = tag;
        self
    }
    pub(crate) fn summary(mut self, s: &'static str) -> Self {
        self.summary = s;
        self
    }
    pub(crate) fn describe(mut self, d: &'static str) -> Self {
        self.description = d;
        self
    }
    pub(crate) fn param(mut self, name: &'static str, description: &'static str) -> Self {
        self.path_params.push((name, description));
        self
    }
    pub(crate) fn query<P: IntoParams>(mut self) -> Self {
        self.query = Some(|| P::into_params(|| Some(ParameterIn::Query)));
        self
    }
    pub(crate) fn paged<P: IntoParams>(mut self) -> Self {
        self.query = Some(|| {
            let mut v = P::into_params(|| Some(ParameterIn::Query));
            v.extend(dto::PageParams::into_params(|| Some(ParameterIn::Query)));
            v
        });
        self
    }
    pub(crate) fn page_only(mut self) -> Self {
        self.query = Some(|| dto::PageParams::into_params(|| Some(ParameterIn::Query)));
        self
    }
    pub(crate) fn body<T: ToSchema>(mut self) -> Self {
        self.request = Some(schema_ref::<T>());
        self
    }
    pub(crate) fn ok<T: ToSchema>(self, description: &'static str) -> Self {
        self.respond::<T>(200, description)
    }
    pub(crate) fn created<T: ToSchema>(self, description: &'static str) -> Self {
        self.respond::<T>(201, description)
    }
    pub(crate) fn respond<T: ToSchema>(mut self, status: u16, description: &'static str) -> Self {
        self.responses.push(ResponseDoc {
            status,
            description,
            schema: Some(schema_ref::<T>()),
            content_type: "application/json",
        });
        self
    }
    pub(crate) fn error(mut self, status: u16, description: &'static str) -> Self {
        self.responses.push(ResponseDoc {
            status,
            description,
            schema: Some(schema_ref::<ErrorBody>()),
            content_type: "application/json",
        });
        self
    }
    pub(crate) fn no_content(mut self, description: &'static str) -> Self {
        self.responses.push(ResponseDoc {
            status: 204,
            description,
            schema: None,
            content_type: "",
        });
        self
    }
    pub(crate) fn raw(
        mut self,
        status: u16,
        content_type: &'static str,
        description: &'static str,
    ) -> Self {
        self.responses.push(ResponseDoc {
            status,
            description,
            schema: None,
            content_type,
        });
        self
    }
    pub(crate) fn kind(mut self, kind: RouteKind) -> Self {
        self.kind = kind;
        self
    }
    pub(crate) fn limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }
    pub(crate) fn if_match(mut self) -> Self {
        self.if_match = true;
        self
    }
    pub(crate) fn idempotency(mut self, i: Idempotency) -> Self {
        self.idempotency = i;
        self
    }
}

const PATCH_FINDING_DOC: &str = "Applies an operator lifecycle action under optimistic \
concurrency. Send `If-Match: \"<revision>\"` with the revision you read (the finding's `ETag`); \
a missing `If-Match` is 428, a stale one is 412 `revision_conflict` with `current_revision` and \
`changes_since` (the revisions written since yours, with their change kinds and actors, so you \
can say for example \"updated by the engine since you opened it\"). Re-read and retry.\n\n\
The engine applies any pending coalesced content (observations held for the current 5-minute \
bucket) as its own revision immediately before your transition, so the resulting revision may \
be more than one above the revision you sent. Always use the revision (and `ETag`) of the \
returned finding for the next write. The change is attributed to you (`operator` actor \
`user:<user_id>`, or `token:<token_id>` for a service token), audited, and delivered to the \
routed outputs.\n\n\
`confirm_disposition` and `clear_disposition` act on the finding's disposition (`disposition`, \
recorded by the host on a model stage's recommendation) and never change its status: \
confirming a `likely_benign` disposition keeps it in force; clearing returns `priority` to \
normal and lets outputs receive the finding again. A `low_priority` disposition can be \
cleared but not confirmed. Without a disposition in force (or, for confirming, one that can \
be confirmed) they are 422.";

const STREAM_DOC: &str = "Server-sent events (`text/event-stream`). Events:\n\n\
* `ready` (first, no `id`): `StreamReady`.\n\
* `change` (`id` = opaque position): `StreamChange`. References only; fetch the subject \
through its endpoint, which applies the same authorisation. Changes to records above your \
clearance are not delivered at all, and positions are opaque, so nothing shows that one was \
left out.\n\
* `reset` (no `id`): `StreamReset`. History after your cursor is gone, or the cursor is not \
one this server issued to you (e.g. after a restart): reload snapshots; the stream continues \
from the head.\n\
* `health` (no `id`): `HealthChange`.\n\
* `heartbeat` (no `id`): `StreamHeartbeat`, every `heartbeat_seconds`.\n\n\
Resume with the `Last-Event-ID` header (browsers send it on reconnect) or `?cursor=`. Events \
after the cursor are replayed from the change feed in order, without gaps or duplicates, then \
the stream follows live. Finding updates are applied by the engine once per 5-minute \
event-time bucket, so `finding.updated` events tend to arrive in bursts at bucket boundaries. \
A client that does not keep up is disconnected (reconnect with `Last-Event-ID`). The stream \
closes when the session or token stops being valid. Viewers and above; tokens with \
`read_findings` receive finding events only.";

const TAIL_DOC: &str = "A live view of incoming events, never a firehose: bounded, sampled, \
rate-limited and classification-gated. No `id`s and no resume: a reconnect starts again with a \
fresh backfill. Messages: `ready` (`TailReady`: effective limits and filter), one `backfill` \
(`TailBatch` with `backfill: true`, oldest first), then `events` (`TailBatch`: the events of one \
batch interval, default 250 ms), `status` every second from one second after opening \
(`TailStatusView`: counts since the stream opened with `matched = offered + dropped_upstream`, \
`offered = delivered + dropped_rate_limit`, and `source_rate_per_second`, the matching events \
per second arriving at the sources, `null` until measured, so that `source_rate_per_second * \
elapsed_seconds` is approximately `matched`; exact definitions on the schema) and `heartbeat`. \
Attributes over the bound arrive as `attributes: null` with the string `attributes_preview` \
and `attributes_truncated: true`. Per client: at most `max_events_per_second` (default 20; `max_rate` may ask for \
less) and `max_bytes_per_second` (default 64 KiB), attributes at most 2 KiB per event, a \
bounded buffer with slow-client disconnection, 2 tails per identity and 16 in total. Events \
above the caller's clearance are never delivered, matched by `q` or the entity filter, or \
counted in the status figures. Operators and above by default (`web.tail.role`); tokens `read_all`, `operate`, \
`admin`. Opening and closing are audited.";

/// Every route the API serves: the concatenation of the feature areas.
pub fn route_table() -> Vec<RouteDef> {
    core_routes()
        .into_iter()
        .chain(setup_and_catalogue_routes())
        .chain(crate::routes_analysis::investigation_routes())
        .chain(crate::routes_analysis::inference_routes())
        .chain(crate::routes_analysis::knowledge_routes())
        .collect()
}

fn setup_and_catalogue_routes() -> Vec<RouteDef> {
    use Method as M;
    vec![
        RouteDef::new(
            M::POST,
            "/v1/users/{id}/unlock",
            "unlockUser",
            Access::admin(),
            h::users::unlock,
        )
        .tag("users")
        .summary("Clear a user's failed logins and lockout")
        .describe("Does not change the user's version and does not sign the user out.")
        .param("id", "User id")
        .ok::<dto::UserDto>("The user"),
        RouteDef::new(
            M::GET,
            "/v1/packs/display",
            "listPackDisplay",
            Access::viewer(access::FINDINGS_READ),
            h::config::pack_display,
        )
        .tag("packs")
        .summary(
            "Display metadata of installed packs (labels, entity types, fields, metrics, charts)",
        )
        .describe(
            "Readable by viewers. Carries only the packs' declared display metadata, \
                never their configuration. Data only: never executed.",
        )
        .ok::<dto::PackDisplayList>("Display metadata"),
        RouteDef::new(
            M::GET,
            "/v1/links",
            "listExternalLinks",
            Access::viewer(access::VIEW_READ),
            crate::links::list,
        )
        .tag("links")
        .summary("Administrator-configured links to external tools (logs, traces, metrics)")
        .describe(
            "URL templates with documented placeholders (`{entity_id}`, `{source_id}`, \
                `{from}`, `{to}`, ...). Every link is validated: `https` only (`http` only for a \
                loopback host), no credentials, placeholders only after the host and only \
                from the list, at most 2048 bytes; invalid ones are left out. Empty when none \
                are configured. Substitute values percent-encoded.",
        )
        .ok::<crate::links::ExternalLinks>("Links"),
        RouteDef::new(
            M::GET,
            "/v1/sources/types",
            "listSourceTypes",
            Access::admin_read(),
            h::config::source_types,
        )
        .tag("sources")
        .summary("Source types with a JSON Schema per type, for guided forms")
        .ok::<dto::ConfigTypeList>("Source types"),
        RouteDef::new(
            M::GET,
            "/v1/outputs/types",
            "listOutputTypes",
            Access::admin_read(),
            h::config::output_types,
        )
        .tag("outputs")
        .summary("Output types with a JSON Schema per type, for guided forms")
        .ok::<dto::ConfigTypeList>("Output types"),
        RouteDef::new(
            M::GET,
            "/v1/egress/types",
            "listEgressRuleTypes",
            Access::admin_read(),
            h::config::egress_rule_types,
        )
        .tag("outputs")
        .summary("The egress allow rule's JSON Schema, for a guided allowlist form")
        .describe(
            "One entry, `type: \"allow_rule\"`, whose schema describes one item of the \
                configuration's `egress.allow` list (destination, `transports`, and `ports`, \
                which non-HTTP transports require). Served exactly as the runtime supplies it.",
        )
        .ok::<dto::ConfigTypeList>("Egress rule types"),
        RouteDef::new(
            M::GET,
            "/v1/egress",
            "getEgressPolicy",
            Access::admin_read(),
            crate::egress::get,
        )
        .tag("config")
        .summary("The egress policy in force: network mode and allowlist")
        .ok::<crate::control::EgressPolicyView>("The egress policy")
        .error(
            501,
            "The runtime does not expose its egress policy (`not_supported`)",
        ),
        RouteDef::new(
            M::PUT,
            "/v1/egress",
            "putEgressPolicy",
            Access::admin(),
            crate::egress::put,
        )
        .tag("config")
        .summary("Replace the egress policy (dry run, or apply as a new configuration revision)")
        .describe(
            "Replaces the network mode and the whole allowlist through the configuration \
                revision path (`base_revision`, idempotency key, audit). Any widening (an \
                added rule, transport or port, a wider address range, a changed address \
                class, `allow_plaintext`, or `network_mode: external`) is listed in \
                `egress_widening` and needs `confirm_egress_widening: true`; without it the \
                write is refused with 409 `egress_confirmation_required`. Narrowing is not \
                widening; `no_longer_allowed` lists configured sources, outputs and \
                providers it would cut off. An applied widening is audited as \
                `config.egress_widened`.",
        )
        .limit(CONFIG_BODY_LIMIT)
        .body::<crate::egress::EgressPutRequest>()
        .ok::<crate::egress::EgressWriteResult>("Validated (dry run) or applied")
        .error(409, "Stale `base_revision` or unconfirmed egress widening")
        .error(
            501,
            "The runtime does not support egress changes (`not_supported`)",
        ),
        RouteDef::new(
            M::POST,
            "/v1/diagnostics/synthetic-finding",
            "runSyntheticCheck",
            Access::admin(),
            h::config::synthetic_check,
        )
        .tag("runtime")
        .summary("Verify the pipeline end to end with a clearly marked synthetic finding")
        .describe(SYNTHETIC_DOC)
        .idempotency(Idempotency::None)
        .body::<control::SyntheticCheckRequest>()
        .ok::<control::SyntheticCheckResult>("The check was started (watch the finding)")
        .error(
            501,
            "The runtime does not support the synthetic check (`not_supported`)",
        ),
        RouteDef::new(
            M::POST,
            "/v1/config/revisions/{revision}/validate-rollback",
            "validateRollback",
            Access::admin(),
            h::config::validate_rollback,
        )
        .tag("config")
        .summary("Validate restoring an earlier revision without applying it")
        .describe(
            "Returns the validation report (changes and coverage impact) that \
                `rollbackConfig` would act on, plus `egress_widening`: everything restoring \
                the revision widens (egress rules, network mode, hosted inference). Changes \
                nothing.",
        )
        .param("revision", "Revision to restore")
        .idempotency(Idempotency::None)
        .body::<dto::RollbackRequest>()
        .ok::<dto::RollbackValidation>("Validation report and widening")
        .error(409, "`base_revision` is stale (`config_conflict`)")
        .error(
            501,
            "The runtime does not support rollback validation (`not_supported`)",
        ),
    ]
}

const SYNTHETIC_DOC: &str = "First-run verification: the runtime feeds one clearly \
marked synthetic event through a real source path, so that it produces a finding of type \
`sfd.synthetic_test` in pack `sfd-test`, titled `[SYNTHETIC TEST] ...`, with attribute \
`sfd_synthetic: true` on the event and `synthetic_test: true` on every delivery, which outputs \
render as a test. The response carries the run id and, when known, the finding id; watch the \
live stream or poll `GET /v1/findings?type=sfd.synthetic_test`. The runtime resolves the \
synthetic finding itself once the check completes (or after one hour), and retention removes it \
like any closed finding.";

fn core_routes() -> Vec<RouteDef> {
    use Method as M;
    let viewer_findings = Access::viewer(access::FINDINGS_READ);
    let viewer = Access::viewer(access::VIEW_READ);
    vec![
        RouteDef::new(
            M::GET,
            "/v1/setup",
            "getSetupStatus",
            Access::Public,
            h::auth::setup_status,
        )
        .tag("auth")
        .summary("First-run setup status")
        .ok::<dto::SetupStatus>("Setup status"),
        RouteDef::new(
            M::POST,
            "/v1/setup",
            "completeSetup",
            Access::Public,
            h::auth::setup,
        )
        .tag("auth")
        .summary("Create the initial administrator and sign in")
        .describe(
            "Refused with 409 `setup_complete` once any user exists (atomic: of two \
                concurrent requests exactly one succeeds). On a non-loopback listener the \
                `setup_token` printed by the daemon is required. Sets the session cookie.",
        )
        .body::<dto::SetupRequest>()
        .created::<dto::SessionInfo>("Administrator created and signed in")
        .error(403, "Setup token missing or wrong")
        .error(409, "Setup already complete"),
        RouteDef::new(
            M::POST,
            "/v1/auth/login",
            "login",
            Access::Public,
            h::auth::login,
        )
        .tag("auth")
        .summary("Sign in")
        .describe(
            "Sets the session cookie (`sfd_session`, or `__Host-sfd_session` over \
                TLS; HttpOnly, SameSite=Strict) and returns the identity and CSRF token. Wrong \
                username, wrong password, disabled and locked accounts all get the same 401.",
        )
        .body::<dto::LoginRequest>()
        .error(401, "Invalid username or password (`unauthenticated`); identical for unknown, disabled and locked accounts")
        .ok::<dto::SessionInfo>("Signed in"),
        RouteDef::new(
            M::POST,
            "/v1/auth/logout",
            "logout",
            Access::Session,
            h::auth::logout,
        )
        .tag("auth")
        .summary("Sign out (revokes the session)")
        .idempotency(Idempotency::None)
        .no_content("Signed out; the cookie is cleared"),
        RouteDef::new(
            M::GET,
            "/v1/auth/session",
            "getSession",
            Access::Session,
            h::auth::session,
        )
        .tag("auth")
        .summary("The current identity, role, tenant, CSRF token and expiry")
        .ok::<dto::SessionInfo>("The session"),
        RouteDef::new(
            M::POST,
            "/v1/auth/password",
            "changePassword",
            Access::Session,
            h::auth::change_password,
        )
        .tag("auth")
        .summary("Change your own password")
        .describe(
            "Requires the current password. Revokes every session of the user, \
                including this one, and starts a new session (new cookie and CSRF token).",
        )
        .idempotency(Idempotency::None)
        .body::<dto::PasswordChangeRequest>()
        .ok::<dto::SessionInfo>("Password changed; new session"),
        RouteDef::new(
            M::GET,
            "/v1/capabilities",
            "getCapabilities",
            Access::viewer(access::FINDINGS_READ),
            h::auth::capabilities,
        )
        .tag("auth")
        .summary("Feature areas this build serves")
        .ok::<dto::Capabilities>("Capabilities"),
        RouteDef::new(
            M::GET,
            "/v1/users",
            "listUsers",
            Access::admin(),
            h::users::list,
        )
        .tag("users")
        .summary("List local users")
        .page_only()
        .ok::<dto::UserPage>("Users ordered by username"),
        RouteDef::new(
            M::POST,
            "/v1/users",
            "createUser",
            Access::admin(),
            h::users::create,
        )
        .tag("users")
        .summary("Create a user")
        .body::<dto::CreateUserRequest>()
        .created::<dto::UserDto>("Created")
        .error(409, "Username taken"),
        RouteDef::new(
            M::GET,
            "/v1/users/{id}",
            "getUser",
            Access::admin(),
            h::users::get,
        )
        .tag("users")
        .summary("Get a user (ETag: version)")
        .param("id", "User id")
        .ok::<dto::UserDto>("The user"),
        RouteDef::new(
            M::PATCH,
            "/v1/users/{id}",
            "updateUser",
            Access::admin(),
            h::users::update,
        )
        .tag("users")
        .summary("Change a user's role, enabled state or password")
        .describe(
            "Requires `If-Match: \"<version>\"`. Refused with 409 \
                `last_administrator` if it would leave no enabled administrator.",
        )
        .param("id", "User id")
        .if_match()
        .body::<dto::UpdateUserRequest>()
        .ok::<dto::UserDto>("Updated")
        .error(409, "Last administrator"),
        RouteDef::new(
            M::GET,
            "/v1/tokens",
            "listTokens",
            Access::admin(),
            h::tokens::list,
        )
        .tag("tokens")
        .summary("List service tokens (never their secrets)")
        .page_only()
        .ok::<dto::ServiceTokenPage>("Tokens, oldest first"),
        RouteDef::new(
            M::POST,
            "/v1/tokens",
            "createToken",
            Access::admin(),
            h::tokens::create,
        )
        .tag("tokens")
        .summary("Issue a service token; the secret is shown once")
        .idempotency(Idempotency::RecordOnly)
        .body::<dto::CreateTokenRequest>()
        .created::<dto::CreatedToken>("Created"),
        RouteDef::new(
            M::DELETE,
            "/v1/tokens/{id}",
            "revokeToken",
            Access::admin(),
            h::tokens::revoke,
        )
        .tag("tokens")
        .summary("Revoke a service token")
        .param("id", "Token id")
        .no_content("Revoked (or already revoked)"),
        RouteDef::new(
            M::PUT,
            "/v1/tokens/{id}/sources",
            "setTokenSources",
            Access::admin(),
            h::tokens::set_sources,
        )
        .tag("tokens")
        .summary("Bind an ingest token to the push sources it may write to")
        .describe(
            "Replaces the token's source binding (1-64 source ids). Use it to bind a legacy \
                unbound ingest token, which otherwise keeps working with a warning \
                (`config.unbound_ingest_token` in health).",
        )
        .param("id", "Token id")
        .body::<dto::TokenSourcesRequest>()
        .ok::<dto::ServiceTokenDto>("The token"),
        RouteDef::new(
            M::GET,
            "/v1/findings",
            "listFindings",
            viewer_findings,
            h::findings::list,
        )
        .tag("findings")
        .summary("List, search and filter findings")
        .paged::<dto::FindingListParams>()
        .ok::<dto::FindingPage>("Findings"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}",
            "getFinding",
            viewer_findings,
            h::findings::get,
        )
        .tag("findings")
        .summary("A finding with the engine's notes (ETag: revision)")
        .param("id", "Finding id")
        .ok::<dto::FindingDetail>("The finding"),
        RouteDef::new(
            M::PATCH,
            "/v1/findings/{id}",
            "updateFinding",
            Access::operator(),
            h::findings::patch,
        )
        .tag("findings")
        .summary("Acknowledge, investigate, resolve, suppress, mark false positive or reopen; confirm or clear a likely-benign disposition")
        .describe(PATCH_FINDING_DOC)
        .param("id", "Finding id")
        .if_match()
        .body::<dto::FindingPatch>()
        .ok::<crate::schema::Finding>("The finding after the change (ETag: its revision)")
        .error(
            409,
            "The lifecycle does not allow this transition (`invalid_transition`)",
        ),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/revisions",
            "listFindingRevisions",
            viewer_findings,
            h::findings::revisions,
        )
        .tag("findings")
        .summary("Revision history with actors, oldest first")
        .param("id", "Finding id")
        .page_only()
        .ok::<dto::FindingRevisionPage>("Revisions"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/revisions/{revision}",
            "getFindingRevision",
            viewer_findings,
            h::findings::revision,
        )
        .tag("findings")
        .summary("The finding as of a revision, when a snapshot of it exists")
        .param("id", "Finding id")
        .param("revision", "Revision number")
        .ok::<crate::schema::Finding>("The snapshot"),
        RouteDef::new(
            M::POST,
            "/v1/findings/{id}/feedback",
            "createFindingFeedback",
            Access::operator(),
            h::findings::create_feedback,
        )
        .tag("findings")
        .summary("Record true/false positive feedback")
        .describe("Feedback never changes the finding's status; use PATCH for that.")
        .param("id", "Finding id")
        .body::<dto::FeedbackRequest>()
        .created::<crate::schema::Feedback>("Recorded"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/feedback",
            "listFindingFeedback",
            viewer_findings,
            h::findings::list_feedback,
        )
        .tag("findings")
        .summary("Feedback on a finding, oldest first")
        .param("id", "Finding id")
        .ok::<dto::FeedbackList>("Feedback"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/deliveries",
            "listFindingDeliveries",
            viewer_findings,
            h::findings::deliveries,
        )
        .tag("findings")
        .summary("Delivery history of a finding, newest first")
        .param("id", "Finding id")
        .page_only()
        .ok::<dto::DeliveryPage>("Deliveries"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/entities",
            "listFindingEntities",
            viewer_findings,
            h::findings::entities,
        )
        .tag("findings")
        .summary("Entities the finding references, with their profiles")
        .param("id", "Finding id")
        .ok::<dto::RelatedEntities>("Entities"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/evidence",
            "listFindingEvidence",
            viewer_findings,
            h::evidence::for_finding,
        )
        .tag("evidence")
        .summary("Evidence cited by the finding's current revision")
        .param("id", "Finding id")
        .ok::<dto::EvidenceList>("Evidence"),
        RouteDef::new(
            M::GET,
            "/v1/findings/{id}/observations",
            "listFindingObservations",
            viewer_findings,
            h::observations::for_finding,
        )
        .tag("observations")
        .summary("Observations cited by the finding's evidence")
        .param("id", "Finding id")
        .page_only()
        .ok::<dto::ObservationPage>("Observations"),
        RouteDef::new(
            M::GET,
            "/v1/evidence/{id}",
            "getEvidence",
            viewer_findings,
            h::evidence::get,
        )
        .tag("evidence")
        .summary("Evidence metadata and the permitted excerpt")
        .describe(
            "Expired evidence reports `expired: true` and keeps its reference and \
                hash. An excerpt above the caller's clearance is withheld with \
                `excerpt_withheld.reason = above_clearance`.",
        )
        .param("id", "Evidence id")
        .ok::<dto::EvidenceView>("The evidence")
        .error(
            410,
            "Deleted by retention (`evidence_expired`, with the tombstone in `evidence_expired`)",
        ),
        RouteDef::new(
            M::GET,
            "/v1/entities",
            "listEntities",
            viewer,
            h::entities::list,
        )
        .tag("entities")
        .summary("List or search entities by type and id prefix")
        .paged::<dto::EntityListParams>()
        .ok::<dto::EntityPage>("Entities ordered by (type, id)"),
        RouteDef::new(
            M::GET,
            "/v1/entities/{type}/{id}",
            "getEntity",
            viewer,
            h::entities::get,
        )
        .tag("entities")
        .summary("Entity profile, relationships, baselines, findings and recent observations")
        .param("type", "Entity type, e.g. `host`")
        .param("id", "Entity id (percent-encode `/`)")
        .ok::<dto::EntityDetail>("The entity"),
        RouteDef::new(
            M::GET,
            "/v1/entities/{type}/{id}/findings",
            "listEntityFindings",
            viewer,
            h::entities::findings,
        )
        .tag("entities")
        .summary("Findings that reference the entity, most recently updated first")
        .param("type", "Entity type")
        .param("id", "Entity id")
        .page_only()
        .ok::<dto::FindingPage>("Findings"),
        RouteDef::new(
            M::GET,
            "/v1/entities/{type}/{id}/observations",
            "listEntityObservations",
            viewer,
            h::entities::observations,
        )
        .tag("entities")
        .summary("Observations of the entity, newest first")
        .param("type", "Entity type")
        .param("id", "Entity id")
        .page_only()
        .ok::<dto::ObservationPage>("Observations"),
        RouteDef::new(
            M::GET,
            "/v1/observations",
            "listObservations",
            viewer,
            h::observations::list,
        )
        .tag("observations")
        .summary("Observations by time range or entity, newest first")
        .paged::<dto::ObservationListParams>()
        .ok::<dto::ObservationPage>("Observations"),
        RouteDef::new(
            M::GET,
            "/v1/observations/{id}",
            "getObservation",
            viewer,
            h::observations::get,
        )
        .tag("observations")
        .summary("One observation")
        .param("id", "Observation id")
        .ok::<crate::schema::Observation>("The observation"),
        RouteDef::new(
            M::GET,
            "/v1/overview",
            "getOverview",
            viewer,
            h::overview::get,
        )
        .tag("overview")
        .summary("Aggregated findings, sources, coverage, deliveries and runtime health")
        .query::<dto::OverviewParams>()
        .ok::<dto::OverviewResponse>("Overview"),
        RouteDef::new(
            M::GET,
            "/v1/coverage",
            "getCoverage",
            viewer,
            h::overview::coverage,
        )
        .tag("overview")
        .summary("Runtime and install-time coverage")
        .ok::<dto::CoverageResponse>("Coverage"),
        RouteDef::new(
            M::GET,
            "/v1/health",
            "getHealth",
            Access::Public,
            h::health::get,
        )
        .tag("runtime")
        .summary("Liveness; the full snapshot for authenticated viewers")
        .ok::<dto::HealthResponse>("Health"),
        RouteDef::new(
            M::GET,
            "/metrics",
            "getMetrics",
            Access::Principal {
                role: sfd_state::Role::Viewer,
                scopes: access::METRICS_READ,
            },
            h::health::metrics,
        )
        .tag("runtime")
        .summary("Prometheus metrics")
        .describe(
            "Requires a service token with the `metrics`, `read_all` or `admin` \
                scope (or a signed-in session). There is no unauthenticated loopback exemption: behind a \
                local reverse proxy every client would look like loopback.",
        )
        .kind(RouteKind::Metrics)
        .raw(
            200,
            "text/plain; version=0.0.4",
            "Prometheus text exposition",
        ),
        RouteDef::new(
            M::GET,
            "/v1/openapi.json",
            "getOpenApi",
            Access::Public,
            h::health::openapi,
        )
        .tag("runtime")
        .summary("This OpenAPI document")
        .raw(200, "application/json", "OpenAPI 3.1 document"),
        RouteDef::new(
            M::GET,
            "/v1/events/stream",
            "streamEvents",
            viewer_findings,
            crate::sse::stream,
        )
        .tag("stream")
        .summary("Live stream of authorised changes and health updates")
        .describe(STREAM_DOC)
        .kind(RouteKind::Stream)
        .query::<dto::StreamParams>()
        .raw(200, "text/event-stream", "Event stream")
        .error(
            429,
            "Too many concurrent streams for this identity (`too_many_streams`)",
        ),
        RouteDef::new(M::GET, "/v1/events/tail", "tailEvents", Access::Tail, crate::tail::tail)
            .tag("stream")
            .summary("Live, bounded, sampled view of incoming events (server-sent events)")
            .describe(TAIL_DOC)
            .kind(RouteKind::Stream)
            .query::<crate::tail::TailParams>()
            .raw(200, "text/event-stream", "Event tail")
            .error(429, "Too many concurrent tails (`too_many_streams`)")
            .error(501, "Not available in this deployment (`not_supported`)"),
        RouteDef::new(
            M::POST,
            "/v1/events",
            "ingestEvents",
            Access::Ingest,
            h::health::ingest_unavailable,
        )
        .tag("ingest")
        .summary("Submit telemetry (JSON or NDJSON, optionally gzip)")
        .describe(
            "Requires a service token with the `ingest` scope. Served by the \
                runtime's HTTP source; 503 when no HTTP source is configured.",
        )
        .kind(RouteKind::Ingest)
        .idempotency(Idempotency::None)
        .raw(202, "application/json", "Accepted"),
        RouteDef::new(
            M::GET,
            "/v1/sources",
            "listSources",
            Access::admin_read(),
            h::config::list_sources,
        )
        .tag("sources")
        .summary("Configured sources with status, coverage and redacted configuration")
        .ok::<dto::SourceList>("Sources"),
        RouteDef::new(
            M::GET,
            "/v1/sources/{id}",
            "getSource",
            Access::admin_read(),
            h::config::get_source,
        )
        .tag("sources")
        .summary("One source")
        .param("id", "Source id")
        .ok::<control::SourceView>("The source"),
        RouteDef::new(
            M::POST,
            "/v1/sources",
            "createSource",
            Access::admin(),
            h::config::create_source,
        )
        .tag("sources")
        .summary("Add a source (validated, versioned, audited)")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::CreateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::PATCH,
            "/v1/sources/{id}",
            "updateSource",
            Access::admin(),
            h::config::update_source,
        )
        .tag("sources")
        .summary("Update, enable or disable a source")
        .param("id", "Source id")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::UpdateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::POST,
            "/v1/sources/{id}/test",
            "testSource",
            Access::admin(),
            h::config::test_source,
        )
        .tag("sources")
        .summary("Test connectivity and preview a bounded, redacted sample")
        .param("id", "Source id")
        .idempotency(Idempotency::None)
        .body::<control::SourceTestRequest>()
        .ok::<control::SourceTestResult>("Test result"),
        RouteDef::new(
            M::GET,
            "/v1/outputs",
            "listOutputs",
            Access::admin_read(),
            h::config::list_outputs,
        )
        .tag("outputs")
        .summary("Configured outputs with delivery status")
        .ok::<dto::OutputList>("Outputs"),
        RouteDef::new(
            M::GET,
            "/v1/outputs/{id}",
            "getOutput",
            Access::admin_read(),
            h::config::get_output,
        )
        .tag("outputs")
        .summary("One output")
        .param("id", "Output id")
        .ok::<control::OutputView>("The output"),
        RouteDef::new(
            M::POST,
            "/v1/outputs",
            "createOutput",
            Access::admin(),
            h::config::create_output,
        )
        .tag("outputs")
        .summary("Add an output")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::CreateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::PATCH,
            "/v1/outputs/{id}",
            "updateOutput",
            Access::admin(),
            h::config::update_output,
        )
        .tag("outputs")
        .summary("Update, enable or disable an output")
        .param("id", "Output id")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::UpdateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::POST,
            "/v1/outputs/{id}/test",
            "testOutput",
            Access::admin(),
            h::config::test_output,
        )
        .tag("outputs")
        .summary("Send a clearly marked synthetic test delivery")
        .param("id", "Output id")
        .idempotency(Idempotency::None)
        .ok::<control::OutputTestResult>("Test result"),
        RouteDef::new(
            M::GET,
            "/v1/packs",
            "listPacks",
            Access::admin_read(),
            h::config::list_packs,
        )
        .tag("packs")
        .summary("Installed packs with coverage and monitors")
        .ok::<dto::PackList>("Packs"),
        RouteDef::new(
            M::GET,
            "/v1/packs/{id}",
            "getPack",
            Access::admin_read(),
            h::config::get_pack,
        )
        .tag("packs")
        .summary("One pack")
        .param("id", "Pack id")
        .ok::<control::PackView>("The pack"),
        RouteDef::new(
            M::PATCH,
            "/v1/packs/{id}",
            "updatePack",
            Access::admin(),
            h::config::update_pack,
        )
        .tag("packs")
        .summary("Enable or disable a pack and set its configuration")
        .param("id", "Pack id")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::UpdatePackRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::GET,
            "/v1/monitors",
            "listMonitors",
            Access::admin_read(),
            h::config::list_monitors,
        )
        .tag("monitors")
        .summary("Monitors with compiled plans and status")
        .ok::<dto::MonitorList>("Monitors"),
        RouteDef::new(
            M::GET,
            "/v1/monitors/{id}",
            "getMonitor",
            Access::admin_read(),
            h::config::get_monitor,
        )
        .tag("monitors")
        .summary("One monitor")
        .param("id", "Monitor id")
        .ok::<control::MonitorView>("The monitor"),
        RouteDef::new(
            M::POST,
            "/v1/monitors",
            "createMonitor",
            Access::admin(),
            h::config::create_monitor,
        )
        .tag("monitors")
        .summary("Add a manually authored monitor definition")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::CreateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::PATCH,
            "/v1/monitors/{id}",
            "updateMonitor",
            Access::admin(),
            h::config::update_monitor,
        )
        .tag("monitors")
        .summary("Update, pause or resume a monitor")
        .param("id", "Monitor id")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::UpdateResourceRequest>()
        .ok::<dto::ConfigWriteResult>("Validated (dry run) or applied")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::POST,
            "/v1/monitors/{id}/validate",
            "validateMonitor",
            Access::admin(),
            h::config::validate_monitor,
        )
        .tag("monitors")
        .summary("Validate a monitor's current or proposed definition")
        .param("id", "Monitor id")
        .idempotency(Idempotency::None)
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto::MonitorValidateRequest>()
        .ok::<control::MonitorValidation>("Validation result"),
        RouteDef::new(
            M::GET,
            "/v1/deliveries",
            "listDeliveries",
            viewer,
            h::deliveries::list,
        )
        .tag("deliveries")
        .summary("Outbox and dead-letter deliveries, newest first")
        .paged::<dto::DeliveryListParams>()
        .ok::<dto::DeliveryPage>("Deliveries"),
        RouteDef::new(
            M::GET,
            "/v1/deliveries/{id}",
            "getDelivery",
            viewer,
            h::deliveries::get,
        )
        .tag("deliveries")
        .summary("One delivery")
        .param("id", "Delivery event id")
        .ok::<dto::DeliveryView>("The delivery"),
        RouteDef::new(
            M::POST,
            "/v1/deliveries/{id}/retry",
            "retryDelivery",
            Access::operator(),
            h::deliveries::retry,
        )
        .tag("deliveries")
        .summary("Retry a dead-lettered delivery")
        .describe(
            "`requeued`: pending again. `superseded`: not retried because a newer \
                revision was already delivered to that output (not an error). `not_dead`: \
                only dead-lettered deliveries can be retried.",
        )
        .param("id", "Delivery event id")
        .ok::<dto::DeliveryRetryResult>("Outcome"),
        RouteDef::new(
            M::GET,
            "/v1/config",
            "getCurrentConfig",
            Access::admin_read(),
            h::config::current,
        )
        .tag("config")
        .summary("The current configuration revision (redacted)")
        .ok::<dto::CurrentConfig>("Current configuration"),
        RouteDef::new(
            M::POST,
            "/v1/config/validate",
            "validateConfig",
            Access::admin(),
            h::config::validate,
        )
        .tag("config")
        .summary("Validate a change set without applying it")
        .idempotency(Idempotency::None)
        .limit(CONFIG_BODY_LIMIT)
        .body::<control::ConfigProposal>()
        .ok::<control::ValidationReport>("Validation report")
        .error(409, "`base_revision` is stale (`config_conflict`)"),
        RouteDef::new(
            M::GET,
            "/v1/config/revisions",
            "listConfigRevisions",
            Access::admin_read(),
            h::config::list_revisions,
        )
        .tag("config")
        .summary("Configuration revision history, newest first")
        .page_only()
        .ok::<dto::ConfigRevisionPage>("Revisions"),
        RouteDef::new(
            M::GET,
            "/v1/config/revisions/{revision}",
            "getConfigRevision",
            Access::admin_read(),
            h::config::get_revision,
        )
        .tag("config")
        .summary("A revision with its difference from the previous one")
        .param("revision", "Revision number")
        .ok::<dto::ConfigRevisionDetail>("The revision"),
        RouteDef::new(
            M::POST,
            "/v1/config/revisions/{revision}/rollback",
            "rollbackConfig",
            Access::admin(),
            h::config::rollback,
        )
        .tag("config")
        .summary("Restore an earlier revision as a new revision, after validation")
        .param("revision", "Revision to restore")
        .body::<dto::RollbackRequest>()
        .ok::<control::ApplyOutcome>("Rolled back")
        .error(
            409,
            "`base_revision` is stale (`config_conflict`), or restoring the revision widens \
             egress without `confirm_egress_widening` (`egress_confirmation_required`)",
        ),
        RouteDef::new(
            M::GET,
            "/v1/audit",
            "listAudit",
            Access::admin(),
            h::audit::list,
        )
        .tag("audit")
        .summary("Audit records, newest first")
        .paged::<dto::AuditListParams>()
        .ok::<dto::AuditPage>("Audit records"),
        RouteDef::new(
            M::GET,
            "/v1/audit/verify",
            "verifyAudit",
            Access::admin(),
            h::audit::verify,
        )
        .tag("audit")
        .summary("Verify the audit hash chain")
        .ok::<dto::AuditVerification>("Verification result"),
    ]
}

/// Extra component schemas referenced only from descriptions (stream event payloads).
pub fn extra_schemas() -> Vec<SchemaRef> {
    vec![
        schema_ref::<dto::StreamReady>(),
        schema_ref::<dto::StreamChange>(),
        schema_ref::<dto::StreamReset>(),
        schema_ref::<dto::StreamHeartbeat>(),
        schema_ref::<control::HealthChange>(),
        schema_ref::<dto::RevisionChangeSummary>(),
        schema_ref::<crate::tail::TailReady>(),
        schema_ref::<crate::tail::TailBatch>(),
        schema_ref::<crate::tail::TailStatusView>(),
        schema_ref::<dto::FindingSortParam>(),
        schema_ref::<crate::schema::FindingStatus>(),
        schema_ref::<crate::schema::Severity>(),
        schema_ref::<crate::schema::AnalysisState>(),
        schema_ref::<crate::schema::OutboxState>(),
        schema_ref::<crate::schema::DispositionFilter>(),
    ]
}
