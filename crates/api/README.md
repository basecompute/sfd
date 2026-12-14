# sfd-api

The authenticated management and findings API of Superfluid Defence: REST
routes, the live change stream, the live event tail, local authentication, the OpenAPI
document and the embedded dashboard. The daemon builds an `ApiServer` from an `ApiConfig`,
the state store and its implementation of `ControlPlane`, optionally adds an
`AnalysisPlane` and mounts its HTTP ingest router, and runs `ApiServer::serve`. The API
owns no pipeline component; everything that is not plain storage reaches it through those
two traits.

## Module map

- `routes`: the route table, the single source of routing, authorisation and OpenAPI.
- `access`, `permissions`: route requirements (roles, token scopes) and what a caller may
  do.
- `middleware`: request ids, security headers, rate limits, authentication, authorisation,
  CSRF, timeouts, audit. `limits`, `error`, `audit` support it.
- `auth`: sessions, service tokens, password hashing, the setup token, the ingest
  authorizer.
- `clearance`: classification gating of every JSON response.
- `control`, `analysis`: the seams to the runtime. `testing`, `testing_analysis`: fakes.
- `write`: one transaction per write, idempotency.
- `widening`, `egress`: egress-widening detection and the egress policy routes.
- `redact`, `links`: defensive redaction; validated external links.
- `sse`, `tail`: the change stream and the live event tail.
- `server`, `web`, `openapi`, `schema`.

## Security rules

### Authentication and sessions

- There is no unauthenticated mode. Every non-public route has an access requirement, and
  a route cannot be declared without one: `RouteDef`'s constructor takes its `Access`. The
  router, the OpenAPI document and the authorisation tests are generated from the same
  table, and `permissions` uses the same decision the middleware enforces.
- **Listener.** Loopback by default. `ApiServer::new` refuses a non-loopback `listen`
  address without TLS.
- **Authenticators** run in order: bearer service tokens, then the session cookie. When
  an `Authorization` header is present it alone decides; a malformed or unknown token is
  rejected and the cookie is ignored. External SSO would plug in as another
  `Authenticator`; none is implemented.
- **Secrets** (`auth::secrets`): 32 random bytes from the OS, hex-encoded after a prefix
  that secret scanners can recognise (`sfd_st_` service token, `sfd_ss_` session,
  `sfd_setup_` setup token). Tokens are stored as SHA-256 and looked up by hash; they are
  never stored in clear or logged. A service token is shown once.
- **Setup token** (`auth::secrets::SetupToken`). When the host supplies one,
  `POST /v1/setup` must carry it, so an unauthenticated client cannot claim a fresh
  install. A non-loopback listener always needs one; the daemon requires it on every
  listener while no user exists. The API holds it in memory only and a successful setup
  consumes it.
- **Passwords** (`auth::password`): Argon2id, m = 64 MiB, t = 3, p = 1 by default.
  `PasswordParams::new` refuses parameters below the floor. Hashing concurrency is bounded
  (default 2) so a login burst cannot exhaust memory. Verification compares in constant
  time and, for unknown usernames, runs against a dummy hash so both paths cost the same.
  Policy: 12 to 1024 bytes, not one repeated character, not a well-known weak value, not
  containing the username; no composition rules.
- **Session cookie.** Under TLS it is `__Host-` prefixed and `Secure`. On a plain-HTTP
  loopback listener it has neither, and browsers do not scope cookies by port, so another
  HTTP server on `127.0.0.1` receives the cookie if the operator follows a link to it.
  Cross-port writes are still refused by the `Origin` and CSRF checks. On a shared host,
  serve the dashboard over TLS.
- **CSRF.** Unsafe methods need a same-origin request and the session's CSRF token. The
  token is not a credential by itself: it is accepted only together with the session
  cookie.
- **Streams re-validate.** On every heartbeat of `/v1/events/stream` and `/v1/events/tail`
  the session or token is checked again and the stream ends if it is no longer valid.
- **Push ingestion** (`auth::ingest::ServiceTokenAuthorizer`): requests need a valid
  service token with the `ingest` scope. Because it authenticates, push sources may listen
  beyond loopback with it.

### Clearance

- `clearance::gate_response` is applied by one per-route layer to every JSON response, so
  a new route cannot forget it. A missing classification reads as `unknown`, which counts
  as `restricted`.
- Above the caller's clearance a record keeps existence, identity and triage metadata
  (ids, type, pack, severity, confidence, status, times, revision, classification,
  evidence ids and counts). Everything that is text or telemetry-derived is withheld, and
  `withheld` says why. For a finding that includes title, summary, facts, hypotheses,
  recommended actions, entities and `dedupe_key` (it usually embeds entity ids). For an
  entity it includes the id itself, because host names, user names and addresses are often
  the sensitive part.
- The change stream carries references only (kind, subject id, revision, pack, severity,
  status). Clients fetch content through authorised endpoints, so the stream cannot leak
  what the REST API withholds.
- **Live tail.** An event above the caller's clearance is never shown in any form: no
  metadata, count or gap reveals it. The runtime receives the caller's clearance in the
  filter (`EventTailFilter::max_classification`) and excludes such events before matching
  text and entity filters; the API drops any that still reach it before counting. Opening
  and closing a tail is audited (`telemetry.tail_opened`, `telemetry.tail_closed`).

### What never crosses the seams

- **`ControlPlane`:** no secrets, ever. Configuration is returned with secrets as
  `secret://` references. The API also redacts defensively (`redact`): incoming definitions
  with a plaintext value under a secret-like key are refused, and outgoing documents have
  any such value replaced by `"<redacted>"`.
- **`AnalysisPlane`:** no prompts, completions, model reasoning, packet contents or
  credentials. Short structured rationales and reason codes from models are allowed and
  are shown as untrusted text.
- Sample events, error messages and model text may contain attacker-controlled text. The
  API returns them as JSON strings and never interprets them.
- **Errors** (`error`): every error is one JSON object with `code`, `message` and
  `request_id`. `message` never carries internal details (database errors, file paths,
  secrets); internal causes are logged with the request id.
- **Provider tests.** Testing a proposed provider definition uses the stored credential
  only where the active revision binds it to the same endpoint. Sending it to another
  endpoint needs an administrator's explicit confirmation, and then only if the
  destination passes the full egress check.

### Egress widening

Any change that lets SFD reach more destinations or expose more data needs
`confirm_egress_widening: true`. `widening::check` decides this in one place for every
route that can activate a configuration revision: configuration writes, rollback, the
egress policy and inference writes. It compares whole documents and adds the runtime's own
analysis (`ControlPlane::widening`) when there is one. For the egress policy, widening is
an added rule, transport or port, a wider CIDR, a changed address class, `allow_plaintext`,
or `network_mode: external`. Removing or narrowing is not widening, but the dry run lists
the configured destinations it would cut off. What widened is audited once the revision is
committed.

### Bounds

- **Rate limits** (`limits`): token buckets per client IP, per identity and per username.
  The client IP is the TCP peer address. `X-Forwarded-For` and `Forwarded` are not
  trusted, so behind a reverse proxy the per-IP limits apply to the proxy's address.
- **Denied-request audit** is rate-bounded so a flood of denied requests cannot flood the
  audit log: at most `DENIAL_BUDGET_PER_MINUTE` records per minute overall and one per
  (caller, operation, reason) per minute. Suppressed denials are counted and reported in
  the next record.
- **TLS handshakes** run in their own tasks with a 10 s timeout and at most 256 in flight.
- **Control-plane calls** run under a timeout (default 30 s) and answer 503 when it
  expires. `last_error` strings are truncated at 1000 characters.
- **Source tests** fetch at most 50 events within at most 30 seconds, return them
  redacted, and never store them or feed them into the pipeline.
- **Live tail, per client:** events and bytes per second, attribute bytes per event,
  backfill size, a bounded outgoing buffer with slow-client disconnection, and a cap on
  concurrent streams per identity and in total. It is a sampled view, never a firehose.
- API responses are not compressed (compression of responses that mix secrets with
  attacker-influenced text can leak). Static dashboard assets, which hold no secrets, are.

## Operational notes

- **Writes are atomic** (`write`). The change, its `api.request` audit record and its
  idempotency record commit in one transaction, and the response is released only after
  the commit. If any step fails nothing is durable, and a retry with the same
  `Idempotency-Key` applies the change exactly once. Idempotency records expire after 24
  hours. A recorded response that held a once-only secret is not replayed (409
  `idempotency_replay_unavailable`).
- **Configuration writes are the exception.** The runtime commits the configuration
  revision itself, so the API cannot put it in the same transaction. Double application is
  still impossible: every write carries `base_revision` and the commit refuses a stale
  base. With an `Idempotency-Key`, a retry whose first attempt committed is recognised from
  the configuration history and answers 200 with that revision and `recovered: true`. The
  configuration revision and its audit record are the source of truth; the API's own
  `api.request` record for such a write is best effort.
- **An apply that commits but fails to activate live is not an error.** It returns the
  new revision with `RestartRequired` and a message: the revision is committed.
- **Validation of an inference change contacts the configured model servers** with
  read-only capability requests.
- **TLS reload.** `ApiServer::reload_tls` re-reads the certificate and key (call it on
  SIGHUP), and a background task checks their modification times. A failed reload keeps
  the previous certificate.
- **Change stream** (`sse`). Clients resume with `Last-Event-ID` or `?cursor=`. A client
  that does not drain its bounded buffer within `slow_client_timeout` is disconnected and
  replays on reconnect, so a slow client never blocks the shared poller or grows memory. A
  `reset` message means history after the cursor was pruned: reload snapshots.
- **Live tail** (`tail`) has no resume. A reconnect starts again with a fresh backfill.
  Status messages state exactly how many matching events were not shown.
- **Without an `AnalysisPlane`** the `investigations`, `escalations` and `inference`
  capabilities are `false` and those routes answer 501 `not_supported`.
- **Dashboard assets** are embedded from `web/dist` at compile time. When that directory
  does not exist a placeholder page is served and the server logs which one it serves.
  Unknown `/v1/...` paths are always JSON 404s, never the SPA.
- **OpenAPI.** The checked-in `openapi.json` must match the code; regenerate it with
  `SFD_UPDATE_OPENAPI=1 cargo test -p sfd-api --test openapi`. Changes must be additive,
  and operation ids are stable. Request bodies reject unknown fields; responses may gain
  fields, and clients should tolerate unknown fields.
- **The `ui-test-fixtures` feature** and `examples/ui_test_server.rs` are for the
  dashboard's end-to-end tests only: password hashing uses test parameters and rate limits
  are relaxed. The daemon never enables the feature.

## Design decisions

- **Two seam traits.** `AnalysisPlane` is separate from `ControlPlane` so that its
  presence is the capability and the daemon can implement it on the object that holds the
  orchestrator and the inference gateway.
- **Control-plane methods run on the request path**, so implementations answer from
  in-memory state where possible and bound any I/O.
- **The live tail must never block the pipeline.** The runtime publishes into a bounded
  channel with `try_send` and drops and counts when it is full. It reports its drops at
  least once a second and keeps channel slots free for those reports, so a flood cannot
  starve them.
- **The synthetic end-to-end check** feeds one marked event through a real source path so
  normalisation, detection, the finding engine, the outbox and the outputs are all
  exercised. The event, the finding and every delivery are marked as a test, and synthetic
  data never enters baselines or entity profiles.
- **TLS** uses rustls with an explicit `ring` provider. No process-wide default provider
  is installed or relied on.
- **Write transactions begin lazily** (`write::WriteScope`), so password hashing and other
  slow work happen before the store's single writer is taken.
