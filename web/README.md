# SFD web dashboard

The first-party dashboard of Superfluid Defence. A React + TypeScript SPA built
with Vite into static files in `web/dist`, which the daemon embeds (`crates/api/src/web.rs`)
and serves same-origin under a strict Content-Security-Policy. No Node server, CDN, external
font, analytics or any other origin at runtime.

## Develop

```sh
pnpm install            # pinned versions; lockfile committed
pnpm dev                # Vite dev server; /v1 is proxied to SFD_API_URL (default http://127.0.0.1:7878)
```

Against the mock API instead of a daemon:

```sh
node e2e/support/mock-api.mjs                       # :4311, users admin / operator / viewer
SFD_API_URL=http://127.0.0.1:4311 pnpm dev          # password: "correct horse battery staple"
```

## Regenerate the API client

```sh
pnpm gen:api            # crates/api/openapi.json -> src/api/schema.gen.ts (openapi-typescript)
pnpm gen:api -- --check # CI: fail if out of date
pnpm typecheck          # src/api/contract-check.ts fails if a Zod schema no longer accepts the contract
```

`src/api/client.ts` wraps the generated `openapi-fetch` client: session cookie, `X-CSRF-Token`
on unsafe methods, `Idempotency-Key` on POST (callers pass a stable key for retries), `If-Match`
on finding and user writes, error normalisation (`ApiError`), 401 -> sign-in with the return
path, and Zod validation (`src/api/schemas.ts`) of everything rendered.

## Test

```sh
pnpm test               # Vitest + Testing Library (unit and component)
pnpm build              # tsc, vite build, then scripts/check-dist.mjs (external URLs, inline script/style, size budget)
pnpm e2e                # Playwright, against the built dist (run pnpm build first)
pnpm exec playwright install chromium   # once
```

Three backends (`E2E_BACKEND`), four Playwright projects (`chromium`, `firefox`, `webkit`, and
`tablet`, which runs the tests tagged `@tablet` at 820×1180):

- `mock` (default): `e2e/support/mock-api.mjs` behind `e2e/support/gateway.mjs`, which serves
  `dist` with exactly the daemon's CSP plus a `report-uri`. The mock validates every request and
  response against `crates/api/openapi.json` (Ajv) and takes authorisation from each operation's
  `x-sfd-access`; any mismatch fails the test. Scenario controls (`/__test/*`) cover what a real
  seed cannot produce (history reset, a refusal on demand, conflict timing, bursts).
- `real`: the real API with its in-memory runtime, a fresh process and seed per test:
  `cargo build -p sfd-api --features ui-test-fixtures --example ui_test_server`, then
  `E2E_BACKEND=real pnpm e2e`. The server serves the dashboard embedded at its build time
  (rebuild the example after `pnpm build`) under its own CSP; the gateway passes everything
  through, appending only a `report-uri`. Mock-only tests are skipped and say why.
- `demo`: `cargo build -p sfd-daemon --bin sfd`, then `E2E_BACKEND=demo pnpm e2e --project=chromium`:
  a smoke suite against `sfd demo` (real pipeline findings from both packs; the revision shown in
  the browser, returned by the API and delivered to the demo's recording webhook must match; the
  setup checklist's synthetic finding). `E2E_LOCAL_DIST=1` serves this checkout's `dist` in front
  of the daemon when its binary embeds an older one.

`E2E_SOAK=1` (with `LIVE_SOAK_SECONDS`, default 180) runs the live-events heap soak on Chromium.
For the `real` and `demo` backends, the global setup (`e2e/support/global-setup.ts`) builds the
server under test once, copies it (and, for the daemon, `packs/`) into a run-private directory and
runs that copy, so a concurrent rebuild cannot change it mid-run; its build time and SHA-256 are
printed and written to `test-results/binaries.json` (`E2E_SKIP_BUILD=1` copies without building).
Both binaries embed the `dist` of their build time, so use `E2E_LOCAL_DIST=1` to test this
checkout's build against them. `E2E_BIN_SOURCE=<dir>` reuses one snapshot (`sfd`, `ui_test_server`,
`packs/`) across several runs.
A failing demo test writes the daemon's health (with detail) and the tail of its log next to the
test's results.
The daemon and the UI test server are spawned in their own process group behind
`e2e/support/watchdog.mjs` (`e2e/support/procs.ts`): output is always drained, teardown sends
SIGTERM to the group and SIGKILL after 15 s, and the watchdog kills the group if the test process
dies abruptly (`sfd demo` also gets `--exit-with-parent`). The mock and the gateway exit when
Playwright goes away.
`SFD_DEMO_SUPERFLUID=1` runs the demo suite with `sfd demo --superfluid` (the local model server,
never started or stopped by the tests; generous waits).

Firefox: Playwright's Firefox cannot resolve the user's Application Support folder
version ("Could not find profile folder."); the `firefox` project sets `CFFIXED_USER_HOME` to a
temporary home for the browser process, which fixes it. `pnpm lint` includes `eslint-plugin-compat`
against the `browserslist` in `package.json` (Firefox ESR, current Chrome/Edge, Safari 17+).

Every test fails on any CSP violation or any request to another origin.

## Build

```sh
pnpm build              # -> web/dist, embedded by `cargo build -p sfd-api`
```

Budget (gzip, enforced by `scripts/check-dist.mjs`): initial JS 200 KiB, initial CSS 20 KiB,
any lazy chunk 200 KiB (ECharts, loaded only by the overview), total 650 KiB.

## Layout

- `src/api` client, query keys and options, Zod schemas, generated types, contract check
- `src/live` SSE client (`stream.ts`: reconnect/backoff, `Last-Event-ID` resume, sequence
  de-duplication, `reset`, heartbeat watchdog), query invalidation, polling fallback
- `src/app` shell, routing (TanStack Router, code-split pages), auth/roles/capabilities, theme, shortcuts
- `src/components` design system (shadcn/ui-derived primitives in `ui/`, MIT, see `THIRD_PARTY_NOTICES.md`; indicators, safe text, data regions, charts)
- `src/features` findings actions and stable ordering, coverage, configuration changes, pack display metadata
- `src/pages` one module per page

## Untrusted content

Everything from telemetry, evidence, models, packs and users renders as text: no
`dangerouslySetInnerHTML` (blocked by lint), no Markdown rendering, no HTML from data.
Bidi controls and invisible characters are shown as `⟨U+…⟩`; long values are truncated with the
full value on demand; links from data open only for http(s), with `rel="noopener noreferrer"` and
the destination visible. Pack display metadata is validated and used as plain data.

## Keyboard

`?` shortcuts · `/` search · `[` collapse the sidebar · `g` then `o f c v k e s p i n l r` go to a page (`g a`: approvals queue) · inbox: `j`/`k` (or arrows)
move, `Page Up`/`Page Down` move ten, `Home`/`End`, `Enter`/`o` open, `a` acknowledge, `r` resolve, `u` reopen, `f` false positive and `s`
suppress (both confirm), `n` show new findings · detail: `a r u`, each shown on its button, `Esc` back.

## Investigations and inference

`/investigations` (list, detail with stage history and model assessments, `/investigations/approvals`)
and `/inference` (providers with trust zones, roles, policies, escalation policy, usage, health).
Model-written text is shown as untrusted, labelled unverified, and withheld above the viewer's
clearance. Inference writes are dry-run first; any egress widening needs a separate explicit
confirmation step (`src/features/inference-change.tsx`). Costs are labelled as estimates.

## Dispositions, incidents, swarm, knowledge

- **Likely benign and priority** (`src/features/findings/disposition.tsx`): a badge on list rows and
  the finding page tells unconfirmed, operator-confirmed and cleared apart, with the host's basis
  (recurrence or change record) in one line; priority is shown next to it. The finding page states
  the consequence before and in the Confirm and Clear dialogs (`PATCH /v1/findings/{id}` with
  `confirm_disposition` / `clear_disposition`, `If-Match` as for any finding write) and shows why
  a mark was cleared. The inbox filters "Likely benign" and "Priority" apply to the loaded rows
  (the list API has no such parameter), as "External reports to confirm" does.
- **Incidents** (`/incidents`, `/incidents/<id>`): members with the linking reason, severity and
  time span; findings link to their incident from list rows and the finding page.
- **Swarm** (investigation page, `src/features/investigations/swarm.tsx`): specialists, quorum,
  the host's and the lead's disagreements, the outcome. Report text is model-written and shown
  as such; what the API withholds above the caller's clearance is said to be withheld. "Host
  facts and knowledge" lists the host's answer to each likely-benign recommendation and the
  knowledge lookups recorded as steps. The API never returns packet contents.
- **Knowledge** (`/knowledge`): sources (kind, mode, ceiling, freshness, stale or unreachable from
  the source's own fields and the `knowledge.*` health problems), environment facts (add, remove),
  proposals awaiting review (Confirm, Reject; provenance and expiry; not used until confirmed).
  `/knowledge/cases` is case memory: the operator's verdict, or "model conclusion, unreviewed".
- **Permissions:** knowledge writes need the operator role on the server, and `capabilities` has
  no permission of their own; the UI uses `triage_findings` (the operator's permission) and still
  handles a refusal. Incidents and knowledge follow the `findings` feature.
- The mock's `context` scenario (`e2e/support/context-fixtures.mjs`) seeds every state;
  `e2e/context.spec.ts` covers it, and `sfd demo` configures an environment-facts source, lets the
  scripted model propose facts and answers swarm specialists and the lead.

## Live events

`/live` and each source's "Live events" tab show `GET /v1/events/tail`: a sampled, bounded view,
not a search tool. The client is safe on its own (`src/live-events/`): a ring buffer bounded by
rows and bytes, fields cut on receipt, oversized SSE messages discarded unparsed, rows flushed to
the screen at most four times a second, a client-side display budget, automatic rate reduction
and then a pause when the main thread falls behind, a stop when the tab is hidden, and a banner
that states the true arrival rate and how much is not shown. The mock's fake tail (`abuse` mode)
exceeds every server promise to test this.

## Navigation and permissions

Every visibility and enablement decision uses the session's `capabilities.permissions` (computed
by the server from the table it enforces) and `capabilities.features`; no role names are consulted
(`src/app/auth.tsx`, `src/app/nav.ts`). The server stays the authority: refusals are still handled.
Pages a build does not ship are declared with `shipped: false`.

## Accessibility

The inbox has an explicit "Paged list" setting (remembered in the browser): a plain, paginated
native table with every row of the page in the document. The live view announces a polite summary
at most every 15 seconds and, when paused, can show every buffered row as a plain list.

## Egress allowlist, demo inference, runtime problems

Settings › Egress allowlist edits the network mode and the allowlist (`GET`/`PUT /v1/egress`) with
a rule form generated from the runtime's schema. Every change is a dry run first: the diff, each
egress widening in plain words, and every source, output or provider it would cut off. Widening
needs a separate unticked confirmation; switching to network mode external has its own.
409 `egress_confirmation_required`, 409 `config_conflict` (reload, never retried) and 422 field
errors are handled. On a demo server, every place that shows inference health or model
output carries the server's note (`demo_note`, e.g. a SCRIPTED model server). The Runtime page
groups typed problems (`problem_details`) by kind prefix with severity, since and a link to the
subject, updates them from `health` stream events, and shows unknown kinds under "Other"; plain
strings are grouped by wording when no details are sent. Nothing is dropped.

## Access, clearance and credentials

- **First-run setup** always asks for the one-time setup token (loopback included). The daemon
  prints it at first start and writes it to `setup-token` in its data directory. Missing, wrong
  and expired tokens get the same message. The real-backend harness reads `setup_token` from the
  UI test server's startup JSON. `sfd demo` creates its administrator before it starts, so it
  prints no token.
- **421 `host_not_allowed`** replaces the whole app with "This address is not an allowed name
  for this server" (`src/app/host-refused.tsx`). The e2e runs use `127.0.0.1`, which is allowed.
- **Records above your clearance** never reach the page.
  - Lists, recent findings, entity pages, overview counts and the live view leave them out.
  - By id (findings and their child routes, observations, entities, deliveries, evidence,
    investigations, escalations), the server answers 404, byte-identical to a missing record.
    The page then says "Not found, or you do not have access to it.": one message for both
    cases, without the id, without retrying, and with a back link.
  - An entity reference whose profile is withheld still reads "Withheld entity (<type>)", with
    no link.
  - Evidence tombstones are shown only to callers with full clearance.
- **The mock mirrors the server's clearance layer** (`gateValue` in `e2e/support/mock-api.mjs`,
  a port of `crates/api/src/clearance.rs`). It applies to every JSON response, with the default
  role clearances: viewer internal, operator confidential, administrator restricted.
  Child routes of a finding (evidence excepted) take the finding's classification as a floor.
  By-id routes for such records answer 404, as on the server.
  `e2e/clearance.spec.ts` runs against the UI test server's classified seed as viewer and as
  operator. It uses the markers the server publishes in `seed.classified.markers`. Each marker
  must be absent from the whole document on every page. The restricted finding's URL must read
  exactly like a nonsense id. The live view filtered on restricted content must show nothing.
- **Filtered and entity-side lists** (text search, entity filter, an entity's findings and
  observations) leave out records above your clearance entirely: no row and no count, since
  either would reveal the link. Pages may come back short or empty while still carrying a
  `next_cursor`, so "Load more" and the inbox keep paging until the cursor is null (at most 20
  pages per click).
- **Cursors** are opaque and sealed to the server's key, the user and the exact filters. A
  400 "invalid cursor" (after a server restart or a filter change) restarts the list from
  page 1 quietly (`useCursorRestart`, and the entity page's "Load more").
- **Live stream:** positions are opaque strings, stored and sent back as they are. A `reset`
  (`history_unavailable` or `cursor_invalid`) reloads snapshots. Changes to withheld records
  never arrive, and nothing in the UI waits for them.
- **Deliveries** are ordered by `created_at`, because `seq` may be null.
- **Inference:** the page and its nav entry are for operators and administrators. Usage and
  health are operator views, so viewers see a note instead of an error.
- **Configuration:**
  - `file_only_settings` are shown read-only, with the instruction to edit the file and run
    `sfd config adopt-file`.
  - A widening the server reports only on apply (409 `egress_confirmation_required` with
    `egress_widening`, such as `output_added` or `output_routing_broadened`) is shown in the
    dialog in plain words, unconfirmed.
- **Runtime coverage gaps** (operators and administrators) list each processor and unit that
  skipped events over its time budget.
- **Worker and plugin error text and output** are shown to administrators only. Others see
  state, restarts and counts, with "Details are shown to administrators."
- **Runtime:**
  - Every documented problem kind has a readable title.
  - `investigation.unresolved` says plainly that the pack's findings are not analysed, and shows
    the configuration line to add, taken from the message.
  - Worker detectors (`detail.workers`) are listed with their state, pid, restarts, calls, last
    error and output tail, under "process isolation, not a sandbox".
  - A finding left `incomplete` by its investigation says why: the recorded reason, and for
    `admission_not_eligible` the step naming the missing grant and the line to add.
- **Expired evidence** (`expired` on the evidence list) reads "Expired on <date> under retention
  policy <name>". Ids that were never stored keep the separate "missing" note.
- **Service tokens:** an ingest token must name 1 to 20 sources when it is created. Tokens expire
  after 90 days by default. "Never expires" is for administrators only and shows a warning first.
  An unbound legacy ingest token is flagged as a problem, with a "Bind to sources" action
  (`PUT /v1/tokens/{id}/sources`). Each token also shows its revocation reason and its creator.
- **Provider test:** you can test a different endpoint. The stored credential is not sent there
  unless an administrator ticks "Send the stored credential to this endpoint". The result states
  what happened to the credential (`not_configured`, `active_binding`, `confirmed`, or
  `withheld` with a reason). A provider that is disabled or excluded by policy gets health and
  discovery checks, but no generation.
- **Configuration writes:** a URL that contains a user name or password is refused before
  sending, with advice to use a `secret://` reference instead. A rollback that would change
  secret grants (HTTP 422) explains that secrets are file-only.

- **External status reports** (`Finding.external_assertions`, `external_assertions_pending`).
  An output's external system, such as a ticketing tool, may report a status for a protected
  finding. Such a report is held, not applied.
  - The inbox flags the finding with "External system reports resolved: confirm".
  - "External reports to confirm" filters the loaded rows; the API has no filter for this.
  - The finding page lists each report as a claim: when, which output and channel, the status,
    the revision it named, and whether it was applied and why. Next to a held report it offers
    the operator's own Acknowledge and Resolve actions.
  - A report refused as untrusted (unsigned, bad signature, replayed, not accepted) is shown as
    refused, never as something to confirm.

## Output and source forms

The forms are generated from the schemas the runtimes publish (`GET /v1/outputs/types` and
`GET /v1/sources/types`); no type has its own form code.
- **`prepareSchema`** (`src/features/schema-form.tsx`) resolves local `$ref`s and treats
  `anyOf [X, null]` as optional. It turns `oneOf` of titled consts into labelled choices, and
  `oneOf` of objects tagged by `type` (for example `auth`) into a variant picker.
- **String maps** (`additionalProperties`) get a key/value editor. Shared delivery tuning goes
  under "Advanced settings".
- **Secret fields** accept `secret://` references only, never a plaintext secret. They are
  found by `x-sfd-secret-ref` or by `secret_fields`, where `*` matches one segment.
- **Output cards** show the effective classification ceiling and what "Send test notification"
  does for the type.
- **Source mapping presets** come from the schema's `preset` choices, each with its description.
- **Mock data:** `e2e/support/fixtures.mjs` serves the schemas captured from the daemon
  (`src/features/__fixtures__/output-types.json`) plus syslog and email.

## Origins and proxies

The API's Origin check is exact (scheme, host and port), so:
- **Dashboard served by the daemon** (the embedded build): it is the API's own origin, and
  works as is.
- **`pnpm dev`:** the Vite proxy rewrites the Origin (and Referer) of requests from the dev
  page to the API's origin (`SFD_API_URL`). Requests from any other origin pass through
  unchanged and are refused.
- **E2E gateway:** does the same for pages it serves.
- **Behind a TLS-terminating reverse proxy:** set `web.allowed_hosts` to the public name.
  - `dashboard.example.com` allows `https://dashboard.example.com` on port 443, or on the
    listener's port.
  - `dashboard.example.com:8443` allows that explicit port.
  - Without this entry, Host checks fail (421) and every write fails the Origin check.

## Links to your own tools

`GET /v1/links` templates are filled with percent-encoded values (entity, source, time range) and
shown on the live view, finding detail, evidence items and source pages. Only `https` (or loopback
`http`) links without credentials are built; placeholders may only follow the host.

## Notes

- shadcn/ui's Radix Dialog/Popover inject `<style>` elements at runtime (scroll lock), which the
  CSP (`style-src 'self'`) blocks; dialogs use the native `<dialog>` element and menus are local
  components instead. Zod's JIT is disabled (`src/lib/zod-config.ts`) because the CSP has no
  `'unsafe-eval'`. ECharts uses the canvas renderer with rich-text tooltips (no HTML).

## Rules the code relies on

- **Untrusted text.** Every string from telemetry, evidence, models, packs or other users is
  rendered as a React text node, never as HTML. `src/lib/text.ts` also replaces bidirectional
  overrides, zero-width and other invisible characters with a visible marker. Live-event fields
  are coerced to strings, stripped of ANSI escapes and truncated on receipt (`src/live-events`).
- **Data links.** URLs from data (`src/lib/url.ts`, `src/features/external-links.tsx`) are opened
  only when `https` (or `http` to loopback); placeholder values are percent-encoded and may appear
  only after the host of a template.
- **Content-Security-Policy.** The daemon serves `style-src 'self'` and no inline script, so
  nothing may inject styles at run time: dialogs use the native `<dialog>` element instead of a
  scroll-locking library, and ECharts uses the canvas renderer with `richText` tooltips.
- **Session.** Same-origin cookie only, never a token in JS storage; `X-CSRF-Token` on every
  state-changing request; an `Idempotency-Key` on every POST; `If-Match` on finding and user writes.
- **Authorisation.** Visibility and enablement come from the `features` and per-caller
  `permissions` the server reports (`src/app/auth.tsx`, `src/app/nav.ts`), never from role names;
  unknown names from a newer server are ignored. The server stays the authority.
- **Clearance.** A 404 means missing or above the caller's clearance; the two are indistinguishable
  on purpose and the page never repeats the id. Lists may return short or empty pages with a
  cursor because withheld records are skipped: keep following the cursor.
- **Live updates.** Stream events carry references, not content: each one invalidates the queries
  it affects (`src/live/invalidation.ts`); unknown event types invalidate the overview only.
  When the stream is unavailable, polling takes over. Data is fresh for 30 s, 4xx is not retried.
- **Egress widening.** A change that widens egress needs a separate confirmation that is never
  pre-ticked; every configuration change is a server dry run first.
- **Contract.** `src/api/contract-check.ts` fails `tsc` when a Zod schema no longer accepts what
  the OpenAPI document says the server sends.
