# sfd-inference

The inference layer: the single governed entry point for model calls
(`gateway::InferenceGateway`). Investigations, monitors and packs call `generate`, `embed`
and `rerank` with labelled content; the gateway picks a route for the caller's role, passes
the request through the data-egress policy gate, reserves budget durably, dispatches to a
provider adapter, validates the output and writes a usage record. Budgets and usage live in
`sfd-state`; outbound HTTP uses the egress-pinned client of `sfd-connectors`.

Order of work for one call:

```text
tenant check -> role -> pinned revision (or current)
  -> scheduler slot (bounded queue per priority, cancellable)
  -> for each route in [primary, fallback...], in configured order, for each retry:
       revalidate provider against the current revision and revocations
       capabilities -> context and output limits -> health
       POLICY GATE (pinned and current policies, most restrictive) -> approved request
       price and budget reservation (durable, before dispatch) -> local rate and concurrency
       mark dispatched (durable) -> provider call (timeout, cancellation)
       validate output (schema, tool calls) -> reconcile reservation -> usage record
```

Every attempt produces a `UsageRecord`, including denied and ineligible ones.

## Module map

| Module | Purpose |
|---|---|
| `content`, `request` | Labelled request parts; the only way to build a request |
| `policy` | The data-egress gate; the only constructor of approved requests |
| `provider` | `InferenceProvider` trait, approved requests, typed errors |
| `adapters` | OpenAI-compatible (also Superfluid) and Anthropic HTTP adapters; `adapters::transport` is the shared HTTP plumbing |
| `config` | The `inference:` configuration block and its static validation |
| `routing` | Active revision, role routes, pinning, eligibility, health |
| `grant` | Gate-only roles and escalation grants |
| `budget` | Price table, token estimator, durable reservations, rate limits |
| `usage` | Per-attempt usage and decision records |
| `scheduler` | Priority classes with bounded queues |
| `embedding` | Embedding namespaces and cache keys |
| `mock`, `replay` | Instrumented mock provider; record and replay provider |
| `admin` | Views and validate-without-activate operations for the API |

## Security rules

**No unlabelled content (`content`).** Everything a model call can carry is a `ContentPart`
with a classification and a source. There is no constructor from a bare string. Tool
definitions and the structured-output schema are labelled too, because they leave the
process with the prompt. `Debug` never prints a part's body.

**No path to a provider around the gate (`policy`, `provider`).** `ApprovedGenerate`,
`ApprovedEmbed` and `ApprovedRerank` have crate-private constructors and are built only by
the policy gate after an allow decision, bound to one provider and model. Every provider
method takes one of them, so holding a provider object is not enough to send data to it.
The gate runs on every first attempt, retry, fallback hop, tool-result continuation,
embedding, rerank, exact token count and connectivity test.

**What the gate decides from.** Only the labels of the request's parts, the destination's
administrator-declared trust zone and enablement, the administrator policies composed
most-restrictively, and the network mode. Nothing derived from model output or telemetry is
an input except as a labelled part, so neither can widen what is allowed.

**Decision procedure.**

1. The destination must be enabled and not revoked.
2. An `external-hosted` destination needs `network_mode: external` and `allow_external:
   true` in every applicable policy.
3. The provider must be in `allowed_providers` of every applicable policy that lists any.
4. Per part: an `unknown` label is denied under `unknown_classification: deny`, denied for
   external-hosted destinations under `deny-external`, and otherwise handled as
   `restricted`. The effective level must not exceed the zone's ceiling
   (`max_classification`; defaults: local = restricted, private-datacentre = confidential,
   external-hosted = internal). A part that fails is projected through an
   administrator-allowlisted field projection if one applies (the projection, not the
   caller, sets the resulting class), otherwise dropped if the caller marked it droppable,
   otherwise the call is denied. Tool definitions, the output schema, replayed tool calls
   and tool results are never dropped.
5. A user message emptied by minimisation denies the call.

**Pinned work is revalidated (`routing`).** An investigation pins the routes and policies
of the revision it started with, but every dispatch is also checked against the current
revision. A provider that is now disabled, revoked, or moved to another trust zone or
endpoint is ineligible for queued and pinned work, and the policy applied is the most
restrictive of the pinned and current ones.

**Gate-only roles (`grant`).** A role marked `access: gate_only`, and every role in the
reserved prefix the escalation layer uses for its stages, is callable only with an
`EscalationGrant`. A grant has no public constructor, is not deserialisable, and is
compared by identity with the issuer of the gateway that verifies it
(`InferenceGateway::take_grant_issuer`, handed out once). It is bound to a tenant, an
investigation, a stage, one role and an expiry. The rule "a hosted stage runs only after
the escalation gate approved it" therefore does not depend on callers naming only the
roles they should.

**Transport (`adapters::transport`).** The URL is egress-checked at construction and every
connection goes through the guard's pinned resolver. TLS is required off loopback. An
optional `ca_file` replaces the platform trust store. Credentials are resolved from their
secret reference at call time, bound to their active destination, and sent as sensitive
header values. Responses and streams are size-bounded (`max_response_bytes`, default
16 MiB). There are no retries or redirects at this layer. Building the clients does not
install a process-wide TLS crypto provider.

**Nothing is emulated (`capability`).** A route is eligible only if the model's declared or
discovered capabilities cover what the role and request need. A model without structured
output is not coaxed into JSON by prompt; the route is ineligible.

**What is never stored (`usage`).** Usage records hold identities, labels, sizes, evidence
ids, counts and timings. They never hold prompt or completion text or backend error
bodies. The table refuses records over 16 KiB and records containing keys that suggest
prompt or completion text (`prompt`, `content`, `text`, `messages`, ...) at any depth. An
oversized record is summarised (per-part detail becomes counts; then the evidence id list
is cut with the number omitted). Reasoning text from a model is never returned, used as
the answer, or stored.

**Replay fixtures (`replay`).** A replay miss is an error, never a live call, unless
`allow_live_on_miss` is set. Contacting an `external-hosted` provider in record or replay
mode also needs `allow_hosted_live` (default off). Fixtures hold model output and only the
hash of the prompt.

**Embeddings (`embedding`).** Vectors from different embedding models or revisions are
never compared; a model change needs a separate namespace or re-indexing. Cache keys
include tenant, model identity and revision, and the relevant policy.

## Operational notes

**Budget reservations (`budget`).**

```text
reserve (held) -> dispatched -> reconciled    (actual reported usage charged)
                             -> kept_unknown  (usage unknown: full reservation charged)
(held) -> released                            (never sent, or refused before processing)
```

- Each step is one SQLite transaction. The reservation is committed before dispatch; a
  reservation that cannot be persisted fails the call before anything is sent.
- `BudgetLedger::recover` must run at startup before any call. It releases `held`
  reservations (never dispatched) and charges `dispatched` ones in full (outcome unknown).
- Reconciling a terminal reservation changes nothing.
- A reservation belongs to the UTC day of the clock when it was reserved; its settlement
  adjusts that day even after midnight. The tenant hosted limit compares
  `committed + held + new` for that day.
- Limits are checked in this order: per request, tenant hosted day, then scopes. The first
  refusal is reported and nothing is written. A scope named twice is charged once at the
  lower limit. There is a fixed maximum of extra scopes per reservation
  (`MAX_EXTRA_SCOPES`).

**Token estimate.** Without a tokenizer, prompt tokens are estimated from UTF-8 bytes. For
reservations the default is 1 byte per token, an upper bound for byte-level BPE, so the
reservation is biased high. The context-window check uses 3 bytes per token, which can
refuse prose-heavy requests that would fit and can under-count digit-heavy input. When the
estimate says "does not fit" and the provider can count tokens, the gateway counts the
approved text exactly (through the gate, and accounted). When the estimate under-counts,
the backend's context error (`ContextLengthExceeded`, not charged) is the backstop.

**Scheduler (`scheduler`).** There are `max_in_flight` dispatch slots, of which
`reserved_urgent` can be used only by urgent calls, and one bounded FIFO queue per class.
A full queue is refused at once; a wait longer than the class's `max_wait` is refused.
Background work can never take the reserved slots.

**Activation (`InferenceGateway::activate`).** Validation is separate from activation.
`validate_config` runs every activation check without activating and reports coverage
warnings. Activating with a new egress guard rebuilds every provider on it. An enabled
provider the new policy refuses does not fail the activation; it fails closed
(`EgressDenied`) until a later change allows it. In-flight calls to such a provider are
cancelled and their reservation is kept in full. If activation fails, the previous guard
and revision stay active.

**Streaming and cancellation (`adapters::openai`).** Generation is streamed by default
because a server can be relied on to cancel on disconnect only for streamed requests. The
stream has an overall deadline, an idle timeout, a total byte bound and a per-line bound.
A stream that ends without its terminator and a finish reason is `StreamIncomplete`: usage
is unknown and the full reservation is kept. `stream: false` selects one bounded buffered
body; whether the server then stops a cancelled generation is not guaranteed.

**Idempotency keys.** One base key covers a whole call (every retry and fallback hop). It
is the caller's key or a random one, salted with the store's random salt so that equal
caller keys from another store or deployment never meet on a server. The wire key is
`sfd1-` plus 40 hex characters of SHA-256 over the base key, the request path and the
exact body bytes. A byte-identical re-dispatch therefore carries the same key, while a
fallback hop or a rebuilt request gets a different one. The key advances after every
attempt that got a definitive answer, because enforcing servers cache error responses too;
a retry after an ambiguous failure (timeout, cancellation, broken stream) reuses the key.
On a server that enforces keys, a keyed generation may not be cancelled when the client
disconnects: it runs to completion and is cached. Set `idempotency_keys: false` for
providers whose cancellation must stop server work. For servers that do not document the
header it is correlation only.

**Provider notes.**

- Anthropic adapter: no sampling parameters are sent. Structured output uses
  `output_config.format` with a JSON schema. Thinking blocks are ignored.
- OpenAI-compatible adapter: reasoning (`reasoning: off | on | auto`, `config::ReasoningMode`) is disabled under
  `auto` whenever structured output is requested, because a triage decision must be the
  answer. The switch is sent to a Superfluid server only when the model's capability record
  accepts it, and to other servers only when set explicitly, because an unknown key can be
  a 400.
- Superfluid priority header: the mapping from SFD priorities is configuration (`qos`,
  default urgent = interactive, interactive = agent, background = background). It is an
  admission hint under saturation, not a speed-up. The gateway's own scheduler is what
  keeps background work from delaying urgent work.
- Embeddings and rerank on a Superfluid server need the model's embedding capability,
  which is absent until the model is loaded; they are treated as unsupported until then.

**Usage writes.** A failed usage write is logged and does not fail the call.
`UsageStore::aggregate` reports approximate percentiles from a fixed histogram;
`UsageStore::summarise` computes exact ones over a bounded range in memory.

## Design decisions

- The network mode is not repeated in the `inference:` block. It is `runtime.network_mode`,
  carried by the egress guard the gateway is built with.
- Routes are tried in exactly the configured order. `NoEligibleRoute` means nothing was
  dispatched.
- The mock provider is a normal `InferenceProvider`: it receives only approved requests and
  records everything it received, so egress tests can assert what would have left the
  process.
