# sfd-investigation

The investigation orchestrator and the adaptive model escalation cascade. For a finding the
policy investigates, the orchestrator builds a bounded incident packet, asks a model role
for a structured triage decision through the inference gateway, validates the answer
against the packet, gathers evidence with read-only queries when asked, sends the finding
to a stronger stage when the escalation gate approves, and applies the validated result to
the same finding as later revisions. State is durable in `sfd-state`; every model call goes
through `sfd-inference`.

Two principles hold throughout:

- The model never decides where data goes, what tools exist, what budgets apply or what is
  permitted. This crate and the inference gateway decide, outside the model.
- No model can make an incident look safe. An invalid, timed-out or blocked model step is
  never a dismissal, mandatory rule findings are never suppressed, and an analysis that
  could not run is reported as pending, incomplete or denied, never as cleared.

## Module map

| Module | Purpose |
|---|---|
| `config` | The `investigations` and `inference.escalation` blocks |
| `investigator` | Declarative investigator definitions supplied by packs |
| `packet` | The bounded, deterministic, labelled incident packet |
| `validate` | Validation of model decisions against the packet |
| `facts` | Host-computed facts in the packet (recurrence, change records) |
| `disposition` | The host's rules for a `likely_benign` or `low_priority` recommendation |
| `untrusted` | A coarse check for instruction-like text in telemetry |
| `query` | Bounded read-only evidence gathering |
| `gate` | The escalation gate |
| `swarm` | Specialist investigators inside an approved escalation stage |
| `engine` | The durable state machine |
| `planner` | Enqueueing and admission |
| `store`, `model` | Persistence and persisted documents |
| `ops` | Typed operations for the API layer, views and metrics |
| `worker` | The worker pool |

## Security rules

### Prompt-injection defences (`packet`)

- System parts hold only the built-in preamble and the investigator's static instruction
  text. Nothing from telemetry, evidence, entities, tool results or earlier model output
  is ever placed there.
- Data goes in one user message of structured parts rendered as canonical JSON, each
  marked `untrusted`. Canonical JSON escapes every quote and control character, so data
  text cannot close its envelope or pose as a new part.
- Output is structured only (the triage JSON Schema). No tools are offered to the model.
- Each part carries its classification and source, so the gateway's policy gate can
  minimise or deny it. The header, the finding, the first triggering observation and the
  capability list are essential; everything else is droppable.
- The packet is deterministic and bounded: sorted inputs, canonical JSON, strings and
  arrays cut at fixed sizes with an explicit marker, parts added in a fixed priority order
  until the byte budget is spent. It reads no clock.

### What a model answer can and cannot do (`validate`)

- The response must be schema-valid and pass the contract's per-decision rules
  (`TriageDecision::parse`, which stays authoritative).
- Every citation must be an `e*` ref of an evidence part of this packet that the gateway
  actually sent after minimisation. A literal evidence id, a ref of a dropped part, an
  observation or entity ref, or an invented ref makes the whole response invalid. A
  citation is never looked up.
- A fact stays a fact only if every evidence item it cites is available, concerns one of
  the finding's entities and lies within the investigation's time scope. Otherwise it is
  kept as an unconfirmed hypothesis.
- A model never marks a hypothesis `confirmed` (capped at `supported`) and never re-labels
  existing hypotheses.
- Severity (`severity_change`): no change without a validated fact; at most
  `max_raise_steps` up and `max_lower_steps` down per stage; never lower a mandatory-rule
  finding and never below the rule set's severity. Confidence moves at most one level per
  stage.
- Not checked: whether the cited evidence says what the claim says. That is why model
  facts are attributed to the model stage in the revision history, severity changes are
  bounded, and a model can never resolve, suppress or lower a mandatory finding.

### Evidence queries (`query`)

A model may only name a capability offered in its packet and give a reason. The host
decides the rest.

1. Permission: the capability must be registered, its scope granted by the pack manifest
   (`evidence.query: <scope>`), listed by the investigator and allowed by the administrator
   (`investigations.query.allowed_capabilities`). Otherwise nothing runs and the refusal is
   recorded.
2. Parameters are bound by the host from the investigation scope through whole-value
   templates and validated against the capability's JSON Schema.
3. Bounds: time range clamped to the lookback, row limit to the capability's and the
   investigator's maximum, a real-time timeout, the excerpt to the remaining result bytes.
4. The result's classification is the capability's, raised by the result's, never lowered.
   A source that could not answer is `unavailable`, never "no rows".

`default_tool_access` accepts only `read-only`.

### Investigators are data (`investigator`)

An investigator definition has no executable code and no template logic; parameter
templates are whole-value placeholders only. Every limit is the minimum of the
investigator's and the administrator's. Every role and scope, including the initial triage
role and the built-in `sfd` scope, must be granted by the pack's manifest; nothing is
granted implicitly. A recommended forced escalation still passes the whole gate, and a
recommended dismissal sample rate can only raise the administrator's. Escalation
predicates read only host-recorded state. There is deliberately no
`entity_attribute_present` predicate: entity attributes are merged from untrusted
telemetry without per-attribute provenance, so anyone able to write such telemetry could
trigger it.

### The escalation gate (`gate`)

Decisions are made from configuration and host state. A model's request is advisory
input. In order:

1. Escalation disabled: denied `escalation_disabled`.
2. A model request while `accept_model_requests` is off and nothing forces escalation:
   denied `model_requests_not_accepted`.
3. `max_escalations_per_investigation` reached: denied `stage_limit`.
4. Only stages after the current one that offer the requested capability are candidates;
   none: denied `no_stronger_stage`.
5. The first eligible stage wins; ineligible intermediate tiers are skipped. A route is
   eligible when its provider is enabled and not revoked in the live gateway, the
   data-policy preview of the actual packet allows it, and, for an external-hosted route,
   both hosted budgets are positive and the model is priced. Hosted routes are used
   automatically only with `hosted_auto_escalation`; otherwise the stage is
   `approval_required` when `approval.hosted` is set, else skipped
   (`hosted_auto_escalation_disabled`).
6. Approval rules (packs, destinations, data classes leaving the local zone, worst-case
   cost): `approval_required`.
7. Rate limits for model and rule requests (operator requests are exempt): queued
   `rate_limited`.
8. Budgets: remaining investigation tokens (denied `budget_exhausted`), the per-investigation
   hosted cap (denied `investigation_hosted_budget`), the tenant-day hosted limit (queued
   `budget_window` until the next UTC day, or denied `tenant_hosted_budget`).
9. Otherwise approved. The decision is persisted before any dispatch.

The data-policy preview covers every route the dispatched role can reach, eligible now or
not, because a failing local route would otherwise let a fallback carry an unapproved
packet out of the local zone. Each stage maps to a gate-only gateway role
(`sfd-esc-<stage>`); a stage mixing hosted and other routes also gets a non-hosted variant
used when hosted dispatch was not approved. An approved approval is re-checked against the
current configuration before the call.

`small_only` and `always_strong` are evaluation settings, not production modes.
`EscalationConfig::is_evaluation_mode` lets the daemon refuse them outside replay.

### The `likely_benign` disposition (`facts`, `disposition`)

A model stage can neither close a finding nor lower its severity. It may add
`disposition: {kind: likely_benign, fact_refs: [...]}` to a `dismiss` or `emit_finding`
decision, and the host decides whether to record it. The decision uses only host state:
configuration, the finding and its engine ledger, and host facts recomputed from the store
at decision time. Nothing the model wrote is read except the refs it named. Whatever the
answer, the decision the recommendation came with is handled as it would have been without
it.

Host facts are the only parts a recommendation may cite: the recurrence fact `k1` and
change records `g1`, `g2`, ... They are computed without a model or a wall clock, through
bounded indexed queries, and render numbers, times, booleans and enumerated words only (no
entity id, destination or other telemetry-derived text). Change records count only from
sources trusted for context now.

A recommendation is honoured only if all of the following hold. The first failure is the
recorded reason code.

1. `investigations.benign_disposition.enabled` (`disabled`).
2. The decision is final for the investigation, not overridden by a mandatory rule or a
   forced escalation (`not_a_final_decision`), and there is a finding (`no_finding`).
3. The finding is eligible: not from a mandatory rule (`mandatory_rule`), open
   (`finding_closed`), not critical (`critical_severity`), and none of its observations
   came from a rule that is never eligible (`never_benign_rule`,
   `signature_or_intel_match`, `correlated_composite`).
4. It names at least one host fact the gateway actually sent (`no_host_fact_cited`).
5. A named fact supports it when recomputed. Facts are tried in the order `k1`, `g1`,
   `g2`, ...; the first that supports is the basis, else the first one's reason is kept.
   - Recurrence: no finding with the same dedupe key was confirmed as a true positive
     (`prior_confirmed_true_positive`); there is history (`no_history`); at least
     `min_occurrences` earlier observations (`too_few_occurrences`) on at least
     `min_distinct_days` days (`too_few_distinct_days`), that many at this time of day
     (`different_time_of_day`); the same destination where observations carry one
     (`different_destination`, `destination_not_comparable`); a magnitude within
     `magnitude_factor` of the prior median (`magnitude_out_of_range`,
     `magnitude_not_comparable`).
   - Change record, when `change_records` is on (`change_records_disabled`): it still
     exists (`change_record_missing`), its source is trusted now
     (`change_source_not_trusted`), its window is at most `max_change_window`
     (`change_window_too_long`), it covers the subject entity
     (`change_does_not_cover_entity`) and overlaps the episode (`change_does_not_overlap`).
6. Nothing contradicts it: with a recurrence basis, the finding's observations named no
   other destination or peer (`contradicting_destination_on_finding`); no other open
   finding on the subject entity overlaps the episode (`concurrent_finding_on_entity`,
   every pack's findings count); an incomplete check refuses
   (`contradiction_check_incomplete`).

The findings crate applies its own guard again when the disposition is written
(`guard_<reason>`). If an operator asked for deeper analysis meanwhile, the follow-up
investigation decides (`follow_up_requested`).

Honoured: the finding stays open at its severity with a typed, audited disposition and a
lowered priority, and is withheld from outputs that did not opt in. Refused: the refusal
is counted and noted and the finding proceeds unchanged. Enabling the feature or loosening
a threshold reduces what reaches outputs. Threshold defaults and bounds: `lookback` 30d
(1d to 90d), `min_occurrences` 5 (at least 3), `min_distinct_days` 5 (at least 3),
`time_of_day_tolerance` 1h (1m to 3h), `magnitude_factor` 2.0 (1.0 to 4.0),
`max_change_window` 24h (1m to 7d).

When the packet has no room for the host facts, or the gateway withholds one for its
classification, a recommendation naming it is refused.

### The `low_priority` disposition (`disposition`, `untrusted`)

Off by default (`investigations.priority_lowering.enabled`). When it is on, a triage packet
whose finding is inside the bounds carries `priority_lowering_offered` in its header, and a
final `dismiss` or `emit_finding` answer may state `disposition: {kind: low_priority,
activity_class, evidence_refs}`. The host records it only when every check holds, and
records every check that did not (`checks_failed`; `reason` is the first):

| Code | Check |
|---|---|
| `disabled`, `not_a_final_decision`, `no_finding` | the feature is on, the decision is final, the finding exists |
| `mandatory_rule`, `critical_severity`, `finding_closed`, `disposition_in_force`, `no_engine_record` | fixed bounds, also enforced where the finding is written |
| `severity_above_limit` | the finding is at or below `max_severity` |
| `class_not_allowed`, `incomplete_recommendation` | the class is configured; a class and evidence are named |
| `evidence_not_cited` | every named part is a citation of the same decision that resolved to stored evidence |
| `severity_raise_proposed`, `uncertain` | the answer does not also propose a higher severity or state high or unknown uncertainty |
| `concurrent_finding_on_entity`, `other_open_finding_on_entity` | no other open finding on the entity in the episode, and none of medium severity or higher at normal priority at all |
| `instruction_like_text` | nothing in the investigation's observations or the evidence sent reads as an instruction, an approval or handling advice (`untrusted::instruction_like`; signature names and other ruleset-written fields are skipped) |
| `specialists_disagree` | as for `likely_benign` |

When the bounds do not hold at packet time the response schema has no `low_priority` form,
so such an answer is invalid output rather than a refusal. The text check is a list of
phrases and a prose-shape test; it errs towards refusing and is not a defence on its own. A
`low_priority` disposition cannot be confirmed (`Finding::confirm_disposition`), does not
count as likely benign for an incident's severity, and is cleared when the finding's
severity rises above the severity it was recorded at.

### What is never stored or shown (`model`, `ops`)

Persisted state and API views never contain prompts, completions or model reasoning. The
one piece of model output kept between two steps is the validated, structured decision
being acted on, deleted when the step that acts on it commits. Views do contain the
model's short structured rationale and reason codes, to be shown as untrusted text.

## Operational notes

**Crash safety (`engine`).** Every step is one SQLite transaction together with a lease
renewal that fences out a worker whose lease was taken over. A crash loses at most the
uncommitted step; the next claim resumes from the last committed phase.

- Steps without a model call are pure computation plus one transaction and are harmless
  to re-run: escalation ids are derived from the investigation and the request ordinal,
  and identical finding updates make no revision.
- Evidence gathering runs queries before the commit. A crash re-runs them; evidence ids
  are content-derived and the tool-call budget is charged only at the commit, so the cost
  is source load, never a duplicate record or a double charge.
- A model call commits its intent (call number, stage, idempotency key, packet hash)
  before dispatch. After a crash between dispatch and result, the call is dispatched once
  more at most, with the same key; a second crash in the same window ends the investigation
  as incomplete. So there is at most one duplicate dispatch per crash inside a model call.
- The idempotency key is per call intent with a random part, so keys stay unique across
  stores that share a server (investigation ids are deterministic). A resumed call whose
  packet changed gets a new key.

**Cancellation.** A cancel request is honoured within the poll interval (500 ms), even
during a model call. Dropping the call closes the connection, but a provider that enforces
idempotency keys may keep generating a keyed request to its output cap. Cancelling frees
the investigation and its gateway queue slot at once, not necessarily the server's work.

**Admission (`planner`).** This is the defence against alert storms and cost
amplification.

- Mandatory-rule findings are always admitted while the urgent queue has room.
- Other findings are admitted at most `grouping.max_admitted_per_window` per incident
  group (`<pack>/<finding type>`) per window.
- A refused admission is recorded as a `cancelled` investigation with its reason
  (`admission_grouped`, `admission_queue_full`, `admission_not_eligible`), at most
  `grouping.max_recorded_refusals_per_window` per group per window (default 20). Beyond
  that, refusals are counted in metrics only. The finding is marked `incomplete` either way.
- A reopened finding gets a new investigation. A mandatory observation on a finding with
  an active investigation forces escalation at its next model-call boundary; otherwise a
  new investigation is created, at most one per finding per hour.
- `Orchestrator::reconcile_pending` enqueues `pending` findings that have no active
  investigation; it is idempotent.

**Workers (`worker`).** The first `investigations.reserved_urgent_workers` workers take
only urgent work, and every claim keeps that many leases free for urgent work. On graceful
shutdown workers stop claiming; a worker between steps releases its lease so another
process can take the investigation at once.

**Reconfiguration.** A replacement orchestrator on the same gateway takes over the
escalation-grant minter; the old one can no longer mint. Stop the old orchestrator's
workers first. A call dispatched before the handover keeps its grant until it expires;
any later stage call through the old orchestrator is refused by the gateway.

**Budgets.** `max_hosted_cost_usd_per_tenant_day` is copied into the inference budgets (the
lower of the two when both are set). `max_hosted_cost_usd_per_investigation` becomes a
per-call budget scope keyed by the investigation id. A swarm runs only inside a
gate-approved stage and spends the investigation's existing budgets.

## Design decisions

- **The finding hook runs in the finding engine's transaction.** Revision 1 of a finding
  already carries `analysis_state: pending`, or `incomplete` when admission was refused.
  Urgent deterministic findings are created and delivered before any investigation runs;
  the investigation only ever updates that same finding.
- **The triage schema sent to the model is narrower than the contract's.** It has one
  alternative per decision, so the per-decision rules are visible to a grammar-constrained
  decoder and a class of schema-valid but contract-invalid answers cannot be produced.
  When the disposition is offered, the member is required and nullable, because
  constrained decoders tend not to emit optional members.
- **Host facts are added right after the essential parts,** so only those compete with
  them for the byte budget. They are not essential: a small context window goes without
  them.
- **Scripted or recorded model responses measure the plumbing, not model quality.**
