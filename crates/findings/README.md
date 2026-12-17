# sfd-findings

The finding engine and the delivery worker. It has two
halves:

- **Inside the pipeline transaction:** `FindingEngine`, an
  `sfd_plugins::ObservationConsumer` that turns observations into findings by declarative
  `FindingPolicy` (create, update in place, reopen, or start a new incarnation), records
  attributed revisions and enqueues outbox deliveries by `RoutingPolicy`, all in the
  caller's transaction.
- **Outside it:** `DeliveryWorker` drains the durable outbox through sinks; `FindingOps`
  implements the operator lifecycle and external reconciliation; `DeliveryAdmin` and
  `send_test_delivery` are the manual delivery operations.

Nothing here reads the wall clock or uses randomness for logic. Time comes from the
injected clock and from event time, backoff jitter from the event id. Real time is used
only for the sink call timeout, idle polling and the shutdown grace, through the injected
`Timer`.

## Module map

- `engine`: lifecycle decisions, coalescing, composites.
- `policy`: which observations become findings and what they say. `template`: placeholder
  substitution for titles and summaries.
- `routing`: which sinks receive which finding events.
- `pending`: per-finding ledger, pending-content index, observation-to-finding index.
- `update`: content updates from model stages and other non-operator callers.
- `lifecycle`: operator actions and external reconciliation.
- `disposition`: the `likely_benign` and `low_priority` dispositions.
- `synthetic`: synthetic test findings.
- `worker`, `backoff`: the delivery worker.

## Security rules

- **Finding identity is namespaced by pack** (`engine`): a plugin can only reach findings
  of its own pack. A dedupe key that already starts with the rule's own `<pack>--` detector
  prefix is used as it is. Any other key becomes `<pack>|<key>` (`|` cannot occur in a pack
  id), or `<pack>|sha256:<32 hex>` when that would exceed 512 bytes.
- **Templates have no logic** (`template`): observation content is untrusted. `{name}` is
  replaced by one of a fixed set of observation fields and nothing else is interpreted.
  Substituted values are neutralised with the canonical rule of `sfd_contracts::text`,
  whitespace is collapsed, and values and results are truncated. Template text comes from a
  pack policy and is validated at load: unknown placeholders and unbalanced braces are
  errors.
- **Policies reject unknown keys**, so a typo cannot silently disable a rule.
- **Conservative defaults** (`policy`): confidence defaults to `low` and is capped at
  `max_uncorroborated_confidence` (default `low`) unless the observation is corroborated
  (a composite at or above `min_corroborating_join_confidence`, default 0.5, or a
  `known_condition` rule). A hypothesis is stated as `unconfirmed`; only a
  `known_condition` rule states `supported`, and never `confirmed`, which is an operator or
  investigation verdict. Severity is impact, independent of confidence, and is not capped.
- **Severity floor** (`update::apply_update_in`): an update that would set severity below
  the severity the deterministic engine last gave the finding is refused
  (`SEVERITY_FLOOR_ERROR`). Raising is never refused. The only way past the floor is an
  explicit `SeverityFloorOverride`, whose reason goes into its own audit record
  (`finding.severity_floor_override`).
- **Likely-benign disposition** (`disposition`): a typed, audited note on an open finding.
  It never closes a finding and never changes its severity. A model stage can only
  recommend one. Whatever the caller, `disposition::guard` refuses it on a closed finding,
  a `critical` finding, a finding a mandatory-rule observation reached, and a finding with
  any observation from an ineligible rule (`benign_disposition: never`, a `known_condition`
  rule, or a correlated composite unless the rule says `eligible`). A later observation
  clears it when it comes from a mandatory or ineligible rule, raises the finding to
  critical, or no longer fits the recorded basis (another peer, a magnitude outside the
  factor, another time of day, a window outside the change record's). A reopened finding
  starts without one. An operator's confirmation does not protect it from being cleared.
- **A model's recommendation alone never silences an output** (`routing`). Delivery
  changes only once an operator has confirmed the disposition; then a sink receives nothing
  about the finding unless a route sets `deliver_likely_benign: true`. A sink that already
  has the finding still gets the revision that sets or confirms the disposition and the
  resolution, and every sink gets the revision that clears it, so no destination is left
  with a stale picture.
- **Synthetic test findings** (`synthetic`): a finding is synthetic only if its pack id is
  `SYNTHETIC_PACK_ID` and its type is `SYNTHETIC_FINDING_TYPE`. Synthetic findings are
  exempt from normal handling, so a path from attacker-influenced input to "this is only a
  test" would hide a real incident. Therefore `FindingPolicy::validate` refuses any policy
  that names the synthetic pack id or type; the only policy set that produces them is
  `PolicySet::synthetic_check`, which needs a `SyntheticCheckCapability` and produces only
  synthetic findings; and the engine refuses to cross the line in either direction.
- **The operator's decision stands.** A suppressed finding, and a false positive that
  policy does not reopen, only record a recurrence (at most one record-only revision per
  time bucket, never delivered). Even a mandatory-rule observation does not reopen one; it
  is counted (`mandatory_while_suppressed`, `mandatory_while_false_positive`).
- **`Retry-After` is bounded** (`backoff`): it is honoured as a lower bound but never
  beyond `max_retry_after`, so a hostile or broken destination cannot park a delivery for
  days.
- **External reconciliation** (`lifecycle::FindingOps::reconcile_external`) is attributed
  to the sink, is never delivered back to that sink (loop prevention), is idempotent, and
  is ignored as stale when the operator lifecycle moved after the revision the external
  system saw.

## Operational notes

- **Alert storms are coalesced** (`engine`). Event time is cut into buckets of
  `update_interval` (default 5 minutes). For an active finding, an escalating observation
  (severity change, higher confidence, a new entity, another rule, the first observation of
  a mandatory rule in the bucket) is revised and delivered at once. Routine content is
  merged into pending content and applied as one revision per bucket. Pending content is
  never dropped: it is flushed by a later observation, an idle tick whose low watermark
  passed the bucket, or an operator action. Revisions and deliveries per finding are at
  most one per bucket plus the escalations, whatever the observation rate.
- Per finding at most `max_evidence_refs`, `max_facts`, `max_entities` and
  `max_hypotheses` are attached; the rest are counted.
- **Delivery is at-least-once, never exactly-once** (`worker`), in revision order per
  (sink, finding), with a stable event id and idempotency key on every attempt. A crash
  between "the sink accepted" and "success recorded" causes a redelivery with the same
  idempotency key.
- **Leases are not renewed.** They are sized: configuration requires
  `lease > call_timeout + 30 s`, so a call cut off by the timeout is always recorded while
  its lease holds and a slow sink cannot cause a second concurrent delivery.
- Claims are per sink and each sink has its own task, so a slow or failing sink never
  holds up another. An open circuit breaker leaves deliveries queued and spends no
  attempts.
- **Unregistered sinks** (removed from configuration): their deliveries are never claimed,
  consume no attempts and stay queued, reported in health with `registered: false`.
  Re-registering the sink resumes them; `DeliveryAdmin::dead_letter_sink` discards them.
- **Shutdown:** in-flight calls get `shutdown_grace`, then are abandoned with their lease
  held and redelivered with the same idempotency key once it expires.
- A closed finding's revisions are stored but not delivered. A move into a closed status
  is published as `finding.resolved`; every other change as `finding.updated`.
- **Material changes** (`update`): revisions are delivered when the analysis state or
  title, summary, severity, confidence, hypotheses, facts, recommended actions, entities or
  investigation id change. Evidence references, observed times and classification alone
  are stored and audited and travel with the next material revision.
- Synthetic findings never recur and are never coalesced. They resolve themselves once
  their deliveries are settled or at a deadline, from stored state only, so this survives
  restarts.

## Design decisions

- **Batch and order invariance** (`engine`). Within one call the engine processes in its
  own canonical order whatever order it is given. Finding documents (apart from
  clock-derived timestamps), ledgers and delivery sets are identical for every split of the
  same observations into transactions, provided every composite arrives with or after its
  inputs, each dedupe key's observations arrive in observation order across transactions,
  and none arrives after a tick whose low watermark passed its bucket. Accepted exceptions:
  when a key's observations arrive out of order, the finding id follows the first one
  processed (an id published to sinks cannot change) and revision boundaries follow
  arrival, although set-valued content still converges; a late observation costs an extra
  revision; and when a cap is reached, which items made it in follows arrival order.
- **Composites never merge findings.** Every composite with the same dedupe key is a
  revision of the same finding. Findings its inputs were attached to are left as they are;
  the composite's finding records a link to each as a fact.
- **Once a sink tracks a finding it keeps receiving it** (`routing`): a sink that was sent
  a finding gets later revisions of event types it takes, whatever its filters say now. A
  sink seeing a finding for the first time gets `finding.created` even at a later revision,
  and never a `finding.resolved` for a finding it never saw.
- **`deliver_preliminary: true`** (the default) lets urgent deterministic findings go out
  before any model analysis and be enriched later under the same finding id.
- **Several routes per sink are alternatives:** a revision goes to the sink if any route
  matches. `SinkRoute` is lenient so runtime `outputs` entries can be passed as they are;
  `StrictSinkRoute` rejects unknown keys for routes supplied by packs.
- **One write path.** Operator actions, API feedback and external platforms all go through
  `FindingOps`. The `_in` variants run inside the caller's transaction so the caller's own
  records commit atomically with the change. Pending coalesced content is always applied
  first, as its own engine-attributed revision.
- **The analysis hook** (`AnalysisPlanner`) runs inside the engine's transaction, so
  enqueueing an investigation is never lost: an error fails the whole transaction and the
  host retries the batch.
- **Backoff is deterministic** (`backoff`): the jitter is derived from SHA-256 of the
  event id and attempt number, so the same delivery and attempt always get the same delay
  and different deliveries spread out.
