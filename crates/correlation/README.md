# sfd-correlation

Correlators: detectors over the observation stream that join observations about the same
subject across sources and time and emit composite observations (spec sections 7, 9.2,
11). The crate provides a declarative `CorrelationDefinition` (packs ship these in
`correlations/`), the engine that executes one as an `sfd_plugins::Correlator`
(`DeclarativeCorrelator`), a registry, cycle validation for chained correlators
(`graph::evaluation_order`) and a test harness (`testing`). The intelligence stage runs
correlators inside the pipeline transaction, after the detectors.

## Module map

- `lib`: definition types and the engine.
- `matcher`: pure matching over a bounded candidate set (ordered sequences by dynamic
  programming, N-of-M co-occurrence by bipartite matching). No I/O.
- `store`: correlator state in `ScopedState`.
- `graph`: evaluation order and cycle detection.
- `duration`: `"90s"`, `"30m"`, `"1h30m"` style durations for definitions.
- `testing`: in-memory lookup and state, observation builders, `CorrelationHarness`.

## Semantics that are easy to get wrong

- **Subject and links.** A composite is keyed on one entity of `subject.entity_type`. An
  observation concerns a subject when it names it, or through a single-hop link to a
  partner entity. An `alias` link only pulls members into a subject's match. It never
  merges subjects: two aliased accounts keep separate incidents, because ambiguous entities
  must not be merged silently. A link fact supports a member only if their windows are
  within the rule's `valid_for` of each other.
- **Time.** Windows are half-open as everywhere in the contracts. Bounds (`within`,
  `max_gap`) are durations and inclusive: a gap or span equal to its bound matches.
- **Absence ("A and not B within T") is not supported.** Concluding it soundly needs a
  guarantee that no B can still arrive and an invocation when that guarantee is reached.
  The low watermark gives the first only for events of known sources; B is a detector
  observation that a late event, a warming detector or an unlisted source can still
  produce. Correlators are also invoked only on new input, never on watermark progress
  alone. Missing telemetry must never count as evidence that something did not occur.
- **Join confidence** states how sure the engine is that the joined observations concern
  the same subject. It says nothing about malice. Matches below
  `confidence.min_join_confidence` (default 0.5) are not emitted, and are counted.
- **Scores.** Uncalibrated input scores are never used. Composite scores are uncalibrated.
- **Context (maintenance, deployments).** A context observation that covers the match
  *explains* it. Explained composites are still emitted, never dropped: they are marked
  `attributes.correlation.context.explained = true`, the score is multiplied by
  `context.score_factor` (default 0.25) and severity is capped at `context.max_severity`
  (default `info`). Routing policy decides whether an explained composite alerts.
- **`emit.mode: complete`** is the default: a correlation exists to corroborate, and a
  partial match is not corroboration. `emit.mode: partial` emits partial matches marked
  `complete: false` with a lower score and severity.

## Incidents and dedupe keys

The dedupe key is `<correlator id>:<subject type>:<subject id>:<anchor>`. The anchor is
the window start of the incident's first composite and never changes, so a sequence that
grows from 2 of 4 steps to 4 of 4 updates one finding. Each emission's window is the
match's own window and can change as the sequence grows (its start can move earlier when a
late optional step arrives). The host therefore derives a new observation id per emission,
and the finding engine must treat every composite with the same dedupe key as a revision of
the same finding.

## Determinism, batching and late input

Composite attributes feed evidence, findings and model-bound packets, so they must not
depend on how the host batches or on arrival order within the allowed lateness.

- **Canonical order.** Inputs are not processed on arrival. They wait in a pending buffer
  in state and are released in order of (window end, window start, observation id) once
  their window ends before `CorrelatorInput::low_watermark`. With no watermark the engine
  waits; it does not assume completeness. `limits.max_pending` bounds the buffer; the
  oldest are released early and counted (`forced_releases`).
- **Visibility.** While an input is processed, only observations at or before it in
  canonical order are visible, so each evaluation, state update and composite is a function
  of the canonical prefix of the input set.
- **Late input** (sorting at or before the last released input) is processed at once. Its
  outcome necessarily depends on its lateness; that is counted (`late_inputs`) and never
  written into the composite.
- **Too late.** An input ending more than `max_lookback` before the frontier is not
  correlated (`late_dropped`): its incidents may be pruned already and a new incident would
  duplicate an old finding.
- **Residual non-determinism.** If a lookup hits `limits.query_limit`, the rows returned
  depend on what is stored at that moment (`queries_truncated`).
- Composites carry nothing about delivery. Delivery facts are in `CorrelatorDiagnostics`
  only: in memory, for metrics, never in state or in observations.
- State records (`store`) use a fixed field order and are retained by event time. Readers
  ignore expired items and writers drop them, so behaviour never depends on when physical
  pruning ran. Physical pruning runs after every input and deletes a bounded number of
  records, so state bytes depend only on the sequence of observations processed.

## Security rule: future-dated input

The engine persists several maxima of input times: the frontier, the release high-water
key, record expiries, incident ends and the newest-wins ends of link facts. A future-dated
observation could otherwise advance them and evict or expire real state. With
`limit = clock.now() + max_future_skew` (the host's injected clock; default 5 minutes, set
with `DeclarativeCorrelator::with_max_future_skew` or `BuildOptions`):

- an input whose window ends after `limit` is refused before it is stored or processed and
  counted (`future_refused`);
- at the start of every call, stored values beyond `limit` are repaired and counted
  (`future_repaired`): the frontier and release key are clamped, pending inputs ending
  after `limit` are deleted, and records drop items ending after `limit`. State that a
  poisoned frontier already pruned cannot be restored.

The low watermark is not used as the bound because it legitimately lags (a source in a
data gap holds it), so "too far past the watermark" would refuse real input.

## Bounded work

Every lookup is clamped to `max_lookback` around the trigger and to `limits.query_limit`.
Candidates are capped per step, per entity and per time bucket; subjects per input,
partners per subject, incidents per subject and entities per attribute value are capped.
Everything capped is counted in `CorrelatorDiagnostics`.

## What the host must do

- Supply `low_watermark` and invoke every correlator when it advances, even in a
  transaction with no new input for it: buffered input is only released by a call.
- Run correlators in `evaluation_order`, inside the pipeline transaction, after the
  observations they consume are stored and visible to the lookup. Duplicate ids and cycles
  (including a correlator that consumes its own output) are load errors.
- Retain observations of every declared input signal for at least `max_lookback`.
- Derive composite ids with `ObservationId::derive_composite`, which includes the sorted
  input references. `testing::composite_id` uses the same function, so harness ids equal
  production ids.
- Union the inputs' evidence and take their highest classification.
