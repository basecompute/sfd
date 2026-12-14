# sfd-intel

The intelligence stage: one `sfd_core::EventProcessor` (`IntelStage`) that runs detectors,
stores observations and evidence, updates entities, runs correlators and hands new
observations to the observation consumers (the finding engine). All of it happens inside
the event pipeline's single write transaction, so plugin state, observations, evidence and
findings commit atomically before the stream messages are acknowledged.

Per transaction, in order: the per-kind coverage ledger is updated; detectors run; then
correlators in dependency order; entities referenced by new observations are upserted (no
identity resolution or merging); consumers receive every newly stored observation.
Consumers are called on every transaction, with an empty slice when nothing new was
stored, because the finding engine uses these ticks to flush what it coalesced.

## Module map

| Module | Purpose |
|---|---|
| `stage` | `IntelStage` and its builder |
| `classes` | Host-side classification floors for evidence and observations |
| `isolation` | Pack isolation enforced by the stage |
| `breaker` | Per-(tenant, plugin) circuit breaker |
| `coverage` | Durable coverage ledger and report |
| `cursor` | Per-correlator watermark cursor and lookup region |
| `namespaces` | Versioned plugin state namespaces and the orphan registry |
| `scoped` | The buffered state handle and bounded observation lookup a plugin gets |
| `config`, `metrics` | Budgets and timing; counters |

## Security rules

**A plugin may raise a classification, never lower it (`classes`).** The stored label of
every evidence record is the join of the plugin's declared label and a floor the host
computes from the events it processed.

- Event evidence: the cited event's own label.
- Aggregate evidence (a time range): the source's base label joined with every exception of
  the detector's kinds from that source in the range. This may over-classify, which is the
  safe direction.
- A source the stage has never seen gives `unknown`, handled as `restricted`.
- An observation's label is the join of its declared label and its evidence labels. A
  composite takes the highest of its inputs. Each evidence record keeps its own label.
- Every observation is also floored at what its plugin could have seen in its window, with
  or without evidence: a plugin fed a restricted source cannot emit a `public` observation.
- A draft whose evidence names a source never routed to the plugin, or a different source
  than the cited event's own, is dropped and counted.

**Untrusted plugins get a high-water floor.** Out-of-process plugins, and any plugin named
with `IntelStageBuilder::plugin_untrusted`, cannot be trusted to name what they actually
read. Every observation and evidence record they produce is floored at the highest label of
anything ever routed to them (raised only). Trade-off: once a restricted event reaches such
a plugin, all its later output is restricted and carries less evidence. Route restricted
sources to separate untrusted plugins to keep them apart.

**Pack isolation (`isolation`).** The stage enforces it itself, independent of the pack
loader.

- Every stored observation's `pack_id` is set from the plugin's registration. A draft
  cannot set or spoof it.
- A correlator registered for a pack receives, as input, through its lookup or by
  reference, only observations of its own pack plus the (signal, producer pack) pairs the
  deployment granted at registration. Everything else is withheld and counted
  (`foreign_observations_dropped`).
- At build, a plugin declaring an output signal in another registered pack's namespace
  (`<pack>.`) is refused, as is a duplicate plugin id.
- Observation consumers receive every observation; the finding engine confines pack
  policies by the host-stamped `pack_id`.

**Future-dated input.** An event dated beyond its source's `max_future_skew` is routed to
no detector (`future_events_withheld`, recorded as a gap). A draft may end no later than
the clock plus the smallest bound among the sources its evidence names.

**Bounded plugin work.** A plugin's work per batch is bounded by counts and sizes: state
writes, buffered state bytes, drafts, output bytes, lookups and rows. Every lookup is
clamped to `max_lookup_rows` and to an event-time region (`cursor`). There is no CPU budget
in the stage; a deterministic cost meter belongs in the plugin (the rules engine has one).

## Failure isolation

- **Invalid or excess draft.** It is refused and counted (`invalid_drafts`,
  `future_drafts_rejected`, `drafts_dropped`). The plugin's other valid drafts are stored,
  but its state writes for the batch are discarded and its inputs recorded as a gap:
  plugin state must never say "fired" for an emission that was not stored. This is not a
  breaker failure.
- **Plugin error, panic, timeout or budget overrun.** The plugin fails for this batch only:
  its buffered state is dropped, none of its drafts are stored, and its inputs are recorded
  as missed in the coverage ledger, in the batch's own transaction. Other plugins and the
  transaction continue. Failing the transaction would retry and finally dead-letter the
  batch for every detector. Budget overruns depend on input data and do not count towards
  the breaker; errors, panics, timeouts and slow calls do.
- **Storage or consumer failure.** The whole transaction rolls back and the batch is
  retried, because dropping a consumer's work would lose findings.

Missed inputs are permanently missed: nothing re-runs them. The ledger
(`missed/detector/<id>`, `missed/correlator/<id>`) is written in the pipeline transaction
and is therefore exact. Counters in `metrics` count attempts and are counted again after a
rollback; the ledger is the exactly-once view.

## Operational notes

**Circuit breaker (`breaker`).** Failures and slow calls each add 1 to a score that halves
on every good call. The breaker opens when the failure score reaches `failure_threshold` or
the slow score reaches `slow_calls_to_trip`, so an alternating bad, bad, good pattern trips
it where a consecutive count would reset. A timed plugin also has a busy budget
(`busy_per_minute`, default 10 s of call time per minute). An open breaker skips the plugin
for a cool-off that doubles with each failed trial up to `max_cooldown`; every skipped
batch is recorded as a gap. The breaker lives in memory: a restart closes it.

**Real-time bounds apply only where they can work (`config::PluginTiming`).** A plugin call
holds the only writer while it runs.

- Out-of-process plugins get a hard per-call ceiling (default 2 s), a slow-call threshold
  (default 500 ms), the busy budget and a share of a per-transaction budget for all timed
  calls (`timed_stage_budget`, default 5 s).
- In-process plugins are untimed by default. A synchronous computation cannot be cut, and
  real-time bounds make results depend on machine load. A deployment may opt a plugin in
  with `IntelStageBuilder::plugin_timing`; even then the ceiling cuts only at an await
  point.
- Every call the bounds cut or skip is a durable gap. Pass `PluginTiming::NONE` for a
  deterministic replay.

**Processor deadline.** Before each plugin the stage checks the deadline core gave it, less
`deadline_reserve` (default 1 s, kept for consumers and commit). Past it, no further plugin
starts; each is reported to core as unit `plugin/<id>`, recorded as a gap and counted
(`deadline_skips`). Consumers always run. Detectors run round-robin across packs so one
pack with many slow detectors cannot starve the others. Without a deadline (replay)
nothing is checked and no clock is read.

**Plugin state versions (`namespaces`).** State lives in `sfd.intel.<kind>/<id>/<version>`.
A new plugin version, including a configuration change, starts from empty state. Old
namespaces are never deleted automatically; they are listed by
`IntelStage::orphaned_namespaces` and removed with `delete_orphan_namespace`.

**Classification bookkeeping cost.** One summary row per source holds its base label (the
label of its first routed event). Only an event labelled differently from its source's
base writes rows (two per exception), pruned `source_retention` behind the low watermark.
If a source's first routed event carries an atypical label, every later typical event is
an exception; fix the source's default or mapping.

**Known limits.**

- Held correlator input is stranded while every source is silent. The low watermark stops
  at the slowest source's last event time, so a correlator that releases input only once
  the watermark is strictly past its window end keeps its last inputs until more data
  arrives. The stage calls every correlator on each idle check so it can apply its own
  flush policy, but it does not invent a watermark.
- Under the default `PluginExecution::BlockInPlace` the pipeline's `shutdown_grace` cannot
  abandon a batch while the stage runs.
- Deadline skips and real-time cuts are load-dependent. Each is a recorded gap, and the
  batch is not batch-split invariant for the affected plugin.

## Ordering guarantees for correlators and consumers

1. Within one transaction, inputs and lookup results are in `observation_order`: window
   start, then window end, then observation id. A lookup with a limit returns the first
   `limit` matches in that order.
2. Across transactions, observations arrive in commit order. Nothing is guaranteed about
   their windows, except for a single detector instance fed by a single source.
3. The delivered sequence depends on batch boundaries. The set of observations stored
   after each transaction, and what a lookup sees, do not.

A correlator or consumer is batch-invariant only if it decides from the lookup rather than
from arrival order, makes emissions idempotent through deterministic ids and dedupe keys,
and treats an earlier decision as revisable when a qualifying observation arrives later. A
decision meant to be final should wait until the low watermark has passed the window end
plus the join horizon; observations from late events can still arrive and must be handled
as revisions.

## Design decisions

- **Correlator calls follow the watermark (`cursor`).** A correlator is called when the
  transaction stored observations of its input signals, when the low watermark advanced
  past the last one it was successfully called with, and on every clock-driven idle check.
  The last watermark is stored in the pipeline transaction and updated only when the call
  succeeds, so a failed or skipped call is repeated and a restart neither skips nor loses
  a release.
- **The lookup region covers held input, not only new input.** Queries are clamped to
  `[floor - max_lookback, ceiling + max_lookback]`, where `floor` is the earliest start of
  any input the correlator can still be processing. Anchoring the region on the
  transaction's new inputs alone would cut the queries of input released from an earlier
  transaction and make results depend on batch boundaries.
- **Plugin state is buffered in memory, not isolated with a savepoint (`scoped`).** The
  buffer coalesces repeated writes of a key within a batch, which keeps the write
  transaction short. A failed batch drops the overlay and nothing else.
- **Lookup pages are widened before the cut.** The store orders by window start then id,
  and rows of producers the correlator may not read are dropped after the fetch, so the
  lookup fetches until the page provably contains every readable match, then sorts and
  cuts.
- **Determinism.** Given the same events in the same order, observations, evidence, plugin
  state and the per-kind ledger are byte-identical between a live run and a replay and
  independent of batch boundaries, provided no plugin fails and every plugin follows the
  plugin rules. The fields taken from the injected clock differ (`created_at`,
  `retrieved_at`, `source_expires_at`), as does the order of an entity's
  `observation_refs`. A plugin failure is not batch-invariant: it voids the whole batch the
  plugin was given.
