# sfd-core

The engine core: the ingestion contracts and the durable event pipeline (spec 6.1, 7,
13.2, 13.3, 17.1, 24.1). A `Source` hands batches of normalised events to
`StreamEventSink`, which publishes them to the tenant's events stream and then checkpoints
the source position. `EventPipeline`, the stream's durable consumer, processes each fetched
batch in one state-store write transaction (duplicate suppression, watermarks, then the
registered `EventProcessor`s), commits, and only then acknowledges. Poison messages go to
the tenant's dead-letter stream.

## Module map

- `source`: `Source`, `EventSink`, `EventBatch`, `SourcePosition`.
- `sink`: `StreamEventSink` (publish, then checkpoint).
- `pipeline`: `EventPipeline`, `PipelineConfig`. `watchdog`: the hard ceiling.
- `dedupe`: duplicate suppression by stream position.
- `watermark`: lateness, per-source watermarks, `DataGap` records.
- `processor`: the `EventProcessor` extension point, `CommitObserver`.
- `coverage`: durable coverage-gap records.
- `entity_activity`, `ops_context`: the built-in processors.
- `tap`: `EventTap`, the ephemeral live view of committed events.
- `metrics`, `codec`.

## Guarantees

- **At-least-once processing, effectively-once state.** A message is acked only after the
  transaction holding its effects (or its dedupe skip) committed. A crash before the commit
  loses nothing. A crash after the commit but before the ack redelivers the same stream
  message, which the committed-position record skips.
- **A position is never written ahead of the data it covers** (`sink`). `accept` publishes
  the batch and writes the source position only if every event was stored or reported a
  duplicate. Sources never write checkpoints themselves.
- **Backpressure, not loss.** The events stream is a work queue: a message leaves once
  this pipeline acks or terminates it, so the stream's size limits bound the unprocessed
  backlog. When it is full the sink returns `SinkError::Overloaded` and sources hold back.
- **Per-source order.** No message is processed while an older message of the same source
  is outstanding, across failures, restarts and crashes.
- **Nothing is dropped silently.** Every event that is not handed to processors increments
  exactly one of `duplicates_skipped`, `dead_lettered` or `dead_letter_failures`. Counters
  that describe processing results are incremented only after the commit.

## The processor contract (`processor::EventProcessor`)

- All durable effects go through the pipeline's open write transaction. A processor must
  not commit, open its own write transaction or perform external side effects; those belong
  in an outbox drained after commit.
- `process` may be called again for events of a transaction that did not commit. Once a
  transaction committed, its events are never handed to a processor again.
- No wall clock, no unseeded randomness, no dependence on arrival order within the allowed
  lateness. Time comes from `ctx.clock` and event times only.
- Batch boundaries carry no meaning: the pipeline may split or merge batches.
- Return an error only for failures a retry could fix or that must stop the acknowledgement.
- A `CommitObserver` runs after the commit, synchronously on the pipeline task. It must
  never block or do I/O, and it must not write state. A panicking observer is caught and
  counted (`observer_failures`).

## Security rules

- **Future event times** (`watermark`). Event time is producer-controlled. An event whose
  `event_time` is later than its `ingest_time + max_future_skew` (default 5 minutes, per
  source) is stored unchanged, handed to processors classified late, and counted
  (`future_events`). It never creates watermark state and never moves a watermark, so it
  cannot affect any source's classification, the low watermark or the all-idle flush. The
  bound is relative to the event's own `ingest_time`, not the processing clock, so the
  decision is identical in live and replay runs. A producer able to forge `ingest_time`
  must be able to publish to the stream below ingest; that is a stream-authentication
  question.
- **Time budgets** (`pipeline`). A slow processor must not hold the state store's single
  writer. Each call runs under `processor_time_budget` (default 10 s) and all calls of a
  transaction under `batch_time_budget`. On an overrun the transaction is rolled back,
  never half-applied. A multi-message batch is retried one message per transaction. On a
  single message the over-budget processor is skipped for that message and the transaction
  re-run without it, so the other processors' work commits. The skip is a durable, counted
  coverage gap. A budget overrun never dead-letters an event.
- **Hard ceiling** (`watchdog`). A call that never returns can be neither cancelled nor
  caught, and safe Rust cannot preempt a thread. A watchdog reports a call past
  `processor_hard_ceiling` and, with `HardCeilingAction::Abort` (the default), aborts the
  process. Nothing is lost: the uncommitted message is redelivered after the restart and is
  dead-lettered after `max_deliver` deliveries if it hangs every time. Processors that run
  code they do not trust should bound it well below the ceiling
  (`ProcessContext::deadline`).
- **Unstorable records** (`sink`). A record the stream can never store (too large or
  unencodable) does not fail its batch. It is skipped, logged, counted
  (`sink_rejected_events`), listed in `PipelineMetrics::rejected_records`, and the position
  moves past it. Otherwise the source would re-read and re-fail it forever.
- **Change records** (`ops_context`). Only events from sources an administrator marked
  `trusted_for_context` create change records, because whoever can write one can make
  activity look planned. The decision uses the event's `source_id`, which ingest assigns
  from the source the record arrived on, never from the record's content. `ops.change`
  events from other sources are ignored for this purpose and counted. A record's window is
  bounded by `MAX_CHANGE_WINDOW`, and a tenant keeps at most `max_rows` records. An event
  that does not parse is rejected and counted, never an error, so a bad push cannot stall
  the pipeline.
- **Live view and clearance** (`tap`). Every tapped item carries the event's
  classification. Above `max_content_classification` the tap keeps metadata only: no
  attribute or payload rendering and no entity ids. Sources in `excluded_sources` are never
  tapped. A subscription carries the viewer's clearance (`TapFilter::max_classification`),
  applied before every other condition: events above it are never matched, delivered or
  counted for that subscription. Redacting after filtering would not be enough, because a
  text filter evaluated on unreadable content is an oracle. An API serving viewers must set
  it; `None` means no restriction.
- **Entity activity cap** (`entity_activity`). At most 100,000 entities per type by
  default; an entity first seen at the cap is not recorded and the refusal is counted
  durably (`overflow`).

## Operational notes

- **Coverage gaps** (`coverage`) are aggregated per (processor, unit) in the key-value
  namespace `sfd.coverage-gaps/<consumer>`: events skipped, event-time span, latest reason.
  Whether an overrun happens depends on timing, so a replay does not reproduce a live run's
  gaps.
- **Duplicates** (`dedupe`). A redelivery of the same stream message is caught by a small
  per-consumer record of committed stream positions; there is no per-event storage. The
  same event re-sent as a new message is caught by the stream's publish duplicate window
  (message id is the event id; 2 minutes by default) and, for sources configured with id
  dedupe, by processed-id rows for a bounded horizon (rows held are roughly rate times
  horizon). A re-send later than both is processed again.
- **Stream re-created.** The position record stores the stream's incarnation. On a mismatch
  at start it resets, which is logged as an error and counted (`dedupe_position_resets`).
- **Restore from backup.** The restored position floor is older than the stream's
  progress. Messages the stream already acked are not delivered again; unacked ones above
  the floor are redelivered and processed.
- **Restart.** Unsettled deliveries of an earlier run come back after `ack_wait`. Until
  each is resolved, nothing newer than the last sequence delivered before the restart is
  processed. `recover_in_order` makes them redeliverable at once; it needs nats-server
  2.14 or later on JetStream. If it fails (`in_order_recovery_failures`), order is still
  kept, by waiting `ack_wait`.
- **Dead letters.** A poison message is published to the `events-dlq` stream with
  `Sfd-Dlq-*` headers, and the original is terminated only after that publish succeeds. If
  it fails, the delivery stays unsettled and `dead_letter_failures` grows.
- **Retention loss is counted.** Unprocessed messages still expire after the stream's
  `max_age` (`retention_gap_messages`, `consumer_expired_undelivered`).
- **A work-queue stream has exactly one durable consumer.** Further readers (an archive, a
  second pipeline) need a limits-retention stream or must sit behind the processors.
- **Idle sources** (`watermark`). A watermark is kept per source id. A source that needs
  independent watermarks per sub-partition must be configured as several sources. An idle
  source (silent longer than its idle timeout) does not hold the low watermark back. When
  it resumes, its watermark is raised to the others' low watermark, so its older events are
  classified late; they are still processed and counted. A source without an idle timeout
  is never idle and always holds the low watermark.
- **The low watermark is not "nothing more is coming".** It covers known and expected
  sources only. A source that is neither seen nor listed in `expected_sources` is
  invisible to it: its first event is on time whatever its time. An expected source that
  has not produced yet makes the low watermark undefined.
- **The clock-driven idle check runs only when the consumer is caught up**, so a backlog
  is not mistaken for silence. It does not run while messages are held or outstanding.
- **Entity activity expiry** is a retention action. `expire_by_write_time` uses the store
  clock and cannot be triggered by a backfill of old telemetry; `expire` uses event time,
  so a backfill of old events is expired by the first run. An entity seen again after
  expiry starts a fresh record.
- **The live view** (`tap`) is enabled by default with small rings. It is in memory,
  bounded, lost on restart, never evidence and never read by detectors. A deployment with
  highly sensitive telemetry can disable it, exclude sources, or lower
  `max_content_classification`.

## Design decisions

- **Isolation mode.** When a batch contains a redelivery, its messages are processed one
  per transaction, so one failing message cannot drag the others into the dead-letter
  stream. Later messages of the failing message's source are *held* in memory; they are not
  nak'ed. If they were, every round would add a delivery attempt to all of them and
  innocent messages would reach `max_deliver` together with the poison one. Holding is
  bounded by `max_ack_pending`.
- **Settlement never blocks the pipeline.** An unconfirmed ack, nak or term is counted
  (`settle_failures`) and resolved by redelivery plus dedupe. A batch waits at most three
  settle deadlines, one when the broker is unreachable.
- **Watermarks advance only through committed transactions.** They are loaded from
  committed state at start and adopted in memory only after a commit.
- **Data gaps are derived from data, not clock readings.** A gap opened by the clock-driven
  idle check and the same gap seen from the next event's `ingest_time` produce identical
  records, so live and replay agree. A gap is reported; it is never treated as quiet
  behaviour.
- **All-idle flush.** When every source is idle, watermarks are raised to
  `M + (now - G)`: the highest event time advanced by the length of the silence. A fixed
  offset past the last event would release only short windows and would misclassify a
  resumed source's fresh events.
- **Where live and replay may differ.** Per-event late flags can differ when different
  sources' messages interleave differently around a failure, when a clock-driven gap
  depends on when the pipeline saw itself caught up, and when a sink batch was stored out
  of source order after a partial publish failure (`sink_out_of_order`). None of these
  changes `EntityActivity` state, which is order-independent.
- **`EntityActivity` is order-independent.** Every field is a min, max or sum, and the
  bounded `kinds` map keeps the kinds smallest in byte order, so stored bytes are a
  function of the set of events processed.
- **The tap cannot slow the pipeline.** It runs after commit, never waits (`try_send`
  only), never clones events, renders a bounded amount per sampled event, and samples
  globally before any per-subscriber work. Rate limits use the injected clock.
