# sfd-replay

The replay harness. It runs historical or synthetic telemetry through the same pipeline
code as live ingestion (the ingest crate's `RecordPipeline`, the stream sink, the
in-process stream and `EventPipeline` with the caller's processors) in an isolated sandbox
with a virtual clock. Only the sources (files instead of sockets) and the clock (manual
instead of system) differ. A run is defined by a `ReplayManifest` and produces a
`ReplayReport` that is deterministic apart from one marked section.

## Module map

| Module | Purpose |
|---|---|
| `manifest` | `ReplayManifest`: everything that defines a run, with a stable hash |
| `run` | The driver and the virtual-clock policy |
| `sandbox` | `ReplaySandbox`: the private store, stream and clock of a run |
| `host` | Hosting stateful components and workers in the sandbox |
| `input` | Input readers and the deterministic merge |
| `archive` | The event archive format and `ArchiveRecorder` |
| `recorder` | `EventRecorder` and the calibration/holdout boundary |
| `delivery` | `RecordingSink` and sandbox-only delivery |
| `guard` | The alert-loop guard in replay |
| `report`, `evaluation` | The report and its optional evaluation section |

## Security rules

**A replay cannot touch production state (`sandbox`).** The sandbox constructs its own
store, stream and clock in a fresh, uniquely named directory that it removes when dropped
or closed. Nothing in this crate accepts an external `Store`, `EventStream` or clock. A
caller's processor that writes outside its transaction (files, network) is outside the
sandbox's control.

**A replay cannot deliver to a real sink (`delivery`).** `ReplayRun::deliver` takes sink
ids only and drains the sandbox's outbox through the production delivery worker into one
`RecordingSink` per id. There is no constructor that wraps or forwards to another sink.

**Hosted components (`host`).** The safe path is to build every component on
`SandboxContext::store` and `SandboxContext::clock`, give inference components a mock or
record/replay provider and a network mode that permits no egress, put files under
`SandboxContext::dir`, and deliver only through the recording worker. This crate cannot
type-check a caller's gateway: a builder that hands a live gateway or a network sink to
its own components leaves the sandbox.

**Pinned inputs.** Fixtures, archives, capture files and other pinned files are identified
by content hash in the manifest; a tampered or mismatched file is refused. A capture
recorded under another parsing configuration is refused; another mapping is allowed.

**Captures and archives hold telemetry.** Handle them under the classification of the
source they came from.

**Time budgets never end the caller's process.** In replay the pipeline's hard ceiling on
processor calls only reports; it never aborts.

## Operational notes

**Event archives (`archive`).** UTF-8 JSONL in commit order. An event line is a normalised
`Event`, so a hand-written file of events is a valid archive. An idle-check line
`{"sfd_idle_check": "<time>"}` records the clock reading at which the live pipeline's idle
check opened data gaps, and replay re-runs the check at that point.

- `ArchiveRecorder` is exactly-once in commit order. It keeps the committed length in
  key-value state written in the pipeline transaction, truncates the file to that length
  before every append, and fsyncs. One recorder instance per file and per pipeline.
- A tail beyond the committed length can exist only after a rolled-back last call or a
  crash. Call `ArchiveRecorder::seal` at shutdown and at startup before reading the file.
  Readers of an unsealed file must not trust lines beyond `ArchiveRecorder::committed`.
- If the file is shorter than its committed length (deleted or truncated by someone
  else), `process` fails instead of writing a corrupt archive. Like any processor failure
  this holds the pipeline back.
- An archive is written downstream of the loop guard. Records the guard suppressed are not
  in it, and replaying an archive never applies a guard again. Which findings came back is
  recorded only by a replay of the raw input with the same guard.

**Manifest compatibility (`manifest`).** The hash is SHA-256 of the canonical JSON of the
manifest with defaults filled in, so an omitted field and the same field written with its
default hash the same. Fields added after format 1 are omitted from the serialised form
while they hold their default, so older manifests keep their hash. The directory a
manifest was loaded from is not part of the hash. Pipeline settings must match the live
deployment for a replay to process what it processed.

**Reports (`report`).** Everything except `ReplayReport::nondeterministic` is a function
of the manifest and the pinned file contents; `deterministic_json` is the comparable
form. `pipeline_metrics` is the core crate's snapshot as of the build: readers treat
metric fields as additive and a missing one reads as 0. Adding core metrics does not bump
the report version. Every report version is readable as the current type.

**Warnings to act on.**

- Clock lag: every event handed to the pipeline while the clock was more than its
  source's `max_future_skew` behind its ingest time is counted and reported, because
  clock-bounded components (the detection future-event bound) drop what lies beyond their
  bound.
- Time budgets: a processor call skipped past a real-time budget makes the run depend on
  machine speed; the report says so.

**Ending a run.** `RunEnd::LastInput` stops. `AllIdle` advances through every remaining
idle deadline. `Complete` is `AllIdle`, then the clock moves to the highest ingest time
plus `flush_horizon_ms` (default one day) and the all-idle flush is committed, so
consumers waiting on the low watermark release everything. A source without an idle
timeout is never idle and prevents the flush, as it does live.

**What is not equal between live and replay.** Data gaps are defined on ingest time. A
path that gives every event the same ingest time (a bounded file read under a still clock)
does not see silences that a live run saw, so its gaps, watermark digest and possibly
per-event late flags differ. When a live idle check ran is not knowable for raw inputs, so
the position of a clock-driven gap record relative to other sources' events can differ;
that cannot change watermarks or the classification of the idle source's own events when
events are processed in ingest-time order.

**Evaluation latency (`evaluation`).** Latencies are virtual time and may be negative.
They are meaningful for raw inputs; set `pipeline.publish_batch = 1` for per-record
resolution. Nothing in this crate scores detection quality.

## Virtual clock rules (`run`)

- **Merge.** Items are merged by (virtual instant, index of the input in the manifest),
  keeping each input's own line order. An input that is not sorted by instant is not
  re-sorted.
- **Raw fixtures.** Line order is arrival order. `arrival = max(previous arrival,
  event_time + delay)`, where the delay is the source's `ingest_delay_ms` or
  `clock.ingest_delay_ms` (default 1 s). An out-of-order record arrives now and is late or
  on time as it would be live. A rejected line does not move the clock. Idle deadlines
  (`last_ingest + idle_timeout`) are visited in order before the clock passes them.
- **OTLP/JSON fixtures.** One line is one arrival. All of its events get the same
  `ingest_time`. The line's event time is the latest among its items that carry their own
  time.
- **Transport captures.** The recorded `received_at` is the ingest time, unchanged. The
  clock follows its running maximum.
- **Recorded events.** Events replay in archive order with their recorded `ingest_time`.
  With `RecordedClock` `ingest_time` (default) the clock follows the running maximum of
  recorded ingest times and marker readings, so clock-bounded logic accepts what it
  accepted live. With `markers` the clock moves only at idle-check markers: live gap
  positions are reproduced even where live checks lagged, but the clock can be hours
  behind the events.
- **Mixed runs.** When raw and recorded inputs share a run, the raw-fixture rules apply to
  everything. The run is as deterministic, but archived sources no longer reproduce their
  live gap positions exactly.
- **Pacing.** `Pace::Speed` sleeps real time between instants. Sleeping is the only use of
  real time and never influences a result.

## Hosted workers (`host`)

Workers (an investigation worker, a delivery worker) are driven sequentially in virtual
time, never concurrently with the pipeline or each other.

- Input is processed one instant at a time. Every event of the instant is committed, then
  workers run in registration order until all are idle in the same round. The clock does
  not move meanwhile.
- A due time a worker reports is a clock stop like an idle deadline, re-read after every
  instant.
- With workers hosted, the result does not depend on `publish_batch` or `max_batch`.
- Not guaranteed: order within an instant (simultaneous records are one slice); a due
  time at or before the instant that created it runs at the end of that instant;
  processors that are not batch-invariant; workers that are not deterministic.
- Determinism requires deterministic model responses: a scripted mock or recorded
  responses, where a cache miss is an error and never a live call. Pin the
  recorded-responses file in the manifest's `pinned_files`. Call the orchestrator's
  `run_once` from one logical worker, not a worker pool. Real-time limits inside a worker
  must not be reached.

## Design decisions

- **Recorders are commit-aware (`recorder`).** A processor cannot see whether its
  transaction commits, and a rolled-back batch is re-run. Recorders keep a commit counter
  in key-value state written in the same transaction and discard anything recorded beyond
  it, so the recording is exactly the committed events, each once, in commit order.
- **Raw lines go through `RecordPipeline`,** called as the JSONL source calls it, so
  replay cannot drift from live ingestion. With a loop guard, the external-reference
  lookup is the table recorded in the manifest, and returned findings are listed in the
  report and handed to no reconciliation sink.
- **Event ids across fixture shapes.** An OTLP fixture and a hand-shaped JSON fixture of
  the same data get the same ids only when both use the same identity basis, value and
  source id. Metric data points use the content basis and never match a JSON fixture's
  ids.
- **This crate depends on neither the investigation nor the inference crate.** The caller
  adapts its types to `SandboxWorker`.
