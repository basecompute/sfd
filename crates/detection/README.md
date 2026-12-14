# sfd-detection

Detector building blocks and the built-in statistical detectors (tier L1 of spec 9.1).
A detector is a `engine::WindowLogic` run by `engine::WindowedDetector`, which implements
`sfd_plugins::Detector`. The intelligence stage calls detectors inside the pipeline
transaction with classified events and data gaps; they emit observations, which correlators
and the finding engine consume.

## Module map

- `window`, `engine`: event-time windows (tumbling and sliding) keyed per entity, closed on
  the watermark; late events, corrections, data gaps, eviction.
- `baseline`, `population`: per-key baselines and the detector-wide reference used while a
  key is learning.
- `sketch`: order-independent bounded aggregates. `codec`: canonical binary state encoding.
- `detectors`: `baseline-deviation`, `threshold`, `rate`, `change-point`, `stability` (a
  condition), `novelty`, `periodicity`, `fan-out`.
- `condition`: composing condition detectors with trigger detectors.
- `config`: durations, field paths, key specifications, filters.
- `registry`, `version`: building a detector from a type name and JSON config; versions.
- `testing`: a deterministic harness for this crate and for pack authors.

## Determinism

No wall clock, no randomness, no `HashMap` iteration in outputs or state. Windows close on
the detector watermark, never on arrival, in ascending `(end, key hash)` order. Events and
gap records are processed one by one, so state after a batch equals state after the same
input cut into any other batches, byte for byte, and across crash redelivery.

- Floating-point addition is not associative, so `sketch::FixedSum` accumulates in 128-bit
  fixed point (exact and order-independent for `|v| < 2^62`; larger values saturate and are
  reported). `DistinctSketch` keeps the `k` smallest hashes, which is a set function
  (relative error about 6.3% at the default `k = 256` once past capacity).
- State encoding (`codec`) is canonical, so state digests can be compared between live and
  replay runs. Records start with a format byte so an encoding change is detected and not
  misread.
- `novelty` decides at window close and not on arrival, so its result does not depend on
  arrival order within the allowed lateness.
- **A gap-only batch must be evaluated on its own.** A clock-driven data gap is committed
  by the pipeline in its own transaction and the host runs detectors once per transaction.
  If it were merged with later events in which the same source resumes, its opening record
  would be indistinguishable from a data-driven one and would be applied at the resumption.
- **Live versus replay.** A clock-driven gap exists only if the idle check ran. A replay
  that runs no idle checks sees the same gap later (when the source resumes), so windows
  close later than live, with the same completeness.

## Security rules

### Missing telemetry is never a low value

A window that overlaps a data gap, or whose sources were behind, is *incomplete*. Built-in
detectors never fold an incomplete window into a baseline and only let it confirm breaches
that missing data cannot cause: a rise of count, distinct, max or a non-negative sum, or a
drop of min. A drop is never inferred from a gap, and a gap never produces a "below"
alarm. `stability` reports `unknown`, never `holds`, when it cannot judge. `change-point`
skips incomplete windows entirely. Composed monitors that find no condition observation,
or an unknown one, fire marked "condition unverified"; they are neither suppressed nor
assumed satisfied.

### Future event times (`engine`)

The engine does not trust upstream to bound event times. With
`horizon = clock.now() + max_future_skew` (default 15 minutes, per detector config), fixed
for a batch:

- an event dated after the horizon is rejected: it opens and closes no window, moves no
  watermark, enters no history and creates no key (`future_rejected`);
- a carried watermark after the horizon is ignored (`implausible_watermarks`) and replaced
  by the engine's own estimate;
- config validation requires `max_future_skew < source_skew`, so one source's far-ahead
  time can neither close nor skip another source's windows.

### Baseline poisoning resistance (`baseline`)

1. **Quarantine.** A window judged anomalous is not folded. Up to
   `poisoning.quarantine_limit` consecutive anomalous windows are quarantined.
2. **Persistent shifts.** After that many, further anomalous windows are folded, but only
   through the rate cap. Without this a genuine level shift would fire forever.
3. **Rate cap.** Once warm, every folded value is clamped so the centre moves at most
   `max_drift` (relative) per `drift_period` (default 25% per day).
4. **Winsorisation.** Normal windows are clamped to `centre ± winsorize_k × spread`.
5. **Drift alarm.** With `drift_alarm` set, cumulative movement of the centre over
   `drift_alarm_period` is reported, so a slow ramp under the per-window thresholds still
   surfaces.

Trade-off: a slow attacker can move a baseline by at most `max_drift` per period and is
then caught by the drift alarm. The same cap delays learning a real shift; the detector
keeps firing as one deduplicated episode until the baseline catches up. There is no
"confirmed benign" feedback channel: a window leaves quarantine only by persistence.

### Seasonality

A seasonal bucket with fewer than `warmup.min_bucket_windows` samples is cold. A window in
a cold bucket is judged against the global baseline and is folded into its bucket only if
it was normal against it. So the first large transfer in an hour a host never used is
reported and is not learned as that hour's normal. Cost: a strongly diurnal key judged with
a relative-only rule is reported until its bucket warms; combine a robust z-score
(`combine: all`) to let bimodal daily shapes be learned. Seasonal buckets use a fixed
`utc_offset_minutes`; there is no DST handling.

### The learning phase and its residual risk

Baselines with `learning` on (the default for `baseline-deviation` and baseline `rate`)
start each key in a learning phase of one full seasonal cycle (24h, or 7d with weekly
seasonality). During it windows are not judged against the key's own baseline and are
learned as they are, except a window above `learning.population_factor` (default 100)
times the detector's population median, which is reported and not learned.

- The population reference (`population`) is the median of recent normal windows across
  all keys. Flagged windows never enter it, so an attacker must supply more than half of
  all recent windows of the detector to move it.
- Not detected while a key learns: a level below the population floor, which is learned.
- Residual risk: an attacker who controls when a key first appears can teach it any level
  up to `population_factor` times the population median during its first cycle. Lower the
  factor for tighter bounds, at the cost of reporting legitimately large new keys.
- The floor applies only once the population has `learning.min_population` windows
  (default 32): the first windows of a new deployment are learned unjudged.

### Other bounds

- **Dedupe keys** (`engine`) are never shared by two different (detector, key, suffix)
  triples. The readable form `<detector>:<key>:<suffix>` is used when unambiguous;
  otherwise a hashed form `<detector>:#<sha256>`. A readable key never starts with `#`.
- **Per key:** at most `max_open_windows` open windows (overflow is counted and dropped
  from windowing), 8 recorded sources, `evidence_samples` samples per window.
- **Keys:** evicted `key_ttl` after their last event; at most `max_keys`, least recently
  seen evicted first. **Sources:** at most 256 tracked, 16 gap intervals each.
- `novelty` forgets the least recently seen value at `max_values_per_key`; a forgotten
  value that reappears is reported as novel again, so size the bound to the expected
  cardinality. `alert_budget` bounds the observations one key can produce.
- `change-point` clips each window's contribution, so one spike, however large, never
  fires; with the defaults at least five consecutive strongly shifted windows are needed.
- Detector configs reject unknown fields, and errors name the offending field path.

## Operational notes

- **Idle timeout cost.** When a source goes idle, windows of keys fed only by released
  sources are closed immediately, so a burst followed by silence is evaluated at gap-open.
  Events for those windows that arrive when the source resumes are late for that key
  (history only, counted, never re-firing). Choose a source's idle timeout longer than its
  normal pauses.
- **Late events and corrections** never join, reopen or re-fire a window. They are applied
  to the key's history and counted. A correction is treated like a late event by default
  (`corrections: ignore`), because a corrected event's contribution cannot be retracted
  from an aggregate without storing every event.
- **Warm-up.** A baseline is warm after `warmup.min_windows` windows spanning at least
  `warmup.min_history`. Before that, detectors report insufficient coverage and do not
  fire.
- **Config changes reset detector state.** A detector's version is
  `<implementation version>+cfg.<hash>`, where the hash covers the fully defaulted config:
  an omitted field and the same field written with its default give the same hash. The
  host namespaces state by detector id and version, so any change of effective behaviour
  starts from fresh state (and a new warm-up). Dedupe keys never include the version, so
  findings continue across a config change.
- **Condition observations are not findings.** They carry `attributes.kind = "condition"`
  and are inputs for composition; the finding engine should not turn them into findings.
- **Field paths** (`config`): a plain path such as `attributes.gen_ai.usage.output_tokens`
  always walks nested objects, and a quoted path such as
  `attributes["gen_ai.usage.output_tokens"]` always reads that literal flat key. Neither
  falls back to the other, so adding one form to an event never changes what an existing
  path reads.
- `fan-out` suspends repeat tracking in a window where more values qualify than
  `repeat.max_values`: many peers failing at once is an outage or a scan, not one
  unreachable peer.
