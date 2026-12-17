# sfd-rules

Deterministic rule detection, the first detection tier. Rules are CEL conditions over
events, plus a deliberately limited translation of Sigma rules into the same form. A
compiled `RuleSet` is evaluated by `RuleDetector`, which implements the
`sfd_plugins::Detector` contract and emits observation drafts carrying the rule's severity
and `mandatory` flag. Pack loaders construct it by type name through `registry`.

## Module map

| Module | Purpose |
|---|---|
| `rule` | The rule format, dedupe keys and compiled rule sets |
| `engine` | CEL compilation, load-time validation and bounded evaluation |
| `functions` | Helper functions available to conditions |
| `field` | Named event fields for dedupe keys, group-by keys and evidence excerpts |
| `sigma` | Sigma translation and `SigmaMapping` |
| `detector` | `RuleDetector`: output, thresholds, cooldowns, state |
| `diagnostics` | Per-rule evaluation metrics and errors |
| `registry` | Construction from JSON configuration |

## Security rules

**Conditions are bounded at load (`engine`, `Limits`).** The CEL interpreter has no type
checker, so this crate validates conditions itself: source size, nesting, AST node count,
comprehension nesting, only declared variables, an allowlist of standard functions and
helpers, no struct literals, no optional syntax, regular expressions only as string
literals compiled with a size limit, `map` with a transform refused, and a static
amplification bound (`max_amplification`: how many input-sized values one result can be
built from).

**Evaluation is bounded and deterministic.**

- A deterministic cost meter (`max_cost`, about one unit per byte touched) charges every
  operator and function argument before the operation runs; helpers with super-linear work
  charge it too. Once exhausted, the evaluation is a `cost_budget` error whatever the
  expression returned. Work and memory are both bounded by the budget, and the same rule
  and event always give the same outcome.
- The rules of a detector also share a per-event total (`max_event_cost`) and a per-batch
  total (`max_batch_cost`). Running out is a counted rule error for that event, never a
  detector failure, so an expensive pack fails only its own rules.
- The interpreter's comprehension iteration budget (`max_iterations`) and input limits on
  the event (depth, value count, string size, total bytes) apply.
- Panics are caught and reported as internal errors.
- All helpers are pure: no I/O, no clock, no randomness. `matches` is a linear-time
  regular expression search.

**Conditions cannot read the clock.** There is no `now()`; the only time visible is
`event_time`. The payload and `payload_ref` are not exposed.

**Future-dated events (`detector`).** Event times are telemetry. An event dated after
`clock.now() + max_future_skew` (default 15 minutes; the deployment's value is passed in
the detector configuration) is still evaluated and a per-event rule still reports it, so a
mandatory rule does not go quiet. Its window is set to `min(ingest_time, bound)` with the
original time in `future_event_time`. It is never counted towards a threshold and never
moves the state high-water mark. No emitted window ends after the bound, and one record
with a far-future date can neither evict state nor push real windows beyond retention.

**Dedupe keys cannot be forged across components (`rule`).** Every key starts with the id
of the detector running the rule, so two detectors loading a rule with the same id never
share a finding. Placeholder values longer than 128 bytes or containing control characters
are replaced by a hash; `%`, `:`, `,`, `=`, `#` and `<` are percent-encoded, so a value can
never read as several components, a hashed component or the missing marker. Keys over 512
bytes keep their first 400 bytes followed by a hash of the whole key.

**Unknown fields are errors.** A misspelt key in a rule set is never silently ignored.
Native rules never load partially: any error fails construction and lists every problem.

**Mandatory rules.** `mandatory: true` is carried in the observation attributes for the
escalation policy; a model cannot dismiss such a finding. `SigmaMapping` can mark Sigma
rules at or above a level as mandatory (`mandatory_at_or_above`).

## Operational notes

**Evaluation errors mean "no match" (`diagnostics`).** A rule that fails to evaluate on an
event (missing field, type mismatch, non-bool result, exhausted budget, oversized event)
does not match that event. The failure never stops the batch and never affects another
rule. Failures are counted per rule and error kind, the most recent message is kept, and
the first error of each rule is logged at `warn`, so a rule that never matches because it
always errors is visible through `Diagnostics::snapshot`. Use `has()`, `lookup()` or
`has_path()` for optional fields; `&&` and `||` absorb an error when the other side
decides the result. Counters are metrics, not state: a retried batch is counted again.

**Thresholds (`threshold`).** Windows are tumbling and aligned to multiples of the window
length since the Unix epoch. Each (rule, group key, window) fires at most once, when its
count reaches `count`. Which windows fire does not depend on arrival order or batch
boundaries. A late event is counted, but does not fire a window the watermark has already
passed. Corrections are not counted. With `distinct: <field>` the count is of different
values of that field (events without it are not counted, and `count` is at most 10,000).

**Cooldown (`suppress_for`).** At most one observation per (rule, dedupe key, period),
with periods aligned to multiples of the cooldown length.

**Lateness and corrections.** A per-event rule evaluates late events like on-time ones,
flagged `late: true`. A correction is a new event, flagged `correction_of`; it does not
retract the observation of the event it corrects.

**State retention.** State is kept for `state_retention` beyond a window's or period's
end, measured against the highest accepted event time, not the clock. A match whose window
ended before that horizon is not counted or emitted and is reported as `beyond_retention`.
Set `state_retention` to at least the sources' allowed lateness.

**Score.** The score is `1.0` with `score_calibrated: false`. It says only that the
condition held; it is not a probability. Severity comes from the rule.

**Sigma (`sigma`).** With `require_all: true` any rejected Sigma rule fails construction;
otherwise rejected rules are logged and listed by `RuleDetector::sigma_report`.

## Design decisions

- **Sigma translation is all or nothing.** A rule is translated only when every part of it
  is in the supported subset; otherwise it is rejected with a specific reason. A rule is
  never partially translated into something that matches differently from what its author
  wrote. Rejected: aggregations, `near`, `timeframe`, correlation and filter rules,
  multi-document rules, keyword selections, regular expressions (Sigma regexes are PCRE
  and differ from the bounded engine's), encoding modifiers (`base64`, `utf16*`, `wide`,
  `windash`), `expand`, `fieldref`, unknown modifiers, floating-point and nested values,
  and unmapped logsources or fields.
- **Logsources and fields map through an explicit table.** A rule maps only when its
  `(product, category, service)` equals an entry's exactly. An unmapped field rejects the
  rule.
- **Dedupe keys use the detector id, never its version,** so a finding continues across
  configuration changes.
- **A threshold observation's window ends at the latest event counted,** not at the
  tumbling window's end, which may lie in the future.
- **State keys are independent of the dedupe key.** Count buckets are keyed by rule id, a
  hash of the group-by values and the window start.
- **Comprehensions over maps iterate keys in sorted order,** so results do not depend on
  map iteration order.
- **Parsing runs on a dedicated thread with a large stack,** because the generated CEL
  parser uses a lot of stack per nesting level.
- **`attack` techniques on a rule are coverage documentation only.**
