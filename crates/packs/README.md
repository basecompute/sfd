# sfd-packs

Intelligence packs and monitor definitions. A pack is a versioned directory of data: a
manifest, detector instances over the built-in detectors, CEL and Sigma rules, declarative
correlations, monitors, finding and routing policies, investigators with their prompts,
fixtures, evaluations and optional event-kind schemas. Nothing in a pack is executed. This
crate reads a pack safely, validates it, and compiles it into the plugin instances the
intelligence stage runs, plus an inspectable plan (`plan`) that states exactly what will
be built.

```text
packs/<id>/
  manifest.yaml     identity, contract, inputs, capabilities, components, entities, display
  README.md         coverage and data requirements (required)
  detectors/        detector instances, presets, cel-rules, sigma-rules (+ Sigma sources)
  correlations/     one correlation definition per file
  monitors/         monitor definitions
  policies/         finding policy (a YAML mapping) or routing list (a YAML sequence)
  fixtures/         fixture descriptors, JSONL data, mappings/
  evaluations/      labelled expectations per fixture
  schemas/          <event kind>.json for fixture validation
  investigators/    one investigator definition per file
  prompts/          plain-text instructions for investigators (.txt, .md)
```

## Module map

| Module | Purpose |
|---|---|
| `files` | Safe reading of a pack directory; the content hash |
| `manifest` | `manifest.yaml` |
| `components` | Detectors, presets, rule sets and correlations compiled into `PluginSpec`s |
| `monitor`, `monitor_join` | Monitor definitions, their compiler, and the join correlator |
| `policy` | Finding and routing policies with pack namespacing |
| `investigators` | Investigator definitions, grants and the prompt lint |
| `set` | `PackSet`: several packs compiled together; `DeploymentPolicy`, `CrossPackGrants` |
| `ids` | Deterministic ids of generated components and signals |
| `coverage` | Install-time coverage against the configured sources |
| `fixture`, `schema` | Fixtures, evaluations and the event-kind schema subset |
| `evaluate`, `triage`, `cascade` | Fixture runs through the real stack, with and without a scripted model |
| `plan` | The compiled plan shown before a pack or monitor is enabled |

## Security rules

**Reading a pack (`files`).** The pack root must be a real directory. Only the entries
listed above are allowed, and within them only regular files with the extensions `.yaml`,
`.yml`, `.json`, `.jsonl` and `.md` (`prompts/` takes `.txt` and `.md`). Symlinks anywhere,
hidden entries, names outside `[A-Za-z0-9._-]`, other file types and unknown top-level
entries are rejected. References between files are resolved in an in-memory map by a
validated relative path; `..`, absolute paths and backslashes are rejected, so a reference
can never leave the pack root. Every file is read into memory once and everything
afterwards uses that copy, so a pack cannot change between validation and use. On Unix the
file opened is checked to be the one inspected (device and inode).

**Document bounds (`LoadLimits`).** Every structured document is bounded before anything
parses it: 1 MiB, 100,000 YAML nodes counting alias expansions, nesting depth 64. An alias
bomb or an oversized document is refused with a clear error.

**Only enabled packs are loaded at run time (`PackSet::load_enabled_runtime`).** Each
enabled pack is read from the directory named after its id. No other directory is listed,
opened or parsed, so an installed but disabled pack costs nothing and cannot break a
start. A directory whose manifest id differs from its name is refused. Runtime reads skip
`fixtures/` and `evaluations/` entirely.

**Unknown keys are errors everywhere.** Unsupported JSON Schema keywords in `schemas/` are
load errors too, so an author never believes a constraint is checked when it is not. No
`$ref`, no regular expressions, nothing remote.

**Isolation between packs (`set`, `policy`, `ids`).**

- Plugin ids are `<pack>--<component>`. `--` is reserved, so a generated id splits only one
  way. Dedupe keys of every building block start with the plugin id, so findings of two
  packs never share a key, the same Sigma rule in two packs included.
- Every signal a pack produces must be in its namespace `<pack>.<...>`.
- Every finding-policy rule's `match.packs` is forced to the pack's own id, so a pack's
  rule only sees observations of its own detectors and correlators. Naming another pack is
  an error.
- A signal produced by more than one enabled pack may not be consumed by any correlator.
- Cross-pack reads are the deployment's decision. A correlator consuming another pack's
  signal must declare it in `external_signals`, and the deployment must grant it
  (`CrossPackGrants`, read-only). An ungranted read fails compilation.
- Two packs with the same id are both rejected (never last-writer-wins), as are duplicate
  plugin ids.

**Routing: packs recommend, the administrator decides (`DeploymentPolicy`).** A pack's
routes are restricted to its own findings and passed through one by one, never merged. If
the administrator defines any route for a sink, those routes are the complete routing of
that sink and every pack recommendation for it is dropped (`superseded_by_administrator`).
Under OR semantics a pack route next to an administrator route could only widen what the
sink receives. A recommendation for an unconfigured sink is dropped and reported
(`sink_not_configured`). `PackRouteMode::Ignore` drops all recommendations;
`PackRouteMode::Allow` raises their `min_severity` to the administrator's floor. A pack
can therefore never add a sink, lower an administrator's threshold, widen an administrator
route, or receive another pack's findings.

**Finding-policy precedence.** Administrator policies are tried first, then each enabled
pack's merged policy. The administrator can pre-empt any pack rule.

**Deployment ceilings a pack cannot raise.**

- Rule-set limits are capped by the deployment (`CompileOptions::rule_limits`); a pack may
  lower them only.
- `max_keys` of a detector is capped by the manifest's `resources.max_keys_per_detector`.
- The future-event bound of windowed detectors is the deployment's
  (`pipeline.max_future_skew`); a pack may set a smaller value, and a larger one is lowered.

**Mandatory rules.** A rule marked `mandatory` must be turned into a finding by the pack's
finding policy. A mandatory rule that would only be recorded is a load error.

**Investigators and prompts (`investigators`).** Every `model_role` and every evidence
scope, the built-in `sfd` scope included, must be granted by the manifest. Prompts are
never executed and never templated, and every prompt must be referenced. The prompt lint
rejects: text over the length limit, control characters, URLs, credential-looking text
(key and token patterns, any unbroken run of 32 or more key-alphabet characters), IPv4
addresses, provider or model names, steering of routing, budgets or tools, and template
syntax. The orchestrator ignores such steering anyway; a pack that tries is defective.

## Operational notes

**Content hash (`files`).** `sha256:` over the domain string `sfd.pack.v1`, then every file
outside `fixtures/` and `evaluations/` in ascending path order, path and content each
length-prefixed. CRLF and lone CR are normalised to LF before hashing; nothing else is.
The hash is the same for a runtime read and a full read, and the same with or without
`core.autocrlf`.

**Ids and state.** Component ids never depend on configuration, so dedupe keys are stable
across a configuration change; versions change instead. A generated id over 64 characters
is shortened to 55 characters plus a hash suffix.

**Install-time coverage (`coverage`).** It answers "can this ever work with the configured
sources"; the intelligence stage's runtime report answers "is the data arriving".

- A detector instance needs one of its input kinds. A rule set runs if at least one rule
  can; it is degraded if some cannot.
- A monitor cannot run without its trigger's kinds. Missing condition kinds degrade it:
  every firing is marked "condition unverified", because missing telemetry is not evidence
  that the condition held.
- A pack whose required kinds are not all available is installed but reported `cannot_run`
  for the coverage those kinds provide.

**Capabilities.** Manifest `capabilities` are checked against a fixed set
(`state.read_write: <own pack id>`, `evidence.query: <scope>`, `inference: <role>`,
`finding.emit`).

**Sigma sources.** Files in subdirectories of `detectors/` must be referenced by a
`sigma-rules` document; an unreferenced file is an error. `require_all` defaults to true:
a rejected Sigma rule fails the pack.

**Fixtures.** Every JSONL and mapping file under `fixtures/` must be referenced. Fixture
records are normalised with the production normaliser at load, their kinds must be
declared by the manifest, and a `benign` evaluation asserts no finding at all by default.
Each pack owns the OTLP mapping its fixtures assume; it must not drift from the ingest
crate's preset.

## Design decisions

- **Monitors compile to existing building blocks (`monitor`).** A trigger detector, one
  detector per condition, a join correlator and three generated finding-policy rules.
  Conditions inherit the trigger's key, window and hop and emit `every_window`
  (`on_change` would starve the join). The generated rules match only the composition's
  composite, never raw trigger or condition observations.
- **Monitor outcomes (`monitor_join`).** A pending trigger is resolved when every condition
  has reported for the window or has moved past it, or by timeout once the correlator's
  frontier reaches the window end plus `condition_wait` (default two windows). Any
  violated condition gives `suppressed` (recorded only); else any unknown condition gives
  `condition_unverified` (fires, marked); else `fired`. Resolution by observation is
  independent of batch boundaries. Resolution by timeout agrees across batchings when the
  condition's source lags the other inputs by less than `condition_wait`. Pending triggers
  are bounded (`max_pending`); the overflow is resolved as timed out and counted.
- **The composite's window is the evaluated window,** not the trigger's sustained run,
  because the outcome is a judgement about that window.
- **Routes are never merged,** since merging could only widen what a sink receives.
- **Evaluations run the real stack (`evaluate`).** Replay, pipeline, intelligence stage,
  finding engine, outbox and the production delivery worker into recording sinks, with no
  model. Investigator evaluations (`triage`, `cascade`) use scripted model responses in
  `local-only` network mode; they check the wiring and say nothing about model quality.
- **The plan is what is built.** `PluginSpec::build_detector` and `build_correlator` build
  exactly what the plan shows.
