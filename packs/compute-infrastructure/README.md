# compute-infrastructure

Compute pack: degraded inference nodes from inference and accelerator metrics. All
fixture data in `fixtures/` is **synthetic**, produced by the seeded generator in
`crates/packs/tests/support/generator.rs` (regenerate with
`SFD_REGENERATE_PACK_FIXTURES=1 cargo test -p sfd-packs --test fixtures_generated`).

## Data requirements

| Event kind | Required | Shape (as shipped) | Fields used |
|---|---|---|---|
| `inference.throughput` | yes | metric sample, `fixtures/mappings/inference-metrics.yaml` (kind from `metric`) | `node` (entity `inference_node`), `value` (tokens/s), optional `model_revision` (the served weights' revision; enables `model-rollout`) |
| `inference.request_rate` | optional | same source | `node`, `value` (requests/s) |
| `system.gpu` | yes | DCGM-like sample, `fixtures/mappings/gpu-metrics.yaml` | `node`, `gpu` (entity `gpu`), `temperature_c`, `memory_used_ratio` |

Metric samples carry the reading in attribute `value`, as the OTLP mapping produces for gauges.
Without `inference.request_rate` the throughput monitor still runs, but every firing is marked
**condition unverified** (missing demand data is not evidence that demand was stable); the
coverage report shows the monitor as degraded.

## Coverage

| Component | Kind | What it detects |
|---|---|---|
| `inference-throughput-degradation` | monitor | Mean throughput per node per 15 min at least 30 % below the node's baseline, sustained 10 min, while request load stayed within 10 % of its own baseline (`request-load-stable`). Explained by load: recorded, no finding. Load unknown: fires, marked unverified. |
| `request-load-stable` | preset | The `stability` condition on `inference.request_rate` |
| `thermal-rules` | CEL rules | GPU at >= 90 C in 4 samples within 10 min (thermal throttling, high); GPU memory >= 98 % in 4 samples within 10 min (medium) |
| `host-degradation` | correlation | Two independent degradation signals on the same node within 1 h |
| `model-rollout` | novelty | A node starts serving a `model_revision` it has not served before (after a 30 min learning period). Recorded as an observation on the node, never a finding: context for investigations, which see it in the node's `entity_history` |

The monitor's `investigate` block is recorded but inactive unless inference is configured; findings are
deterministic. Findings: `compute.inference_throughput_degradation` (medium),
`compute.gpu_thermal_throttling` (high), `compute.gpu_memory_exhaustion` (medium),
`compute.host_degradation` (high).

## Fixtures and evaluations

Eight hours, four nodes, one sample every 2 minutes per metric:

| Fixture | Label | Contents |
|---|---|---|
| `throughput-degradation` | anomaly | node-2 throughput drops 45 % for 05:00-06:00 at stable load |
| `thermal-throttle` | anomaly | node-1 GPU reaches 92-94 C 05:10-05:50 and throughput drops 45 % at stable load |
| `request-rate-missing` | anomaly | node-3 throughput drops 45 % after its request-rate metric stopped at 04:45 |
| `benign-load-drop` | benign | +-15 % diurnal demand, +-8 % sample noise, warm GPUs; node-4 demand and throughput both halve 05:00-06:00 |
| `benign-rollout-drain` | benign, flagged | node-4 rolls out revision r42 at 05:00 (label on its throughput samples); throughput halves for 14 min with demand steady, then recovers. The monitor reports it (expected: the drop is real and demand held); `model-rollout` records the rollout next to it |
| `benign-data-gap` | benign | all metrics silent 03:00-04:30 (a data gap, not a drop) |

## Through an OpenTelemetry Collector

`fixtures/mappings/otel-metrics.otlp.json` is the pack-owned OTLP mapping (a copy of the
ingest crate's `compute_infrastructure` preset; a test keeps them identical). Per node
(resource `host.name`, the `inference_node` entity) and collection it expects the gauges
`inference.throughput` and `inference.request_rate` (data-point attribute `model`), and the GPU
gauges `gpu.temperature` (Cel), `gpu.utilization` (ratio 0-1), `gpu.memory.utilization`
(ratio 0-1) and `gpu.power` (W) with data-point attribute `gpu.id`; the four GPU gauges of one
GPU and collection are merged into one `system.gpu` sample (entity `gpu` = `<host>/<gpu.id>`).

**GPU exporters need a Collector transform first.** DCGM-exporter publishes
`DCGM_FI_DEV_GPU_TEMP` (C), `DCGM_FI_DEV_GPU_UTIL` (percent), `DCGM_FI_DEV_FB_USED` /
`DCGM_FI_DEV_FB_FREE` (MiB) and `DCGM_FI_DEV_POWER_USAGE` (W) with a `gpu` label. The intent of
the transform (`metricstransform` and `metricsgeneration` processors): rename the metrics to
the `gpu.*` names above, divide utilisation by 100, compute `gpu.memory.utilization =
FB_USED / (FB_USED + FB_FREE)`, rename the `gpu` label to `gpu.id`, and make sure `host.name`
is the node's resource attribute. The fixtures are in that post-transform shape.

`otlp-thermal-throttle` (anomaly) and `otlp-benign-load-drop` (benign) are the same generated
scenarios as Collector file-exporter output (one export request per collection step); their
evaluations expect the same findings.

## Investigation

`investigators/compute-performance-investigation.yaml` is named by the throughput monitor's
`investigate.workflow` and is also the pack's default investigator. Model role `investigator`;
evidence scopes `sfd` (entity history, related findings, profile) and `metrics` (granted by
`evidence.query: metrics`) with the Prometheus source's built-ins `metric_range`
(`inference_throughput`, `avg_over_time` over 5m) and `metric_latest`
(`gpu_temperature_celsius`), bound to the finding's entity. For those to run, the deployment's
Prometheus source must allowlist those metric names and map entity type `inference_node` to
the label identifying a node (`entity_labels: {inference_node: instance}` or similar);
`sfd config check` shows a missing scope or capability through the pack set's investigation
fit. Instructions: `prompts/compute-triage.txt`.

What it can establish: whether the degradation is sustained and whether it tracks accelerator
temperature or load on the same node, and whether a model rollout on the node (a
`model-rollout` observation in its history) lines up with the drop. What it cannot:
root causes that metrics do not show (driver faults, firmware, a bad model build), and it never
sees request content. The thermal-throttle rule is mandatory: a model cannot dismiss it.

The `investigation:` block in `evaluations/thermal-throttle.yaml` is a contract test of this
wiring with a scripted model, not a measurement of model quality.

Benign patterns (all three packs): they are not recognised automatically, and no pack hides a
finding because it might be benign. What happens today:

- **Model rollouts (compute-infrastructure):** a rollout is recorded deterministically
  (`model-rollout`, from the revision label of the node's own throughput samples). The compute
  investigator puts it in the triage packet as entity context, and its pack-context trigger
  (`recommend.escalate_when: related_signal_within`, 30 min) sends any finding on the node to
  the stronger stage after triage, as a host-policy escalation (`pack_context_trigger`) through
  the deployment's gate, with the rollout stated to that stage as a host fact. The finding is
  delivered either way; whether the drop is the rollout's warm-up is the stronger stage's
  judgement, recorded as a hypothesis.
- **Nightly or other recurring jobs (network-security, ai-operations):** delivered as one
  finding with each recurrence recorded on it. There is no recurrence trigger yet, so nothing
  sends such a finding to the stronger stage because it recurs at the same hour; the network
  pack's telemetry (Zeek conn and dns) carries no structured change or schedule signal to
  trigger on, and entity attributes are not used as triggers (no attribute provenance).

Since the likely-benign disposition (see the daemon README, "Operational context and the
likely-benign disposition"): the host puts a recurrence fact and the trusted change records in
every triage packet, and may mark a finding `likely_benign` on a model stage's recommendation
when its own rules hold (for a rollout: an `ops.change` record from a source trusted for
context that names the node and overlaps the window, and no other open finding on the node at
that time). The finding stays open at its severity; outputs skip it unless they opt in. This
pack's rules: the throughput monitor's findings are eligible (monitors default to
`benign_disposition: eligible`); `gpu-thermal` and `gpu-memory` are `known_condition` rules
and `host-degradation` is a correlated composite, so they are never marked. The investigator
also lists `changes_for_entity`.

The investigators limit an investigation to 10 minutes of work (`limits.max_duration: 10m`): the deterministic
finding is delivered at once, and enrichment is worth having for about the time an on-call
engineer takes to pick a page up; a started model call always runs to its own timeout, and the
deployment's `investigations.max_duration` (default 120 s) and `duration_floor` govern the rest.

Deployment grants: the manifest requests `inference: investigator` and its `evidence.query`
scopes; the deployment decides, per pack.

- **Role:** map `investigator` in `inference.roles` (`investigator: {primary: {provider: ...,
  model: ...}}`) and grant it in `investigations.pack_roles` (the default `{"*":
  [investigator]}` does; explicit: `compute-infrastructure: [investigator]`). Roles starting with `sfd-` are
  the escalation stages' and are refused at load in any manifest, investigator or monitor.
- **Scopes:** Its scopes are `sfd` and `metrics`. The default `investigations.pack_scopes` (`{"*": [sfd]}`) grants only `sfd`, so the deployment must write `investigations.pack_scopes: {compute-infrastructure: [sfd, metrics]}` (with a Prometheus query source serving `metrics`); without it the investigator is refused, naming that grant. The built-in `sfd` query provider must stay enabled
  (`investigations.query.builtin`); through it the investigator sees only this pack's own
  observations and findings on an entity (plus any cross-pack read the deployment grants).
- **Cross-pack reads:** none requested. A pack whose correlators read another pack's signals
  lists them in `external_signals`, and the deployment grants each in
  `packs.cross_pack_reads: {<reader pack>: [<signal>, ...]}`; without the grant the set
  does not compile, and the intelligence stage withholds the observations itself.

Learning phase and its residual risk: volume-type baselines (`baseline-deviation`, baseline
`rate`) learn each key's first 24 h without judging it; during that day only windows above
`learning.population_factor` (default 100) x the detector's population median (recent normal
windows of all keys) are reported. So a key's first day can be taught any level up to that
floor, and used afterwards unreported by that detector (other detectors still apply).
For this pack, the throughput monitor's trigger reports drops only, and the learning
phase's population floor reports rises only, so during a node's first day no throughput
degradation is reported at all, whatever the factor: a node that is degraded from its first
day learns the degraded level. The fixtures therefore start with a normal learning day
(2026-11-30, sampled every 10 minutes) before the incident day; population median about
1,020 tokens/s per node, floor about 102,000 (never reached).

The investigator also lists the knowledge capabilities (`knowledge_lookup`, `technique_lookup`,
`vulnerability_lookup`, `asset_lookup`, `similar_cases`, `runbook_for`); they are offered only when the
deployment has a `knowledge` section with sources that can serve them.
