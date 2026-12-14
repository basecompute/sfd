# compute-infrastructure

Detects degraded inference nodes from throughput and accelerator metrics.

## Inputs

Metric samples as JSON lines (`fixtures/mappings/inference-metrics.yaml`,
`fixtures/mappings/gpu-metrics.yaml`) or through an OpenTelemetry Collector
(`fixtures/mappings/otel-metrics.otlp.json`).

| Event kind | Required | Fields |
|---|---|---|
| `inference.throughput` | yes | `node`, `value` (tokens/s), optional `model_revision` |
| `inference.request_rate` | no | `node`, `value` (requests/s) |
| `system.gpu` | yes | `node`, `gpu`, `temperature_c`, `memory_used_ratio` |

Without `inference.request_rate` the throughput monitor still fires, but marks each firing
as unverified because it cannot rule out a drop in demand.

GPU exporters such as DCGM need a Collector transform that renames their metrics to
`gpu.temperature`, `gpu.utilization`, `gpu.memory.utilization` and `gpu.power`, with the GPU
label as `gpu.id` and the node as `host.name`.

## Detections

| Finding | Severity | Raised when |
|---|---|---|
| `compute.inference_throughput_degradation` | medium | Throughput is at least 30% below the node's baseline for 10 minutes while request load is steady |
| `compute.gpu_thermal_throttling` | high | A GPU reads 90 °C or more in 4 samples within 10 minutes |
| `compute.gpu_memory_exhaustion` | medium | GPU memory is at 98% or more in 4 samples within 10 minutes |
| `compute.host_degradation` | high | Two independent degradation signals on one node within an hour |

A node that starts serving a new `model_revision` is recorded as context for investigations.
It is not a finding.

## Investigation

`investigators/compute-performance-investigation.yaml` defines the pack's investigator. A
model rollout on the node shortly before a finding sends the investigation to the deeper
stage with the rollout stated as a fact.

## Evaluation

`fixtures/` holds synthetic scenarios, benign and degraded, and `evaluations/` the findings
each must produce. Run them with `cargo test -p sfd-packs`.
