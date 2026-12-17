# Superfluid Defence documentation

These pages are short guides. The crate and deployment READMEs they link to are the full
reference.

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Build, run the demo, first real configuration, first administrator, the dashboard |
| [Architecture](architecture.md) | The pipeline, what is deterministic, what a model may and may not do, what stays local |
| [Configuration](configuration.md) | The main configuration sections, how changes are applied, confirmations for wider egress |
| [Integrations](integrations.md) | Sources, log-format presets and outputs |
| [Investigations](investigations.md) | Triage, escalation, the specialist swarm, the likely-benign disposition, incidents, budgets |
| [Knowledge](knowledge.md) | Knowledge sources and their modes, live lookups, case memory, environment facts |
| [Detection packs](detection-packs.md) | What the shipped packs detect, what telemetry they need, replaying recorded data |
| [Evaluation](evaluation.md) | Detection and false-positive rates of the network pack on public malware and normal captures, and what the investigation stage changes |
| [Security](security.md) | Threat-model summary, hardening, reporting a vulnerability |
| [Operations](operations.md) | Health, metrics, backup and restore, upgrade, retention |

Reference:

| Topic | Where |
|---|---|
| Daemon, CLI, configuration | [`crates/daemon/README.md`](../crates/daemon/README.md) |
| Deployment runbook | [`deploy/README.md`](../deploy/README.md) |
| Sources and presets | [`crates/ingest/README.md`](../crates/ingest/README.md) |
| Outputs | [`crates/connectors/README.md`](../crates/connectors/README.md) |
| Investigations | [`crates/investigation/README.md`](../crates/investigation/README.md) |
| Knowledge | [`crates/knowledge/README.md`](../crates/knowledge/README.md) |
| Packs | `packs/*/README.md` |
| Dashboard | [`web/README.md`](../web/README.md) |
| Python worker SDK | [`sdk/python/README.md`](../sdk/python/README.md) |

The project is pre-release (0.1.0).
