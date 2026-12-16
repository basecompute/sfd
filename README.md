# Superfluid Defence

Security monitoring that runs on your own hardware. Deterministic detectors watch your
telemetry; local AI investigators examine what they raise, using knowledge you control;
findings go to the tools you already use.

It runs alongside existing systems. Nothing leaves the machine unless you configure it to.

## How it works

1. **Ingest.** Logs and telemetry arrive from files, syslog, Kafka, NATS, OTLP or HTTP and
   are normalised into events.
2. **Detect.** Intelligence packs (rules, baselines, correlations) turn events into
   findings. This layer is deterministic and replayable.
3. **Investigate.** A local model triages each finding. Escalated findings go to a swarm
   of specialist investigators and a lead that reconciles their reports. The host checks
   everything a model says against evidence; a model cannot dismiss a mandatory finding,
   silence an output, or look up anything that is not in the incident's own data.
4. **Learn.** Investigators query knowledge sources (MITRE ATT&CK, known-exploited
   vulnerabilities, indicator feeds, your asset inventory, runbooks). Each source is a
   local copy, a live query, or both, per your configuration. Closed cases and operator
   verdicts are kept as case memory for later investigations.
5. **Deliver.** Findings go to outputs with classification-aware redaction.

## Integrations

| Direction | Supported |
|---|---|
| Sources | JSON lines files, syslog (UDP/TCP/TLS), Kafka, NATS JetStream, OTLP (gRPC/HTTP), HTTP push |
| Log formats | Zeek, Suricata EVE, CEF, LEEF, AWS CloudTrail, Kubernetes audit, Windows Event Log (JSON), osquery, Falco, or your own mapping |
| Outputs | Webhook, Slack, Microsoft Teams, PagerDuty, Opsgenie, Jira, ServiceNow, Splunk HEC, Elasticsearch, OTLP, syslog (JSON/CEF), email |
| Models | Any local OpenAI-compatible server (for example Superfluid, llama.cpp); hosted providers are optional and off by default |

Detection packs shipped: `network-security`, `compute-infrastructure`, `ai-operations`.

## Quick start

```sh
git clone https://github.com/basecompute/sfd && cd sfd
./install.sh --demo
```

This builds the dashboard and the daemon, installs `sfd` to `~/.local/bin`, and starts a
loopback-only demo with sample data. It prints the dashboard address
(`http://127.0.0.1:8081`) and the administrator's password. Without `--demo` the script
only builds and installs.

Requirements: Rust (see `rust-toolchain.toml`), Node 22 or later (pnpm is enabled through
corepack if missing), and `nats-server` 2.14 or later on the `PATH` for a production
configuration.

A real deployment:

```sh
cp deploy/config/sfd.production.example.yaml /etc/sfd/sfd.yaml   # then edit every CHOOSE line
sfd config check --config /etc/sfd/sfd.yaml --file --offline
sfd run --config /etc/sfd/sfd.yaml
```

A container image (Docker Compose) and a systemd unit are in `deploy/`; both need a
configuration, a certificate and secrets first. See `deploy/README.md` for installation,
first-run setup, backup, upgrade and hardening, and `docs/getting-started.md` for a
walk-through.

## Platforms

Linux and macOS.

## Documentation

| Topic | Where |
|---|---|
| Operating the daemon, configuration, CLI | `crates/daemon/README.md` |
| Deployment | `deploy/README.md` |
| Sources and log format presets | `crates/ingest/README.md` |
| Outputs | `crates/connectors/README.md` |
| Detection packs | `packs/*/README.md` |
| Dashboard | `web/README.md` |
| Python worker SDK | `sdk/python/README.md` |
| Guides (getting started, architecture, configuration, operations) | `docs/README.md` |
| Threat-model summary and vulnerability reporting | `docs/security.md`, `SECURITY.md` |

## Status

Version 0.1.0 (pre-release). Each pack's README lists the telemetry its detections need:
connection logs cover scans, floods, persistent command-and-control attempts and unusual
transfers, and low-volume command-and-control also requires DNS logs, IDS alerts or
indicator feeds.

## Licence

Apache-2.0. See `LICENSE`. Third-party code in the dashboard is listed, with its licences, in
`web/THIRD_PARTY_NOTICES.md`.

The Base Compute name and logo are trademarks of Base Compute and are not covered by the
licence. If you distribute a modified version, remove them or replace them with your own.
