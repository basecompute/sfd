# Integrations

Sources bring telemetry in, presets map common log formats to events, and outputs send
findings to your tools. Full references:
[`crates/ingest/README.md`](../crates/ingest/README.md) for sources and presets,
[`crates/connectors/README.md`](../crates/connectors/README.md) for outputs.

## Sources

Supported: JSON lines files, syslog (UDP, TCP, TLS), Kafka, NATS (core and JetStream), OTLP
(gRPC and HTTP) and HTTP push. Each entry of `sources` has an `id`, a `type` and a mapping
from records to events.

**JSON lines file** (bounded, or following a growing file):

```yaml
sources:
  - {id: zeek-conn, type: jsonl, path: /opt/zeek/logs/current/conn.log, mode: follow,
     log_type_field: _path, format: {json: {preset: zeek}}}
```

**Syslog:**

```yaml
sources:
  - {id: firewall, type: syslog, tcp: 0.0.0.0:6514, allow_peers: [192.0.2.0/24], mapping: {preset: cef}}
```

**Kafka** (also needs an `egress.allow` rule with `transports: [kafka]`):

```yaml
sources:
  - {id: zeek, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
     topics: [{name: zeek, format: {json: {preset: zeek}}}]}
```

**HTTP push** (`POST /v1/events` on the API listener, with an ingest token bound to the
source):

```yaml
sources:
  - id: app-events
    type: http
    listen: api
    authentication: service_token
    default_classification: confidential
    mapping:
      kind: {field: event_type, prefix: "app.", default: app.other}
      event_time:
        field: timestamp
      entities:
        - {type: user, field: user}
```

```sh
sfd tokens create -c /etc/sfd/sfd.yaml --name shipper-1 --scope ingest --source app-events
```

**NATS and OTLP** sources are configured in the same way; their keys are described in the
ingest README and in the JSON Schemas the daemon publishes at `GET /v1/sources/types`. A
NATS source needs an `egress.allow` rule with `transports: [nats]`.

Things to know:

- Sources are read-only. The Kafka source never produces or deletes; the NATS source never
  creates or deletes streams.
- A push source with its own listener (`http` with `listen: <addr>`, `otlp`) is
  token-authenticated but has no TLS option. Keep it on loopback or behind a TLS terminator.
- Every source is `expected: true` by default: windowed findings wait until each expected
  source has produced an event. Set `expected: false` on a source that is legitimately
  silent for long periods.
- A syslog, Kafka or NATS source may record what it receives with a `capture:` block, for
  replay. The capture file is raw telemetry; treat it accordingly.

## Log-format presets

A preset is a ready-made mapping, selected by name wherever a source takes a mapping:

```yaml
mapping: {preset: zeek}                  # syslog, HTTP
format: {json: {preset: suricata}}       # JSONL file, Kafka topic, NATS route
format: {json: {preset: cef, classification: {default: confidential}}}   # with an override
```

Presets shipped: `zeek`, `suricata`, `cef`, `leef`, `cloudtrail`, `kubernetes_audit`,
`windows_event` (JSON), `osquery`, `falco`. Keys next to `preset` replace the preset's key
of the same name. A preset is an ordinary mapping, so you can copy one into your
configuration and edit it, or write your own mapping from scratch.

Each preset sets a minimum classification. A source can raise it; to lower it, override
`classification` next to `preset`. Nothing in a record is executed or interpreted.

## Outputs

Supported: webhook, Slack, Microsoft Teams, PagerDuty, Opsgenie, Jira, ServiceNow, Splunk
HEC, Elasticsearch / OpenSearch, OTLP, syslog (JSON or CEF) and email. Each entry of
`outputs` has an `id` and a `type`. All types share:

- **Egress.** The destination must be in `egress.allow`.
- **Secrets.** Credentials are `secret://` references, each granted to this output and its
  destination in `secrets.grants`.
- **Redaction.** `redaction: {max_classification, on_exceed}` with `omit`, `mark` or
  `block`.
- **Routing.** `min_severity`, and for example `events: [finding.created, finding.updated,
  finding.resolved]`.

**Webhook** (CloudEvents JSON, signed with the Standard Webhooks scheme):

```yaml
outputs:
  - id: findings-webhook
    type: webhook
    endpoint: https://soar.internal.example/hooks/sfd
    signing_secrets: ["secret://findings-webhook-signing"]
    redaction: {max_classification: confidential, on_exceed: mark}
    min_severity: medium
```

**Syslog to a SIEM:**

```yaml
outputs:
  - id: siem-syslog
    type: syslog
    host: siem.internal
    format: cef              # or json
egress:
  allow:
    - {host: siem.internal, ports: [6514], class: private, transports: [syslog]}
```

**Search and ticketing:**

```yaml
outputs:
  - {id: es, type: elasticsearch, endpoint: https://es.internal:9200, index: sfd-findings,
     auth: {type: api_key, api_key: secret://es-api-key}}
  - {id: tickets, type: jira, base_url: https://acme.atlassian.net, project_key: SEC,
     auth: {type: basic, username: sfd-bot@acme.example, token: secret://jira-api-token}}
```

**Email:**

```yaml
outputs:
  - {id: soc-mail, type: email, host: smtp.internal, from: sfd@acme.example,
     to: [soc@acme.example], username: sfd@acme.example, password: secret://smtp-password}
egress:
  allow:
    - {host: smtp.internal, ports: [587], class: private, transports: [smtp]}
```

The other types (Slack, Teams, PagerDuty, Opsgenie, ServiceNow, Splunk, OTLP) each have a
section with their keys in the connectors README.

Test any output with `sfd outputs test <id> -c FILE`. It sends a finding marked as a test
through the normal delivery path.

Limits to know:

- Slack and other hosted services are public destinations: they need
  `runtime.network_mode: external` and an egress rule of class `public`.
- The OTLP output speaks OTLP/HTTP only; gRPC is not implemented.
- Syslog has no acknowledgement, and Slack and OTLP have no idempotency key: a retry can
  deliver a message twice. Copies carry the same event id.

## Models

Any local OpenAI-compatible server can be used (for example Superfluid or llama.cpp). Hosted
providers are optional and off by default. See [Investigations](investigations.md).

## Python worker detectors

A detector written with the Python SDK runs as a child process of the daemon. It is process
isolation, not a sandbox: adding one is code execution as the daemon's user. See
[`sdk/python/README.md`](../sdk/python/README.md) and "Worker detectors" in the daemon
README.
