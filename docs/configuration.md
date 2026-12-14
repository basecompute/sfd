# Configuration

The daemon reads one YAML file, given with `--config FILE` (`-c`). The full reference is
[`crates/daemon/README.md`](../crates/daemon/README.md); a production-oriented file to copy
is [`deploy/config/sfd.production.example.yaml`](../deploy/config/sfd.production.example.yaml),
and an annotated one is `crates/daemon/examples/sfd.example.yaml`.

Rules that apply everywhere:

- Unknown keys are errors that name their path.
- Relative paths resolve against the configuration file's directory. Use absolute paths in
  production.
- Credentials never appear in the file. Any key that names a credential must hold a
  `secret://` reference. `${VAR}` substitution is not supported.
- `sfd config check -c FILE` explains what a configuration activates and prints every
  warning. Add `--file` to check the file rather than the stored revision, and `--offline`
  to avoid contacting model servers.

## Main sections

| Section | What it sets |
|---|---|
| `runtime` | Tenant, `network_mode` (`local-only` or `external`), shutdown drain |
| `state` | Database path, durability, disk-space floors, scheduled backups, audit key and anchors |
| `retention`, `storage` | How long each data class is kept; storage quotas |
| `stream` | The event stream: a managed `nats-server` or an external one |
| `pipeline` | Lateness, time budgets, duplicate suppression |
| `sources` | Where telemetry comes from, and how records are mapped to events |
| `outputs` | Where findings go, with routing and redaction |
| `packs` | The pack directory and the enabled packs |
| `egress` | The allowlist of outbound destinations |
| `secrets` | The secrets directory and which consumer may use which secret |
| `web` | The API and dashboard listener, TLS, allowed host names, sessions |
| `knowledge` | Knowledge sources and case memory (optional) |
| `inference`, `investigations` | Model providers and roles, escalation, swarm, budgets (optional) |
| `incidents` | Linking of related findings |
| `workers`, `worker_detectors` | Optional out-of-process Python detectors |

## Minimal example

This is a cut-down version of the production example. It will not pass `config check`
until the tenant, secrets and TLS files are real.

```yaml
runtime:
  tenant: CHANGE-ME
  network_mode: local-only

state:
  provider: sqlite
  path: /var/lib/sfd/state.db
  audit:
    key_ref: "secret://audit-key"

stream:
  provider: nats-jetstream
  endpoint: nats://127.0.0.1:4222
  managed: true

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

outputs:
  - id: findings-webhook
    type: webhook
    endpoint: https://soar.internal.example/hooks/sfd
    signing_secrets: ["secret://findings-webhook-signing"]
    redaction: {max_classification: confidential, on_exceed: mark}
    min_severity: medium

packs:
  directory: /usr/share/sfd/packs
  enabled:
    - id: network-security

egress:
  allow:
    - {host: soar.internal.example, ports: [443], class: private}

secrets:
  directory: /etc/sfd/secrets
  grants:
    - secret: "secret://audit-key"
      consumers: ["state:audit"]
    - secret: "secret://findings-webhook-signing"
      consumers: ["output:findings-webhook"]
      destinations: ["https://soar.internal.example:443"]

web:
  enabled: true
  listen: "0.0.0.0:8443"
  authentication: required
  tls: {cert_file: /etc/sfd/tls/cert.pem, key_file: /etc/sfd/tls/key.pem}
  allowed_hosts: [sfd.example.internal]
```

Retention is on by default and deletes data. Read the retention table in the daemon README
and run `sfd retention plan -c FILE` before relying on the defaults.

## Egress rules

Egress is deny by default. Each `egress.allow` rule names a host, its ports, an address
class and the transports it admits. Omitted `transports` means HTTP and HTTPS only, so a
Kafka or NATS source, a syslog output or an email output needs its own rule:

```yaml
egress:
  allow:
    - {host: kafka-1.internal, ports: [9093], class: private, transports: [kafka]}
    - {host: siem.internal, ports: [6514], class: private, transports: [syslog]}
    - {host: smtp.internal, ports: [587], class: private, transports: [smtp]}
```

A public destination also needs `runtime.network_mode: external`. An unencrypted connection
off loopback needs `allow_plaintext: true` on its rule.

## How configuration changes work

- **File and stored revision.** The file seeds revision 1. Once a revision is committed
  through the API or dashboard, the stored revision is authoritative and a file that
  differs is reported ("configuration file differs from active revision N").
  `sfd config export` writes the active revision; `sfd config adopt-file` makes the file
  current again.
- **Live or at restart.** Changes to sources, outputs, routes, packs, pipeline, delivery
  and egress are applied live: the runtime is rebuilt against the same store and stream. If
  the new runtime cannot be built, the previous revision is restored. Changes to `state`,
  `stream`, `web`, `retention`, `storage` and some `runtime` keys take effect at the next
  start.
- **File-only settings.** `secrets`, `workers`, `worker_detectors` and `packs.directory`
  are read from the file only. A revision written through the API that changes one of them
  is refused. Change them in the file, then `sfd config adopt-file` and restart.
- **No reload by signal.** SIGHUP re-reads the TLS certificate and key only.

## Confirmations for widening

A change that lets more data leave, or lets more people or components see it, is a
*widening*. The daemon detects widening by comparing effective values, so removing a
restriction counts the same as relaxing it. Examples:

- a new egress destination, or `network_mode` set to `external`;
- an output added, pointed elsewhere, or its redaction ceiling raised or routing broadened;
- an inference provider enabled, or escalation settings relaxed;
- a source's default classification lowered, capture enabled, or `authentication: none`;
- a knowledge source changed to a live mode, or its `max_classification` raised;
- the likely-benign disposition enabled or loosened, or a source trusted for context;
- any change to a `workers` entry.

How it is confirmed:

- Through the API or dashboard, the request must carry `confirm_egress_widening`.
- `sfd config adopt-file` needs `--confirm-egress-widening`.
- A start that activates a revision wider than the last run is logged and audited
  (`config.egress_widened`).

`GET /v1/egress` and `PUT /v1/egress` change the network mode and the allowlist through the
same path. A dry run lists every configured destination the proposal would block, so an
administrator can cut a destination off in an emergency and see the effect first.

The complete list of what counts as widening is under "Security hardening" in the daemon
README.
