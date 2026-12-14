# Detection packs

A pack is a set of declarative detections (rules, baselines, correlations) with fixtures
and an investigator definition. Three packs ship in `packs/`. Enable the ones you have
telemetry for:

```yaml
packs:
  directory: /usr/share/sfd/packs
  enabled:
    - id: network-security
```

`sfd packs list -c FILE` shows the enabled packs. `sfd packs check -c FILE` loads every
installed pack with its fixtures and evaluations and compiles the enabled ones. When a pack
lacks telemetry it needs, health reports it (`pack.coverage`).

All fixture data in the packs is synthetic. ATT&CK mappings in a manifest document intended
coverage, not detection efficacy.

## network-security

Reference: [`packs/network-security/README.md`](../packs/network-security/README.md).

**Needs:** `network.flow` (Zeek `conn.log` or Suricata EVE `flow`) and `dns.query` (Zeek
`dns.log` or Suricata EVE DNS). Optional: `ids.alert` (Suricata) and `ids.notice` (Zeek).
The `zeek` and `suricata` presets produce these.

**Detects:**

- outbound volume far above a host's own baseline for that hour of the day;
- a host's first answered connection to a new destination;
- regular connections to one external destination (suspected beaconing);
- scans and floods, from unanswered connections;
- persistent failed connection attempts to one external destination (suspected
  command-and-control attempts);
- long DNS queries in volume (tunnelling indicator) and lookups of dynamic-DNS domains;
- severe IDS alerts, and lower-severity IDS alerts that coincide with an anomaly;
- a volume anomaly and a new destination on the same host (suspected exfiltration).

**Telemetry requirements.** The pack works on metadata and inspects no payloads. Connection
logs are enough for scans, floods, persistent command-and-control attempts and unusual
transfers; detecting low-volume command-and-control also requires DNS logs, IDS alerts or
indicator feeds. A host's first 4 hours are a learning period, and the scan rule requires
at least about 10 new unanswered addresses a minute.

## compute-infrastructure

Reference: [`packs/compute-infrastructure/README.md`](../packs/compute-infrastructure/README.md).

**Needs:** `inference.throughput` and `system.gpu` metric samples. Optional:
`inference.request_rate`.

**Detects:** inference throughput at least 30 % below a node's baseline while request load
stayed stable; GPU thermal throttling; GPU memory exhaustion; two independent degradation
signals on the same node. It also records model rollouts as context, never as findings.

**Telemetry requirements.** `inference.request_rate` is required to confirm that load was
stable; without it the monitor still fires and marks the condition as not confirmed.
Investigations of this pack require a Prometheus query source and the `metrics` scope.

## ai-operations

Reference: [`packs/ai-operations/README.md`](../packs/ai-operations/README.md).

**Needs:** spans shaped after the OpenTelemetry GenAI semantic conventions:
`genai.execute_tool` and `genai.chat`. Optional: `genai.invoke_agent`. Metadata only;
message and tool content is never required.

**Detects:** one tool called repeatedly; a tool an agent never used before; a stalled
invocation; bursts of failed tool or model calls; any call of a privileged tool (a
mandatory rule: a model cannot dismiss it); output tokens far above an agent's baseline at
unchanged request volume; several of these on one agent (runaway agent).

**Telemetry requirements.** The stalled-workflow detector requires `genai.invoke_agent`.
The pack works on metadata: content-level analysis (for example prompt-injection
indicators) is outside its scope, and data movement is covered where it goes through a
privileged tool.

## Replaying recorded data

`sfd replay run` runs the configured detection pipeline over recorded input on a virtual
clock, in a private scratch store, and prints what it produced. Use it to see what a pack
would have found on your own data, or to compare two configurations.

```sh
sfd replay run -c FILE --archive events.jsonl --out baseline.json
sfd replay run -c FILE --capture /var/lib/sfd/captures/firewall.jsonl --out candidate.json
sfd replay compare baseline.json candidate.json
```

| Input | What it is |
|---|---|
| `--archive PATH` | JSON lines of normalised events. A hand-written file of events is valid. |
| `--capture PATH` | A transport capture written by a syslog, Kafka or NATS source's `capture:` block. |
| `--manifest PATH` | An `sfd-replay` manifest (JSON) that pins inputs and mappings. |

`--from` and `--to` restrict the time range.

What to know:

- **It is isolated.** The live data directory and database are never opened. If a daemon
  holds the data directory's lock, the replay refuses. Outputs are not contacted; the
  report counts what each would have received.
- **No models.** Inference and investigations are never run. Results are the deterministic
  stack's only. Worker detectors are not run either.
- **It reads the file.** The configuration file is used, not a revision committed through
  the API.
- **Expected sources matter.** A source left at `expected: true` that has no input holds
  windowed findings back, exactly as live.
- Exit code 6 means the run completed with warnings that make its results doubtful; pass
  `--allow-warnings` to accept them.
- Before backfilling history into a live deployment, read the retention note in
  [Operations](operations.md).

The full description is under "Replay" in
[`crates/daemon/README.md`](../crates/daemon/README.md).

## Evaluating on IoT-23

`scripts/eval-iot23.sh <directory>` replays labelled connection logs of the public IoT-23
dataset (Stratosphere Laboratory; `*.conn.log.labeled`, not included in this repository)
through the network-security pack. Per capture it prints the findings by type, and which
malicious labels have a finding on one of their destinations or on their host.

```sh
cargo build --release -p sfd-daemon
scripts/eval-iot23.sh /path/to/iot23 [work-dir]
```

It needs `python3` and uses `SFD_BIN` if set. The dataset has connection logs only, so the
DNS and IDS rules do not run.
