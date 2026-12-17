# network-security

Detections over passive network metadata: flows, DNS queries and IDS alerts. No payload
inspection.

## Inputs

| Event kind | Required | From |
|---|---|---|
| `network.flow` | yes | Zeek `conn.log` or Suricata EVE `flow` |
| `dns.query` | yes | Zeek `dns.log` or Suricata EVE DNS |
| `ids.alert` | no | Suricata EVE `alert` |
| `ids.notice` | no | Zeek `notice.log` |

Use the ingest presets `zeek` and `suricata` (see `crates/ingest/README.md`). Zeek logs
collected through an OpenTelemetry Collector work with the mapping in
`fixtures/mappings/zeek-filelog.otlp.json`.

## Detections

| Finding | Severity | Raised when |
|---|---|---|
| `security.unusual_outbound_volume` | medium | A host sends far more than its own baseline for that hour of day |
| `network.new_destination` | low | A host gets an answer from a destination it has not used before (at most 3 per host per day, then one summary finding) |
| `security.suspected_beaconing` | medium | Regular connections to one external destination over two consecutive hours |
| `security.suspected_c2_attempts` | low, medium after 4 h | Repeated unanswered TCP attempts to one external destination |
| `security.port_scan` | medium, high from 1,000 targets | Unanswered attempts to 100 or more addresses, or ports on one address, in 10 minutes |
| `security.outbound_flood` | medium, high from 100,000 flows | 2,000 or more unanswered flows in 10 minutes without the spread of a scan |
| `security.suspected_dns_tunnelling` | medium | 20 or more different DNS query names longer than 60 characters in 10 minutes |
| `security.dynamic_dns_lookup` | low | A query for a dynamic-DNS provider domain |
| `security.ids_alert` | high | A severity-1 Suricata alert (policy-class alerts only when the rule set rates the signature above informational), or a Zeek password-guessing or intel notice |
| `security.suspected_data_exfiltration` | high | A volume anomaly and a new destination on the same host within an hour |
| `security.ids_corroborated_anomaly` | medium | A lower-severity IDS alert and an anomaly other than a new destination on the same host within an hour |

A scan or flood is one finding per host, updated as it continues. A new host is observed for
4 hours (destinations) and 24 hours (volume) before those detectors judge it.

## Limits

Flow metadata alone does not reveal:

- command-and-control that uses a few connections or one long-lived session;
- scans slower than 10 addresses a minute, or scans of services that answer;
- what was transferred.

DNS logs and IDS alerts close part of this gap; enable both where available.

## Investigation

`investigators/network-incident-investigator.yaml` defines the pack's investigator. It reads
the host's history, related findings and, when configured, the knowledge sources. It cannot
dismiss the DNS tunnelling rule, and it cannot mark scans, floods, beaconing, failed
connections, exfiltration or IDS findings as likely benign.

Grant it a model role and evidence scope in the deployment configuration
(`inference.roles`, `investigations.pack_roles`, `investigations.pack_scopes`); the defaults
already do.

## Evaluation

`fixtures/` holds synthetic scenarios, benign and malicious, and `evaluations/` the findings
each must produce. Run them with `cargo test -p sfd-packs`.

`scripts/eval-iot23.sh <directory>` replays labelled captures from the public IoT-23 dataset
(not included) through this pack and scores the findings against the labels.

[`docs/evaluation.md`](../../docs/evaluation.md) reports detection and false-positive rates on
public malware and normal captures processed with Zeek and Suricata; `scripts/eval/`
reproduces them.
