# network-security

Network pack: declarative detections over passive network metadata. All fixture data
in `fixtures/` is **synthetic**, produced by the seeded generator in
`crates/packs/tests/support/generator.rs` (regenerate with
`SFD_REGENERATE_PACK_FIXTURES=1 cargo test -p sfd-packs --test fixtures_generated`).

## Data requirements

| Event kind | Required | Source (as shipped) | Fields used |
|---|---|---|---|
| `network.flow` | yes | Zeek `conn.log` as JSON (`fixtures/mappings/zeek-conn.yaml`, or the ingest `zeek` preset), or Suricata EVE `flow` (ingest `suricata` preset) | event time, entities `host` and `destination`, `orig_bytes`, `resp_bytes`, `conn_state`, `proto`, `id.resp_p` |
| `dns.query` | yes | Zeek `dns.log` as JSON (`fixtures/mappings/zeek-dns.yaml`, or the `zeek` preset), or Suricata EVE DNS queries (`suricata` preset) | event time, entity `host`, `query` |
| `ids.alert` | no | Suricata EVE `alert` (`suricata` preset) | entity `host` (= `src_ip`), `severity`, `signature_id`; `signature`, `category`, `action` as evidence |
| `ids.notice` | no | Zeek `notice.log` (`zeek` preset) | entity `host` (= `src`), `note`; `msg`, `sub`, `dst`, `p` as evidence |

The flow detectors split traffic by whether the destination answered:

- **answered**: `resp_bytes > 0`. Only answered flows count for `new-destination` and
  `recurring-connection`.
- **unanswered**: `resp_bytes` absent or 0 and `conn_state` not one of `SF`, `S1`, `S2`, `S3`
  (Zeek: established) or `established`, `closed` (Suricata). This covers Zeek's `S0`, `REJ`,
  `RSTO*`, `RSTR*`, `SH*` and `OTH` and Suricata's `new`. Only unanswered flows count for
  `unanswered-fan-out` and `failed-connections`.

A connection that was set up and closed without the destination sending anything (`SF` with
`resp_bytes` 0) is in neither group. Sensor differences: Suricata counts whole packets in
`flow.bytes_toclient`, so a refused attempt (a RST came back) reads as answered there; with
Suricata the scan and failed-connection rules see only attempts nobody answered. `service`
and `rcode_name` are not read. A flow longer than the source's allowed lateness is logged
when it ends and arrives late: it is added to history (its destination becomes known) but
joins no window.

Passive sensors see metadata only; nothing here inspects payloads. Without
`network.flow` the volume, novelty, periodicity and correlation components cannot run; without
`dns.query` the DNS rules cannot run. The install-time coverage report says which.

## Coverage

| Component | Kind | What it detects | Needs |
|---|---|---|---|
| `outbound-volume` | baseline-deviation | Bytes sent per host per 15 min rising far above the host's own robust baseline for that hour of the day (z >= 6 and >= 3x). Each host's first 24 h are learned, not judged, except windows above 100x the detector's population median (reported at once). Hour-of-day buckets are what lets a strongly diurnal host learn its busy hours and still catch a night-time transfer below its daytime level (`tests/volume_seasonality.rs`) | `network.flow`; 12 windows (3 h) of history per host |
| `new-destination` | novelty | First answered flow from a host to a destination after the host's 4 h learning period. At most 3 single findings per host in 24 h; further new destinations are counted in one summary finding per host | `network.flow` |
| `recurring-connection` | periodicity | Regular answered connections from a host to one external destination (CV <= 0.15, >= 6 beats/h) in two consecutive hours. Not port 123 (NTP is periodic by design) and not private, link-local, multicast or broadcast destinations | `network.flow` |
| `unanswered-fan-out` | fan-out | Per host and 10 min, over unanswered flows: >= 100 distinct destinations (horizontal scan), else >= 100 distinct destination-port pairs beyond the distinct destinations (vertical scan), else >= 2,000 flows (flood). One finding per host and kind, updated every window with the episode's totals | `network.flow` |
| `failed-connections` | fan-out | >= 5 unanswered TCP attempts from a host to one external destination in each of 3 consecutive 10-minute windows, while at most 4 destinations fail that way | `network.flow` |
| `dns-rules` | CEL rules | >= 20 DNS queries longer than 60 characters from one host in 10 min (tunnelling indicator) | `dns.query` |
| `dns-sigma` | Sigma | Queries for dynamic-DNS provider domains | `dns.query` |
| `exfil-corroboration` | correlation | Volume anomaly and new destination on the same host within 1 h | outputs of `outbound-volume` and `new-destination` |
| `ids-rules` | CEL rules | A Suricata alert of severity 1, or a Zeek `SSH::Password_Guessing` or `Intel::Notice` notice: one observation per signature (or notice type) and host per hour. Every other alert or notice: a corroborating observation only | `ids.alert`, `ids.notice` |
| `ids-corroboration` | correlation | A corroborating (lower-severity) IDS alert or notice and an anomaly from this pack on the same host within 1 h | outputs of `ids-rules` and the anomaly detectors |

Findings: `security.unusual_outbound_volume` (medium), `network.new_destination` (low),
`network.new_destinations` (low: the per-host summary), `security.suspected_beaconing` (medium),
`security.port_scan` (medium; high from 1,000 destinations or ports), `security.outbound_flood`
(medium; high from 100,000 flows), `security.suspected_c2_attempts` (low; medium once sustained
for 4 h), `security.suspected_dns_tunnelling` (medium),
`security.dynamic_dns_lookup` (low), `security.suspected_data_exfiltration` (high, corroborated),
`security.ids_alert` (high: one finding per signature and host; the alert is the evidence; the
IDS's own judgement, which this pack does not re-check), `security.ids_corroborated_anomaly`
(medium). A lower-severity alert alone never becomes a finding.
A single anomaly is never presented as malicious: uncorroborated findings carry low confidence.

ATT&CK mappings in the manifest document intended coverage, not detection efficacy.

## Scans, floods and failed connections

Both rules are instances of the `fan-out` detector type (`crates/detection`,
`detectors/fan_out.rs`). Its state per host is two distinct-count sketches (exact to 1,024,
about 3 % error beyond) and exact counts for at most 128 destinations per window, whatever
the host touches: there is no state and no finding per scanned address.

`unanswered-fan-out`, defaults and why:

- **Only unanswered flows.** A monitoring server, a crawler or a sync job reaches many
  hosts or opens many connections, and they answer; a scanner or a flooder mostly gets
  nothing back. A scan of services that do answer is not reported by this rule.
- **100 distinct destinations in 10 minutes.** A client that lost its uplink fails towards
  the few dozen peers it normally uses; an NTP client cycling through an unreachable pool
  tries a handful. Ten new unanswered addresses a minute, sustained, is not client
  behaviour. A scan slower than that is missed.
- **100 ports beyond the destinations.** A UDP traceroute uses up to 90 ports on one
  address; anything above is a sweep.
- **2,000 unanswered flows in 10 minutes** (over 3 a second) without the spread of a scan.
  A TCP stack retries one connection a handful of times with growing pauses; this is a
  flood, or a client retrying in a loop without backoff, which is worth a finding too.
- An episode continues while breaching windows are at most 1 h apart. Severity follows the
  episode's size (policy `score_bands`).

`failed-connections`, decided as its own finding type `security.suspected_c2_attempts` rather
than a reason on `suspected_beaconing`: beaconing claims a regular exchange with a live peer,
this claims the opposite (nothing answers), and the evidence and the next step differ.
Defaults and why:

- **TCP only.** An unanswered UDP flow is normal for one-way protocols (syslog, metrics,
  NTP to a pool member that is down).
- **External destinations only**, as for beaconing.
- **5 attempts per 10 minutes, 3 windows in a row.** Someone giving up on a dead site makes
  a dozen attempts within a minute or two and stops; software calling home keeps going.
- **At most 4 failing destinations at once.** When everything a host talks to fails, the
  uplink is down; nothing is reported and the runs start over.
- Low until sustained for 4 h, then medium. The usual benign cause is a retired or
  misconfigured service, which cannot be told apart from a dead command-and-control server
  on flow metadata.

Both rules and `suspected_beaconing` say `benign_disposition: never`. None is a mandatory
rule: only rule sets (CEL, Sigma) can be marked mandatory, so an investigation may still
lower their priority, but a model cannot mark them likely benign.

## New-destination noise

- A destination counts once it has answered. Scan targets, dead pool servers and blocked
  addresses never become "new destinations"; the scan and failed-connection rules own them.
  One-way traffic to a new address (UDP that is never answered) is therefore not a new
  destination either; the volume rule still sees its bytes.
- A host first seen learns for 4 h (`learning_period`): everything it uses in that time is
  known and nothing is reported. Anything it first used in those 4 h is never reported.
- After that a host gets at most 3 `network.new_destination` findings in any 24 h
  (`alert_budget`); the rest go into one `network.new_destinations` finding per host whose
  count and examples are updated. The summary still corroborates a volume anomaly
  (`exfil-corroboration` reads the signal, not the finding type).
- `outbound-volume` reports a rise only from 1 MiB per 15 minutes (`min_value`). Below that
  a quiet device's update check is hundreds of times its baseline and means nothing.

## What flow metadata alone does not show

- **A few connections to one server** (a download, a short command exchange) look like any
  other new destination, and during a host's first 4 h not even that.
- **One long-lived session.** Malware that fails a few times, connects once and keeps the
  connection open for hours leaves a short burst of failed attempts (too short to be
  persistent) and a single flow that the sensor logs when it ends. Long connections are
  not reported: push and message-queue channels look the same.
- **Beacons on port 123, beacons to private addresses, beacons that carry no response
  bytes**, by the exclusions above.
- **Scans slower than 10 addresses a minute, and scans of responsive services.**
- **What was sent**, as for every rule here.

## Evaluating on IoT-23

`scripts/eval-iot23.sh <directory>` replays labelled conn logs of the public IoT-23 dataset
(Stratosphere Laboratory; `*.conn.log.labeled`, not included here) through this pack and
prints, per capture, the findings by type and which malicious labels have a finding on one
of their destinations or on their host. `scripts/iot23/convert.py` turns the labelled TSV
into Zeek JSON, `scripts/iot23/score.py` reads the labels and the replay reports. The dataset
has conn logs only, so the DNS and IDS rules do not run.

## Fixtures and evaluations

Eight hours, four hosts, Zeek-like conn and DNS records (and the same scenarios through the
ingest presets):

| Fixture | Label | Contents |
|---|---|---|
| `exfil-burst` | anomaly | 10.0.0.13 sends ~600 MB to a never-seen destination at 05:30 |
| `beaconing` | anomaly | 10.0.0.12 resolves a dynamic-DNS name and beacons every 300 s +-3 s from 04:30 |
| `dns-tunnel` | anomaly | 10.0.0.11 issues 240 long encoded queries, 05:00-05:20 |
| `benign-high-variance` | benign | 10.0.0.14 is a backup server whose 15-min volume varies 0.3x-1.7x |
| `benign-nightly-backup` | benign, flagged | Three days; 10.0.0.14 copies ~4 GB to the same offsite store every night 02:00-02:30. Reported every night, including the first (the first copy is far above the learning phase's population floor), as one finding that recurs; the evaluation (`label: benign_flagged`) pins that the detection layer reports it and leaves recognition to the investigation |
| `established-nightly-transfer` | anomaly | Seven days; established 10.0.0.13 copies ~4 GB to a never-seen destination at 02:00-02:30 on nights 3-7: volume, new destination and exfiltration on night 3; the volume finding recurs every night |
| `diurnal-night-transfer` | probe (no evaluation) | Four days; 10.0.0.13 sends 20x more by day than at night; ~1 MB per 15 min at 02:00-02:30 on night 4 (about 10x its night level, half its daytime level). No daytime window is reported (the first day is learned); the night transfer is reported with hour-of-day buckets and missed without them. Also one `suspected_beaconing` on 10.0.0.11 on day 3 from random sparse traffic, under investigation |
| `new-host-daytime-transfer` | anomaly | 10.0.0.13's first day: its first 06:00-hour activity, after the 3-hour warm-up, is ~4 GB to a never-seen destination: volume, new destination and exfiltration |
| `benign-data-gap` | benign | The sensor is silent 03:00-04:30 (a data gap, not quiet behaviour) |
| `port-scan` | anomaly | 10.0.0.11 tries tcp/23 on 3,000 addresses that never answer (one high finding); 10.0.0.12 tries 600 ports on one address that refuses them (one medium finding) |
| `suricata-port-scan` | anomaly | The same through the `suricata` preset: the address scan is the same finding; the refused port scan reads as answered (see "Data requirements") and shows up as one new destination |
| `outbound-flood` | anomaly | 10.0.0.13 opens 6,000 unanswered connections to one address in 5 minutes |
| `failed-connections` | anomaly | 10.0.0.12 tries one external address every 20 s for 5 h, unanswered: one finding, medium after 4 h. 10.0.0.11 gives up on a dead site after a dozen tries: nothing |
| `benign-monitoring-server` | benign | 10.0.0.14 polls 200 internal hosts every 5 minutes, six of them down; 10.0.0.13 syncs 3,000 small objects in 5 minutes, all answered |
| `benign-ntp-dns-client` | benign | 10.0.0.11 polls four public time servers every 64 s with one answer in five lost, tries unreachable pool addresses, and queries the resolver every 30 s |
| `suricata-exfil-burst`, `suricata-beaconing`, `suricata-dns-tunnel` | anomaly | The same generated scenarios as Suricata EVE JSON (flows and DNS queries) through the ingest `suricata` preset; same expectations, same finding keys and times as the Zeek forms |
| `zeek-native-exfil-burst` | anomaly | exfil-burst as Zeek JSON streaming logs (`_path`-tagged) through the ingest `zeek` preset |
| `suricata-ids-alerts` | anomaly | beaconing plus alerts with synthetic signatures (local sids from 9000000): 12 severity-1 alerts of one signature on 10.0.0.14 in 44 min (one finding) and one of another (a second finding); severity-2 alerts on the beaconing host (an `ids_corroborated_anomaly`); severity-2 and 3 alerts on a host without an anomaly (nothing) |
| `zeek-native-notices` | anomaly | benign-high-variance plus `SSH::Password_Guessing` twice in 30 min (one finding) and a `Scan::Port_Scan` on a host without an anomaly (nothing) |

The IDS rules were evaluated on synthetic alerts only, not on real Suricata or Zeek output or a
real rule set: what a severity-1 alert means depends on the deployment's rule set and its
classification configuration (Suricata's default: 1 high, 2 medium, 3 low). Alerts the IDS
blocked (`action: blocked`) are reported the same way.

## Through an OpenTelemetry Collector

`fixtures/mappings/zeek-filelog.otlp.json` is the pack-owned OTLP mapping (a copy of the
ingest crate's `network_security` preset; a test keeps them identical): Zeek JSON logs read by
the Collector `filelog` receiver, with a `json_parser` operator into record attributes, `ts`
parsed into the record time, and the raw body removed. `log.file.name` `conn.log` becomes
`network.flow`, `dns.log` becomes `dns.query`, with the same attributes and entities as the
JSON mappings. `otlp-exfil-burst` (anomaly) and `otlp-benign-data-gap` (benign) are the same
generated scenarios as Collector file-exporter output, one export request per minute, from one
`filelog` source (`otel-collector`); their evaluations expect the same findings.

## Investigation

`investigators/network-incident-investigator.yaml` is the pack's default investigator: model
role `investigator` (granted by `inference: investigator`), evidence only from SFD's own state
(scope `sfd`, granted by `evidence.query: sfd`: the host's entity history, related findings
and profile), instructions in `prompts/network-triage.txt`. It recommends forcing deeper
analysis at high severity and sampling 20 % of dismissals; the deployment decides both.

What it can establish: whether the host's own history and related findings support or weaken
the detectors' reading, and whether several independent signals concern the same host. What
it cannot: what was transferred or which process sent it (passive metadata, no payloads, no
endpoint telemetry), or anything about the destination beyond what SFD already observed. The
DNS tunnelling rule is mandatory: a model cannot dismiss it.

The `investigation:` blocks in `evaluations/exfil-burst.yaml` and `evaluations/dns-tunnel.yaml`
are contract tests of this wiring with a scripted model, not measurements of model quality.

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
when its own rules hold. The finding stays open at its severity and remains visible through
the API; outputs skip it unless they opt in. This pack's rules: `outbound-volume`,
`new-destination` and `new-destinations-summary` are eligible; `exfiltration` (a corroborated
composite), `beaconing`, `failed-connections` and `dns-tunnelling` (recurrence is what they
detect, so it can never be the reason to mark them), `port-scan` and `outbound-flood`,
`dynamic-dns`, `ids-alert` and `ids-corroborated-anomaly` (signature matches) say
`benign_disposition: never`. The investigator also lists `changes_for_entity`.

The investigators limit an investigation to 10 minutes of work (`limits.max_duration: 10m`): the deterministic
finding is delivered at once, and enrichment is worth having for about the time an on-call
engineer takes to pick a page up; a started model call always runs to its own timeout, and the
deployment's `investigations.max_duration` (default 120 s) and `duration_floor` govern the rest.

Deployment grants: the manifest requests `inference: investigator` and its `evidence.query`
scopes; the deployment decides, per pack.

- **Role:** map `investigator` in `inference.roles` (`investigator: {primary: {provider: ...,
  model: ...}}`) and grant it in `investigations.pack_roles` (the default `{"*":
  [investigator]}` does; explicit: `network-security: [investigator]`). Roles starting with `sfd-` are
  the escalation stages' and are refused at load in any manifest, investigator or monitor.
- **Scopes:** Its only scope is `sfd`, which the default `investigations.pack_scopes` (`{"*": [sfd]}`) already grants; an explicit entry is `network-security: [sfd]`. The built-in `sfd` query provider must stay enabled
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
For `outbound-volume` on this pack's fixtures the population median is about 300 KB per host
per 15 min on the 8-hour fixtures (60-100 KB on the multi-day ones), so the floor is about
30 MB per 15 min (about 2.9 GB a day): a new host can be taught that much unreported by the
volume detector during its first day; the new-destination and exfiltration detectors are not
affected by learning. The exfiltration fixtures (600 MB per 15 min, 2,000x the median; 4 GB
copies, over 20,000x) are reported during learning. The factor stays at 100: the benign
fixtures already reach 80x the median (a backup server) and 28x (a diurnal host by day), so a
lower factor would report legitimately heavy new hosts during their first day.

The investigator also lists the knowledge capabilities (`knowledge_lookup`, `technique_lookup`,
`vulnerability_lookup`, `asset_lookup`, `similar_cases`, `runbook_for`); they are offered only when the
deployment has a `knowledge` section with sources that can serve them.
