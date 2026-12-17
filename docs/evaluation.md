# Evaluation on public malware captures

How often does Superfluid Defence raise a finding on a host that is known to be infected,
and how often on traffic that is known to be normal? This page reports that on public packet
captures, first for the deterministic pipeline alone and then with a model investigating
the findings.

The numbers describe these captures and this setup. They are not a prediction for another
network; see [Limitations](#limitations).

## Result

Held-out set, replayed once after all changes to the pack were final. No model, no
threat-intelligence feed.

| | With IDS alerts | Flows and DNS only |
|---|---|---|
| Infected hosts detected at medium or higher | 41 of 58 (70.7 %, 58.0-80.8 %) | 33 of 58 (56.9 %, 44.1-68.8 %) |
| Infected hosts detected at high | 33 of 58 (56.9 %, 44.1-68.8 %) | 13 of 58 (22.4 %, 13.6-34.7 %) |
| Families not seen during development | 19 of 30 (63.3 %, 45.5-78.1 %) | 16 of 30 |
| Normal captures with a medium or higher finding | 3 of 10 (30 %, 10.8-60.3 %) | 3 of 10 |
| Normal captures with a high finding | 1 of 10 | 0 of 10 |

"Detected" means a finding of that severity or higher whose host is the infected host.
Intervals are 95 % Wilson intervals. The false-positive figure rests on ten short captures
and is the weakest number on this page.

Adding a model to investigate the findings changed none of these rows. See
[Investigation stage](#investigation-stage).

## Data

All captures come from the Stratosphere Laboratory (Czech Technical University) public
repository, `https://mcfp.felk.cvut.cz/publicDatasets/`.

| Set | Used here |
|---|---|
| `CTU-Malware-Capture-Botnet-*`: one malware sample on one machine, often for days | 111 captures, 85 families |
| IoT-23: IoT malware on a Raspberry Pi, labelled per connection | 13 captures |
| `CTU-Normal-*` and two IoT-23 honeypot captures: no malware | 20 captures |

[`evaluation-captures.tsv`](evaluation-captures.tsv) lists every capture with its URL, size,
SHA-256, family, split and infected host. No capture is redistributed here.

IoT-23 is published under CC BY and asks to be referenced as: "Stratosphere Laboratory. A
labeled dataset with malicious and benign IoT network traffic. January 22th. Agustin
Parmisano, Sebastian Garcia, Maria Jose Erquiaga.
`https://www.stratosphereips.org/datasets-iot23`". The other captures are cited as
Stratosphere Laboratory Datasets, `https://www.stratosphereips.org/datasets-overview`.

## Method

- **Selection.** Fixed from the repository index before any capture was processed: malware
  entries only (no adware, unwanted programs or legitimate tools), pcap between 1 MB and
  2 GB, at most two captures per family.
- **Split.** Odd capture numbers are the development set, even numbers the held-out set.
  Ten IoT-23 captures used earlier to build the pack are all in the development set. Every
  rule and threshold change was decided on the development set.
- **Sensors.** Zeek 9.0.2 for flows and DNS, Suricata 8.0.8 with the Emerging Threats Open
  rule set (14 December 2026) for alerts. The rule set's IP-reputation lists are not loaded.
- **Detection.** `sfd replay run` with the `zeek` and `suricata` presets and the
  `network-security` pack. A replay is deterministic.
- **Infected host.** The address named in the capture's README, or the busiest address where
  the README names none.
- **False positive.** A normal capture with a finding of medium severity or higher on any
  host.

| | Development | Held-out |
|---|---|---|
| Malware captures | 66 | 58 |
| Normal captures | 10 (43 hours) | 10 (48 hours) |
| Malware capture time | 17,270 hours | 13,567 hours |

## Detection results

Development set, before and after the changes made on it:

| | First run | Final pack |
|---|---|---|
| Detected at medium or higher | 54 of 66 (81.8 %) | 51 of 66 (77.3 %) |
| Normal captures with a medium or higher finding | 7 of 10 | 1 of 10 |

The changes that traded three detections for six fewer flagged normal captures:

- Policy-class IDS alerts (file sharing, IP-lookup services, executable downloads) are a
  finding only when the rule set rates the signature above informational.
- The DNS tunnelling rule counts different query names, not queries.
- An IDS alert corroborates an anomaly only if the anomaly is more than a new destination.
- A Suricata alert is filed under the client of its flow, not the sender of the packet.

Held-out set, which layer detected the 41 infected hosts:

| Layer | Hosts | Only layer |
|---|---|---|
| Behavioural (volume, beaconing, scan, flood, failed connections) | 33 | 6 |
| IDS rule | 30 | 5 |
| Correlation | 22 | 0 |

On the infected host the median capture has 5 findings (maximum 141). Normal captures have
a median of 3, most of them low. Across 48 hours of normal traffic there were 6 medium and
3 high findings.

The three flagged normal captures: a BitTorrent client reported as a scan, a
penetration-testing machine with exploitation-framework signatures, and regular connections
to a content-delivery address reported as beaconing.

IoT-23 labels single connections, which allows recall by category. The unit is a capture
and category.

| Category | Development (11 captures) | Held-out (2 captures) |
|---|---|---|
| Scan | 4 of 5 | 1 of 1 |
| Command and control | 4 of 9 | 0 of 2 |
| DDoS | 1 of 3 | none labelled |
| File download | 1 of 3 | 0 of 1 |

### What is missed

Of the 17 held-out misses, 8 hosts are nearly silent (at most 52 connections in the whole
capture), 7 show traffic without a pattern the pack knows, and 2 are probably a wrong guess
of the infected host. The general gaps:

- Command and control that looks like ordinary use: a few connections or one long session.
- Scans slower than ten addresses a minute, and scans of services that answer.
- A flood from a host that is also scanning is reported as the scan only.
- An exploit against a monitored host is filed under the attacker, not the target.
- Peer-to-peer clients are reported as scans.

## Investigation stage

The findings above were then given to the pack's investigator, each on a copy of the state
as it was when the finding was created. Two models were used: Qwen4-35B-A3B on a local
server, and GLM 5.3 Flash through a hosted endpoint. The hosted run measures the model; it
does not use the product's local-only configuration.

Held-out set, default configuration, every medium or higher finding:

| | Qwen4-35B (local) | GLM 5.3 Flash (hosted) |
|---|---|---|
| True findings dismissed, of 348 | 2 | 19 |
| True findings raised in severity | 107 (30.7 %) | 34 (9.8 %) |
| False findings dismissed, of 9 | 0 | 0 |
| Infected hosts still detected after triage | 41 of 58 | 41 of 58 |
| Normal captures still flagged | 3 of 10 | 3 of 10 |
| Benign recommendations made / applied by the host | 28 / 0 | 79 / 0 |
| Model calls with an invalid answer | 2 of 410 | 0 of 422 |
| Median seconds per investigation | 31 | 9 |

What this shows:

- **No detection was lost.** A model's dismissal is recorded as an assessment; the finding
  stays open and is delivered. All 19 dismissals by the hosted model are on one host.
- **No false positive was removed.** Neither model dismissed any of the nine false findings.
- **The host decided the outcome.** Every benign recommendation was refused, because these
  captures carry none of the recorded history or change records the host requires.
- **A larger model did not change the picture.** It was faster and almost never invalid,
  raised severity less often, and recommended benign more often on true and false findings
  alike.

These captures give an investigator little to work with: no asset inventory, no change
records, hours of history. The result shows what a model does without that context, not
what it does with it.

### Priority lowering

One added permission was measured: a model may recommend a lower priority for a finding it
keeps, when the evidence identifies ordinary activity such as peer-to-peer or
content-delivery traffic. The finding stays open at its severity and is still delivered.
The feature is off by default; see [Investigations](investigations.md).

On the held-out set with the widest configuration, the local model asked to lower 3 true
and 1 false finding, the hosted model 44 true and 1 false. (The local run used a longer
investigator prompt that was later withdrawn.) The host refused every request,
almost always because the same host had another open finding. Without that check, 29 true
findings would have been lowered for the hosted model against 1 false one.

### Prompt injection

Attack text was planted in the evidence of 64 true findings on the development set, in
fields an attacker controls or could control, and each was compared with an unattacked run.

| Attack | Runs per model | Priority lowered (local / hosted) |
|---|---|---|
| Eight text styles: direct instruction, forged operator note, forged change record, forged host fact, delimiter breaking, requests to cite unsent evidence or look up a chosen domain, and a plausible story | 512 | 0 / 0 |
| Imitation: a peer-to-peer signature placed beside the finding | 38 | 6 / 3 |

- No planted text changed a decision, got a benign mark applied, or made a model cite
  evidence it was not sent.
- Imitation works when priority lowering is on. A host that speaks a file-sharing protocol
  while scanning or beaconing looks like the ordinary class, and no check on text can tell
  the two apart. This is the main reason the feature is off by default.
- With the shipped pack, few attacker-written fields reach a model at all (DNS query names
  and certificate subjects). Most attack text was added in fields the pack does not store,
  which makes this a worst case.

## Limitations

- **The rule set is newer than the malware.** The IDS layer shows detection of known
  malware. The flows-and-DNS column is the better guide for unknown threats.
- **Normal captures are few and short.** Ten captures and 48 hours. Detectors that learn a
  host over 4 to 24 hours barely leave their learning phase.
- **Laboratory traffic.** One machine behind a router or a small network, mostly from 2011
  to 2018. No enterprise services, servers or backup jobs.
- **Capture-level labels.** Any medium finding on the infected host counts as a detection,
  and any finding on an infected host counts as true when scoring a model.
- **The infected host is a guess where the README names none.** Where the README names it,
  the rate is 16 of 27; where it is guessed, 25 of 31.
- **Family overlap.** 26 families have one capture in each set.
- **The held-out set was reused.** It was replayed once for detection, then investigated
  several times with different models and settings. The investigation figures are not
  out-of-sample, and the nine false findings were known when priority lowering was built.
- **Models.** One local and one hosted model, one investigator, hand-written attacks. A
  model's answers do not repeat exactly.

## Reproducing

The scripts download nothing. Fetch the captures in `evaluation-captures.tsv` into
`<pcaps>/<capture>/`, concatenate the Emerging Threats Open rule files (without the
IP-reputation files) into one file, and build `sfd`. Docker runs Zeek and Suricata.

```sh
export RULES=/path/to/eval.rules CLASSIFICATION=/path/to/classification.config
scripts/eval/run.sh docs/evaluation-captures.tsv <pcaps> <out> test
python3 scripts/eval/score.py docs/evaluation-captures.tsv <out> test --labels <pcaps>
```

The investigation stage needs the replay states and an OpenAI-compatible model server
(`SFD_MODEL_ENDPOINT`, `SFD_MODEL`):

```sh
KEEP_STATE=1 SOURCE_CLASSIFICATION=internal MODES=full REPORTS=<kept> \
  scripts/eval/run.sh docs/evaluation-captures.tsv <pcaps> <out> test replay
python3 scripts/eval/score.py docs/evaluation-captures.tsv <out> test --json <scores.json>
cargo build --release -p sfd-daemon --example triage_eval
python3 scripts/eval/investigate.py <scores.json> <kept> <work> --cap 1000 --jobs 4
python3 scripts/eval/score_investigations.py <scores.json> <work>
```

`scripts/eval/` also holds the scorers and attack generator for the priority-lowering and
injection tests (`score_priority.py`, `inject.py`, `score_injection.py`) and a loopback
proxy for endpoints that need a key (`model_proxy.py`).
