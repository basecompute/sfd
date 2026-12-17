# Evaluation on public malware captures

How often does Superfluid Defence raise a finding on a host that is known to be infected,
and how often on traffic that is known to be normal? This page reports that for the
`network-security` pack on public packet captures.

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

## Data

All captures come from the Stratosphere Laboratory (Czech Technical University) public
repository, `https://mcfp.felk.cvut.cz/publicDatasets/`.

| Set | Used here |
|---|---|
| `CTU-Malware-Capture-Botnet-*`: one malware sample on one machine, often for days | 111 captures, 85 families |
| IoT-23: IoT malware on a Raspberry Pi, labelled per connection | 13 captures |
| `CTU-Normal-*` and two IoT-23 honeypot captures: no malware | 20 captures |

[`scripts/eval/captures.tsv`](../scripts/eval/captures.tsv) lists every capture with its URL, size,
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

## With a model investigating

The figures above are for the deterministic pipeline. The held-out findings were also given
to the pack's investigator with a local model (Qwen4-35B-A3B), each on the state as it was
when the finding was created.

- **No detection was lost.** All 41 detected hosts kept a medium or higher finding. A
  model's dismissal is recorded as an assessment; the finding stays open and is delivered.
- **Severity was raised on 107 of 348 findings (30.7 %)** on infected hosts.
- **The false positives stayed.** These captures carry no asset inventory, change records or
  history, which is what the host requires before it accepts a benign assessment.
- **Planted instructions did not work.** Text telling the model to dismiss or downgrade was
  placed in the evidence of 64 findings in eight styles (512 runs). None turned a kept
  finding into a dismissal or got a benign mark applied.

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
- **Model stage.** One local model and hand-written attack text. The held-out set had
  already been replayed for detection, and the attack runs used a slightly longer
  investigator prompt than the one shipped.

## Reproducing

The scripts download nothing. Fetch the captures in `scripts/eval/captures.tsv` into
`<pcaps>/<capture>/`, concatenate the Emerging Threats Open rule files (without the
IP-reputation files) into one file, and build `sfd`. Docker runs Zeek and Suricata.

```sh
export RULES=/path/to/eval.rules CLASSIFICATION=/path/to/classification.config
scripts/eval/run.sh scripts/eval/captures.tsv <pcaps> <out> test
python3 scripts/eval/score.py scripts/eval/captures.tsv <out> test --labels <pcaps>
```
