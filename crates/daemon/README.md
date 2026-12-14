# sfd-daemon

The `sfd` binary: the runtime host (sources, pipeline, intel stage, finding engine, delivery,
investigations and inference), the API and dashboard listener, and the operator CLI.
`examples/sfd.example.yaml` is an annotated configuration; `sfd config check -c FILE`
explains what a configuration activates.

## Commands

| Command | What it does |
|---|---|
| `sfd run -c FILE [--exit-with-parent]` | Runs the daemon. SIGINT/SIGTERM stop it within `runtime.shutdown_drain` (a second signal exits at once, code 130); SIGHUP re-reads the API's TLS certificate. `--exit-with-parent` shuts it down when the process that started it exits (supervisors, wrapper scripts). |
| `sfd config check -c FILE [--file] [--offline]` | Checks the active configuration (the stored revision when it is authoritative), or the file with `--file`. Contacts configured model servers with read-only capability requests unless `--offline`. |
| `sfd config adopt-file -c FILE` / `sfd config export -c FILE [--output F]` | Make the file the active revision / write the active revision as YAML. |
| `sfd users create-admin -c FILE --username U` | First administrator (password from a no-echo prompt or stdin). |
| `sfd users setup-token -c FILE` | Prints the first-run setup token from `<data>/setup-token` (0600, written by a daemon started while no user exists; never logged). Exit 5 when there is none. |
| `sfd tokens create -c FILE --name N --scope S [--source ID]... [--expires-days D \| --never-expires]` / `list` / `revoke` | Service tokens (secrets shown once). An ingest token must name the sources it may push to (`--source`, repeatable); every token expires (default 90 days, at most 730) unless `--never-expires` (audited). `list` warns about unbound (legacy) ingest tokens. |
| `sfd findings ...`, `sfd deliveries ...`, `sfd outputs test ...`, `sfd packs list` | Operations, on the active configuration. |
| `sfd changes list -c FILE [--limit N]` | The stored change records (operational context from `ops.change` events), latest window end first, and whether each one's source is trusted for context now. Read-only; safe while the daemon runs. |
| `sfd knowledge list\|status\|import\|refresh\|lookup ...`, `sfd knowledge facts list\|add\|confirm\|reject\|remove ...`, `sfd cases list\|show ...` | Knowledge sources, environment facts and case memory (see "Knowledge sources and case memory"). Safe while the daemon runs. |
| `sfd incidents list -c FILE [--limit N]` / `sfd incidents show <incident-or-finding-id> -c FILE` | Incidents: related open findings the host linked (see "Incidents"). Read-only; safe while the daemon runs. |
| `sfd packs check -c FILE` | Loads every installed pack with ALL its files (fixtures, evaluations) and compiles the enabled ones; exit 3 on any failure. `sfd run`, revision validation, `config check` and `packs list` open only the ENABLED packs, each from the directory named after its id, without evaluation material (`PackSet::load_enabled_runtime`): an installed but disabled pack is listed by directory name only and never opened, so a broken, oversized or hostile one (even one claiming an enabled pack's id) cannot stop or slow a start. A directory whose manifest id differs from its name is refused; an enabled pack without its directory is an error ("enabled pack X is not installed"). Every pack document is bounded (1 MiB, 100,000 YAML nodes counting alias expansion, nesting depth 64). |
| `sfd demo --port N --data-dir D [--packs-dir P] [--superfluid] [--exit-with-parent]` | A loopback-only daemon with seeded demo data (password from `SFD_DEMO_ADMIN_PASSWORD` or stdin). |
| `sfd backup create -c FILE [--output DIR]` / `verify DIR` / `restore DIR -c FILE [--force]` | Backups (see "State: backups, retention, quotas, audit integrity"). |
| `sfd retention plan -c FILE [--tenant T]` | What each data class would delete now (dry run). |
| `sfd purge tenant T -c FILE [--confirm T] [--include-audit] [--reason R]` / `purge entity TYPE/ID -c FILE [--confirm TYPE/ID] [--include-derived] [--tenant T] [--reason R]` | Deletion on request, with a typed confirmation. |
| `sfd db check -c FILE` | Integrity check, every audit chain verified with the configured key, the exported anchors, storage usage. Exit 1 integrity failure, 4 audit chain or anchor mismatch. |
| `sfd replay run -c FILE (--archive F... \| --capture F... \| --manifest F) [--from T] [--to T] [--out R.json] [--deployment-id ID] [--allow-warnings]` / `sfd replay compare A.json B.json` | Replays recorded input through the configured pipeline in an isolated sandbox, and compares two replay reports (see "Replay"). |

## Configuration precedence

The file seeds revision 1. Once a revision is committed through the API, the stored revision
is authoritative: the daemon and every operational command use it, and a file that differs is
reported ("configuration file differs from active revision N"). `sfd config adopt-file` makes
the file current again.

## Returned findings (alert-loop prevention)

Deliveries carry an origin marker (deployment id, finding id, revision). A record coming back
through any source with this deployment's marker is a *claim*, never trusted as such: it is
verified against the outbox's delivery records (the claimed finding and revision must have
been delivered by this deployment), reconciled at most once per (finding, revision, source),
and recorded as `finding.echo` in the audit log. Records of event kinds an enabled pack
consumes still reach detection even with a marker, so a forged marker cannot hide telemetry.

A destination may report a status change in the echo:

* webhook / JSON / JSONL records: top-level `"sfdexternalstatus": "acknowledged" | "resolved"`;
* OTLP log records: the attribute `sfd.external.status` with the same values.

The change is applied through the same revision-checked path as any external update,
attributed to the sink that delivered the claimed revision; a claim for a revision the
operator has since moved past is ignored (stale). Health shows the counters
(`reconciliation`: verified, unverified, duplicates, applied, stale, errors, status_refused,
held_for_confirmation, replays, unauthenticated, refused_aggregated).

Bounded by construction: a claim matching no delivery is checked on a
read connection and writes nothing. A status's proof is verified BEFORE any durable write, and
only a verified `sfdstatusnonce` becomes part of the idempotency key. A refused status (no or
invalid proof, a source that does not accept status, no revision, a replayed nonce) is recorded
(`finding.echo` with `external_status_refused`) at most once per 15 minutes per (finding,
revision, source), with `refused_since_last_record`; the refusals in between write nothing and
take no write lock (counted in `status_refused` / `replays` and `refused_aggregated`). Every
marker expires: echo markers (`sfd.reconcile/v1`) after 7 days, refusal windows after 15
minutes, accepted nonces (`sfd.reconcile.nonce/v1`) after 24 hours (a signature verifies only
within 5 minutes of its time, so a replay stays refused for as long as it could succeed);
each reconciliation write deletes a bounded batch of expired markers (and of markers written
before they expired).

## Intelligence plane

No `inference` section: no model calls at all, findings stay `analysis_state: not_requested`.
`inference` without `escalation`: triage only. Hosted inference needs every condition
configured (an enabled external-hosted provider, `runtime.network_mode: external`, an egress
allowlist entry, a policy allowing it, escalation permitting hosted stages with a budget).

One inference gateway serves the whole process: a reconfiguration activates it with the new
revision and its egress guard (provider health and discovery kept) and hands its escalation-
grant minter to the new runtime's orchestrator (`Orchestrator::rebuild`).

Deployment grants (what a pack's README "Deployment grants" asks for; `sfd config check`
prints, per enabled pack, whether each is given and names what is missing):

* `inference.roles`: a role a pack's manifest requests (`inference: investigator`) must be
  mapped to a provider and model.
* `investigations.pack_roles`: the roles each pack's investigators may name, by pack id
  (`"*"`: every pack without its own entry). Default `{"*": [investigator]}`. The escalation's
  `initial_role` is always usable; names starting with `sfd-` are the escalation stages'
  reserved roles and are never grantable.
* `inference.gate_only_roles`: roles (besides the reserved `sfd-esc-*`) callable only with an
  escalation grant, i.e. only by escalation stages, never by a pack's investigator directly.
* `investigations.pack_scopes`: the evidence scopes each pack's investigators may query, by
  pack id (`"*"` for the rest). Default `{"*": [sfd]}`; `metrics` and every connector scope
  must be granted (e.g. `compute-infrastructure: [sfd, metrics]`: without it the compute
  pack's investigator does not resolve). The built-in `sfd` scope shows an investigator only
  its own pack's observations and findings plus the signals granted by
  `packs.cross_pack_reads`; `investigations.builtin_full_visibility: true` (default false)
  lets the deployment-level investigator (no pack) see every pack's.
* Evidence scopes must also be served: `sfd` by the built-in query provider
  (`investigations.query.builtin`, default on); any other scope (compute's `metrics`) by an
  enabled `type: prometheus` query source (`builtin_scope`, or a query template's `scope`).
* `packs.rule_limits: {max_cost: ..., max_iterations: ..., ...}`: the
  deployment's ceiling on every pack's CEL/Sigma rule limits (`sfd_rules::Limits`; keys not
  given keep the rules crate's defaults, values above its hard ceilings are refused). A pack's
  `limits:` may lower a value, never raise it: a higher one is lowered to the ceiling, and a rule
  set that no longer loads under it fails the compile, reported on `packs.rule_limits`. Unset, it
  is the defaults and is left out of the recorded document. `sfd config check` prints the
  effective ceiling. Raising it is resource exposure, not data exposure, so it is not widening.
* `packs.cross_pack_reads: {<reader pack>: [<signal>, ...]}`: lets a correlator of the reader
  pack consume those signals of other packs (administrator only; without it a cross-pack read
  is a load error). The same grants go to the intelligence stage (a correlator receives only
  its own pack's observations plus the granted signals of the named producers) and to the
  investigations (what a pack's investigators may see of other packs in SFD's own state).
  Every signal a pack emits is in its own `<pack>.` namespace.

## Operational context and the likely-benign disposition

A small local model cannot recognise harmless activity unless it is given the deciding facts,
and it has no safe way to say so. SFD gives it both, with every rule in host code.

**Host facts in the packet.** For each investigated finding the host computes, from the store
(no model, no wall clock), a *recurrence* fact: how often the same signal was observed on the
same entity in the lookback, on how many distinct days, on how many of them at this time of
day, whether the destination and the magnitude match the earlier ones, and what became of the
earlier findings with the same dedupe key. And it lists the *change records* that name the
entity and overlap the window. Both are host-authored packet parts (`k1`, `g1..`); a claim of
the same kind in telemetry is untrusted text and shows nothing.

**Change records** are ordinary events of kind `ops.change` pushed through an existing source
(for example the HTTP source your CI/CD posts to):

```json
{"change_id": "CHG-2210", "change_kind": "deployment",
 "entities": [{"type": "inference_node", "id": "node-4"}],
 "selectors": [{"type": "host", "id_prefix": "web-"}],
 "start": "2026-12-02T13:00:00Z", "end": "2026-12-02T13:30:00Z",
 "description": "rolling model update r41 -> r42", "recorded_by": "ci/pipeline-77"}
```

Only a source marked `trusted_for_context: true` creates them (default false; turning it on
is a confirmed change, because whoever can write change records can make activity look
planned). `ops.change` events from any other source are ignored for this purpose and counted
(`sfd_context_change_events_ignored_untrusted_total`, health problem
`context.untrusted_change_records`). A record must name what it affects (exact entities, or a
type with an id prefix of at least 3 characters; there is no "everything" selector), last at
most 7 days, and its text is neutralised and bounded. At most 5,000 records are kept per
tenant (the earliest-ended are evicted); they belong to the `observations` data class and
expire with `retention.observations`. `sfd changes list -c FILE` prints them and whether each
one's source is trusted by the configuration in effect. Investigators may also query them
(`changes_for_entity`, built-in scope `sfd`).

**The disposition.** A model stage may add `disposition: {kind: likely_benign, fact_refs:
[...]}` to a `dismiss` or `emit_finding` answer, naming host facts of its packet. The host
honours it only if all of this holds (`sfd_investigation::disposition`):

1. `investigations.benign_disposition.enabled` (default true);
2. the decision is one the host applies (not overridden by a mandatory rule or a forced
   escalation) and the finding is eligible: not from a mandatory rule, not critical, open, and
   none of its observations came from a rule that is never eligible (a rule marked
   `benign_disposition: never`, a `known_condition` rule such as an IDS signature or an
   intelligence match, or a correlated composite; a pack rule can opt a composite in with
   `benign_disposition: eligible`, as monitors do by default);
3. a named host fact, recomputed at decision time, supports it: at least `min_occurrences`
   earlier observations on at least `min_distinct_days` distinct days, that many at this time
   of day (`time_of_day_tolerance`), the same destination where observations carry one, a
   magnitude within `magnitude_factor` of the earlier median, and no earlier finding with the
   same dedupe key confirmed as a true positive; or a change record from a source trusted
   now, no longer than `max_change_window`, covering the entity and overlapping the window;
4. nothing contradicts it: no other destination on the same finding, and no other open
   finding on the same entity in the same window.

When honoured the finding **stays open at its severity**. It gains a typed, audited
`disposition` (which stage and model recommended it, the host fact, when), its `priority`
becomes `low`. Delivery does not change at that point: a model's recommendation alone never
silences an output. Once an operator confirms the disposition (`confirm_disposition`),
outputs stop receiving the finding unless they set `deliver_likely_benign: true`.
An output that already tracks the finding (it was delivered before the investigation
finished) still receives the one revision that records the disposition, and its resolution.
The finding is fully visible through the API. A later observation that breaks a rule (a
mandatory rule, critical severity, an ineligible rule, another destination, a magnitude
outside the factor, another time of day, activity outside the change window) clears it in a
new revision delivered as `finding.updated` with the reason; an operator can confirm or
clear it (`PATCH /v1/findings/{id}` with `confirm_disposition` / `clear_disposition`). A
refused recommendation is recorded (counter and step note) and the finding proceeds as
before. A model can never close a finding or lower its severity this way.

```yaml
investigations:
  benign_disposition:
    enabled: true
    lookback: 30d                # 1d..90d
    min_occurrences: 5           # >= 3
    min_distinct_days: 5         # >= 3
    time_of_day_tolerance: 1h    # 1m..3h
    magnitude_factor: 2.0        # 1.0..4.0
    change_records: true
    max_change_window: 24h       # 1m..7d
sources:
  - id: ci
    type: http
    trusted_for_context: true    # default false
outputs:
  - id: local-workflow
    deliver_likely_benign: false # default
```

Because an honoured disposition keeps a finding away from outputs, **enabling it, loosening
any threshold, accepting change records, raising `max_change_window` or `lookback`, and
trusting a source for context all need `confirm_egress_widening`** like a widening does (kinds
`benign_disposition_enabled`, `benign_disposition_loosened`, `context_source_trusted`);
`deliver_likely_benign: true` widens an output's routing. `sfd config check` prints the
thresholds in effect and warns about every trusted source.

Metrics: `sfd_investigation_events_24h{counter="disposition/recommended" | "disposition/honoured"
| "disposition/honoured/<basis>" | "disposition/refused" | "disposition/refused/<reason>" |
"disposition/not_recommended"}`, `sfd_findings_dispositions_cleared_total`, and the
`sfd_context_change_*` counters. Health: `investigation.dispositions_refused` (info) when at
least 10 recommendations in 24 h were made and more than three in four were refused.

**Compatibility.** The change-record tables come with migration 0018; a binary without that
migration refuses the migrated database. A finding without a disposition reads as
`priority: normal`, and stored findings are not re-evaluated. The feature is on by default,
so a newly investigated finding with enough recurrence history can be marked and, once an
operator confirms the mark, withheld from outputs; set
`investigations.benign_disposition.enabled: false` to turn it off. No source is trusted for
context until you say so. Findings carry the optional fields `disposition` and `priority`
(also as revision field names), which a binary without them cannot read.

## Knowledge sources and case memory

Investigations can ask what is known about the things in an incident, and what happened the
last time something similar was seen. Nothing here is on unless you write a `knowledge`
section, and by default nothing in it leaves the machine.

### Sources and modes

```yaml
knowledge:
  sources:
    - {id: attack, kind: mitre_attack, path: /var/lib/sfd/knowledge/enterprise-attack.json}
    - {id: kev, kind: cisa_kev, path: /var/lib/sfd/knowledge/known_exploited_vulnerabilities.json}
    - {id: assets, kind: asset_inventory, path: /var/lib/sfd/knowledge/assets.csv}
    - {id: facts, kind: environment_facts}
    - {id: runbooks, kind: runbooks, path: /var/lib/sfd/knowledge/runbooks}
```

| Kind | What it holds | Modes |
|---|---|---|
| `mitre_attack` | STIX bundle: techniques, tactics, mitigations | local |
| `cisa_kev` | Known Exploited Vulnerabilities catalogue (JSON) | local, live, local_then_live |
| `cve` | CVE JSON 5 records or an NVD 2.0 document; a file or a directory of `.json` | local, live, local_then_live |
| `indicator_feed` | IPs, domains, hashes, URLs: CSV, JSON, or one per line, with a column mapping (`format`) | local, live, local_then_live |
| `http_lookup` | Any lookup API, wired by configuration (URL template, method, secret header, JSON pointers) | live |
| `asset_inventory` | entity to owner, role, criticality, environment, tags (CSV or JSON) | local, live, local_then_live |
| `environment_facts` | operator-written statements about an entity or an id prefix | local |
| `runbooks` | Markdown with YAML front matter, or YAML; matched by finding type, tag, then pack | local |

`mode` is per source and defaults to `local`:

* **`local`**: the daemon answers from a dataset in its own store. Load it with
  `sfd knowledge import <source> <file>`, or set `path` (re-read every `refresh`, default
  24h) or `url` (downloaded every `refresh`). A download is one GET of the configured URL,
  with the source's secret header if it has one; nothing about any investigation is in it.
* **`live`**: each lookup asks the provider, when an investigator asks.
* **`local_then_live`**: the local dataset first; the provider only on a local miss.

`http_lookup` exists only as an API, so it is disabled until you write `enabled: true`.
No vendor is built in: a reputation service is an `http_lookup` (or `indicator_feed` /
`cve` / `cisa_kev` with a `lookup` section).

```yaml
    - id: reputation
      kind: http_lookup
      enabled: true
      mode: live
      max_classification: internal
      lookup:
        url_template: "https://reputation.example.org/v1/{kind}/{indicator}"
        method: GET            # or POST: the body is {"indicator": "...", "kind": "..."}
        kinds: [ip, domain, sha256]
        found: /data/known     # JSON pointer; false, null, 0, "" and [] mean "not known"
        fields: {score: /data/score, verdict: /data/verdict}   # only these are kept
        not_found_status: [404]
      header: {name: X-Api-Key, secret: secret://reputation-key, prefix: ""}
```

### What a live lookup sends

One request to the template's host: the URL with `{indicator}` (percent-encoded) and
`{kind}` filled in, `accept: application/json`, `user-agent: sfd-knowledge`, the configured
secret header, and for `POST` the two-member JSON body above. Nothing else: no finding
text, no other entity, no investigation or tenant identifier.

What is never sent:

* an indicator taken from data classified above the source's `max_classification` (default
  `public`, so with the default nothing derived from internal telemetry is sent; the result
  is `withheld`, reason `above_ceiling`);
* to an external kind: private, loopback, link-local, carrier-NAT and unique-local
  addresses, single-label host names and names under `.local`, `.internal`, `.lan`,
  `.corp`, `.home`, `.intranet` and similar (`withheld`, `internal_indicator`).
  `knowledge.never_send: {domain_suffixes: [...], cidrs: [...]}` adds your own domains and
  ranges. There is no setting that removes a built-in exclusion. An `asset_inventory`
  source is your own system and is asked about your own entities;
* anything a model made up. A model stage may select an indicator but cannot supply one:
  the host looks up only indicators it found itself in the investigation's finding,
  observations and evidence. A request for any other string is refused
  (`indicator_not_in_evidence`), counted and audited by keyed hash, and nothing is sent. An
  indicator that telemetry itself contains can be looked up; if an attacker controls that
  telemetry, the provider learns only what the attacker wrote.

Changing a source to `live` or `local_then_live`, enabling one that sends, raising
`max_classification`, adding or changing a `url` or `lookup.url_template`, adding indicator
kinds, changing `ca_file`, adding a `path`, lowering a source's `classification` label, or
removing a `never_send` entry is a widening: the API requires `confirm_egress_widening`, and
`adopt-file` and start-up audit it, exactly as for a new output. Destinations go through the
same egress policy as outputs: the host must be in `egress.allow` (and a public one needs
`runtime.network_mode: external`); a secret header needs a `secrets.grants` entry with
consumer `knowledge:<source id>`. `path` is confined like a `jsonl` source's path (the
deployment directory or `runtime.source_directories`; no symbolic links).
`sfd config check` prints, per source, the mode, each destination, what is sent to it, the
ceiling and the dataset's freshness.

### Limits and failure

| Setting (per source) | Default |
|---|---|
| `cache_ttl` / `negative_cache_ttl` (live answers and "not known" answers, kept in the store) | 24h / 1h |
| `rate_limit.per_minute` | 30 |
| `breaker: {failures, cooldown}` (consecutive failures that stop lookups; then one trial) | 5, 5m |
| `timeout` / `connect_timeout` | 5s / 3s |
| `max_response_bytes` (a larger live answer is an error) | 256 KiB |
| `max_dataset_bytes` / `max_records` (a larger dataset is refused whole) | 64 MiB / 200000 |
| `knowledge.limits.live_lookups_per_investigation` (per day) | 8 |
| `knowledge.limits.indicators_per_request` | 4 |

A provider that is down, slow, refused by egress, or answers with an error, an oversized or
a malformed body never fails an investigation. The lookup's result is `unavailable` with a
reason code, stated to the model as saying nothing about the indicator; failures are never
cached. Everything read from outside (datasets and answers) is parsed strictly, cut to fixed
sizes, neutralised like telemetry text, and reaches a model inside a part marked
`untrusted`. Redirects are not followed.

Every lookup that reaches the live path is audited as `knowledge.lookup`: source, indicator
kind, `indicator_hmac` (HMAC-SHA-256 with a per-deployment key kept in the store), the
investigation, and the result (`hit`, `miss`, `error`, `withheld`, `cached`, `rate_limited`,
`unavailable`). The indicator itself is written only when its data is public or internal.
Local lookups send nothing and are not audited.

Health problems: `knowledge.source_stale` (a dataset never loaded, or older than three
refresh intervals), `knowledge.source_unreachable` (failing, breaker open, or refused by
egress), `knowledge.lookups_withheld` (lookups withheld in the last hour). Metrics:
`sfd_knowledge_lookups_total{source,result}`, `sfd_knowledge_loads_total{source,result}`,
`sfd_knowledge_breaker_trips_total{source}`.

### Case memory

When an investigation finishes, and when a finding is closed or given operator feedback,
the store writes one compact case per finding: type, pack, signal types, entities,
indicators found in its evidence, the investigation's conclusion, the operator's verdict,
the finding's disposition, and links to the finding and investigation. This happens in the
store whether or not a `knowledge` section exists (`knowledge.cases.enabled: false` turns
it off).

A case's weight is the **operator's verdict** only: the latest feedback that is not
`unsure` (`true_positive`, `benign`, `false_positive`), else an operator's confirmation of a
likely-benign disposition (`benign`), else an operator closing the finding as a false
positive. The investigation's conclusion is stored as *model conclusion, unreviewed*. A
later model is shown only its decision word under that label, never its text, and no case
of either kind is a host fact: a `likely_benign` recommendation that cites one is refused.

Retrieval is deterministic: the same finding type (4), each shared indicator (5), each
shared entity (3), each shared signal type (2), plus 1 for the same pack; reviewed cases
first on a tie, then the most recent. It reads one index per key with clearance and pack
isolation applied in SQL. No embeddings. Cases belong to the data class `cases`
(`retention.cases`, default 365d; at most `knowledge.cases.max_rows`, default 20000, with
unreviewed cases evicted first). `sfd purge entity` deletes the cases that name the entity
and the facts scoped exactly to it; `sfd purge tenant` deletes all of it.

**Proposed facts.** With `knowledge.proposed_facts.enabled: true` (default false) a model
stage may add up to two one-sentence `proposed_facts` to a final answer. The host scopes
each to the incident's subject entity and stores it as `proposed`, with the investigation,
stage and model, and an expiry (`ttl`, default 30d). A proposal is shown to no model and
used by no rule. It becomes an environment fact only when an operator confirms it
(`sfd knowledge facts confirm <id>`, `POST /v1/knowledge/facts/{id}/confirm`); `reject`
keeps it out.

### What investigators get

With a `knowledge` section, a packet carries, when they exist and fit the byte budget:
`a1` the asset inventory's row for the subject entity, `w1..` matching environment facts
(at most `knowledge.packet.environment_facts`, default 4), `m1..` similar cases (at most
`similar_cases`, default 3) with `review: operator_verdict | unreviewed` spelled out, and
`b1` the matching runbook's excerpt (`runbook_excerpt_chars`, default 1200). Each part
carries its classification; a part that does not fit is left out whole and counted in the
packet's omissions. Building a packet reads the local store only.

Built-in capabilities (scope `sfd`, listed by the three shipped pack investigators):
`knowledge_lookup`, `technique_lookup`, `vulnerability_lookup` (with a host-computed
`known_exploited`), `asset_lookup`, `similar_cases`, `runbook_for`. Every row states its
source, how it was answered (`local`, `cache`, `live`), the dataset's load time and its
trust level (`external_dataset`, `external_live`, `operator_dataset`).

### Commands and API

```
sfd knowledge list|status -c FILE
sfd knowledge import <source> <file-or-directory> -c FILE
sfd knowledge refresh [<source>] -c FILE
sfd knowledge lookup <indicator> [--classification internal] -c FILE
sfd knowledge facts list [--status proposed|confirmed|rejected] -c FILE
sfd knowledge facts add <type>:<id> "<statement>" [--prefix] [--expires-in 30d] -c FILE
sfd knowledge facts confirm|reject|remove <id> -c FILE
sfd cases list|show <case-or-finding-id> -c FILE
```

All of them work on the state database while the daemon runs. `lookup` honours mode,
ceiling, cache and limits and is audited like an investigation's lookup.

API: `GET /v1/knowledge/sources`, `GET /v1/knowledge/facts`, `POST
/v1/knowledge/facts/{id}/confirm`, `POST /v1/knowledge/facts/{id}/reject`, `GET /v1/cases`,
`GET /v1/cases/{id}`. Lists leave out records above the caller's clearance; a by-id request
for one answers exactly like a missing id.

A dashboard can manage knowledge without the CLI. These three change something, need the
operator role and are audited with the caller as the actor:

| Route | What it does |
|---|---|
| `POST /v1/knowledge/facts` | Adds an environment fact, stored as `confirmed`: `{entity_type, value, match_kind: exact\|prefix, statement, classification, expires_at}`. A fact above the caller's clearance cannot be written. Audit action `knowledge.fact.confirmed`. |
| `DELETE /v1/knowledge/facts/{id}` | Removes a fact (204). 404 also for one above the caller's clearance. Audit action `knowledge.fact.removed`. |
| `POST /v1/knowledge/sources/{id}/refresh` | Loads the source's file or downloads its URL now, through the source's own egress rules, exactly as the scheduled refresh does. Audit action `knowledge.source.refresh` (written whether it worked or not). 501 without a `knowledge` section. |

`GET /v1/knowledge/sources` lists every configured source with `mode`,
`max_classification`, `enabled` and `stale`, and marks a dataset left in the store by a
source that is no longer configured with `configured: false`.

The knowledge datasets and the lookup cache belong to the data class `knowledge`; expired
cache rows are deleted by retention.

## Swarm investigations

One investigator works a finding: triage, then, when the escalation gate approves it, one
call of a stronger stage. With `investigations.swarm` (on by default) that escalated stage
is worked by a small team instead: several specialists look at the finding at once, each at
the part of it that concerns them, and a lead reconciles what they report. Triage and every
finding that is not escalated are unchanged, and so is everything the gate decides (routes,
approvals, hosted budgets): the swarm spends the escalation the gate approved.

**Who is on the team is decided by the host**, from the finding and nothing a model wrote:

| Role | Selected when | Sees | May ask for |
|---|---|---|---|
| `network` | the pack id, a signal type or a capability scope contains a network word (`network`, `dns`, `flow`, `outbound`, ...), or an entity is an `ip`, `domain`, ... | the trigger observation, the observations and evidence that match, asset context, the incident listing | connector capabilities of a network scope, `entity_history`, `entity_profile`, `asset_lookup` |
| `identity_endpoint` | likewise for `identity`, `auth`, `login`, `endpoint`, `process`, `sigma`, ...; entities `user`, `account`, `process`, `device` | as above | as above, for its own scopes |
| `cloud` | likewise for `cloud`, `iam`, `bucket`, `k8s`, ...; entities `cloud_account`, `bucket`, `instance`, ... | as above | as above |
| `ai_operations` | likewise for `ai`, `model`, `agent`, `tool`, `inference`, `gpu`, ...; entities `agent`, `model`, `inference_node` | as above | as above |
| `threat_intel` | the incident's own data holds indicators and a knowledge lookup capability is offered | every observation of the finding and its evidence | `knowledge_lookup`, `technique_lookup`, `vulnerability_lookup` |
| `historian` | a host fact (recurrence, change record), similar cases, asset context or incident siblings exist, or a history capability is offered | the trigger observation, the host facts, the knowledge parts, the incident listing; no raw evidence | `similar_cases`, `asset_lookup`, `runbook_for`, `entity_history`, `entity_findings`, `changes_for_entity` |

A role that matches the finding's own signals outranks one that matches only related
signals (related observations, the types of visible incident siblings) or an entity type;
ties keep the order of the table. The first `max_specialists` are taken. A pack can declare
up to four more roles in its investigator definition:

```yaml
swarm_roles:
  - id: backup-jobs
    instruction: "Role: backup specialist. Compare the transfer with the backup schedule."
    signals: ["network-security.outbound"]   # prefixes of the pack's own signal types
    entity_types: [host]
    capabilities: [entity_history]           # a subset of evidence.capabilities
```

With fewer than `min_specialists` roles (default 2), or too little budget left for two, the
single investigator runs as before and the investigation says why.

**A specialist** gets its role's instruction, its part of the packet and its capabilities,
and returns a report checked against a schema: findings of fact with the parts that show
them, hypotheses with a status, what it could not determine, and a leaning (`harmful`,
`benign`, `inconclusive`) with the parts it rests on. It may ask once for evidence; the host
runs what the role is permitted, within the role's share, and shows the result in a second
call. Every guard rail of the single investigator applies to each specialist separately: a
citation of a part it was not sent makes its report invalid; a fact that cites no usable
evidence is demoted to a hypothesis; its text is neutralised and bounded; a lookup may only
name an indicator from the incident's own data; SFD's own state is read with the
investigator's pack visibility; a benign leaning on a mandatory-rule finding counts as
inconclusive.

**The lead** is one more call of the same stage. It sees the validated reports (each as an
untrusted part), the host's summary of the team, the finding's host-assigned fields, the
host facts and the incident listing. It sees no telemetry, evidence or query result. It
answers in the ordinary triage decision shape (`dismiss`, `emit_finding` or `abstain`),
cites reports (`s1`) or facts in them (`s1.f2`), and lists disagreements. From there the
host does what it does with any model stage's decision. In order:

1. Fewer than `quorum` valid reports: no lead call. The investigation completes as
   incomplete (`swarm_quorum_not_met`) and the finding is left exactly as the deterministic
   stages wrote it.
2. A lead answer that cites anything but a report it was sent is invalid output (the
   outcome policy decides: retry, then incomplete).
3. A fact the lead states is kept only with the evidence the cited report's fact was
   validated against; otherwise it becomes a hypothesis.
4. Severity follows `investigations.severity_policy` and never goes below the
   deterministic rule's.
5. A `dismiss` is recorded as an unconfirmed assessment; the finding stays open.
6. A likely-benign recommendation goes through the unchanged disposition rules (see
   "Operational context and the likely-benign disposition"), with one more refusal: if
   valid reports lean both harmful and benign, the host refuses it with
   `specialists_disagree`. The host works out the disagreement itself; the lead's own list
   is recorded as model text, and a lead that lists none where the host found one is noted.

**One budget.** The swarm adds no budget. What is left of the investigation's tokens, wall
time and evidence queries when the stage starts is divided by the host: `lead_reserve_percent`
is set aside for the lead first, the rest goes to the specialists in equal shares.
`max_model_calls` bounds the specialists' calls; the lead's call counts against
`triage.max_rounds` like any other. Roles are dropped from the end of the team until each
share carries a call. A specialist whose share is spent does not get its second call and its
first report stands. A specialist that fails, times out or answers invalidly is recorded and
skipped; it never fails the investigation.

**Concurrency** goes through the inference gateway like every call. At most `max_parallel`
specialist calls are dispatched at once; with one local model they queue, and a call's time
limit allows for the calls ahead of it in the same round. Results are taken in role order,
not arrival order: with the same answers, the outcome is the same whichever call finishes
first.

**A worker loss** inside a round leaves its intent in the store. The round is dispatched
once more with the same idempotency keys; a second loss ends those specialists as failed.

```yaml
investigations:
  swarm:
    enabled: true              # only acts inside a gate-approved escalation stage
    max_specialists: 4         # 1..8
    min_specialists: 2         # fewer selected roles: the single investigator
    max_parallel: 2            # specialist calls dispatched at once (1..8)
    quorum: 2                  # valid reports needed for a lead decision
    lead_reserve_percent: 25   # 10..50
    specialist_rounds: 2       # 1: no evidence requests
    max_model_calls: 12        # specialist calls per investigation (1..32)
    roles: [network, identity_endpoint, cloud, ai_operations, threat_intel, historian]
    pack_roles: true           # roles declared by a pack's investigator
    eligible: {finding_types: [], min_severity: null}
```

`eligible` sends findings of the listed types, or at or above the severity, to the
escalation gate whatever triage decides (reason code `swarm_eligible`). Widening it is a
confirmed change (`swarm_eligible_widened`), like a mandatory escalation trigger; the other
settings are not, because they change how an approved escalation is worked, not what reaches
a model.

**Where it shows.** `GET /v1/investigations/{id}` carries `swarm`: one row per specialist
(role, why it was selected, share, status and reason, model, calls, tokens, lookups,
duration, the validated report), the quorum, the host's and the lead's disagreements, and
the outcome. Report text above the caller's clearance is withheld. The investigation's
steps show each round and each specialist's call. The audit log records
`investigation.swarm.plan`, one `investigation.swarm.specialist` per specialist and
`investigation.swarm.lead`. Metrics: `sfd_investigation_swarm_specialists_24h{role,status}`
(the lead by its decision), `sfd_investigation_swarm_tokens_24h{role,direction}` and
`sfd_investigation_swarm_duration_ms_24h{role}`, next to the raw counters in
`sfd_investigation_events_24h{counter="swarm/..."}`.

Not there: specialists do not talk to each other, a swarm runs once per investigation, and
the pack evaluation harness (`sfd packs check`, scripted contract tests) still scripts the
single investigator.

## Incidents

Findings that belong together are linked into an **incident**: open findings that share an
entity or an indicator and whose activity lies within `incidents.window` of each other,
whatever pack raised them. Linking is deterministic host code in the transaction that
writes the finding. It never merges or changes a finding; an incident is a list of members
and what the host can say about them.

* **Keys.** A finding's entities (at most 16) and the indicators found in its summary and
  stored evidence (at most 16; addresses, domains, hashes, CVE ids).
* **Window.** Another open finding links when it shares a key and its activity ended no
  earlier than `window` before this one began and began no later than `window` after this
  one ended (default 24h).
* **Membership.** A finding is in at most one incident. A new finding joins the incident of
  a finding it links to, and brings unlinked findings it links to with it; two existing
  incidents are never merged. At most `max_members` findings (default 32): a finding that
  would exceed it is not linked. A closed finding stays a member and stops attracting new
  ones.
* **What an incident says.** First and last activity, the highest severity of its members
  **not** marked likely benign, the highest classification of its members, its packs, and
  for each member why it was linked (`origin`, `shared_entity`, `shared_indicator`, the
  shared keys and the finding it was linked through). The incident's id and origin row
  follow which findings founded it; its members and aggregates do not depend on arrival
  order.
* **A likely-benign mark does not survive company.** When a finding joins an incident that
  holds a finding with a likely-benign disposition in force **on the same entity**, the host
  clears that disposition (`cleared.reason: concurrent_finding`, priority back to normal,
  delivered as an update, audited).
* **Clearance.** An incident is as classified as its most classified member. One above the
  caller's clearance is left out of lists in the store query, answers 404 exactly like a
  missing id, and is not named on the caller's findings.

When an investigation starts for a finding in an incident, its packet gains one bounded
part (`i1`, at most 8 siblings): each sibling's type, pack, severity, status, whether it is
marked likely benign, the entities in common and how it was linked. Nothing a sibling's
text says is copied. A sibling is listed only if the investigator may see it: its own
pack's findings, and those of a pack whose signals the deployment granted it
(`packs.cross_pack_reads`); the built-in investigator with
`investigations.builtin_full_visibility` sees all. Swarm specialists and the lead get the
same part.

```yaml
incidents:
  enabled: true
  window: 24h        # 1m..30d
  max_members: 32    # 2..256
```

API: `GET /v1/incidents` (most recent activity first), `GET /v1/incidents/{id}` (the
incident and its members); `incident_id` on `GET /v1/findings` items and `GET
/v1/findings/{id}`. CLI: `sfd incidents list`, `sfd incidents show <incident-or-finding-id>`.
Outputs: the finding event document carries `incident_id` next to `finding`; there are no
incident-level deliveries. The incident tables belong to the data class `findings`; a
member goes when its finding is deleted, an incident when its last member goes.

Slack and Teams messages show the finding's priority and, when it has one, its disposition
in one line: state (or why it was cleared) and the host's basis.

## Egress rules are per transport

`egress.allow` rules name the transports they admit: omitted `transports` means `[http]`
(HTTP and HTTPS), so allowlisting a webhook host says nothing about Kafka or NATS on it. A Kafka
or NATS source needs a rule listing `kafka` / `nats` and its ports (an unencrypted connection
off loopback also needs `allow_plaintext: true`); otherwise `sfd config check` reports
"... is allowlisted for http but not for kafka; add "kafka" to the transports of its
egress.allow rule". Every broker the client dials, bootstrap and advertised, is approved this
way and only the approved addresses are dialled. The syslog and email outputs work the same
way: `transports: [syslog]` (TLS on 6514 by default) and `transports: [smtp]` (587 or 465),
with the port, e.g. `{host: smtp.internal, ports: [587], class: private, transports: [smtp]}`;
their secrets are granted at `smtp://host:port` (email) or the destination origin.

## State database maintenance

`state.maintenance` bounds the write-ahead log (periodic `TRUNCATE` checkpoints, sooner when it
grows), runs `optimize` hourly, checks integrity at startup (`sfd db check -c FILE` on demand)
and turns the store's writer telemetry into health problems (a writer held too long, p99 hold
per owner, read-pool waiters, WAL size). `/metrics` exports `sfd_store_*`.

## State: backups, retention, quotas, audit integrity

Configured in `crate::state_config`, run next to the maintenance loop by `crate::state_care`,
operator commands in `crate::state_admin`. Every key is optional; a configuration that uses
none of them serialises without them. `retention` and `storage` are top-level sections of
the active revision (changes apply at restart); `state.*` is read from the configuration file
like the rest of `state`.

**Backups.** `sfd backup create` takes a consistent online backup (`VACUUM INTO` on a read
connection: the daemon's writer is never held) into `--output DIR` or a new
`sfd-backup-<UTC time>` directory in `state.backup.directory`; refused inside the data
directory. With `state.audit.key_ref` configured every backup (scheduled or `sfd backup
create`) carries a manifest MAC under the audit key; `sfd config check` says whether backups
are authenticated and recommends the key when they are not.

`sfd backup verify DIR [-c FILE] [--no-verify-signature]` checks the manifest (and its MAC
with the audit key), size and SHA-256, `integrity_check`, the schema against this binary's
migrations, row counts and every audit chain, and lists what the backup would install per
tenant: users, administrators, enabled administrators, live service tokens, admin tokens,
configuration revisions and the current revision. Its first line is the verdict, which always
says whether the signature was checked (`backup consistent; signature verified (audit key
k1)` or `backup consistent; signature NOT checked …`); it never prints a bare "OK". Without
`-c` the default configuration supplies the key: `$SFD_CONFIG`, else `/etc/sfd/sfd.yaml` when
it exists. Exit codes:

| Exit | Meaning |
|---|---|
| 0 | consistent and the signature verified; or no configuration exists, or it has no `state.audit` key (the verdict says NOT checked and how to check); or `--no-verify-signature` |
| 1 | the backup is invalid (including a wrong MAC) |
| 5 | no backup directory |
| 7 | consistent but NOT authenticated although a configuration with an audit key exists: the key is unavailable, the backup carries no MAC, or the default configuration could not be read. Fix the key, or accept with `--no-verify-signature` |

`sfd backup restore` prints the authentication of the copy it installed (`authentication: …`).
**An unauthenticated backup** (no key, or taken without one) is checked for consistency and
schema only: someone who can write to the backup can add an administrator or a service token,
or replace the current configuration revision, and re-seal the manifest; only the listed
contents would show it. Both commands print that warning.

`sfd backup restore DIR -c FILE [--force] [--confirm TENANT] [--allow-unauthenticated]`
restores into `state.path`: only with the daemon stopped (the data directory's `sfd.lock` must
be free, else exit 1), only into an empty data directory unless `--force`. It first verifies the
backup with the configured audit key and prints whether it is authenticated and the contents
above; with a key configured, a backup without a MAC is refused unless
`--allow-unauthenticated` (one taken before the key existed) and a wrong MAC is always refused.
Then the operator types the tenant id (`runtime.tenant`, or `--confirm` with it; otherwise exit
2 and nothing changes). The restore is checked completely on a temporary copy (integrity,
schema, every audit chain with MACs) before anything is replaced; with `--force` the replaced
database is kept as `<state.db>.pre-restore-<time>` (printed; remove it once satisfied). The
restore's `state.restored` audit records are keyed, and it prints the state crate's
`restore_notice`:
everything after the backup instant is gone, which events are reprocessed or lost, which
deliveries may repeat, and what a backup never contains (stream contents, captures, secrets,
the configuration file). With anchors configured the restored chain is shorter than the
exported anchors: the daemon reports it (`store.integrity`) until the anchor file is moved aside.

| key | default | meaning |
|---|---|---|
| `state.backup.directory` | (required) | where scheduled backups go; outside the data directory (validated lexically, and on real paths at run time) |
| `state.backup.every` | `24h` (min `1m`) | back up when the newest backup in the directory is this old (checked at start and continuously) |
| `state.backup.keep` | `7` | newest `sfd-backup-*` directories kept (also those made by `sfd backup create` without `--output`) |
| `state.backup.max_duration` | `1h` | time bound of one backup |

The backup directory gets the data directory's rule: it must be owned
by the daemon's user and not group or world writable, otherwise no backup is written there
(scheduled: a `store.backup` problem; `sfd backup create`: exit 1) and its entries are not
read; `chmod 700` it. A backup whose manifest is dated more than 5 minutes in the future is
ignored (logged): it neither counts as the newest (it cannot suppress scheduled backups) nor towards
`keep` (it cannot make pruning remove real backups), and it is never removed.

**Retention** (`retention:`, `sfd_state::RetentionPolicies`) is **ON by default** and deletes
data. `sfd config check` prints the effective table below (class, cutoff basis, horizon) before
any run. At every start the daemon runs a dry run and logs one summary line ("retention plan at
start (dry run): the FIRST run on this store in 5m would delete N rows (class n, ...)", at warn
level when the store never ran retention, as after an upgrade); health carries it
(`state_care.retention.plan_at_start`, `first_run_on_store`). `RetentionEngine::run_all` then
runs `start_delay` after the start and every `every`. Each run is bounded in time and in rows:
it stops after `budget.max_run` (default 30s) or after deleting (or expiring)
`budget.max_rows_per_run` rows over every class together (default 100000;
`RetentionEngine::with_max_rows_per_run`), deleting in transactions of at most
`budget.batch_rows` rows (halved when one holds the writer longer than `max_transaction`), and
a run stopped by either bound resumes within a minute; so a first run on a large, never-pruned
store deletes at most `max_rows_per_run` rows (health: `runs`, `last_run_deleted`,
`max_run_deleted`). `sfd retention plan` prints what each class would delete now without
deleting. Durations, or `none` to keep a class forever:

| key | default | deletes | cutoff on |
|---|---|---|---|
| `enabled` / `every` / `start_delay` | `true` / `1h` / `5m` | the schedule | |
| (raw events) | their own expiry | the raw-event buffer | expiry set at write from the clock and buffer TTL |
| `age_by` | `write_time` | what observations and entities are aged by: `write_time` (when they were stored) or `event_time` | |
| `observations` | `30d` | observations stored this long ago (with `age_by: event_time`: whose window ended this long ago) | clock (`stored_at`, migration 0016); event time (window end) with `age_by: event_time` |
| `evidence.excerpts` | `30d` | stored excerpts (the record stays, marked expired); never while an active finding cites it (`keep_active_finding_excerpts: true`) | clock (`retrieved_at`) |
| `evidence.expired_records` | `90d` | evidence records expired this long, replaced by a tombstone; never while any retained finding cites them | clock (`expired_at`) |
| `evidence.tombstones` | `365d` | evidence tombstones | clock (`deleted_at`) |
| `entities` | `180d` | entities not stored or updated for this long (with `age_by: event_time`: not seen for this long) | clock (`stored_at`, migration 0016); event time (last seen) with `age_by: event_time` |
| `findings` | `365d` | findings closed this long; never open, acknowledged or investigating ones, or ones with pending deliveries or unfinished investigations | clock (`closed_at`) |
| `investigations` | `90d` | finished investigations | clock (`completed_at`) |
| `deliveries` | `30d` | delivered or dead outbox rows (never pending or leased) | clock (`updated_at`) |
| `change_feed` | `7d` | live change feed entries | clock (`recorded_at`) |
| `usage` | `90d` | inference usage rows and settled reservations | clock (`at`) |
| `audit.max_age` / `audit.keep_min_records` | `none` / `1000` | **the audit log is kept entirely by default**; with `max_age` (at least `30d`) the oldest verified records, keeping at least `keep_min_records`, moving the chain's anchor | clock (`recorded_at`) |
| `processed_ids.min_horizon` | `max(7d, stream.events.max_age)` | processed ids past their own expiry and first seen this long ago; must be at least `stream.events.max_age` | clock (`first_seen_at`, `expires_at`) |
| `kv_namespaces.<ns>.max_age` / `max_entries` | none (entries past their own expiry always) | key-value state per namespace | clock (`updated_at`, `expires_at`) |
| `entity_state` | `90d` | core's entity activity records not written for this long (with `age_by: event_time`: not seen for this long); external class, `EntityActivity::expire_by_write_time` / `expire`; a later event starts a fresh record | clock (the record's `updated_at`); event time (last seen) with `age_by: event_time` |
| `budget.batch_rows` / `max_transaction` / `max_run` / `max_rows_per_run` | `500` / `50ms` / `30s` / `100000` | rows per transaction, target writer hold, run time bound, rows per run | |

Observations and entities are aged by when they were stored (`age_by: write_time`, the
default; `RetentionEngine::age_by_write_time`, on the `stored_at` columns of migration 0016,
backfilled from `created_at` / `last_seen`), so a backfill or replay of old telemetry is kept
for the full horizon after it is stored. `age_by: event_time` ages them by event time instead (window end / last seen). Everything else is aged on the injected clock (when the row was
recorded, closed, expired or changed).
**Nothing is aged by event time by default.** Core's entity activity records (`entity_state`)
are aged by when they were last written (`EntityActivity::expire_by_write_time`, on the
key-value entry's store-clock `updated_at`, keeping the per-type counts), like observations and
entities, so a backfill or replay of old telemetry keeps them for the full horizon. With
`age_by: event_time` all three classes go back to event time (window end / last seen).

## Compatibility notes

* State: migration 0016 (`0016_clearance_and_write_time.sql`) raises the state database's
  schema version. It adds `observations.stored_at` and `entities.stored_at` (backfilled from
  `created_at` / `last_seen`), which retention ages those classes by (`retention.age_by:
  write_time`, the default). A binary without that migration refuses the migrated database (schema too new), and a backup of a migrated database restores only with a binary that has it.
* Backups: with `state.audit.key_ref` configured, `sfd backup restore` refuses a backup without
  a manifest MAC (for example one taken before the key was configured) unless `--allow-unauthenticated`; it asks for the tenant id (`--confirm`). Scripts that restore must pass both as appropriate.
* Retention: each run also stops after `retention.budget.max_rows_per_run` rows (default
  100000) and resumes within a minute.
* Investigations: only the daemon's built-in query provider may serve the `sfd` scope and the
  built-in capability names; a Prometheus query source declaring them is not offered (logged).
  Pack investigator ids starting with `sfd-` are refused at pack load (`sfd config check`,
  `sfd packs check` and startup report it). A stored investigation that was started under the built-in investigator by a binary without this rule resumes as a pack investigator and fails closed: it finishes
  `Incomplete`, and the finding can be re-investigated.
* Findings: finding identity is namespaced by pack (`<pack>|<key>`); worker-detector findings
  use the pack id `worker-<detector id>` (see "Worker detectors").

## Shutdown and supervision

SIGTERM/SIGINT stop the daemon within `runtime.shutdown_drain`: every stage (sources,
pipeline, investigation workers, delivery) shares that one deadline, and a watchdog exits the
process 5 s after it if anything still runs. Work abandoned at the deadline is safe: an
uncommitted transaction rolls back, unacknowledged messages and leased deliveries are
redelivered, an interrupted model call is recovered at the next start. Logging never blocks:
log lines go through a bounded queue, so a stderr pipe nobody reads costs dropped log lines
(counted, reported once stderr moves), never a stuck daemon. A wrapper that starts `sfd`
should pass `--exit-with-parent`, start it in its own process group, drain or redirect its
stdout and stderr, and on teardown send SIGTERM to the group, then SIGKILL after
`shutdown_drain` + 5 s.

**Hard-ceiling abort.** A processor call that runs past `pipeline.processor_hard_ceiling`
(default 120 s) holds the single state writer and cannot be preempted, so with
`pipeline.hard_ceiling_action: abort` (the default) the daemon aborts (SIGABRT) and relies on a
supervisor to restart it; under a plain shell it stays down. Before aborting it records the
abort in the data directory (`hard-ceiling-aborts.json`: consecutive count, processor, times).
At the next start health raises `pipeline.aborted` (subject: the processor): a warning, and
**critical from 3 consecutive aborts** (an abort loop). The count resets after 15 minutes
without another abort. The uncommitted message is redelivered after each restart, one message
per transaction, and dead-lettered after `pipeline.max_deliver` deliveries. Supervisor
settings: systemd `Restart=on-failure` (a SIGABRT death is a failure) with `RestartSec=5s`;
`StartLimitBurst` / `StartLimitIntervalSec` do not see an abort loop (each period is longer
than the ceiling), so alert on `pipeline.aborted` instead of relying on the start limit. In
Docker Compose, `restart: unless-stopped`. `hard_ceiling_action: report` keeps the process up
and only reports `pipeline.processor_stuck`, with the writer held.

## Pipeline health problems

| kind | severity | meaning |
|---|---|---|
| `pipeline.aborted` | warning; critical from 3 in a row | the previous run(s) aborted at the processor hard ceiling (see above) |
| `pipeline.processor_stuck` | critical | a processor call is past its hard ceiling now |
| `pipeline.coverage_gap` | warning | work skipped: a processor or unit over its time budget; a plugin the intelligence stage did not start because the processor deadline was near (subject `<processor>/plugin/<id>`, message naming its pack); a plugin's skipped batches (`intel/<id>`) |
| `source.future_events` | warning | events dated beyond the future bound (`pipeline.max_future_skew`, a source's own lower `max_future_skew`): adjusted at ingest, refused by the finding engine (subject `finding-engine`), or withheld from detectors (subject: the source) |

A problem whose message can quote plugin, worker, breaker, model or remote-service text carries
`detail_restricted: true`; the API shows its message only to administrators: `plugin.worker`, `pack.coverage` (breaker), `pipeline.coverage_gap`, `inference.provider`
(last error), and source failures (`source.reduced_coverage` / `source.not_approved` with the
source's error).

## Egress through the API

`GET /v1/egress` and `PUT /v1/egress` change `runtime.network_mode` and `egress.allow` through
the same validate-and-apply path as every configuration change. The dry run lists every
configured source, output or inference provider destination the proposal would block
(`no_longer_allowed`, checked by the real egress guard). Narrowing may block an output (every
delivery to it then fails closed with an egress denial; health: `output.not_approved`), a
Kafka/NATS source (its dials are refused) or an inference provider (kept configured but
ineligible: calls fail closed as egress denials, investigations follow their fallback routes
or wait for an eligible one; health: `inference.provider`), so an administrator can cut a
destination off in an emergency without editing the component first. It may not block a
Prometheus query source (disable it first). Deliveries and model calls in flight when the
policy changes are cancelled; deliveries are redelivered under the new policy. Widening
again makes them usable without a restart.

The dry run and the runtime decide with the same code: an output is built exactly as the
runtime builds it under the proposed guard, and its destination resolved and checked as the
connector does at each connection (so a named destination whose address no longer matches its
rule's address class is listed, not discovered at delivery time). The inference gateway is
built with `egress_fail_closed`: under an administrator-managed egress policy a provider the
policy refuses stays configured and fails closed (health: `inference.provider`), also across a
restart. A configuration file whose own egress policy refuses one of its providers is still an
error (`sfd config check`, startup from the file): only an egress change through the API may
cut a provider off. A public rule needs `network_mode: external`.

## Transport captures (raw telemetry)

A syslog, Kafka or NATS source may carry `capture: {path, max_file_bytes, keep_files,
queue_capacity, classification}`: every accepted message is written, as received, to a
JSON-lines file for replay. That file is raw telemetry (whatever senders put in log lines,
credentials and personal data included); `sfd config check` says so for every enabled capture,
with its path and classification. A relative path is under the data directory; a path outside
it is refused unless its directory is listed in `runtime.capture_directories`. Dropped capture
lines (queue full, disk errors) are a `source.capture_drops` health problem; ingestion is never
slowed. Replay a capture with `sfd replay run --capture PATH` (see "Replay"), or with the
`sfd-replay` crate (`"mode": "capture"` inputs).

## Replay

`sfd replay run` runs the CONFIGURED detection pipeline over recorded input on a virtual
clock, in a private scratch store, and prints what it produced; `sfd replay compare` diffs two
of its reports (baseline versus candidate: another pack set, another configuration, another
time range). Built on the `sfd-replay` crate (`crates/replay`); the code is
`src/replay_cmd.rs`.

```text
sfd replay run -c FILE (--archive PATH... | --capture PATH... | --manifest PATH)
               [--from RFC3339] [--to RFC3339] [--out REPORT.json]
               [--deployment-id ID] [--allow-warnings]
sfd replay compare A.json B.json
```

### Inputs

| Flag | Input |
|---|---|
| `--archive PATH` (repeatable) | An sfd event archive (format "sfd event archive v1" of `sfd_replay::archive`): JSON lines, each a normalised `Event` exactly as the event contract serialises it, or an idle-check marker `{"sfd_idle_check": "<RFC 3339>"}`. A hand-written file of events is a valid archive. Events keep their recorded `ingest_time`. |
| `--capture PATH` (repeatable) | A transport capture written by a syslog, Kafka or NATS source's `capture:` block (rotated files `PATH.1`... are included). The header's `source_id` must be a configured, enabled syslog/kafka/nats source; its messages are converted with that source's own transport settings and mapping (with the deployment's future-event bound, as `sfd run` applies it), and the recorded receive times are the ingest times. A capture recorded under other parsing settings is refused (its `config_hash` differs). |
| `--manifest PATH` | An `sfd-replay` manifest (JSON). Its inputs (each with the mapping pinned in the manifest), clock policy (including `recorded_clock`), holdout boundary and loop guard are used; consumer, lateness, pipeline settings, pipeline policy and processors are replaced by the configuration's (a note says so). Its tenant must be the configuration's; manifests with hosted `workers` are refused. Cannot be combined with the other inputs or with `--from`/`--to`/`--deployment-id`. |

`--from` / `--to` keep input in `[from, to)`: archive events by EVENT time (idle-check markers
by their reading), capture messages by RECEIVE time (the event time is not known before
parsing). The filtered copy is staged in the scratch directory; the summary says how many lines
were left out. `--archive` and `--capture` may be combined (one run, merged by time).

`--deployment-id ID` is the deployment whose own findings the loop guard recognises in
`--capture` input (default `runtime.deployment_id`; the flag wins). Without either the guard is
not applied (a note says so): the stored id lives in the live database, which replay never
opens. Archives are never guarded (they were recorded downstream of the live guard).

`--allow-warnings`: see "Warnings".

### What runs

The same thing `sfd run` builds from the same file: the configuration FILE is loaded and
validated as `sfd run` loads it (a revision committed through the API is NOT used: reading it
would mean opening the live database); the enabled packs are compiled by `packs::load_runtime`
with the deployment's compile options (`packs.cross_pack_reads`, `pipeline.max_future_skew` for
detection, `packs.recommended_routes`); the intelligence stage and finding engine come from
`wiring::intel_stage` / `wiring::finding_engine`; the processors are the daemon's, in its order
(`entity-activity` and `intel` behind the synthetic-event filter, then the built-in
`synthetic-check` rule); consumer `pipeline`, per-source lateness and idle timeouts, expected
sources, batch sizes, dedupe horizons, the idle flush step and the pipeline policy
(`pipeline.max_future_skew` and per-source overrides, duplicate suppression, per-source event-id
dedupe: `sfd_replay::PipelinePolicySpec`) come from `DaemonConfig::pipeline_config`. The run
goes to completion (`RunEnd::Complete`: every source idle, then the end-of-input flush), as a
deployment left running would. In a run of archives only the virtual clock follows the
recorded ingest times (sfd-replay's default `RecordedClock::IngestTime`), so the detection
engine's future-event bound (measured against the clock) sees what it saw live.

There is no `--exact-gaps` (`RecordedClock::Markers`, the clock moving only at idle-check
markers): it reproduces live gap positions exactly, but the clock then stays behind the events
and the configured detectors drop them (sfd-replay reports it as a warning), so it is no way to
replay the configured pipeline. A study of gap positions can still ask for it with
`--manifest` and `"recorded_clock": "markers"` (and `--allow-warnings`).

Differences from the live daemon, each also printed as a `note:` and recorded in the report's
`notes` when it applies:

- Inference and investigations are never built (no gateway, no orchestrator): no model is
  called, local or remote, and findings are never triaged. There is no `--allow-local-inference`:
  hosting the orchestrator in the sandbox needs a deterministic provider (scripted or
  record/replay) and a `SandboxWorker` adapter for it, and a live local model would make the
  determinism digest meaningless; until that exists, replay results are the deterministic
  stack's only.
- Worker detectors (`worker_detectors`) are not run (replay starts no external process).
- The loop guard is applied to captures only with `--deployment-id` or `runtime.deployment_id`
  (otherwise the id is in the live database, which replay never opens).
- Sources the configuration expects (`expected: true`, the default) hold the low watermark back
  until they produce an event, exactly as live: input lacking one of them releases no windowed
  finding.

### Isolation guarantees

- **The live data directory is never opened, written or created.** The only access is a
  probe of `<data dir>/sfd.lock`: opened read-only only if it exists, never created, a shared
  lock tried and released at once (`replay_cmd::daemon_lock_held`). If a daemon holds the lock
  the replay refuses (exit 1). The live state database is never opened; `--out` inside the data
  directory is refused (exit 2), and so is a temporary directory inside it.
- **One scratch directory.** Staged inputs (links, or filtered copies) and the sfd-replay
  sandbox (its own SQLite store and in-process stream) live in one fresh temporary directory
  (`$TMPDIR/sfd-replay-cli-*`), removed at the end.
- **No side effects.** Outputs are never built: the outbox is drained by the production
  delivery worker into `sfd_replay::RecordingSink`s, one per configured output id
  (`ReplayRun::deliver` accepts ids, not sinks), so nothing leaves the process; the report
  counts what each output would have received (`deliveries_recorded`). No model call (above),
  no external process, no network listener.

### Warnings

sfd-replay lists conditions that make a run's results doubtful in its report's `warnings`
(for example a virtual clock that stayed more than the future-event bound behind the events).
`sfd replay run` prints each as a `WARNING:` line near the top of the summary, keeps them in
the report (`report.warnings`), and then exits **6** unless `--allow-warnings` is given (the
summary and `--out` report are still produced). Exit 6 is the CLI's code for "completed with
warnings": distinct from 1 so a script can tell a doubtful run from a failed one.

The daemon adds one advisory of its own, printed as a lowercase `warning:` line and kept in the
report's `advisories`, which never changes the exit code: when events were accepted but no
detector or correlator produced a single observation while packs are enabled, "N events, no
observations: check that the archive's kinds match the enabled packs". A quiet input is
legitimate (a window before an incident, a benign day), so it does not fail the run;
`--allow-warnings` concerns sfd-replay's warnings only.

### Output

The summary on stdout: inputs, packs, the window, events (read, accepted, late, duplicates,
dead-lettered), rejections, data gaps (opened, closed), observations (total and per detector),
findings (total, by type, by severity, and one line per finding: severity, type, dedupe key,
status, revisions), deliveries recorded, plugin failures, notes and the determinism digest;
warnings and advisories come first (see "Warnings").

`--out` writes the full report (JSON, `kind: "sfd.replay.run"`, `format: 1`):

| Field | Content |
|---|---|
| `config` | Configuration path, tenant, enabled packs (`id`, `version`, `content_hash`), output ids. |
| `input` | `mode` (`archive`, `capture`, `archive+capture`, `manifest`), paths, `from`, `to`, `lines_filtered_out`. |
| `summary` | The counts above (`records_read`, `records_rejected`, `events_emitted`, `events_accepted`, `late`, `duplicates`, `dead_lettered`, `observations`, `observations_by_detector`, `findings`, `findings_by_type`, `findings_by_severity`, `data_gaps_opened`, `data_gaps_closed`, `deliveries_recorded`, `plugin_failures`). |
| `findings` | Every finding (latest revision): `finding_type`, `dedupe_key`, `severity`, `pack_id`, `status`, `revisions`, `entities`, `first_observed_at`, `last_observed_at`, `finding_id`. |
| `determinism_digest` | `sha256:` of `ReplayReport::deterministic_json`: equal for two runs of the same input with the same packs and configuration. Inputs are staged under fixed names, so where the files live does not change it. |
| `notes` | The differences from the live daemon that applied. |
| `advisories` | The daemon's own non-failing observations about the input (see "Warnings"). |
| `report` | sfd-replay's own `ReplayReport`: manifest hash, per-input counts and hashes, rejections, pipeline metrics, virtual time span, watermark and state digests, `warnings`, the loop guard's counts (captures with a deployment id), and the evaluation section (findings, recorded deliveries, observations and virtual latency per detector). |

### compare

`sfd replay compare A.json B.json` reads two `--out` reports (A is the baseline) and prints:
findings added (in B only), removed (in A only) and changed (severity, status, pack,
revisions, entities, first/last observed), keyed by `(finding_type, dedupe_key, occurrence)`
(the n-th finding of a type and dedupe key in first-seen order, so a key reopened after
resolution is a second occurrence); every count of `summary` that differs (also per detector,
per type and per severity) with its delta; whether the determinism digests are equal; and
`result: identical` or `result: different`. The verdict is about results, not provenance: two
reports with the same findings and counts are identical even when their digests differ (for
example the same input under two configuration files that differ only in an output endpoint).

### Exit codes

| Code | `replay run` | `replay compare` |
|---|---|---|
| 0 | the replay ran | identical (no finding added, removed or changed, no count delta) |
| 1 | a daemon holds `sfd.lock`; the replay failed (unreadable or changed input, capture of an unknown or disabled source, manifest for another tenant, sandbox error); unreadable configuration file | the reports differ; a file is not a replay report |
| 2 | usage: no input, `--manifest` with another input or `--from`/`--to`/`--deployment-id`, `--from` not before `--to`, a malformed time or deployment id, `--out` inside the data directory | usage |
| 3 | invalid configuration, or the enabled packs do not load or compile | - |
| 5 | an `--archive`, `--capture` or `--manifest` file does not exist | a report file does not exist |
| 6 | the replay completed but sfd-replay reported warnings, and `--allow-warnings` was not given | - |

Every file `sfd replay` reads must be a regular file: an archive, a
capture and its rotated files, a manifest and the files it pins, a report to compare; a FIFO,
a device, a socket or a directory is refused (exit 1, "not a regular file"; opened
non-blocking, so a FIFO cannot even block the open). Every read is bounded: a line of an
archive, capture or manifest input over 16 MiB (`replay_cmd::MAX_INPUT_LINE_BYTES`) refuses
the input before the replay starts (exit 1, "longer than"), without reading the line whole; a
capture header is at most 64 KiB, a manifest 16 MiB, a report 512 MiB.

### How captures and archives are produced today

- **Captures**: a syslog, Kafka or NATS source with a `capture:` block (see "Transport captures
  (raw telemetry)") writes JSON lines: a header (`sfd_capture`, `transport`, `source_id`,
  `config_hash`, `classification`, `note`) then one line per accepted message (bytes base64,
  `received_at`), rotated to `PATH.1`... There is no `sfd replay capture` command: the capture
  is the live source's own recorder, which needs no replay-side engine; turning it on is a
  configuration change (and `config check` warns that the file is raw telemetry). JSONL, HTTP
  and OTLP sources have no capture: their input is already a file or can be re-sent.
- **Archives**: the daemon does not record event archives. `sfd_replay::ArchiveRecorder` (an
  `EventProcessor` that appends every committed event and idle-check marker, exactly once, in
  commit order) writes them from a pipeline that registers it, as sfd-replay's own tests do;
  any JSON-lines file of normalised events (for example the output of the ingest crate's
  `Normaliser` over raw records with their ingest times, as `tests/replay_cli.rs` builds one)
  is also a valid archive.

## Security hardening

- **External status echoes.** A returned finding is always recorded as an echo, but its
  `sfdexternalstatus` (`sfd.external.status` for OTLP) is applied only when (1) the source has
  `accept_external_status: true` (default false; `config check` warns), (2) the echo names the
  delivered revision, and (3) it carries a proof made by the DELIVERING OUTPUT: the Standard
  Webhooks signature (`v1,<base64>`, the output's own `signing_secrets`) over
  `sfd-external-status.v1\n<finding id>\n<revision>\n<status>`, with message id
  `sfdstatusnonce` (16-128 of `[A-Za-z0-9_-]`, accepted once) and timestamp `sfdstatustime`
  (Unix seconds, within 5 minutes), in `sfdstatussig`. Anyone who can merely write to the
  source cannot produce it. `resolved` for a high/critical or mandatory finding is never
  applied: it is recorded as `finding.external_assertion` for an operator to confirm. Every
  echo's audit record names its channel and why a status was or was not applied.
- **First-run setup.** While no user exists, a one-time setup token is required on every
  listener, loopback included: written to `<data>/setup-token` (0600), valid
  `web.setup_token_ttl` (24h). The console and the log name only that file, never the token
  (the console is the journal, `docker logs` or a log pipeline); read it
  with `sfd users setup-token -c FILE` (or `cat` the file) as the daemon's user, or create the
  first administrator before the first start with `sfd users create-admin -c FILE`. `web.allowed_hosts` lists the public names the
  server answers to; any other `Host` gets 421.
- **Widening.** `ControlPlane::widening` (crate::widening) is the one
  authoritative detector: every activating API route (configuration writes, rollback, egress,
  inference writes) requires `confirm_egress_widening` when it lists anything, `sfd config
  adopt-file` needs `--confirm-egress-widening`, and a start that activates a revision wider
  than the last run is logged and audited (`config.egress_widened`, `system:startup`). It
  compares effective values (defaults applied), so REMOVING a restriction is widening like
  relaxing it:
  - *egress*: `network_mode` to external; any (destination, transport, port, plaintext) tuple
    no current rule admits;
  - *inference*: a provider enabled, moved to a wider zone, another endpoint or CA file; the
    composed policy (`EffectivePolicy::compose`) for every (tenant, pack) scope either document
    names plus "any other", and for the deployment's tenant when `runtime.tenant` changes
    (external allowed, more providers, a ceiling raised, unknown handling relaxed, a projection
    added: deleting a policy, or a key of one, shows up here); a role leaving
    `gate_only_roles`; escalation enabled, hosted auto-escalation, model requests, an
    evaluation mode, a stage or mandatory trigger added, any approval dropped;
  - *labels*: a source's `default_classification` lowered; a record-label field
    (`classification.field`, `classification_attribute`) removed or changed (labels only
    raise); `unrecognised`/`unrecognised_label: default`; capture enabled, moved or its label
    lowered; `accept_external_status`; `authentication: none`; a source back in the live view.
    A new or re-enabled source is compared with the strictest baseline (`unknown`), so
    replacing a source is no way around it;
  - *outputs*: an output added or re-enabled, another type or destination, its
    `redaction.max_classification` raised or `on_exceed: block` relaxed (per-type defaults),
    routing broadened (`min_severity`, `packs`, `types`, `events`, `deliver_preliminary`);
    `packs.recommended_routes` allowed or broadened;
  - *audience*: `live_view` enabled or its ceiling raised; `web.tail.role` or
    `web.approval_role` lowered; `web.listen` off loopback; `web.allowed_hosts` or `web.links`
    added; `investigations.builtin_full_visibility`, `pack_roles` / `pack_scopes` grants
    (effective per pack, `"*"` included), query capabilities, the built-in query provider, the
    default investigator; `packs.cross_pack_reads`;
  - *host*: any change of a `workers` entry; a `worker_detectors` entry added or widened
    (sources, kinds, rules, findings pack); the event stream sent elsewhere, its TLS relaxed,
    its managed server binary or store moved; `state.allow_insecure_data_directory`, a backup
    directory; `runtime.capture_directories`, `source_directories`,
    `allow_unauthenticated_syslog`; `packs.directory`; `secrets` (also file-only).

  Every leaf setting of the configuration is classified in a table in
  `src/widening_schema.rs` (a test walks the serialised maximal configuration and the published
  source/output/egress schemas): adding a setting without classifying it as widening (with a
  test case) or not (with a reason) fails the tests. The API crate's own detector
  (`sfd_api::analysis::egress_widening`, `sfd_api::egress::widening`) is a subset kept only for
  runtimes that do not analyse (`widening` returning `Ok(None)`).
- **Event stream.** The daemon connects through `sfd_stream::ConnectionSettings`: an
  external `stream.endpoint` must be allowlisted for the `nats` transport (`Transport::nats(tls)`)
  and is dialled ONLY at the address the egress guard approved (pinned; advertised servers are
  ignored); TLS is required off loopback (`tls://` or `stream.tls: {ca_files, cert_file,
  key_file, server_name, handshake_first}`; the certificate is verified against the endpoint's
  host name unless `server_name` says otherwise); credentials are one of `credential_ref`
  (token), `nkey_ref` (nkey seed; both `secret://`, granted to `stream:events`) or `creds_file`
  (a NATS `.creds` file). **Managed nats-server** admits one client: an
  nkey user whose key pair is generated at every daemon start. Only the public key is in the
  server's configuration file (0600, passed by path); the seed stays in the daemon's memory and
  in `<data>/nats/client.nk` (0600, rewritten at every start, for an operator's `nats` CLI).
  nkey authentication signs a nonce the server chose, so nothing the daemon sends can be
  replayed. The user has exactly the subject permissions of `NatsPermissions::for_streams` for
  the tenant's events and dead-letter streams (consumers, recovery, attempt-ledger buckets,
  replies on `_INBOX.>`): an anonymous client, any other key, a plaintext client, or a request
  outside those subjects is refused. The loopback port alone does not prove the peer is the
  managed server: another local user can bind it while nats-server is down (between the
  daemon's port check and nats-server's bind, or after nats-server dies under a live daemon).
  So the server authenticates too. Every start generates a private CA and a server certificate
  for `sfd-managed-nats` (`<data>/nats/ca.pem`, `server-cert.pem`, `server-key.pem`, 0600).
  The CA's private key is never written, so nothing else can be signed by it. The server runs
  `tls { handshake_first: true }`, and the daemon's readiness probe and its long-lived
  connection (reconnects included) start TLS before any NATS exchange. They trust only that CA
  (not the platform roots) and verify the name `sfd-managed-nats`. An impostor on the port
  receives a TLS ClientHello and nothing else: no `CONNECT`, no key. While another process
  holds the port the managed server cannot start, and the error says that the port is held
  by another process. The daemon refuses to talk to that process and reconnects once its
  supervisor has restarted nats-server. Needs nats-server 2.10.4 or later (`handshake_first`).
  A static `client.token` file found in the NATS directory is deleted at start.
- **File modes.** umask 077; the data directory is 0700 and must be owned by the daemon's
  user and not group/world writable (`state.allow_insecure_data_directory` overrides);
  group/world-accessible files under it are restricted at start (logged). Every `sfd` command
  sets umask 077 at process start, so what the CLI writes is private
  too: the data directory `users create-admin` creates (0700), `config export --output` and
  `replay run --out` files (0600).
- **File-only settings.** `secrets`, `workers`, `worker_detectors` and
  `packs.directory` are read from the configuration FILE only. A revision written through the
  API (changes, whole documents, rollback to any earlier revision) that changes one of them
  relative to the current revision is refused with a validation error naming it, before the
  document is parsed or its packs loaded (so a refused pack directory is never read and its
  entries never appear in validation issues); and the runtime takes them from the file
  whatever the active revision says (`crate::file_only`), so a stored revision that differs
  from the file still runs the file's workers and pack directory. Change them in the file, then
  `sfd config adopt-file` (widening needs `--confirm-egress-widening`) and restart.
- **Secrets.** `secrets` = `{directory, env_prefix, env_allow, grants}`, read from the
  configuration FILE only (API revisions cannot change it). A secret is served only to a
  granted consumer (`output:<id>`, `source:<id>`, `inference-provider:<id>`, `web:setup-token`,
  `stream:events`, `state:audit`) and destination origin; environment secrets only for names on
  `env_allow`.
  `sfd config check` prints the grants a configuration still needs.
- **Paths.** `jsonl` sources read inside the deployment directory (the data
  directory's parent) or `runtime.source_directories`, never the secrets directory or through a
  symbolic link; captures live in `<data>/captures/` or `runtime.capture_directories`, checked on
  real paths.

## Worker detectors (out-of-process, `workers:` / `worker_detectors:`)

A detector written against the Python SDK (`sdk/python`) runs in its own process, supervised
by the daemon (crate `sfd-worker`: Unix socket in a private 0700 directory, handshake,
restart with backoff, process-group kill), and is hosted by the intelligence stage like a
built-in detector (budgets, circuit breaker, coverage ledger, output validated as untrusted).

```yaml
workers:                      # the administrator's allowlist of worker commands
  - detector_id: dns-tunnel-entropy
    command: /opt/sfd/sdk/python/.venv/bin/python      # absolute path recommended
    args: ["-m", "sfd_worker", "serve", "sfd_detectors.dns_tunnel:DnsTunnelDetector"]
    env: {PYTHONPATH: /opt/sfd/sdk/python/src}          # the worker starts from an EMPTY env
    config: {window_seconds: 300}                        # handed to the detector
    rlimits: {cpu_seconds: 86400, open_files: 256}       # optional; core dumps off by default
worker_detectors:             # what runs, on what, and what it means (no pack needed)
  - detector_id: dns-tunnel-entropy
    sources: [zeek-dns]       # optional: only these sources' events and gaps (default: all)
    event_kinds: [dns.query]  # what it consumes: names the coverage gap when it cannot start
    # findings_pack_id: dns-worker  # default `worker-<detector id>`; never an installed pack's id
    rules:                    # signal type -> finding (a pack finding policy's `finding`)
      - id: dns-tunnel
        signal: dns.tunnel.high_entropy_subdomains
        min_score: 0.0        # optional; `attributes:` predicates as in pack policies
        finding:
          type: security.dns_tunnel_suspected
          title: "Possible DNS tunnelling from {entity}"
          summary: "High-entropy subdomains: {observed}"
          severity: {fixed: high}
          recommended_actions: ["Check the host for DNS tunnelling tools."]
      - id: dns-coverage      # the detector (version 2) reports evicted windows
        signal: dns.tunnel.coverage_degraded
        finding:
          type: detection.coverage_degraded
          title: "DNS tunnel detection lost coverage near {entity}"
          summary: "Open DNS windows were evicted: {observed}"
          severity: {fixed: low}
          recommended_actions: ["Check for a flood of distinct DNS domains; consider raising max_open_windows."]
```

The reference DNS detector (version 2) also declares `dns.tunnel.coverage_degraded`. It emits
this signal when its bounded window table is full and it evicts the least suspicious window.
That is how a flood of distinct domains would try to push a tunnel out of view. We surface it
as a **low-severity finding** (the `dns-coverage` rule above, also used by the tests), and not
only as a health note. Health is not tied to the host and time window, and a finding is: it
is routed and audited like any other, and an analyst can see the loss of coverage next to a
later tunnel finding. Leave the rule out to record the observations only.

* **`workers:`** entries are `sfd_worker::WorkerConfig` (`detector_id`, `command`, `args`,
  `env`, `inherit_env`, `working_dir`, `socket_parent`, `config`, `limits`, `rlimits`,
  `restart`, `output`; see that crate). Validated with `WorkerConfig::validate`; detector ids
  are unique; relative paths with a directory part resolve against the configuration file's
  directory (a bare command name is looked up in the worker's own `PATH`, and `config check`
  warns). `PYTHONHASHSEED`, `SFD_WORKER_SOCKET` and `SFD_WORKER_PROTOCOL` are set by the host and
  cannot be configured; an `env` name containing a credential word (`TOKEN`, `SECRET`, ...) is
  refused like any credential in configuration. A pack never carries a command: a worker runs
  only because this list names it, and only while a `worker_detectors` entry uses it.
* **File-only, and widening.** `workers:` and `worker_detectors:` are configured in the FILE
  only: an API revision, rollback included, that changes them is
  refused (validation error, path `workers` / `worker_detectors`), even with
  `confirm_egress_widening`, and the runtime always runs the file's entries. Adding or
  changing ANY field of a worker entry (`command`, `args`, `env`, `inherit_env`,
  `working_dir`, `socket_parent`, `config`, `limits` with `allow_mandatory`, `rlimits`,
  `restart`, `output`) is code execution as the daemon's user and counts as widening (kind
  `worker_command`), and so does a `worker_detectors` entry added or widened (`sources`
  widened, an empty list meaning every source; `event_kinds`; rules; `findings_pack_id`; kind
  `worker_detector_widened`): `sfd config adopt-file` needs `--confirm-egress-widening` and is
  audited (`config.egress_widened`), and a start onto a revision that widens is logged and
  audited (`system:startup`).
* **`worker_detectors:`** (the no-pack mapping): `detector_id` must be in `workers:` and used
  once; `sources` must be configured sources. Its detector is registered without a pack; its
  observations carry no pack id; its `rules` become a finding policy (pack id
  `findings_pack_id`, default `worker-<detector id>`) evaluated before the packs' policies and matching
  only that detector's observations (`detector_ids` + `signal_types`), so the findings are
  routed to outputs like any other. A rule naming a signal the worker does not declare, or
  `event_kinds` that differ from the worker's declaration, is a `config.warning` problem. The
  kinds a worker consumes are protected by the loop guard like pack kinds.
* **Findings pack ids.** Finding identity is namespaced by pack, so each worker's rules get
  their own pack id, `worker-<detector id>`. A `findings_pack_id` that is the id of an
  **installed** pack, enabled or not, is a configuration error. `validate` reports it for
  enabled packs. Wherever packs are loaded, it is reported for every installed pack: the run
  plan (`sfd run` refuses to start), revision validation (API and `config adopt-file`) and
  `config check`. A default `worker-<id>` that an enabled pack happens to use needs an
  explicit `findings_pack_id`. **Findings stored under the shared pack id `deployment`** (written by a binary that gave
  every worker that one id) keep that pack id and stay reachable only under it (lists, API, status
  changes). The worker's new observations open new findings under `worker-<id>`; they do not
  update the old ones. The old ones age out through retention or can be resolved by an
  operator. To keep updating those findings, set `findings_pack_id: deployment`
  explicitly (allowed while no installed pack is called `deployment`).
* **`sfd config check`** prints every worker's command line (arguments shell-quoted), working
  directory, environment variable NAMES only (never values), what it inherits, its bounds and
  rlimits, what it consumes (and a WARNING when no enabled source produces a declared kind),
  its finding rules, and the isolation statement.

**Isolation: process isolation, not a sandbox.** A worker runs as the daemon's OS user, with
that user's file-system and network access; it can read whatever that user can read. What the
host bounds: a crash, hang (`limits.call_timeout_ms`: killed and restarted), memory blow-up
(`rlimits`, Linux address space), or output flood costs that detector's batch and a restart,
never the pipeline; its output and state writes are validated. **Running the worker as a
different user is not supported** (the socket directory is 0700 and the host refuses a peer
with another uid); confine it with a same-uid wrapper (`sandbox-exec`, seccomp, namespaces,
a container entry point as the configured `command`, no network). Kills reach the process
group, descendants by parentage and recorded descendants; a fully detached descendant
survives.

**Lifecycle.** Workers are started by the runtime plan (`WorkerSupervisor::start`, then
`WorkerDetector` into the intel stage). One process-wide registry keeps a running worker across
a reconfiguration while its `WorkerConfig` is unchanged. The swap is two-phase: new or changed workers are started first, and removed or changed ones are shut
down only once the new runtime plan has been built (`WorkerRegistry::commit`); a plan that
fails to build stops only the workers it started and leaves the running ones untouched. A
worker that fails to start does **not** stop the daemon, and neither does a worker whose
self-declared descriptor (sent in its handshake) conflicts with the packs: a signal in the
namespace of an enabled or registered pack (`<pack id>.…`), a detector id already used by a
pack's detector or correlator, or another worker's id. Such a worker is checked before it is
registered, stopped, and reported like a failed start (were the intelligence stage still to
refuse the workers, the stage is built without them, all reported the same way). In every case
its detector is left out of the intel stage, health raises a critical `plugin.worker` problem
(subject: detector id; message: the start error with the worker's output tail, or the
conflict, and the coverage gap: the kinds and sources it would have analysed and the finding
rules that cannot run), its health component `worker:<id>` is `failed` and `sfd_worker_up` is
0; fix it and restart or re-apply the configuration. A worker that dies while running is
restarted with backoff. A failed call is **not** retried inside the batch: a retry would hold
the pipeline's write transaction for a second call and make an overrun of the stage's
per-call ceiling certain. That batch fails for the detector, the intelligence stage records
the missed coverage and counts it towards the breaker, and the next batch goes to the
restarted worker. The final stop shuts every worker down (SIGTERM, then SIGKILL of its
process group after `limits.shutdown_grace_ms`) inside the runtime's `shutdown_drain`; if the
daemon dies, each worker's stdin lifeline closes and the SDK kills its own process group.

Health (`/v1/health`): `workers[]` in the snapshot (state `running` / `restarting` / `stopped`
/ `not_started`, pid, generation, restarts, calls, failed calls, last error, last exit, start
error, version, SDK, kinds, sources, rules, output tail) and a component per worker
(`worker:<detector id>`, kind `plugin_worker`, message `pid N, generation G`). `/metrics`
(label `detector`): `sfd_worker_up`, `sfd_worker_restarts_total`, `sfd_worker_calls_total`,
`sfd_worker_failed_calls_total{detector,cause}`. The `cause` is a fixed category
(`sfd_worker::FailureCause`: `timeout`, `crashed`, `protocol`, `refused`, `unavailable`,
`limits`, `state`, `config`), and every cause has a series. The intel stage's per-plugin
metrics cover workers as well. The `plugin.worker` problem message starts with that fixed
category in brackets (`did not start [unavailable]`, `is down [crashed]`); the raw error and
output text follow it. The health API shows the raw text only to administrators; other
viewers get a fixed sentence. `workers[]` carries
`last_failure_cause` and `failures_by_cause`.
`tests/workers.rs` runs the real Python worker (`sdk/python/.venv`; it prints `SKIPPED: ...`
without one).

Real-time bounds (`workers_timing`, top level; `sfd replay run` ignores them):
`call_ceiling` (2 s: a call over it is abandoned, the batch skipped and recorded as a coverage
gap; each worker's `call_timeout_ms` must be below it), `slow_call` (500 ms) and
`slow_calls_to_trip` (3: that many slow calls open the breaker), `busy_per_minute` (10 s: a
leaky bucket of the real time one detector's calls hold the writer per minute; overflowing it
opens the breaker with reason `busy`, so a detector that is never "slow" cannot take a large
share of the writer), and `stage_budget` (5 s per transaction for all timed calls together;
`pipeline.processor_time_budget` must exceed it).

**Worker output is untrusted.** Once one restricted event has been routed to a worker,
everything it emits afterwards is labelled restricted and carries no excerpts. Route
restricted sources to a separate worker (`worker_detectors[].sources`) so the others keep
their labels. `config check` says so.

## Startup, reconfiguration and what a restart does

**Startup order** (`crate::daemon`). The daemon takes the data-directory lock
(`<data dir>/sfd.lock`; one daemon per data directory), opens the state store, chooses the
configuration, and builds the whole runtime plan (outputs egress-checked, secrets resolved,
packs compiled, push listeners bound) before anything is recorded or started. A plan that
cannot be built stops startup. Only then does it record the configuration revision, start
the managed nats-server, connect the stream, start the pipeline, the delivery worker and
the sources (in that order), and finally the API. The configuration file always locates
the state database (`state.path`), whichever revision is active.

**Shutdown order.** Sources, then the pipeline, then the delivery worker, then the API,
the managed nats-server, and the store last.

**Live or restart** (`crate::control`). A committed change is activated in one of two
ways:

* *Live* (sources, outputs, routes, packs, pipeline, delivery, egress, supervisor): the
  runtime is stopped and a new one built and started against the same store and stream.
  The store, the stream connection, the managed broker and the API stay up. In-flight work
  has exactly the guarantees of a restart: uncommitted batches roll back and are
  redelivered, sources resume from their checkpoints, abandoned deliveries are redelivered
  with the same idempotency key.
* *Restart required* (`state`, `stream`, `web`, `runtime.tenant`, `runtime.deployment`,
  `runtime.deployment_id`, `runtime.health_log_interval`, `retention`, `storage`): the
  revision is committed and takes effect at the next start.

If a live activation cannot build the new runtime, the previous revision's content is
committed again (author `system:activation-rollback`) and the previous runtime restarted,
so the current revision is always one the daemon runs. If that also fails the daemon
stops with an error.

**Investigations across a reconfiguration** (`crate::analysis`). Investigations are durable
in the store. A step in flight when the worker pool stops finishes or is abandoned with
its lease held, and the next pool resumes it after the lease. Each investigation keeps the
configuration revision it pinned. An `investigations` section without `inference` is
reported as a warning and does nothing. An enabled pack whose investigator does not
resolve under the deployment's grants is reported: otherwise its findings would silently go
uninvestigated.

**The in-process stream** (`stream.provider: in-process`) is for development only. It is
not durable.

**Managed nats-server** (`crate::nats`). The broker is supervised (restart with backoff;
fatal after `supervisor.companion_max_restarts` consecutive failed starts). It never
outlives the daemon: it is started through a small `sh` wrapper whose standard input is a
pipe held only by the daemon. When that pipe closes (the daemon stopped, exited or was
killed) the wrapper sends SIGTERM to nats-server and SIGKILL 10 s later, so a restarted
daemon finds the port free.

## The CLI next to a running daemon

Commands that read the store are safe while the daemon runs: the database is in WAL mode,
readers never block the daemon, and they do not take `sfd.lock`. The writing commands that
are allowed while it runs are each one short, audited transaction whose effect the daemon
reads from the database, never from its memory. Cross-process writers are serialised by
SQLite's lock with a 5 s busy timeout on both sides.

* `users create-admin` works only while no user exists, with the same atomic check as the
  web setup, so the two cannot race into two administrators.
* Tokens are looked up in the database on every request; a revoked token is refused from
  the next request on.
* `config adopt-file` commits the file as a new revision. A running daemon keeps its
  configuration until it restarts, and the command says so.
* `deliveries retry` re-queues an outbox row; the delivery worker claims it on its next
  poll.
* Opening the store runs the schema migrations, a no-op when the CLI and the daemon are
  the same build.

Exit codes: 0 success; 1 runtime or startup failure; 2 usage error; 3 invalid
configuration; 4 audit chain broken; 5 not found; 6 `replay run` completed with warnings;
7 backup consistent but not authenticated. Logs go to stderr (`--log-format text|json`,
level from `SFD_LOG` or `RUST_LOG`); command results go to stdout.

## Configuration rules worth knowing

* **Unknown keys are errors** that name their path. Relative paths resolve against the
  configuration file's directory.
* **Secrets never appear in configuration** (`crate::config`). Any string under a key that
  names a credential (`*credential*`, `*password*`, `*secret*`, `*token*`, `*api_key*`)
  must be a `secret://` reference. References are resolved at use time and never stored,
  logged or printed. `${VAR}` substitution is not supported, and a `${` in any string is
  rejected so it can never be taken literally by mistake.
* **Expected sources.** Every source is `expected: true` by default: the low watermark
  (which correlators and the finding engine use to know a window is complete) stays
  undefined until each expected source has produced an event, and health reports "waiting
  for first event from source X". A source that is legitimately silent for long periods
  can set `expected: false`; its events are then invisible to the low watermark until it
  first reports.
* **`pipeline.max_future_skew`** is the bound on how far an event's time may be ahead of
  its ingest time (default 5 minutes, at most 7 days, per-source override). At ingest an
  event time beyond it is replaced by the ingest time and the original kept in
  `sfd.event_time_adjusted`; in the pipeline such an event is processed late and never
  moves a watermark. Setting the key explicitly also makes it the detection engine's bound
  for every pack detector, which changes those detectors' versions, so their state starts
  fresh. Left unset, detection keeps its own looser default (15 minutes against the clock).
* **Per-event id dedupe** (`id_dedupe`, by source kind). A redelivered stream message is
  always suppressed by its stream position. An event re-sent as a new message is caught by
  the stream's duplicate window (`stream.events.dedupe_window`, 2 minutes) and, beyond
  that, only by per-event rows: about 190 bytes per processed event for the horizon (100
  events/s for 1 h is about 68 MB). Push sources (HTTP, OTLP, syslog, core NATS) default
  to 1 h because their senders retry on their own schedule. Pull sources (JSONL, Kafka,
  JetStream) default to none because they resume from a checkpoint. A re-send later than
  the horizon is processed again and can double-count in a window.
* **`POST /v1/events` on the API listener** is served by the one HTTP source configured
  with `listen: api` (at most one). Without such a source the route answers 503. The API
  checks the caller's `ingest`-scoped token and the source authorises it again.
* **Pack routing recommendations** (`crate::packs`). An administrator route on an
  `outputs` entry is authoritative for its sink. A pack's recommendation for a sink that
  is not configured is dropped, so a pack can never add a destination.
  `packs.recommended_routes` is `ignore` by default; `allow` applies recommendations only
  to configured sinks without an administrator route, with `min_severity` raised to the
  configured floor. `sfd packs list` and `sfd config check` show every decision.
* **Published JSON Schemas** (`GET /v1/sources/types`, `GET /v1/outputs/types`) are
  stricter than the parser in places and cannot express cross-field rules;
  `DaemonConfig::validate` is the authority.

## Disk space, quotas and audit integrity

* **Disk space** (`state.disk_space`, `crate::disk`). The state database, the managed
  JetStream store and captures all live under the data directory. When the volume fills,
  SQLite writes fail and JetStream refuses every publish, so ingestion stops. Below
  `critical_below_bytes` the daemon refuses to start; while running, low space is a
  `store.disk_space` warning or critical problem. A stream refusing writes for lack of
  storage is reported as `store.disk_space`, not as "ingestion unavailable".
* **Storage quotas** (`storage:`, `crate::state_care`). A soft limit is a `store.quota`
  warning; a hard limit is critical and names what is refused.
* **Audit integrity** (`state.audit`). With a key configured, every audit chain is
  verified in full at start and then incrementally. With `anchors`, the chain is checked
  against the anchor file at start and anchors are exported on a schedule and at shutdown.
  Any mismatch is a critical `store.integrity` problem and anchor export stops, so the
  evidence of a rollback is not overwritten by new anchors.
* **WAL checkpoints** (`crate::maintenance`). SQLite's passive auto-checkpoint cannot bound
  the WAL under continuously overlapping readers, so the daemon runs truncating
  checkpoints itself. A checkpoint that stays busy several times in a row is a health
  problem: a reader never lets go.

## The synthetic end-to-end check and the live view

* **Synthetic check** (`crate::synthetic`, `POST /v1/diagnostics/synthetic-finding`). One
  event of kind `sfd.synthetic_test` takes the real path through a configured source's
  sink. Its event time is the source's highest event time so far, so the source's
  watermark does not move and no later event becomes late. Every other processor is
  wrapped so that no baseline, entity profile, detector, rule, monitor or correlation ever
  sees the event. The resulting finding (pack `sfd-test`, severity info, classification
  public) is routed to every configured output whatever its filters, each delivery is
  marked `synthetic_test: true`, and the finding resolves itself once its deliveries are
  settled or after one hour, from stored state, so this survives restarts.
* **Live view** (`live_view`, `crate::tap`). An in-memory, bounded, lossy view of
  committed events; never evidence. On by default with small rings; exclude a source with
  `live_view: false`. Above `max_content_classification` (default `confidential`) only
  metadata is kept. A slow or stalled viewer only loses items; nothing it does reaches the
  pipeline.
* **Reconciliation backpressure** (`crate::reconcile`). A store failure while checking a
  returned finding is retryable backpressure to the source (JSONL retries; push clients
  get 503 or `UNAVAILABLE`), so a store hiccup never turns into dropped telemetry.
