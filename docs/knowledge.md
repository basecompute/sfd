# Knowledge and case memory

Investigations can ask what is known about the things in an incident, and what happened
the last time something similar was seen. Nothing here is on unless you write a `knowledge`
section, and by default nothing in it leaves the machine.

References: "Knowledge sources and case memory" in
[`crates/daemon/README.md`](../crates/daemon/README.md), and
[`crates/knowledge/README.md`](../crates/knowledge/README.md).

## Sources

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
| `mitre_attack` | Techniques, tactics, mitigations (STIX bundle) | local |
| `cisa_kev` | Known Exploited Vulnerabilities catalogue | local, live, local then live |
| `cve` | CVE records | local, live, local then live |
| `indicator_feed` | IPs, domains, hashes, URLs | local, live, local then live |
| `http_lookup` | Any lookup API, wired by configuration | live |
| `asset_inventory` | Owner, role, criticality, environment per entity | local, live, local then live |
| `environment_facts` | Operator-written statements about an entity | local |
| `runbooks` | Markdown or YAML runbooks, matched by finding type, tag, then pack | local |

No vendor is built in. A reputation service is an `http_lookup` source that you describe
with a URL template.

## The per-source mode

`mode` is set per source and defaults to `local`.

- **`local` (local copy).** The daemon answers from a dataset in its own store. Load it
  with `sfd knowledge import <source> <file>`, or set `path` (re-read every `refresh`,
  default 24h) or `url` (downloaded every `refresh`). A download is one GET of the
  configured URL; nothing about any investigation is in it.
- **`live` (live query).** Each lookup asks the provider, at the moment an investigator
  asks.
- **`local_then_live`.** The local dataset first; the provider only on a local miss.

Changing a source to a live mode, adding a `url`, or raising `max_classification` is a
widening and needs confirmation, like adding an output. The destination must be in
`egress.allow`, and a public one needs `runtime.network_mode: external`.

## What a live lookup sends

One request to the configured host: the URL with the indicator and its kind filled in, an
`accept` header, the user agent `sfd-knowledge`, and the secret header you configured.
Nothing else: no finding text, no other entity, no investigation or tenant identifier.

What is never sent:

- **Data above the source's ceiling.** An indicator taken from data classified above the
  source's `max_classification` is withheld. The default ceiling is `public`, so by default
  nothing derived from internal telemetry is sent.
- **Internal indicators.** Private, loopback and link-local addresses, single-label host
  names and names under suffixes such as `.local` or `.internal` are withheld from external
  sources. `knowledge.never_send: {domain_suffixes: [...], cidrs: [...]}` adds your own.
  There is no setting that removes a built-in exclusion.
- **Anything a model made up.** A model may select an indicator but cannot supply one. The
  host looks up only indicators it found itself in the incident's finding, observations and
  evidence.

Note the remaining exposure: an indicator that telemetry contains can be looked up, so a
provider learns that you asked about it.

Live lookups are cached, rate-limited (per source and per investigation), guarded by a
circuit breaker and audited as `knowledge.lookup` with a keyed hash of the indicator. A
provider that is down or slow never fails an investigation: the result is `unavailable`,
which is stated to the model as saying nothing about the indicator. Everything read from
outside is parsed strictly, bounded, and shown to a model as untrusted.

Try one by hand: `sfd knowledge lookup <indicator> -c FILE`. It follows the same rules and
is audited the same way.

## Case memory

When an investigation finishes, and when a finding is closed or given operator feedback,
the store writes one compact case per finding: type, pack, signal types, entities,
indicators, the investigation's conclusion, the operator's verdict and the disposition.
This happens whether or not a `knowledge` section exists; `knowledge.cases.enabled: false`
turns it off.

- **Only an operator's verdict gives a case weight.** A model's conclusion is stored as
  *model conclusion, unreviewed*. A later model is shown only its decision word under that
  label, never its text.
- **A case is never a host fact.** A likely-benign recommendation that cites one is
  refused.
- **Retrieval is deterministic.** Cases are scored on shared finding type, indicators,
  entities, signal types and pack. There are no embeddings.
- Cases are kept for `retention.cases` (default 365d), at most `knowledge.cases.max_rows`
  (default 20000), with unreviewed cases evicted first.

Browse them with `sfd cases list -c FILE` and `sfd cases show <case-or-finding-id> -c FILE`.

## Environment facts and proposed facts

An environment fact is a statement you write about an entity or an id prefix, for example
that a host is a backup server. Matching facts are included in the packets of
investigations that concern that entity.

```sh
sfd knowledge facts add <type>:<id> "<statement>" [--prefix] [--expires-in 30d] -c FILE
sfd knowledge facts list [--status proposed|confirmed|rejected] -c FILE
sfd knowledge facts confirm|reject|remove <id> -c FILE
```

**Proposed facts.** With `knowledge.proposed_facts.enabled: true` (default false), a model
stage may add up to two one-sentence proposed facts to a final answer. A proposal is stored
with an expiry, shown to no model and used by no rule. It becomes an environment fact only
when an operator confirms it.

## Checking status

`sfd knowledge list -c FILE` and `sfd knowledge status -c FILE` show the sources and their
datasets. `sfd config check` prints, per source, the mode, each destination, what is sent
to it, the ceiling and the dataset's freshness. Health reports a stale dataset
(`knowledge.source_stale`), an unreachable provider (`knowledge.source_unreachable`) and
withheld lookups (`knowledge.lookups_withheld`).
