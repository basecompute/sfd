# sfd-knowledge

Knowledge sources for investigations: reference datasets (MITRE ATT&CK, CISA KEV, CVE,
indicator feeds), live HTTP lookups, and the deployment's own context (asset inventory,
environment facts, runbooks). `KnowledgeService` loads datasets into `sfd-state`, answers
lookups for the investigation packet, and reports status and problems. Downloads and live
lookups go out through the egress guard and pinned HTTP endpoint of `sfd-connectors`, like
an output's delivery; credentials are `secret://` references.

## Security rules

A live lookup sends an indicator from an incident to a provider, so the service decides
what may leave before anything is sent. In order (`service`):

1. **Never sent.** An indicator whose classification is above the source's
   `max_classification` (default `public`) is withheld (`above_ceiling`). An internal
   indicator is withheld (`internal_indicator`): an internal or private address, a host
   under one of `never_send.domain_suffixes`, or an address in one of
   `never_send.cidrs`.
2. **Cache.** Hits and misses are both cached (`cache_ttl` default 24 h, negative results
   1 h). A cached answer carries the label of the indicator it is about.
3. **Circuit breaker.** An open breaker answers `circuit_open` without contacting the
   provider.
4. **Rate limits,** durable and on the store clock: `limits.live_lookups_per_investigation`
   per investigation per day, then the source's `rate_limit.per_minute`.
5. **Ask.** Bounded by the source's timeouts and `max_response_bytes`.

Every outcome, including withheld, cached and rate-limited ones, is written to the audit
log. The audit record always carries a keyed hash of the indicator (HMAC-SHA256 with a
per-tenant key generated on first use and kept in the store). The indicator itself is
recorded in clear only when its classification is `internal` or lower.

Other rules:

- `http_lookup` sources are disabled unless enabled explicitly. The default mode of every
  source is `local`; live lookups need `live` or `local_then_live`.
- Asset inventory, environment facts and runbooks are internal sources.
- Unknown configuration keys are refused.
- Hard ceilings a configuration cannot exceed: 512 MiB per dataset
  (`HARD_MAX_DATASET_BYTES`) and 1 MiB per live response (`HARD_MAX_RESPONSE_BYTES`).
  Defaults are 64 MiB per dataset, 200,000 records and 256 KiB per response.

## Operational notes

- Datasets refresh every `refresh` (default 24 h). A reload with unchanged content
  rewrites nothing and only moves the load time.
- When several files of a dataset carry the same key, the first file in name order wins.
- The circuit breaker is in memory: a restart closes it.
