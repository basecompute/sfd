# sfd-state

The SQLite operational state store. It is the authoritative store for configuration
revisions, checkpoints, the audit log, processed-id dedupe, namespaced key-value state,
observations, evidence, entities, findings, incidents, investigations and escalations, the
delivery outbox, the change feed, change records, knowledge datasets, inference usage and
budgets, users, sessions and service tokens. Every other crate reaches the database only
through the tenant-scoped repositories here, and composes several writes into one atomic
unit by passing the same `WriteTx`. The event pipeline commits its transaction first and
acknowledges stream messages only afterwards.

## Connections, transactions and durability

- A `Store` holds one writer connection and a pool of read-only connections on a database
  in WAL mode. All writes go through a `WriteTx` (`BEGIN IMMEDIATE` on the single writer),
  so writers queue in-process and `SQLITE_BUSY` cannot arise between writers of one store.
- Dropping a `WriteTx`, including through `?`, rolls everything back. `WriteTx::savepoint`
  gives nested rollback.
- Keep write transactions short: no network calls or slow work while one is open, because
  every other writer is queued behind it. Use `Store::begin_write_as` with an owner label
  so `Store::telemetry` can attribute writer hold time.
- The default is `synchronous = FULL`: the WAL is fsynced at every commit, so a committed
  transaction survives an OS crash or power loss. With `NORMAL`, a commit could be lost
  after the broker has already discarded the acknowledged message, which would break
  at-least-once processing. The cost is one fsync per commit, so batch work into few
  transactions. On macOS, fsync does not flush the drive's write cache; see
  `StoreOptions::full_fsync`.
- All timestamps come from the injected clock given to `Store::open`. They are stored as
  fixed-width RFC 3339 UTC text with nine fractional digits (`time`), so string comparison
  in SQL is chronological. Writer telemetry alone uses a monotonic real-time clock.
- Migrations are forward-only. A database written by a newer build is refused
  (`StateError::SchemaTooNew`).

## Security rules

**Tenancy.** Every table has `tenant_id` at the front of its primary key and every
repository function takes a `&TenantId` and filters on it. The raw connection is not
exposed: the `Db` trait is sealed.

**Clearance is applied in SQL.** List and search queries take a maximum classification and
enforce it in the query, so records above it never match text or entity filters, are not
counted and do not affect paging.

**Classification is raise-only on entities.** `Entities::upsert` keeps the higher of the
stored and new classification.

**No prompt or completion text.** `inference_usage` has no column for it. A usage record
is bounded to 16 KiB (`MAX_USAGE_RECORD_BYTES`, also a CHECK constraint) and refused if it
contains any key in `FORBIDDEN_USAGE_KEYS` at any depth. The same key rule and a size
bound (`MAX_WORKING_STATE_BYTES`) apply to an investigation's working state.

**Credentials.**

- `users`: the API hashes passwords (Argon2id) and passes the PHC string; this crate never
  sees a plaintext password. A changed password, role or enabled state revokes all the
  user's sessions in the same transaction. A change that would leave no enabled
  administrator is refused (`LastAdministrator`), checked in the same transaction.
- `Users::rehash_password` is only for upgrading hash parameters in the request that has
  just verified the current password. It does not revoke sessions; using it to set a new
  password would bypass session revocation. Use `Users::update` for that.
- `tokens`: only the hash of a service token is stored, and no read returns the hash.
- `sessions`: keyed by a hash of the session token; the token itself is never stored. A
  session is valid only when not revoked, within its absolute and idle expiries, and its
  user exists and is enabled.
- Secrets are stored as references only.

**Audit log (`audit`, `audit_integrity`).** One hash chain per tenant, append-only. Each
record's SHA-256 covers a domain tag, the sequence number and every length-prefixed
field including the previous hash; `audit_heads` holds the latest (seq, hash), so deleting
from the end is detected.

- Without a key, the chain detects accidental corruption and tampering through the API
  only. A local writer with the database file can rewrite records and recompute every
  hash and the head.
- With an `AuditKey` (from a secret held outside the database), every new record also
  stores an HMAC. A writer without the key cannot rewrite a keyed record or anything
  before it, and cannot append unkeyed records after keyed ones unnoticed. This does not
  stop a writer with the key, nor detect truncation together with a rewritten head.
- Exported anchors (`Store::export_audit_anchors` to an `AnchorSink` outside the data
  directory, then `Store::check_audit_anchors`) detect a rewritten record, a chain rolled
  back below an anchor, and a restore from an older backup. This works with or without a
  key and is the only way to detect truncation or unauthorised pruning.
- `Store::verify_audit` verifies in bounded chunks and resumes, so it can run at startup
  (`full: true`) and every few minutes. Any problem it reports must be raised as a
  critical health problem.
- The log is never truncated silently. `AuditLog::prune_before` deletes only a verified
  prefix and moves the tenant's anchor forward in the same transaction. A trigger refuses
  to delete any record above the anchor. Anchors only move forward and are never deleted.
  Audit retention has a minimum age (`retention::MIN_AUDIT_RETENTION`).

**Configuration revisions (`config`).** Append-only per tenant. Nothing is updated or
deleted; a rollback is a new revision copied from an earlier one. Every commit and
rollback writes an audit record in the same transaction.

**Change records (`change_records`).** Writers decide trust; this repository only stores
validated records. Rows per tenant are bounded, evicting the records whose window ended
earliest.

## Backup and restore (`backup`)

- `Store::backup_to` runs `VACUUM INTO` on a dedicated read-only connection: a consistent
  snapshot at a commit boundary that never holds the writer. The WAL cannot be
  checkpointed past the snapshot until the backup finishes, so it grows by the write
  volume during the backup. The backup is bounded by `BackupOptions::max_duration`.
- A backup is a directory with `state.db` and `manifest.json`, written under a temporary
  name, fsynced and renamed, so it exists complete or not at all.
- Not in a backup (`NOT_INCLUDED`): stream contents, capture files, secrets (only
  references are stored; password and token hashes are included) and anything outside the
  SQLite file. Show `RestoreReport::notice` to the operator after a restore.
- Verification (`Store::verify_backup_with`) checks the manifest and its MAC, the file's
  size and SHA-256, `PRAGMA integrity_check`, row counts, tenants, audit heads and every
  audit chain. It also requires the schema to be exactly what this binary's migrations
  produce (every table, index, trigger and view by name and SQL text, and the recorded
  migration checksums). An added trigger, view or table, a dropped append-only trigger or
  an edited migration row is refused. Only then is any table read, and only tables the
  migrations define.
- Without a key the backup is not authenticated: someone who can write to it can change
  rows (add an administrator or token, replace the current configuration) and re-seal the
  manifest consistently. With the audit key configured, backups carry a MAC and such
  changes are refused; a MAC is then required unless `allow_unauthenticated` is set.
- Restore changes nothing at the target until every check has passed. The backup is
  verified, copied to a temporary file beside the target, opened there with forward
  migrations applied, integrity- and schema-checked, and every audit chain verified
  against the manifest's heads. Only then is it renamed over the target. With `overwrite`,
  the replaced database is kept as `<target>.pre-restore-<timestamp>`. No store may have
  the target open.

## Retention and deletion (`retention`)

`RetentionEngine` applies `RetentionPolicies` per tenant and data class in short write
transactions. Each transaction deletes at most `batch_rows` rows; the batch halves when a
transaction held the writer too long. Runs are idempotent and resumable after a time
budget, an error or a crash. `dry_run` counts without writing.

What is never deleted by retention:

- evidence records cited by any retained finding, and excerpts cited by an active finding;
- active findings, findings with a pending or leased delivery, and findings linked to an
  unfinished investigation;
- unfinished investigations;
- `pending` and `leased` deliveries;
- held or dispatched budget reservations and scope totals;
- audit records above the anchor, the anchor and the head;
- processed ids younger than `min_horizon`, whatever their `expires_at`;
- key-value entries without expiry.

Evidence is never silently emptied (`evidence`). When an excerpt's retention lapses the
excerpt is removed and the record is marked `expired` with a note, keeping its reference,
time range, content hash and classification. A record is deleted only after it was marked
expired, and each deletion writes a tombstone in the same transaction, so a reference
resolves to "expired at T under policy P" instead of nothing.

**The processed-id table sizes with the dedupe horizon.** It holds one row per processed
event for the horizon (about 250 bytes per row with its index; 2,000 events/s for 7 days
is about 300 GB). The horizon must be at least the events stream's `max_age`, because a
committed event can be redelivered until the stream deletes it
(`RetentionPolicies::validate` checks this). Keep the stream's `max_age` no longer than
needed. Re-sends older than the horizon are processed again.

**Deletion on request.** `purge_tenant` and `purge_entity` delete in the same bounded,
resumable batches and record the purge in `data_purges` and in the audit chain.
`purge_entity` does not purge: audit records that mention the entity (the purge record
names it only by digest), raw events in the buffer, change-feed entries, change records,
key-value state, and, without `include_derived`, findings and investigations. The report
lists what was retained.

## Storage quotas (`storage`)

Per-tenant, per-class usage is kept exact by triggers in the same transaction as each
write. The byte count is logical (payloads plus small allowances); the physical size is
typically 1.5 to 3 times larger. A soft limit is a health problem and refuses nothing. At
a hard limit, new writes are given up in this order, and only these:

1. Raw-event buffering, refused by the store itself (`RawEventBuffer::put`). Detection is
   unaffected.
2. Evidence excerpts, advisory (`StorageStatus::admits`): callers store the reference,
   content hash and an explicit expiry instead.
3. Inference usage detail rows, advisory. The budget ledger is never refused, so spending
   limits keep working.

Audit records, findings, observations, investigations, deliveries, the change feed,
processed ids, checkpoints, configuration, entities and key-value state are never
refused. Past the hard limit the remedy is shorter retention or more disk.

## Queues, leases and ordering

- **Outbox (`outbox`).** `pending -> leased -> delivered`, back to `pending` on a
  retryable failure, or `dead`. A lease that ran out is claimable again, so a crashed
  worker's deliveries are retried. Outcomes from a lost lease are rejected (`LeaseLost`).
  For one (sink, finding), a delivery is claimable only when no earlier delivery is still
  pending or leased, so a retry never delivers an older revision after a newer one. A
  dead-lettered delivery does not block later ones.
- **Investigations (`investigations`).** Claims are ordered by class, then enqueue time.
  Urgent work goes first; a routine investigation older than `starvation_bound` competes
  with urgent work on enqueue time. A claim never exceeds `max_concurrent` live leases
  per tenant, and `reserve_urgent` of them are kept for urgent work; all workers of a
  tenant must pass the same value. Checkpoints are fenced by the lease
  (`Investigations::update_with`). Steps are append-only. The store never decides what a
  repeatedly failing investigation becomes; it reports the attempt count.
- **Findings (`findings`).** Updates are optimistic on the revision the caller read
  (`FindingRevisionConflict`). At most one non-closed finding per (tenant, dedupe key) is
  enforced by a partial unique index. External references live in their own table so a
  delivery receipt does not create a revision.
- **Escalations (`escalations`).** A request is stored once per idempotency key. An
  `approval_required` decision is resolved by an operator exactly once.
- **Budgets and rate counters (`inference`, `rate`).** Limits are checked and totals
  incremented in one transaction under the single writer, so concurrent callers can never
  overshoot. Rate windows are fixed and aligned to the Unix epoch. A reservation's
  settlement adjusts the UTC day it was reserved on.
- **Change feed (`change_feed`).** Gap-free sequence numbers per tenant, assigned in the
  writing transaction. Pruning removes only a prefix. A client whose cursor is older than
  the retained range gets `HistoryUnavailable` and must take a snapshot.

## Design decisions

- **`VACUUM INTO` instead of SQLite's online backup API.** The API is not exposed safely
  by the database driver without `unsafe`, and a step-wise backup restarts whenever
  another connection writes, so under continuous writes it must hold a read snapshot
  anyway. `VACUUM INTO` also writes a compacted file.
- **Entities never merge silently (`entities`).** Two entities are the same row only when
  they share (type, id). An alias may point at several candidates; ambiguity is expressed
  as a relationship such as `possibly_same_as`, never as a merge.
- **Key-value versions (`kv`)** come from a per-(tenant, namespace) sequence and are never
  reused for a key, which makes compare-and-set safe against delete and re-create.
- **Key-value digests cover content only** (keys and values in key order; no tenant,
  namespace, versions or timestamps), so two stores with the same pairs digest the same.
  Expired rows are excluded, so keep expiring rows out of namespaces whose digests are
  compared between runs.
- **Observation lookbacks are pinned to the `window_end` indexes,** so a lookback reads
  only rows whose window ends after the query start instead of walking the whole history.
- **The raw-event buffer (`raw_events`)** keeps events that evidence cites readable after a
  work-queue stream deleted them. Its expiry instant is copied into the citing evidence's
  `source_expires_at`, so evidence reports expiry exactly when its event leaves the buffer.
- **Feedback is append-only** and never changes the finding. Linking findings into an
  incident only records membership.
- **Usage latency percentiles are approximations** from a fixed histogram: the upper bound
  of the bin containing the quantile, clamped to the observed range.
- **Metric counters commit with the step that caused them,** so a rolled-back step counts
  nothing. Gauges such as backlog are computed at read time.
