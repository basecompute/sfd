# Operations

The operator runbook is [`deploy/README.md`](../deploy/README.md). This page is a summary
with pointers to its sections.

All commands take `--config FILE` (`-c`). Under systemd, run them as the daemon's user
(`sudo -u sfd sfd ...`).

## Health

```sh
curl -fsS https://sfd.example.internal:8443/v1/health
curl -fsS -H "Authorization: Bearer $TOKEN" https://sfd.example.internal:8443/v1/health
sfd db check --config /etc/sfd/sfd.yaml
```

- Without credentials, `/v1/health` says only that the process answers. There is no
  separate readiness endpoint.
- With a session or a `read_all`, `operate` or `admin` token it returns the full report:
  components and a list of problems, each with a kind, a severity and a subject.
- `sfd db check` verifies database integrity, the audit chains, the anchors and storage
  usage. Exit 1 means an integrity failure, 4 an audit chain or anchor mismatch.

Problem kinds to act on first: `store.disk_space`, `store.integrity`, `store.backup`,
`pipeline.processor_stuck`, `pipeline.aborted`, `investigation.unresolved`,
`delivery.dead_letter`, `output.not_approved`. The full table is in runbook section 9.

## Metrics

Scrape `GET /metrics` on the same listener with a service token of scope `metrics`. There
is no unauthenticated access, loopback included.

```sh
sfd tokens create --config /etc/sfd/sfd.yaml --name prometheus --scope metrics
```

Worth alerting on: `sfd_store_disk_free_bytes`, `sfd_store_quota_level`,
`sfd_backup_last_success_unix`, `sfd_audit_integrity_problems`,
`sfd_pipeline_consumer_lag`, `sfd_pipeline_dead_lettered_total`, `sfd_delivery_dead`,
`sfd_delivery_breaker_open`. Thresholds are yours to set. Also alert on the process itself
(container restarts, or `systemctl is-failed sfd`). The full list is in runbook section 9.

## Logs

The daemon logs to stderr only (`--log-format text|json`; level from `SFD_LOG`, else
`RUST_LOG`). Command results go to stdout. The audit log is in the state database, not in
the logs. Runbook section 10.

## Backup and restore

A backup is the state database only. Back up the configuration directory and the audit key
separately.

Scheduled backups are configured in `state.backup` (`directory`, `every`, `keep`). On
demand, safe while the daemon runs:

```sh
sfd backup create --config /etc/sfd/sfd.yaml
sfd backup verify /var/lib/sfd-backups/sfd-backup-<UTC time> --config /etc/sfd/sfd.yaml
```

Always pass `--config` to `verify`: without it the backup's signature is not checked. Exit
0 is valid, 1 invalid, 5 missing, 7 consistent but not authenticated (treat as unverified).

Restore, with the daemon stopped:

```sh
sfd backup restore <dir> --config /etc/sfd/sfd.yaml
```

Restore verifies the backup, prints what it contains (users, administrators, tokens,
configuration revision) and asks you to type the tenant to confirm. `--force` replaces the
database of a non-empty data directory and keeps the old one next to it. Everything
recorded after the backup instant is gone; the notice it prints says which events are
reprocessed and which deliveries may repeat. You need the same audit key.

Copy backups off the host, and do the restore drill on a scratch host on a schedule.
Runbook section 6.

## Upgrade

Any `sfd` command that opens the store runs the schema migrations of that binary, and an
older binary cannot open a store a newer one has migrated. So:

1. With the **old** binary still running, take a backup, verify it, and export the
   configuration (`sfd config export`). Copy them off the host. Keep the old binary.
2. Stop the daemon.
3. Install the new binary and packs.
4. Check the configuration with the new binary, **with `--file`**, which never opens the
   database:

   ```sh
   sfd config check --config /etc/sfd/sfd.yaml --file --offline
   sfd packs check  --config /etc/sfd/sfd.yaml
   ```

5. Start, verify health, and read the log lines of this start: the retention dry run, any
   "configuration file differs" message, and any egress widening.

There is no downgrade path. To roll back, reinstall the previous binary and restore the
pre-upgrade backup with `--force`. If only the configuration is wrong, do not restore: roll
back to an earlier revision in the dashboard, or fix the file and `sfd config adopt-file`.
Runbook sections 7 and 8.

## Retention

**Retention is on by default and deletes data.** Each data class has a horizon, for example
observations 30d, findings 365d after closing, investigations 90d, cases 365d. The audit
log is kept entirely by default. Open findings are never deleted.

```sh
sfd retention plan --config /etc/sfd/sfd.yaml     # dry run: what each class would delete now
```

- `sfd config check` prints the effective table. At every start the daemon logs a dry-run
  summary before the first run.
- Use a duration, or `none` to keep a class forever.
- `retention` and `storage` changes apply at restart.
- Before backfilling or replaying history into a live store, check how observations and
  entities are aged (`retention.age_by`); the runbook's notes explain the risk of deleting
  what was just loaded.

The full table is under "State: backups, retention, quotas, audit integrity" in
[`crates/daemon/README.md`](../crates/daemon/README.md).

## Disk and quotas

The database, the managed stream store and captures all live under the data directory.
Below `state.disk_space.critical_below_bytes` the daemon refuses to start. `storage` sets
soft and hard quotas; at the hard quota raw-event buffering, then evidence excerpts, then
inference usage detail are given up, while audit records, findings and observations are
never refused. The limits in the example files are starting values: size them from your own
telemetry. Runbook section 11.

## Deletion on request

`sfd purge tenant` and `sfd purge entity` delete data on request, with a typed
confirmation. See the command table in the daemon README.

## Stopping

SIGTERM drains within `runtime.shutdown_drain`; a second signal exits at once. Work
abandoned at the deadline is redelivered or rolled back. Exit codes: 0 ok, 1 runtime or
startup failure, 2 usage error, 3 invalid configuration, 4 audit chain broken.
