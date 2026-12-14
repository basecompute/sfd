# Deploying Superfluid Defence (operator runbook)

One daemon binary, `sfd`, serves the API and the embedded dashboard, keeps its state in
SQLite under a data directory, and either manages a child `nats-server` (JetStream) or
connects to an external one. This directory packages it for Docker and for systemd.

| File | What it is |
|---|---|
| `Dockerfile`, `Dockerfile.dockerignore` | Multi-stage image: dashboard, `sfd` (release, `--locked`), checksum-verified `nats-server` |
| `docker-compose.yml` | Hardened single-node service; optional `external-nats` profile |
| `nats/nats-server.conf` | Server configuration for that optional profile only |
| `systemd/sfd.service`, `sfd.sysusers.conf`, `sfd.env.example` | Hardened unit, its user, its optional environment |
| `config/sfd.production.example.yaml` | Production-oriented configuration to copy and edit |

Paths used everywhere:

| Path | Content |
|---|---|
| `/usr/local/bin/sfd`, `/usr/local/bin/nats-server` | binaries |
| `/usr/share/sfd/packs` | intelligence packs (the repository's `packs/`) |
| `/etc/sfd/sfd.yaml` | configuration (read-only to the daemon) |
| `/etc/sfd/tls/cert.pem`, `key.pem` | API/dashboard certificate and key |
| `/etc/sfd/secrets/<name>` | one file per `secret://<name>` reference |
| `/var/lib/sfd` | data directory: `state.db` (+ `-wal`, `-shm`), `nats/` (JetStream store, `nats-server.conf`, per-start TLS material, `nats-server.log`), `setup-token`, `sfd.lock`, `captures/` |
| `/var/lib/sfd-backups` | `state.backup.directory` |
| `/var/lib/sfd-anchors` | `state.audit.anchors.path` |

Port: `8443` (HTTPS: API, dashboard, `POST /v1/events`, `/metrics`). The managed
nats-server listens on `127.0.0.1:4222` inside the container or host.

All `sfd` commands below take `--config FILE` (`-c`). In Docker, prefix them with
`docker compose -f deploy/docker-compose.yml exec sfd` (daemon running) or
`docker compose -f deploy/docker-compose.yml run --rm sfd` (daemon stopped; the image's
entrypoint is `sfd`, so write the arguments without the leading `sfd`). Under systemd, run
them as the daemon's user: `sudo -u sfd sfd ...`.

## 1. Build

The dashboard must be built before the daemon: `crates/api` embeds `web/dist` at compile
time and serves a placeholder page when it is absent.

**Image** (from the repository root; BuildKit picks up `deploy/Dockerfile.dockerignore`
because it is named after the Dockerfile):

```sh
docker build -f deploy/Dockerfile -t sfd:local .
# or
docker compose -f deploy/docker-compose.yml build
```

Build arguments: `NODE_VERSION` (26; `web/package.json` requires >=22), `PNPM_VERSION`
(12.23.0, the `packageManager` pin), `RUST_VERSION` (1.98.1; `Cargo.toml` requires 1.98,
`rust-toolchain.toml` only says `stable`), `NATS_VERSION` with `NATS_SHA256_AMD64` /
`NATS_SHA256_ARM64` (how to update them is in the Dockerfile), `SFD_UID` / `SFD_GID` (10001).

**Without Docker** (for systemd):

```sh
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..   # -> web/dist
cargo build --release --locked -p sfd-daemon --bin sfd            # -> target/release/sfd
```

Install `target/release/sfd` and a `nats-server` (2.14 or later; 2.15.3 is what the image
pins) into `/usr/local/bin`, and copy `packs/` to `/usr/share/sfd/packs`.

## 2. Configure

1. Copy `config/sfd.production.example.yaml` to `sfd.yaml` and resolve every line marked
   `CHOOSE` (tenant, allowed host names, retention, quotas, disk floors, output, packs).
2. Certificate and key for the dashboard name: `tls/cert.pem`, `tls/key.pem`.
3. Secrets, one file each, named after the reference:
   ```sh
   umask 077
   head -c 48 /dev/urandom | base64 > secrets/audit-key                 # >= 32 bytes
   head -c 32 /dev/urandom | base64 > secrets/findings-webhook-signing  # >= 16 bytes; share with the receiver
   ```
   Keep a copy of `audit-key` somewhere safe: backups do not contain it, and without it
   the daemon does not start and restored audit records cannot be verified.
4. Check the file (exit 0 OK, 3 invalid). It prints what is active, every warning, and
   any `secrets.grants` line that is still missing:
   ```sh
   sfd config check --config /etc/sfd/sfd.yaml --file --offline
   sfd packs check  --config /etc/sfd/sfd.yaml
   ```

**Docker layout** (bind mounts keep host ownership: everything must be readable by uid
10001):

```
deploy/etc/sfd.yaml
deploy/etc/tls/cert.pem, key.pem
deploy/etc/secrets/          empty; mount point
deploy/secrets/<name>
```

Give those files to the container's user, and to nobody else, before the first start:

```sh
sudo chown -R 10001:10001 deploy/secrets deploy/etc/tls
sudo chmod 0700 deploy/secrets deploy/etc/tls
sudo chmod 0400 deploy/secrets/* deploy/etc/tls/key.pem
```

If the daemon reports that it cannot read a secret or the TLS key, fix the owner as above.
Never make these files world-readable (`chmod o+r`) to get past the error. The same applies
to `deploy/nats/auth.conf` and the NATS TLS key if you use the external NATS profile: give
them to the user that image runs as.

**systemd layout:**

```sh
install -m 0644 deploy/systemd/sfd.sysusers.conf /usr/lib/sysusers.d/sfd.conf && systemd-sysusers
install -d -o root -g sfd -m 0750 /etc/sfd /etc/sfd/tls /etc/sfd/secrets
install -o root -g sfd -m 0640 sfd.yaml /etc/sfd/sfd.yaml          # likewise tls/*, secrets/*
install -m 0644 deploy/systemd/sfd.service /etc/systemd/system/sfd.service
systemctl daemon-reload
```

The unit creates `/var/lib/sfd`, `/var/lib/sfd-backups` and `/var/lib/sfd-anchors` (0700,
owned by `sfd`). The daemon refuses to start if its data directory is owned by another
user or is group/world writable.

## 3. First run and the first administrator

Start it:

```sh
docker compose -f deploy/docker-compose.yml up -d      # or: systemctl enable --now sfd
```

While no user exists, every listener (loopback included) requires a one-time setup token.
At first start the daemon prints only the token file's path (never the token) and writes
it to `/var/lib/sfd/setup-token` (mode 0600). It is valid for `web.setup_token_ttl` (24h);
after that, restart the daemon to get a new one.

1. Read the token:
   ```sh
   docker compose -f deploy/docker-compose.yml exec sfd cat /var/lib/sfd/setup-token
   # or: sudo -u sfd sfd users setup-token --config /etc/sfd/sfd.yaml
   # The token is never written to the console or the logs; only the file's path is.
   ```
2. Open `https://<a name in web.allowed_hosts>:8443/` and complete the setup form with a
   user name, a password and the token. (The API equivalent is `POST /v1/setup` with
   `username`, `password`, `setup_token`; it answers 409 `setup_complete` once any user
   exists.) A request whose `Host` is not an allowed name gets 421.
3. The token file is removed at the next start once a user exists.

Offline alternative, before the first start (it works only while no user exists; the
password comes from a no-echo prompt, or one line of stdin, never from arguments):

```sh
docker compose -f deploy/docker-compose.yml run --rm sfd users create-admin --config /etc/sfd/sfd.yaml --username admin
# or: sudo -u sfd sfd users create-admin --config /etc/sfd/sfd.yaml --username admin
```

Then issue tokens (each secret is shown once; default lifetime 90 days, at most 730):

```sh
# a sender for the push source `app-events` (POST https://<host>:8443/v1/events, Authorization: Bearer <token>)
sfd tokens create --config /etc/sfd/sfd.yaml --name shipper-1 --scope ingest --source app-events
# the monitoring system (GET /metrics needs the metrics, read_all or admin scope)
sfd tokens create --config /etc/sfd/sfd.yaml --name prometheus --scope metrics
sfd tokens list   --config /etc/sfd/sfd.yaml
```

Finally test the output: `sfd outputs test findings-webhook --config /etc/sfd/sfd.yaml`.

## 4. Verify health

```sh
curl -fsS https://sfd.example.internal:8443/v1/health
# unauthenticated: {"live":true,"setup_complete":true,"report":null}
curl -fsS -H "Authorization: Bearer $TOKEN" https://sfd.example.internal:8443/v1/health
# with a session or a read_all / operate / admin token: the full report (components, problems)
sfd db check --config /etc/sfd/sfd.yaml      # integrity, audit chains, anchors, storage; exit 1 integrity, 4 audit chain
```

There is no separate readiness endpoint and no `sfd health` command: `/v1/health` without
credentials says only that the process answers. The container HEALTHCHECK uses it.

## 5. Configuration changes, reload, stop

- **File vs stored revision.** The file seeds revision 1. Once a revision is committed
  through the API or dashboard, the stored revision is authoritative and a differing file
  is reported (`config.file_differs`). `sfd config export` writes the active revision;
  `sfd config adopt-file` makes the file current again (`--confirm-egress-widening` when
  it widens egress, inference or worker commands). `secrets` is always read from the file.
- **Reload.** `systemctl reload sfd` / `docker compose kill -s HUP sfd` sends SIGHUP,
  which re-reads the TLS certificate and key only (they are also re-read when the files
  change). There is no configuration reload by signal; `retention`, `storage` and
  `state.*` changes apply at restart.
- **Stop.** SIGTERM drains within `runtime.shutdown_drain` (30s here); a watchdog exits
  the process 5 s later. `TimeoutStopSec` and `stop_grace_period` are 45 s: raise them
  with `shutdown_drain`. A second SIGTERM/SIGINT exits at once with code 130. Work
  abandoned at the deadline is redelivered or rolled back.
- Exit codes: 0 ok, 1 runtime/startup failure, 2 usage error, 3 invalid configuration,
  4 audit chain broken.

## 6. Backup and restore drill

A backup is the state database only. It never contains the JetStream store (events not
yet processed), captures, secrets or the configuration file: back up `/etc/sfd` and the
audit key separately.

Scheduled backups run by themselves (`state.backup`: every 24h, 7 kept, in
`/var/lib/sfd-backups`). On demand, safe while the daemon runs:

```sh
sfd backup create --config /etc/sfd/sfd.yaml                 # new sfd-backup-<UTC time> directory; prints "backup written: <dir>"
sfd backup create --config /etc/sfd/sfd.yaml --output DIR    # DIR must not exist, its parent must; not inside the data directory
sfd backup verify /var/lib/sfd-backups/sfd-backup-<UTC time> --config /etc/sfd/sfd.yaml  # exit 0 valid, 1 invalid, 5 missing
# Always pass --config: without it the backup's signature is NOT checked. Exit 7 means the
# backup is consistent but could not be authenticated (no signature, or the audit key was
# unavailable): treat it as unverified, not as valid. With an audit key
# configured, the output must say the backup is authenticated; an unsigned or wrongly signed
# backup may have had users, tokens or configuration altered.
```

Drill (do it on a scratch host or a scratch data directory, on a schedule):

1. `sfd backup create`, then `sfd backup verify <dir> --config /etc/sfd/sfd.yaml`; copy `<dir>` off the host.
2. On the scratch host: same `sfd` version, same `sfd.yaml`, the same `audit-key` secret
   (the restore writes keyed `state.restored` audit records), an empty data directory.
3. With the daemon stopped (`sfd.lock` free, else exit 1):
   ```sh
   sfd backup restore <dir> --config /etc/sfd/sfd.yaml
   # Restore verifies the backup first, prints what it contains (users, administrators,
   # tokens, configuration revision) and asks you to type the tenant to confirm. With an
   # audit key configured, a backup without a signature is refused unless you add
   # --allow-unauthenticated; a wrong signature is never accepted. The old database, if
   # any, is kept next to the new one as state.db.pre-restore-<time>.
   ```
   Add `--force` only to replace the state database of a non-empty data directory (other
   files stay). Read the notice it prints: everything after the backup instant is gone,
   which events are reprocessed or lost, which deliveries may repeat.
4. If audit anchors are configured and the anchor file is newer than the backup, the
   restored chain is shorter than the anchors: the daemon reports a critical
   `store.integrity` until the anchor file is moved aside. Move it aside and keep it.
5. `sfd db check --config /etc/sfd/sfd.yaml`, start the daemon, sign in, check
   `/v1/health` and that `sfd findings list --config /etc/sfd/sfd.yaml` shows what you
   expect. Record how long the restore took.

## 7. Upgrade

Any `sfd` command that opens the store runs the schema migrations of *that* binary, so
take the backup with the **old** binary before the new one touches the data directory.

1. Read the release notes for configuration and schema changes.
2. Old version, still running:
   ```sh
   sfd backup create --config /etc/sfd/sfd.yaml
   sfd backup verify <the directory it printed> --config /etc/sfd/sfd.yaml
   sfd config export --config /etc/sfd/sfd.yaml --output /var/lib/sfd-backups/config-before-upgrade.yaml
   ```
   Copy the backup directory, `/etc/sfd` and the anchor file off the host. Keep the old
   binary or image tag.
3. Stop: `systemctl stop sfd` / `docker compose -f deploy/docker-compose.yml stop sfd`.
4. Install the new binary (and `packs/`), or change the image tag (`SFD_IMAGE`).
5. Check the configuration with the new binary:
   ```sh
   sfd config check --config /etc/sfd/sfd.yaml --file --offline
   sfd packs check  --config /etc/sfd/sfd.yaml
   ```
   Keep `--file` here: it validates the file only and never opens the state database.
   Without `--file`, `sfd config check` opens the live database and so runs the new
   binary's schema migrations. After that the old binary refuses the store ("database
   schema version ... is newer than the newest version this binary supports") and writes
   nothing, so the only way back is restoring the backup from step 2.
   (`sfd.service` runs the check without `--file` as `ExecStartPre` on every start, which
   migrates the store just before the daemon would.)
6. Start, then verify: section 4, plus the log lines of this start: the retention dry run
   ("retention plan at start (dry run): ..."), any "configuration file differs from active
   revision N", and any egress widening (`config.egress_widened`).
7. Watch `/metrics` and health problems (section 9) for the first hour, in particular
   `source.push_refused`: a source stored before push authentication became the default
   reads back as `service_token`, so unauthenticated senders get 401 until given a token.

## 8. Rollback

There is no downgrade path for the state database in the documentation: assume an older
binary cannot open a store a newer one has migrated.

1. Stop the daemon.
2. Reinstall the previous binary or image tag, and the previous `/etc/sfd`.
3. Restore the pre-upgrade backup over the migrated store:
   ```sh
   sfd backup restore /var/lib/sfd-backups/sfd-backup-<UTC time> --config /etc/sfd/sfd.yaml --force
   ```
4. Move the audit anchor file aside if `store.integrity` reports a chain shorter than its
   anchors (step 4 of the drill).
5. Start and verify (section 4). Everything recorded after the backup instant is lost;
   the restore notice says which events are reprocessed and which deliveries may repeat.

If only the configuration is wrong, do not restore: roll back to an earlier configuration
revision in the dashboard, or fix the file and `sfd config adopt-file`.

## 9. What to monitor

Scrape `GET https://<host>:8443/metrics` with a service token of scope `metrics` (there is
no unauthenticated exemption, loopback included). Poll `/v1/health` with a token for the
problem list (`problem_details`: kind, severity, subject).

Health problem kinds, by what to do first:

| Kind | Severity | Meaning |
|---|---|---|
| `store.disk_space` | warning / critical | free space below `state.disk_space` floors, or JetStream out of storage; below the critical floor the daemon will not start |
| `store.integrity` | critical | an audit chain failed verification, or does not match its exported anchor |
| `store.backup` | warning | last scheduled backup failed, or the newest is older than twice `every` |
| `store.quota` | warning / critical | a `storage` soft / hard limit reached (critical: raw-event buffering refused) |
| `store.retention` | warning | a retention run failed, or three runs in a row left rows due |
| `store.writer_held`, `store.read_waiters`, `store.wal_size`, `store.stuck_reader` | | SQLite writer contention, WAL growth |
| `pipeline.dedupe_reset` | critical | the events stream was re-created |
| `pipeline.processor_stuck` | critical | a processing stage ran past `pipeline.processor_hard_ceiling`; with `hard_ceiling_action: abort` (the default) the daemon exits so the database writer is released, and the supervisor restarts it |
| `pipeline.aborted` | warning, critical after 3 in a row | the daemon ended itself after a stage ran past the hard ceiling (count kept in `hard-ceiling-aborts.json` in the data directory; it resets after 15 minutes clean). Alert on this: the service manager's start limit never trips, because each abort comes after the 120 s ceiling |
| `pipeline.coverage_gap`, `rules.cost_budget` | warning | a stage, pack or worker was skipped for some events because it ran over its time or cost budget: detections for those events may be missing |
| `investigation.unresolved` | critical | a pack's investigator lacks a role or scope grant: that pack's findings are not analysed |
| `store.disk_space` | warning / critical | free disk space under the data directory is low |
| `pipeline.held`, `pipeline.budget_exceeded`, `pipeline.sink_rejected`, `stream.in_order_recovery` | warning | processing stalled, slow, or skipping records |
| `source.push_refused`, `source.future_events`, `source.reduced_coverage`, `source.capture_drops`, `source.not_approved` | warning | a source is refused, skewed, quiet, dropping captures, or blocked by egress |
| `delivery.dead_letter`, `delivery.breaker_open`, `output.not_approved` | | findings are not reaching an output |
| `pack.coverage` | | a pack lacks telemetry it needs |
| `plugin.worker` | critical / warning | a worker detector did not start / is restarting |
| `investigation.unresolved`, `investigation.backlog`, `inference.provider`, `inference.evaluation_mode` | | only with an `inference` section |
| `config.warning`, `config.file_differs`, `config.removed_output`, `config.restart_required`, `config.unbound_ingest_token` | | configuration needs attention |

Metrics worth alerting on (all exist in the source; thresholds are yours to set):

| Area | Metrics |
|---|---|
| Disk and store | `sfd_store_disk_free_bytes`, `sfd_store_database_bytes{kind}`, `sfd_store_quota_level` (0 ok, 1 soft, 2 hard), `sfd_store_raw_events_refused_total`, `sfd_store_wal_bytes`, `sfd_store_write_hold_p99_seconds`, `sfd_store_waiters`, `sfd_store_usage_bytes{tenant,class}` |
| Backups | `sfd_backup_last_success_unix`, `sfd_backup_failures_total` |
| Audit | `sfd_audit_integrity_problems`, `sfd_audit_verified_seq{tenant}`, `sfd_audit_anchor_last_export_unix` |
| Retention | `sfd_retention_last_run_unix`, `sfd_retention_failures_total`, `sfd_retention_backlog_rows{class}`, `sfd_retention_deleted_total{class}` |
| Pipeline | `sfd_pipeline_consumer_lag`, `sfd_pipeline_consumer_ack_pending`, `sfd_pipeline_dead_lettered_total`, `sfd_pipeline_processing_failures_total`, `sfd_pipeline_held`, `sfd_pipeline_held_oldest_ms`, `sfd_pipeline_open_data_gaps`, `sfd_pipeline_watermark_ahead_of_clock_ms`, `sfd_pipeline_future_events_total`, `sfd_pipeline_processor_budget_exceeded_total`, `sfd_pipeline_sink_rejected_events_total`, `sfd_pipeline_dedupe_position_resets_total` |
| Sources | `sfd_source_events_accepted_total`, `sfd_source_records_rejected_total`, `sfd_source_push_requests_rejected_total`, `sfd_source_push_retry_responses_total`, `sfd_source_event_time_adjusted_total`, `sfd_source_restarts_total` |
| Delivery | `sfd_delivery_pending`, `sfd_delivery_dead`, `sfd_delivery_breaker_open`, `sfd_delivery_retries_total` |
| API | `sfd_api_requests_total`, `sfd_api_logins_failed_total`, `sfd_api_rate_limited_total`, `sfd_api_denied_total` |
| Workers | `sfd_worker_up`, `sfd_worker_restarts_total`, `sfd_worker_failed_calls_total` |

Also alert on the process itself: container health / restart count, or
`systemctl is-failed sfd`.

## 10. Logs

- The daemon logs to **stderr** only (`--log-format json` in both packagings; level from
  `SFD_LOG`, else `RUST_LOG`, default `info,async_nats=warn`). Command results go to stdout.
  - Docker: `docker compose -f deploy/docker-compose.yml logs sfd` (json-file driver,
    5 files of 10 MB).
  - systemd: `journalctl -u sfd`.
- Logging never blocks the daemon: when stderr is not read, log lines are dropped and
  counted rather than stalling it.
- Managed nats-server: `/var/lib/sfd/nats/nats-server.log` (on the data volume).
- A health summary is logged every `runtime.health_log_interval` (60s).
- The audit log is in the state database, not in the logs: dashboard, `GET /v1/audit`,
  `sfd audit verify --config /etc/sfd/sfd.yaml`.
- Transport captures (if you enable `capture:` on a source) are raw telemetry under
  `/var/lib/sfd/captures/`.

## 11. Sizing

The CPU, memory, PID and storage numbers in `docker-compose.yml`, `sfd.service` and the
example configuration are bounded starting values, not recommendations: size them from your
own telemetry. What drives the numbers:

- Per-event id dedupe rows for push sources cost about 190 bytes each for the horizon
  (default 1h): 100 events/s is about 360 000 rows (~68 MB); 1 000 events/s about 684 MB.
- The JetStream store is bounded by `stream.events.max_bytes` / `max_messages` / `max_age`
  (1 GiB / 1 000 000 / 7d in the example) and lives on the data volume.
- The in-flight push decode budget is 1 GiB process-wide by default
  (`runtime.push_decode_budget_bytes`), and one push request may decode to 128 MiB: a 2 GiB
  memory limit can be reached by push traffic alone. Size the limit and that key together.
- Each password verification uses memory per `web.password` (Argon2id).
- `state.durability: full` and `stream.server.sync: always` cost throughput.

Before relying on a limit: replay a representative day of your telemetry, watch
`sfd_store_database_bytes`, `sfd_store_usage_bytes`, `sfd_pipeline_consumer_lag`,
`sfd_store_write_hold_p99_seconds` and the process RSS, then set `storage`,
`state.disk_space`, the volume size and the memory limit from what you saw.

## 12. Optional: external NATS

Supported by the daemon (`stream.managed: false`). Off loopback it requires TLS, an
`egress.allow` rule with `transports: [nats]`, and one credential (`credential_ref` token,
`nkey_ref`, or `creds_file`), with the secret granted to `stream:events`. The compose
profile `external-nats` starts a `nats` service with JetStream, TLS and a token; the
commented `stream:` block in the example configuration is its counterpart. The managed
server needs none of this: at every start the daemon creates a private certificate authority
and a signing key for its single user (TLS first, no password is ever sent), and sets the subject
permissions itself.

## 13. Optional: Python worker detectors

A `workers:` entry runs a Python detector (`sdk/python`) as a child process of the daemon.
It is process isolation, not a sandbox: the worker has the daemon user's file and network
access, and adding one is code execution as that user. Running the worker as a different
user is not supported (its socket directory is 0700 and the daemon refuses a peer with
another uid); to confine a worker, give a same-uid wrapper as its command (seccomp,
Landlock or namespaces on Linux). Stopping a worker kills its process group and its
descendants; a descendant that fully detaches survives. The image ships no Python. To use
workers, build a derived image (or host install) with CPython and the SDK installed from
`sdk/python/requirements.lock` (hash-pinned; the SDK was tested with CPython 3.15.2 on
macOS only), point `command` at that interpreter with an absolute path, and expect:

- the worker's socket directory under the temp directory (`/tmp` tmpfs in compose,
  `PrivateTmp` under systemd) unless `socket_parent` is set;
- `MemoryDenyWriteExecute=yes` in the unit to be incompatible with a JIT;
- `rlimits` to need `setrlimit` (left allowed in the unit's system-call filter).

## 14. Hardening

Serve the dashboard over TLS (`web.tls`) and list only its real names in `web.allowed_hosts`.
Publish the port on loopback or a management network only, and list a reverse proxy, if any,
in `web.trusted_proxies`. Give every person their own user and every sender its own ingest
token, bound to its source and with an expiry; keep `authentication: service_token` on every
push source. Set `state.audit.key_ref`, keep a copy of the key off the host, and export
`anchors` to a location the daemon's host cannot rewrite. Keep secrets as files readable only
by the daemon's user, without `secrets.env_prefix` / `env_allow`. Keep
`runtime.network_mode: local-only` unless a public destination is required, list exact hosts
and ports in `egress.allow`, and avoid `allow_plaintext`. Add an `inference` section, a hosted
provider or a `workers:` entry only when you need one. Keep the data directory at mode 0700 on
a volume no other workload writes to. Schedule backups, copy them off the host and rehearse
the restore. Choose retention horizons and storage quotas deliberately (`sfd retention plan`).
Run the container read-only as a non-root user with all capabilities dropped, or review
`systemd-analyze security sfd.service`. Scrape `/metrics` with a `metrics`-scoped token and
alert on `store.disk_space`, `store.integrity`, `store.backup`, `pipeline.*` and delivery dead
letters. `sfd config check` should show no `WARNING` and no `SECRET GRANTS MISSING`. The
threat-model summary is in `docs/security.md`.

## Notes on the deployment files

- **Example configuration** (`config/sfd.production.example.yaml`). Validate it with the real
  binary before use (`sfd config check --config <file>`). Use absolute paths: relative ones
  resolve against the file's directory. Credentials never appear in it, only `secret://`
  references. Lines marked CHOOSE in earlier sections of this runbook are decisions, not defaults.
- **Shutdown deadline.** `runtime.shutdown_drain`, `TimeoutStopSec` in `systemd/sfd.service` and
  `stop_grace_period` in `docker-compose.yml` belong together (45 s for the example's 30 s drain): change
  all three at once. A watchdog exits the process 5 s after the deadline.
- **Retention deletes data and is on by default.** Dry-run with `sfd retention plan`. Before
  backfilling or replaying history set `observations`, `entities` and `entity_state` to `none`:
  they age on event time, so the first run would delete what was just loaded.
- **Storage quotas** in the example are placeholders. Keep the hard quota below the volume size
  minus the JetStream store (`stream.events.max_bytes`) minus
  `state.disk_space.critical_below_bytes`. At the hard quota raw-event buffering, then evidence
  excerpts, then inference usage detail are given up; audit records, findings and observations
  are never refused.
- **Audit key.** Without `key_ref` the audit chain detects accidental corruption only. The key
  needs at least 32 bytes and a grant to `state:audit`; the daemon does not start if it cannot be
  resolved. Export anchors to a location the database writer cannot rewrite.
- **Push listeners.** A push source with its own listener (`http` with `listen: <addr>`, `otlp`)
  is token-authenticated but has no TLS option: keep it on loopback or behind a TLS terminator.
- **Image.** Build from the repository root. The final image is Debian slim, not distroless,
  because the daemon starts the managed nats-server through a POSIX `sh` wrapper and the health
  check needs an HTTPS client. Package versions are not pinned (Debian removes old versions, so a
  pin breaks rebuilds): pin the base image digest instead. nats-server is checksum-verified;
  to update it change `NATS_VERSION` and both checksums. The code needs nats-server 2.14 or later.
- **Data directory.** It must be owned by the daemon's user with mode 0700, or the daemon refuses
  to start. Backups and audit anchors live outside it.
- **Health check.** `GET /v1/health` is the one unauthenticated route and proves liveness only;
  the container probe skips certificate verification on loopback. Override `SFD_HEALTH_URL` when
  `web.listen` differs.
