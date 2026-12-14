//! Connection management: one writer, a pool of readers, explicit write transactions.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sfd_contracts::SharedClock;
use sqlx::pool::PoolConnection;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};
use sqlx::{Connection, Row, Sqlite, Transaction};

use crate::error::{Result, StateError};
use crate::storage::{
    PhysicalObject, PhysicalUsage, ReclaimOptions, ReclaimReport, StorageGate, StorageQuotas,
    StorageStatus,
};
use crate::telemetry::{
    CheckpointMode, CheckpointReport, HoldGuard, IntegrityReport, MaintenanceReport, Outcome,
    ReadGuard, Telemetry, TelemetryOptions, TelemetrySnapshot,
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The embedded migrations.
pub(crate) fn migrator() -> &'static sqlx::migrate::Migrator {
    &MIGRATOR
}

/// Newest schema version this binary knows about.
pub fn latest_schema_version() -> i64 {
    MIGRATOR.iter().map(|m| m.version).max().unwrap_or(0)
}

/// How hard a commit tries to survive power loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    #[default]
    Full,
    Normal,
}

/// Tuning for [`Store::open_with`].
#[derive(Debug, Clone)]
pub struct StoreOptions {
    pub read_pool_size: u32,
    pub busy_timeout: Duration,
    pub write_acquire_timeout: Duration,
    pub durability: Durability,
    pub full_fsync: bool,
    pub kv_max_value_bytes: usize,
    pub telemetry: TelemetryOptions,
    pub storage_quotas: StorageQuotas,
    pub wal_size_limit: Option<u64>,
    pub allow_insecure_permissions: bool,
    pub audit_key: Option<crate::audit_integrity::AuditKey>,
    pub audit_previous_keys: Vec<crate::audit_integrity::AuditKey>,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            read_pool_size: 4,
            busy_timeout: Duration::from_secs(5),
            write_acquire_timeout: Duration::from_secs(30),
            durability: Durability::Full,
            full_fsync: false,
            kv_max_value_bytes: 64 * 1024,
            telemetry: TelemetryOptions::default(),
            storage_quotas: StorageQuotas::default(),
            wal_size_limit: Some(64 * 1024 * 1024),
            allow_insecure_permissions: false,
            audit_key: None,
            audit_previous_keys: Vec::new(),
        }
    }
}

/// The SQLite operational state store.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    writer: SqlitePool,
    /// Read-only connections; in WAL mode they never block, and are never blocked by, the writer.
    readers: SqlitePool,
    clock: SharedClock,
    kv_max_value_bytes: usize,
    busy_timeout: Duration,
    telemetry: Arc<Telemetry>,
    storage: Arc<StorageGate>,
    audit: crate::audit_integrity::AuditIntegrity,
    path: PathBuf,
    _temp_dir: Option<tempfile::TempDir>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub async fn open(path: impl AsRef<Path>, clock: SharedClock) -> Result<Self> {
        Self::open_with(path, clock, StoreOptions::default()).await
    }

    pub async fn open_temporary(clock: SharedClock) -> Result<Self> {
        let dir = tempfile::Builder::new().prefix("sfd-state-").tempdir()?;
        let path = dir.path().join("state.db");
        let options = StoreOptions {
            durability: Durability::Normal,
            ..StoreOptions::default()
        };
        Self::open_inner(&path, clock, options, Some(dir)).await
    }

    pub async fn open_with(
        path: impl AsRef<Path>,
        clock: SharedClock,
        options: StoreOptions,
    ) -> Result<Self> {
        Self::open_inner(path.as_ref(), clock, options, None).await
    }

    async fn open_inner(
        path: &Path,
        clock: SharedClock,
        options: StoreOptions,
        temp_dir: Option<tempfile::TempDir>,
    ) -> Result<Self> {
        let synchronous = match options.durability {
            Durability::Full => SqliteSynchronous::Full,
            Durability::Normal => SqliteSynchronous::Normal,
        };
        options.storage_quotas.validate()?;
        secure_files(path, options.allow_insecure_permissions)?;
        let writer_options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .auto_vacuum(sqlx::sqlite::SqliteAutoVacuum::Incremental)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(synchronous)
            .foreign_keys(true)
            .busy_timeout(options.busy_timeout)
            .pragma("fullfsync", if options.full_fsync { "ON" } else { "OFF" })
            .pragma(
                "journal_size_limit",
                options
                    .wal_size_limit
                    .map_or_else(|| "-1".to_owned(), |n| n.min(i64::MAX as u64).to_string()),
            );
        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .acquire_timeout(options.write_acquire_timeout)
            .idle_timeout(None)
            .max_lifetime(None)
            .test_before_acquire(false)
            .connect_with(writer_options)
            .await?;

        {
            let mut conn = writer.acquire().await?;
            let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                .fetch_one(&mut *conn)
                .await?;
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(StateError::NotWal(mode));
            }
            check_schema_not_newer(&mut conn).await?;
            MIGRATOR.run(&mut *conn).await.map_err(|e| match e {
                sqlx::migrate::MigrateError::VersionMissing(v) => StateError::SchemaTooNew {
                    database: v,
                    binary: latest_schema_version(),
                },
                other => StateError::Migration(other),
            })?;
        }

        let reader_options = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .foreign_keys(true)
            .busy_timeout(options.busy_timeout);
        let readers = SqlitePoolOptions::new()
            .max_connections(options.read_pool_size.max(1))
            .acquire_timeout(options.write_acquire_timeout)
            .connect_with(reader_options)
            .await?;

        Ok(Self {
            inner: Arc::new(Inner {
                writer,
                readers,
                clock,
                kv_max_value_bytes: options.kv_max_value_bytes,
                busy_timeout: options.busy_timeout,
                telemetry: Arc::new(Telemetry::new(options.telemetry.clone())),
                storage: StorageGate::new(options.storage_quotas.clone()),
                audit: crate::audit_integrity::AuditIntegrity::new(
                    options.audit_key.clone(),
                    options.audit_previous_keys.clone(),
                ),
                path: path.to_path_buf(),
                _temp_dir: temp_dir,
            }),
        })
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn clock(&self) -> &SharedClock {
        &self.inner.clock
    }

    pub async fn begin_write(&self) -> Result<WriteTx> {
        self.begin_write_as("unlabelled").await
    }

    pub async fn begin_write_as(&self, owner: &'static str) -> Result<WriteTx> {
        let t = &self.inner.telemetry;
        let started = t.writer_wait_start();
        let tx = self.inner.writer.begin_with("BEGIN IMMEDIATE").await;
        let hold = t.writer_acquired(owner, started, tx.is_ok());
        Ok(WriteTx {
            tx: tx?,
            clock: self.inner.clock.clone(),
            kv_max_value_bytes: self.inner.kv_max_value_bytes,
            storage: self.inner.storage.clone(),
            audit_key: self.inner.audit.current(),
            hold: hold.expect("acquired"),
        })
    }

    /// Takes a read-only connection from the reader pool.
    pub async fn read(&self) -> Result<ReadConn> {
        let t = &self.inner.telemetry;
        let started = t.reader_wait_start();
        let conn = self.inner.readers.acquire().await;
        let guard = t.reader_acquired(started, conn.is_ok());
        Ok(ReadConn {
            conn: conn?,
            clock: self.inner.clock.clone(),
            _guard: guard.expect("acquired"),
        })
    }

    pub fn telemetry(&self) -> TelemetrySnapshot {
        self.inner.telemetry.snapshot(self.wal_bytes())
    }

    pub(crate) fn wal_file_bytes(&self) -> Option<u64> {
        self.wal_bytes()
    }

    pub(crate) fn record_unheld_owner(&self, owner: &'static str, d: Duration) {
        self.inner.telemetry.record_unheld(owner, d);
    }

    pub(crate) fn record_backup(&self, report: &crate::backup::BackupReport) {
        self.inner.telemetry.set_last_backup(report);
    }

    pub(crate) fn audit_integrity(&self) -> &crate::audit_integrity::AuditIntegrity {
        &self.inner.audit
    }

    pub(crate) fn record_audit_verification(
        &self,
        report: &crate::audit_integrity::AuditVerifyReport,
    ) {
        self.inner.telemetry.set_audit(report);
    }

    pub(crate) fn record_retention(&self, report: &crate::retention::RetentionReport) {
        self.inner.telemetry.set_retention(report);
    }

    /// Replaces the storage limits ([`crate::storage`]).
    pub fn set_storage_quotas(&self, quotas: StorageQuotas) -> Result<()> {
        quotas.validate()?;
        self.inner.storage.set(quotas);
        Ok(())
    }

    pub fn storage_quotas(&self) -> StorageQuotas {
        self.inner.storage.quotas()
    }

    pub async fn storage_status(&self) -> Result<StorageStatus> {
        let t = self.inner.telemetry.clone();
        let began = t.now();
        let mut r = self.read().await?;
        let quotas = self.inner.storage.quotas();
        let mut snap = r.conn.begin().await?;
        let mut status = crate::storage::measure(
            &mut snap,
            &quotas,
            self.wal_bytes(),
            self.inner.clock.now(),
            self.inner
                .storage
                .raw_refused
                .load(std::sync::atomic::Ordering::Relaxed),
        )
        .await?;
        snap.commit().await?;
        let d = t.now().saturating_sub(began);
        status.duration_us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        t.record_unheld("maintenance.storage", d);
        t.set_storage(status.clone());
        Ok(status)
    }

    pub async fn storage_physical(&self, max_duration: Duration) -> Result<PhysicalUsage> {
        let t = self.inner.telemetry.clone();
        let began = t.now();
        let mut r = self.read().await?;
        arm_deadline(&mut r.conn, max_duration).await?;
        let rows = sqlx::query(
            "SELECT d.name AS name, COALESCE(m.tbl_name, d.name) AS tbl, COUNT(*) AS pages, \
               SUM(d.pgsize) AS bytes, SUM(d.payload) AS payload \
             FROM dbstat d LEFT JOIN sqlite_master m ON m.name = d.name \
             GROUP BY d.name ORDER BY bytes DESC",
        )
        .fetch_all(&mut *r.conn)
        .await;
        disarm_deadline(&mut r.conn).await?;
        let d = t.now().saturating_sub(began);
        t.record_unheld("maintenance.storage_physical", d);
        let duration_us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let rows = match rows {
            Ok(rows) => rows,
            Err(e) => {
                completed_or_interrupted(Err(e))?;
                return Ok(PhysicalUsage {
                    completed: false,
                    objects: Vec::new(),
                    duration_us,
                });
            }
        };
        let mut objects = Vec::with_capacity(rows.len());
        for row in rows {
            let table: String = row.try_get("tbl")?;
            let n = |c: &str| -> Result<u64> {
                Ok(u64::try_from(row.try_get::<i64, _>(c)?).unwrap_or(0))
            };
            objects.push(PhysicalObject {
                name: row.try_get("name")?,
                class: crate::storage::class_of_table(&table),
                table,
                pages: n("pages")?,
                bytes: n("bytes")?,
                payload_bytes: n("payload")?,
            });
        }
        Ok(PhysicalUsage {
            completed: true,
            objects,
            duration_us,
        })
    }

    pub async fn reclaim_free_pages(&self, opts: ReclaimOptions) -> Result<ReclaimReport> {
        let began = std::time::Instant::now();
        let deadline = began + opts.max_duration;
        let (mode, free_before) = {
            let mut r = self.read().await?;
            let u = crate::storage::database_usage(&mut r.conn, None).await?;
            (u.auto_vacuum, u.freelist_count)
        };
        let mut steps = 0u32;
        let mut free = free_before;
        let mut note = None;
        if mode != "incremental" {
            note = Some(format!(
                "auto_vacuum is {mode}: free pages are reused but the file does not shrink; \
                 restore from a backup taken with convert_to_incremental_vacuum to change it"
            ));
        } else {
            let n = opts.pages_per_step.max(1);
            while free > 0 && std::time::Instant::now() < deadline {
                let mut tx = self.begin_write_as("maintenance.vacuum").await?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "PRAGMA incremental_vacuum({n})"
                )))
                .execute(&mut *tx.tx)
                .await?;
                tx.commit().await?;
                steps += 1;
                let mut r = self.read().await?;
                free = crate::storage::database_usage(&mut r.conn, None)
                    .await?
                    .freelist_count;
            }
        }
        Ok(ReclaimReport {
            auto_vacuum: mode.clone(),
            free_pages_before: free_before,
            free_pages_after: free,
            steps,
            completed: free == 0 || mode != "incremental",
            duration_us: u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX),
            note,
        })
    }

    fn wal_bytes(&self) -> Option<u64> {
        let mut p = self.inner.path.as_os_str().to_owned();
        p.push("-wal");
        std::fs::metadata(PathBuf::from(p)).ok().map(|m| m.len())
    }

    pub async fn checkpoint(
        &self,
        mode: CheckpointMode,
        max_wait: Duration,
    ) -> Result<CheckpointReport> {
        let t = &self.inner.telemetry;
        let started = t.writer_wait_start();
        let conn = self.inner.writer.acquire().await;
        let hold = t.writer_acquired("maintenance.checkpoint", started, conn.is_ok());
        let mut conn = conn?;
        let mut hold = hold.expect("acquired");
        let began = t.now();
        set_busy_timeout(&mut conn, max_wait).await?;
        let result = sqlx::query(mode.sql()).fetch_one(&mut *conn).await;
        set_busy_timeout(&mut conn, self.inner.busy_timeout).await?;
        let row = result?;
        let report = CheckpointReport {
            mode,
            busy: row.try_get::<i64, _>(0)? != 0,
            wal_frames: row.try_get(1)?,
            checkpointed_frames: row.try_get(2)?,
            duration_us: u64::try_from(t.now().saturating_sub(began).as_micros())
                .unwrap_or(u64::MAX),
            wal_bytes_after: self.wal_bytes(),
        };
        t.set_last_checkpoint(report.clone());
        hold.finish(Outcome::Completed);
        Ok(report)
    }

    pub async fn optimize(&self, max_duration: Duration) -> Result<MaintenanceReport> {
        let t = &self.inner.telemetry;
        let started = t.writer_wait_start();
        let conn = self.inner.writer.acquire().await;
        let hold = t.writer_acquired("maintenance.optimize", started, conn.is_ok());
        let mut conn = conn?;
        let mut hold = hold.expect("acquired");
        let began = t.now();
        arm_deadline(&mut conn, max_duration).await?;
        let result = async {
            sqlx::query("PRAGMA analysis_limit = 1000")
                .execute(&mut *conn)
                .await?;
            sqlx::query("PRAGMA optimize = 0x10002")
                .execute(&mut *conn)
                .await?;
            Ok::<(), sqlx::Error>(())
        }
        .await;
        disarm_deadline(&mut conn).await?;
        let completed = completed_or_interrupted(result)?;
        hold.finish(Outcome::Completed);
        Ok(MaintenanceReport {
            completed,
            duration_us: u64::try_from(t.now().saturating_sub(began).as_micros())
                .unwrap_or(u64::MAX),
        })
    }

    pub async fn integrity_check(
        &self,
        max_errors: u32,
        max_duration: Duration,
    ) -> Result<IntegrityReport> {
        let t = self.inner.telemetry.clone();
        let mut r = self.read().await?;
        let began = t.now();
        let n = max_errors.max(1);
        arm_deadline(&mut r.conn, max_duration).await?;
        let rows: std::result::Result<Vec<String>, sqlx::Error> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("PRAGMA quick_check({n})")))
                .fetch_all(&mut *r.conn)
                .await;
        disarm_deadline(&mut r.conn).await?;
        let (completed, mut messages) = match rows {
            Ok(rows) => (true, rows),
            Err(e) => (completed_or_interrupted(Err(e))?, Vec::new()),
        };
        let duration = t.now().saturating_sub(began);
        t.record_unheld("maintenance.integrity_check", duration);
        let ok = completed && messages.len() == 1 && messages[0] == "ok";
        if ok {
            messages.clear();
        }
        Ok(IntegrityReport {
            ok,
            completed,
            messages,
            duration_us: u64::try_from(duration.as_micros()).unwrap_or(u64::MAX),
        })
    }

    /// Closes all connections.
    pub async fn close(&self) {
        self.inner.readers.close().await;
        self.inner.writer.close().await;
    }
}

async fn set_busy_timeout(conn: &mut SqliteConnection, d: Duration) -> Result<()> {
    let ms = d.as_millis().min(i32::MAX as u128);
    sqlx::query(sqlx::AssertSqlSafe(format!("PRAGMA busy_timeout = {ms}")))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(unix)]
fn secure_files(path: &Path, allow_insecure: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let me = tempfile::NamedTempFile::new_in(parent)?
        .as_file()
        .metadata()?
        .uid();
    let mut files = vec![path.to_path_buf()];
    for s in ["-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(s);
        files.push(PathBuf::from(p));
    }
    for f in files {
        let meta = match std::fs::symlink_metadata(&f) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let mode = meta.permissions().mode() & 0o777;
        let mut problems = Vec::new();
        if !meta.file_type().is_file() {
            problems.push("not a regular file".to_owned());
        }
        if meta.uid() != me {
            problems.push(format!(
                "owned by uid {} (this process runs as {me})",
                meta.uid()
            ));
        }
        if mode & 0o022 != 0 {
            problems.push(format!("mode {mode:o} is group- or world-writable"));
        }
        if !problems.is_empty() {
            let msg = format!("{}: {}", f.display(), problems.join("; "));
            if !allow_insecure {
                return Err(StateError::InsecurePermissions(msg));
            }
            tracing::warn!(file = %f.display(), "opening despite insecure permissions: {msg}");
        }
        if mode & 0o077 != 0 && meta.uid() == me {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600))?;
            tracing::warn!(
                file = %f.display(),
                old_mode = format!("{mode:o}"),
                "state file was accessible to other users; permissions repaired to 0600"
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_files(_path: &Path, _allow_insecure: bool) -> Result<()> {
    Ok(())
}

pub(crate) async fn arm_deadline(conn: &mut SqliteConnection, max: Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + max;
    conn.lock_handle()
        .await?
        .set_progress_handler(1000, move || std::time::Instant::now() < deadline);
    Ok(())
}

pub(crate) async fn disarm_deadline(conn: &mut SqliteConnection) -> Result<()> {
    conn.lock_handle().await?.remove_progress_handler();
    Ok(())
}

/// `Ok(true)` if completed, `Ok(false)` if the deadline interrupted it.
pub(crate) fn completed_or_interrupted(
    result: std::result::Result<(), sqlx::Error>,
) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(sqlx::Error::Database(e))
            if e.code().as_deref() == Some("9") || e.message().contains("interrupt") =>
        {
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

async fn check_schema_not_newer(conn: &mut SqliteConnection) -> Result<()> {
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if exists.is_none() {
        return Ok(());
    }
    let row = sqlx::query("SELECT MAX(version) AS v FROM _sqlx_migrations")
        .fetch_one(&mut *conn)
        .await?;
    let database: Option<i64> = row.try_get("v")?;
    let binary = latest_schema_version();
    match database {
        Some(database) if database > binary => Err(StateError::SchemaTooNew { database, binary }),
        _ => Ok(()),
    }
}

/// An open write transaction on the single writer connection.
pub struct WriteTx {
    tx: Transaction<'static, Sqlite>,
    clock: SharedClock,
    pub(crate) kv_max_value_bytes: usize,
    pub(crate) storage: Arc<StorageGate>,
    pub(crate) audit_key: Option<Arc<crate::audit_integrity::AuditKey>>,
    hold: HoldGuard,
}

impl WriteTx {
    /// The store clock's current time.
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    /// Commits every write made through this transaction.
    pub async fn commit(self) -> Result<()> {
        let WriteTx { tx, mut hold, .. } = self;
        let result = tx.commit().await;
        hold.finish(if result.is_ok() {
            Outcome::Committed
        } else {
            Outcome::RolledBack
        });
        result?;
        Ok(())
    }

    /// Rolls back explicitly.
    pub async fn rollback(self) -> Result<()> {
        let WriteTx { tx, mut hold, .. } = self;
        let result = tx.rollback().await;
        hold.finish(Outcome::RolledBack);
        result?;
        Ok(())
    }
}

type Tm = <Sqlite as sqlx::Database>::TransactionManager;

impl WriteTx {
    /// Opens a savepoint nested in this transaction (or in an enclosing savepoint).
    pub async fn savepoint(&mut self) -> Result<Savepoint<'_>> {
        use sqlx_core::transaction::TransactionManager;
        Tm::begin(&mut self.tx, None).await?;
        Ok(Savepoint {
            tx: self,
            open: true,
        })
    }
}

/// A savepoint inside a [`WriteTx`]; see [`WriteTx::savepoint`].
pub struct Savepoint<'a> {
    tx: &'a mut WriteTx,
    open: bool,
}

impl Savepoint<'_> {
    /// Keeps the savepoint's writes as part of the enclosing transaction.
    pub async fn release(mut self) -> Result<()> {
        use sqlx_core::transaction::TransactionManager;
        Tm::commit(&mut self.tx.tx).await?;
        self.open = false;
        Ok(())
    }

    /// Undoes every write made since the savepoint was opened.
    pub async fn rollback(mut self) -> Result<()> {
        use sqlx_core::transaction::TransactionManager;
        Tm::rollback(&mut self.tx.tx).await?;
        self.open = false;
        Ok(())
    }
}

impl std::ops::Deref for Savepoint<'_> {
    type Target = WriteTx;
    fn deref(&self) -> &WriteTx {
        self.tx
    }
}

impl std::ops::DerefMut for Savepoint<'_> {
    fn deref_mut(&mut self) -> &mut WriteTx {
        self.tx
    }
}

impl Drop for Savepoint<'_> {
    fn drop(&mut self) {
        if self.open {
            use sqlx_core::transaction::TransactionManager;
            Tm::start_rollback(&mut self.tx.tx);
        }
    }
}

impl std::fmt::Debug for Savepoint<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Savepoint")
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for WriteTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteTx").finish_non_exhaustive()
    }
}

/// A read-only connection from the reader pool.
pub struct ReadConn {
    conn: PoolConnection<Sqlite>,
    clock: SharedClock,
    _guard: ReadGuard,
}

impl std::fmt::Debug for ReadConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadConn").finish_non_exhaustive()
    }
}

pub(crate) mod sealed {
    pub trait Sealed {
        fn conn(&mut self) -> &mut sqlx::SqliteConnection;
        fn now(&self) -> chrono::DateTime<chrono::Utc>;
    }
}

/// Something repository reads can run on: a [`ReadConn`] or a [`WriteTx`].
pub trait Db: sealed::Sealed + Send {}

impl sealed::Sealed for WriteTx {
    fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.tx
    }
    fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }
}
impl Db for WriteTx {}

impl sealed::Sealed for ReadConn {
    fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.conn
    }
    fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }
}
impl Db for ReadConn {}

pub(crate) async fn begin_snapshot<D: Db>(db: &mut D) -> Result<Transaction<'_, Sqlite>> {
    Ok(db.conn().begin().await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfd_contracts::ManualClock;

    async fn writer_fullfsync(store: &Store) -> i64 {
        let mut conn = store.inner.writer.acquire().await.unwrap();
        sqlx::query_scalar("PRAGMA fullfsync")
            .fetch_one(&mut *conn)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn full_fsync_is_opt_in() {
        let clock: SharedClock = Arc::new(ManualClock::new(chrono::DateTime::UNIX_EPOCH));
        let dir = tempfile::tempdir().unwrap();
        let off = Store::open(dir.path().join("a.db"), clock.clone())
            .await
            .unwrap();
        assert_eq!(writer_fullfsync(&off).await, 0);
        let options = StoreOptions {
            full_fsync: true,
            ..StoreOptions::default()
        };
        let on = Store::open_with(dir.path().join("b.db"), clock, options)
            .await
            .unwrap();
        assert_eq!(writer_fullfsync(&on).await, 1);
    }
}
