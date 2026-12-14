//! Online backup, verification and restore.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{SharedClock, TenantId};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, Row, SqliteConnection};

use crate::audit::{AuditLog, ChainStatus, NewAuditRecord};
use crate::audit_integrity::AuditKey;
use crate::error::{Result, StateError, to_u64};
use crate::store::sealed::Sealed;
use crate::store::{Store, StoreOptions, latest_schema_version};
use crate::telemetry::IntegrityReport;

/// Manifest format written by this version.
pub const BACKUP_FORMAT: u32 = 1;

/// File names inside a backup directory.
pub const BACKUP_DATABASE_FILE: &str = "state.db";
pub const BACKUP_MANIFEST_FILE: &str = "manifest.json";

/// What a backup does not contain (also listed in every manifest).
pub const NOT_INCLUDED: &[&str] = &[
    "stream contents: messages in NATS JetStream (events, dead letters) and the broker's \
     consumer state are not in the SQLite file",
    "capture and archive files (PCAP, Parquet, replay inputs) and any other file outside the \
     database",
    "secrets: the store holds only references to secrets (and password/token hashes, which \
     are included); the secret store must be backed up separately",
    "the daemon configuration file and TLS material",
];

/// Options for [`Store::backup_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupOptions {
    pub max_duration: Duration,
    pub verify_audit_chains: bool,
    pub convert_to_incremental_vacuum: bool,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            max_duration: Duration::from_secs(3600),
            verify_audit_chains: true,
            convert_to_incremental_vacuum: true,
        }
    }
}

/// One applied migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestMigration {
    pub version: i64,
    pub description: String,
    pub checksum: String,
}

/// A tenant's audit chain in the backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuditChain {
    pub head_seq: u64,
    pub head_hash: String,
    pub anchor_seq: Option<u64>,
    pub anchor_hash: Option<String>,
    pub verified_records: Option<u64>,
}

/// A consumer checkpoint in the backup: where processing resumes after a restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestCheckpoint {
    pub tenant: String,
    pub consumer: String,
    pub partition: String,
    pub updated_at: String,
}

/// `manifest.json` of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format: u32,
    pub created_at: DateTime<Utc>,
    pub sfd_state_version: String,
    pub schema_version: i64,
    pub migrations: Vec<ManifestMigration>,
    pub database_file: String,
    pub database_bytes: u64,
    pub database_sha256: String,
    pub page_size: u64,
    pub auto_vacuum: String,
    pub tenants: Vec<String>,
    pub row_counts: BTreeMap<String, u64>,
    pub audit_chains: BTreeMap<String, ManifestAuditChain>,
    pub checkpoints: Vec<ManifestCheckpoint>,
    pub not_included: Vec<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub mac_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupContents {
    pub tenants: BTreeMap<String, TenantContents>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantContents {
    pub users: u64,
    pub administrators: u64,
    pub enabled_administrators: u64,
    pub live_tokens: u64,
    pub admin_tokens: u64,
    pub config_revisions: u64,
    pub current_config_revision: Option<u64>,
}

/// Result of [`Store::backup_to`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReport {
    pub path: PathBuf,
    pub manifest: BackupManifest,
    pub snapshot_us: u64,
    pub total_us: u64,
    /// Always 0: the backup never takes the writer (module docs).
    pub writer_hold_us: u64,
    pub wal_bytes_before: Option<u64>,
    pub wal_bytes_after: Option<u64>,
}

/// Result of [`Store::verify_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerification {
    pub ok: bool,
    pub problems: Vec<String>,
    pub manifest: Option<BackupManifest>,
    #[serde(default)]
    pub authenticated: Option<bool>,
    #[serde(default)]
    pub authentication: BackupAuthentication,
    #[serde(default)]
    pub contents: Option<BackupContents>,
}

/// Whether a backup's signature (the manifest MAC) was checked, and how it came out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BackupAuthentication {
    Verified {
        key_id: String,
    },
    #[default]
    NotChecked,
    Missing,
    Invalid,
}

impl BackupAuthentication {
    pub fn describe(&self) -> String {
        match self {
            Self::Verified { key_id } => format!("signature verified (audit key {key_id})"),
            Self::NotChecked => "signature NOT checked (no audit key supplied): consistent \
                                 and schema-checked only, NOT authenticated"
                .into(),
            Self::Missing => "backup is NOT signed (no MAC); accepted only because \
                              unauthenticated backups were explicitly allowed"
                .into(),
            Self::Invalid => "signature INVALID: the backup was altered or signed with an \
                              unknown key"
                .into(),
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

impl BackupVerification {
    /// One line for the operator, e.g. `backup consistent; signature NOT checked (…)`.
    pub fn verdict(&self) -> String {
        if self.ok {
            format!("backup consistent; {}", self.authentication.describe())
        } else {
            format!("backup INVALID; {}", self.authentication.describe())
        }
    }
}

/// Options for [`Store::restore_from`].
#[derive(Clone)]
pub struct RestoreOptions {
    pub overwrite: bool,
    pub clock: SharedClock,
    pub store_options: StoreOptions,
    pub record_in_audit: bool,
    pub integrity_max_duration: Duration,
    pub allow_unauthenticated: bool,
    #[doc(hidden)]
    pub after_copy: Option<AfterCopyHook>,
}

impl RestoreOptions {
    pub fn new(clock: SharedClock) -> Self {
        Self {
            overwrite: false,
            clock,
            store_options: StoreOptions::default(),
            record_in_audit: true,
            integrity_max_duration: Duration::from_secs(600),
            allow_unauthenticated: false,
            after_copy: None,
        }
    }
}

impl std::fmt::Debug for RestoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreOptions")
            .field("overwrite", &self.overwrite)
            .field("record_in_audit", &self.record_in_audit)
            .finish_non_exhaustive()
    }
}

/// See [`RestoreOptions::after_copy`].
#[doc(hidden)]
pub type AfterCopyHook = std::sync::Arc<dyn Fn(&Path) + Send + Sync>;

/// Result of [`Store::restore_from`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub target: PathBuf,
    pub manifest: BackupManifest,
    pub schema_from: i64,
    pub schema_to: i64,
    pub integrity: IntegrityReport,
    pub audit_chains: BTreeMap<String, ChainStatus>,
    pub restored_at: DateTime<Utc>,
    /// What the operator must be told (see [`restore_notice`]).
    pub notice: String,
    pub contents: BackupContents,
    pub authenticated: Option<bool>,
    pub authentication: BackupAuthentication,
    pub replaced: Option<PathBuf>,
}

/// The statement for the operator after restoring `manifest` (module docs).
pub fn restore_notice(m: &BackupManifest) -> String {
    let created = m.created_at.to_rfc3339();
    let mut s = format!(
        "State was restored from a backup taken at {created}. Everything the store recorded \
         after that instant is gone: findings, investigations, deliveries, audit records and \
         configuration changes made between {created} and the failure are not in this store.\n\
         Events: the restored checkpoints and processed-id table are as of {created}. Events \
         still in the stream are delivered again; those this store had processed before \
         {created} are recognised as duplicates and skipped, the others are processed (again). \
         Events that were acknowledged after {created} have been deleted from a work-queue \
         stream: they are lost unless their sources can replay them from the restored \
         checkpoints (re-run file and replayable sources from those positions). Expect gaps \
         in detection for that period and report it as a data gap.\n\
         Deliveries: notifications sent after {created} may be sent again (their idempotency \
         keys are stable, so idempotent sinks drop them).\n\
         Not in the backup: "
    );
    s.push_str(&m.not_included.join("; "));
    s.push('.');
    if !m.checkpoints.is_empty() {
        s.push_str("\nCheckpoints restored:");
        for c in &m.checkpoints {
            s.push_str(&format!(
                "\n  tenant {} consumer {} partition {} (updated {})",
                c.tenant, c.consumer, c.partition, c.updated_at
            ));
        }
    }
    s
}

impl Store {
    /// Writes a consistent backup of the live store to the new directory `dir` (module docs).
    pub async fn backup_to(&self, dir: &Path, opts: &BackupOptions) -> Result<BackupReport> {
        let began = Instant::now();
        if dir.exists() {
            return Err(StateError::Backup(format!(
                "backup target {} already exists",
                dir.display()
            )));
        }
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = dir
            .file_name()
            .ok_or_else(|| StateError::Backup("backup target has no file name".into()))?
            .to_string_lossy()
            .into_owned();
        let partial = parent.join(format!(".{name}.partial-{}", uuid::Uuid::now_v7().simple()));
        create_private_dir(&partial)?;
        let result = self.backup_into(&partial, dir, opts, began).await;
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&partial);
        }
        result
    }

    async fn backup_into(
        &self,
        partial: &Path,
        dir: &Path,
        opts: &BackupOptions,
        began: Instant,
    ) -> Result<BackupReport> {
        let created_at = self.clock().now();
        let wal_bytes_before = self.wal_file_bytes();
        let db_file = partial.join(BACKUP_DATABASE_FILE);
        create_private_file(&db_file)?;
        let snap_began = Instant::now();
        {
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(self.path())
                    .read_only(true)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
            let mode: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
                .fetch_one(&mut conn)
                .await?;
            if opts.convert_to_incremental_vacuum && mode == 0 {
                // (On one that has auto-vacuum it would rewrite the header, which a read-only
                // connection cannot; the copy keeps the source's mode anyway.)
                sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
                    .execute(&mut conn)
                    .await?;
            }
            crate::store::arm_deadline(&mut conn, opts.max_duration).await?;
            let r = sqlx::query("VACUUM INTO ?")
                .bind(db_file.to_string_lossy().into_owned())
                .execute(&mut conn)
                .await
                .map(|_| ());
            crate::store::disarm_deadline(&mut conn).await?;
            if !crate::store::completed_or_interrupted(r)? {
                return Err(StateError::Backup(format!(
                    "backup interrupted after {:?} (max_duration)",
                    opts.max_duration
                )));
            }
            conn.close().await?;
        }
        let snapshot = snap_began.elapsed();
        self.record_unheld_owner("maintenance.backup", snapshot);
        fsync_file(&db_file)?;

        let schema = expected_schema(latest_schema_version()).await?;
        let mut manifest = describe(&db_file, opts.verify_audit_chains, &schema).await?;
        manifest.created_at = created_at;
        if let Some(key) = self.audit_integrity().current() {
            manifest.mac_key_id = Some(key.key_id().to_owned());
            manifest.mac = Some(manifest_mac(&key, &manifest));
        }
        let text = serde_json::to_string_pretty(&manifest)
            .map_err(|e| StateError::Corrupt(e.to_string()))?;
        let mpath = partial.join(BACKUP_MANIFEST_FILE);
        {
            let mut f = create_private_file(&mpath)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fsync_dir(partial)?;
        std::fs::rename(partial, dir)?;
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            fsync_dir(parent)?;
        }
        let report = BackupReport {
            path: dir.to_path_buf(),
            manifest,
            snapshot_us: micros(snapshot),
            total_us: micros(began.elapsed()),
            writer_hold_us: 0,
            wal_bytes_before,
            wal_bytes_after: self.wal_file_bytes(),
        };
        self.record_backup(&report);
        Ok(report)
    }

    pub async fn verify_backup(dir: &Path) -> Result<BackupVerification> {
        Self::verify_backup_with(dir, &[]).await
    }

    pub async fn verify_backup_with(dir: &Path, keys: &[AuditKey]) -> Result<BackupVerification> {
        verify_inner(dir, keys, false).await
    }

    /// Restores the backup in `dir` to the database path `target` (no store may have it open).
    pub async fn restore_from(
        dir: &Path,
        target: &Path,
        opts: &RestoreOptions,
    ) -> Result<RestoreReport> {
        // A newer schema is refused before anything else: this binary cannot judge it.
        if let Ok(text) = std::fs::read_to_string(dir.join(BACKUP_MANIFEST_FILE))
            && let Ok(m) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(v) = m.get("schema_version").and_then(serde_json::Value::as_i64)
            && v > latest_schema_version()
        {
            return Err(StateError::SchemaTooNew {
                database: v,
                binary: latest_schema_version(),
            });
        }
        let keys: Vec<AuditKey> = opts
            .store_options
            .audit_key
            .iter()
            .chain(opts.store_options.audit_previous_keys.iter())
            .cloned()
            .collect();
        // The source is never read again, so what is installed is what was verified.
        let manifest = read_manifest(dir).map_err(|p| StateError::BackupInvalid(vec![p]))?;
        let side = |base: &Path, suffix: &str| {
            let mut p = base.as_os_str().to_owned();
            p.push(suffix);
            PathBuf::from(p)
        };
        let non_empty = |p: &Path| std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false);
        if (non_empty(target) || non_empty(&side(target, "-wal"))) && !opts.overwrite {
            return Err(StateError::RestoreTargetNotEmpty(target.to_path_buf()));
        }
        let tmp = side(
            target,
            &format!(".restore-{}", uuid::Uuid::now_v7().simple()),
        );
        let remove_tmp = |tmp: &Path| {
            for s in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(side(tmp, s));
            }
        };
        let source = dir.join(&manifest.database_file);
        let checked = async {
            {
                let mut src = std::fs::File::open(&source)?;
                let mut dst = create_private_file(&tmp)?;
                std::io::copy(&mut src, &mut dst)?;
                dst.sync_all()?;
            }
            if let Some(hook) = &opts.after_copy {
                hook(&source);
            }
            let v = verify_file(manifest.clone(), &tmp, &keys, opts.allow_unauthenticated).await?;
            if !v.ok {
                return Err(StateError::BackupInvalid(v.problems));
            }
            let (authenticated, authentication) = (v.authenticated, v.authentication);
            let store =
                Store::open_with(&tmp, opts.clock.clone(), opts.store_options.clone()).await?;
            let result = check_restored(&store, &manifest, opts, authenticated == Some(true)).await;
            store.close().await;
            let (integrity, chains, restored_at) = result?;
            {
                let mut c =
                    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&tmp))
                        .await?;
                sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                    .execute(&mut c)
                    .await?;
                sqlx::query("PRAGMA journal_mode = DELETE")
                    .execute(&mut c)
                    .await?;
                c.close().await?;
            }
            fsync_file(&tmp)?;
            let contents = {
                let mut c = open_immutable(&tmp).await?;
                let r = contents_of(&mut c, &manifest.tenants).await;
                c.close().await?;
                r?
            };
            Ok::<_, StateError>((
                integrity,
                chains,
                restored_at,
                contents,
                authenticated,
                authentication,
            ))
        }
        .await;
        let (integrity, audit_chains, restored_at, contents, authenticated, authentication) =
            match checked {
                Ok(v) => v,
                Err(e) => {
                    remove_tmp(&tmp);
                    return Err(e);
                }
            };
        let mut replaced = None;
        if std::fs::symlink_metadata(target).is_ok() {
            let keep = side(
                target,
                &format!(".pre-restore-{}", restored_at.format("%Y%m%dT%H%M%S%.6fZ")),
            );
            std::fs::rename(target, &keep)?;
            for s in ["-wal", "-shm"] {
                match std::fs::rename(side(target, s), side(&keep, s)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            replaced = Some(keep);
        }
        std::fs::rename(&tmp, target)?;
        remove_tmp(&tmp);
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            fsync_dir(parent)?;
        }
        Ok(RestoreReport {
            target: target.to_path_buf(),
            notice: restore_notice(&manifest),
            schema_from: manifest.schema_version,
            schema_to: latest_schema_version(),
            integrity,
            audit_chains,
            restored_at,
            manifest,
            contents,
            authenticated,
            authentication,
            replaced,
        })
    }
}

type Checked = (
    IntegrityReport,
    BTreeMap<String, ChainStatus>,
    DateTime<Utc>,
);

async fn check_restored(
    store: &Store,
    manifest: &BackupManifest,
    opts: &RestoreOptions,
    authenticated: bool,
) -> Result<Checked> {
    let integrity = store
        .integrity_check(20, opts.integrity_max_duration)
        .await?;
    let mut problems = Vec::new();
    if !integrity.completed || !integrity.ok {
        problems.push(format!("integrity check failed: {:?}", integrity.messages));
    }
    {
        let mut r = store.read().await?;
        let expected = expected_schema(latest_schema_version()).await?;
        problems.extend(schema_problems(r.conn(), &expected).await?);
    }
    let mut chains = BTreeMap::new();
    for (t, m) in &manifest.audit_chains {
        let tenant = TenantId::new(t.clone()).map_err(|e| StateError::Corrupt(e.to_string()))?;
        let mut r = store.read().await?;
        let status = AuditLog::verify_chain(&mut r, &tenant).await?;
        drop(r);
        match &status {
            ChainStatus::Intact { head: Some(h), .. }
                if h.seq == m.head_seq && h.hash == m.head_hash => {}
            other => problems.push(format!(
                "audit chain of tenant {t} after restore: {other:?}"
            )),
        }
        let keyed = store
            .verify_audit(
                &tenant,
                &crate::audit_integrity::AuditVerifyOptions {
                    full: true,
                    max_duration: opts.integrity_max_duration,
                    ..Default::default()
                },
            )
            .await?;
        if let Some(p) = keyed.problem {
            problems.push(format!(
                "audit chain of tenant {t}: {:?} at seq {}: {}",
                p.kind, p.seq, p.detail
            ));
        } else if !keyed.complete {
            problems.push(format!(
                "audit chain of tenant {t}: verification did not finish"
            ));
        }
        chains.insert(t.clone(), status);
    }
    if !problems.is_empty() {
        return Err(StateError::BackupInvalid(problems));
    }
    let restored_at = store.clock().now();
    if opts.record_in_audit {
        let mut tx = store.begin_write_as("maintenance.restore").await?;
        for t in &manifest.tenants {
            let tenant =
                TenantId::new(t.clone()).map_err(|e| StateError::Corrupt(e.to_string()))?;
            AuditLog::append(
                &mut tx,
                &tenant,
                NewAuditRecord::new(
                    "system:restore",
                    "state.restored",
                    "state",
                    serde_json::json!({
                        "backup_created_at": crate::time::encode(manifest.created_at),
                        "database_sha256": manifest.database_sha256,
                        "schema_version": manifest.schema_version,
                        "audit_head_seq": manifest.audit_chains.get(t).map(|c| c.head_seq),
                        "authenticated": authenticated,
                    }),
                ),
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok((integrity, chains, restored_at))
}

fn read_manifest(dir: &Path) -> std::result::Result<BackupManifest, String> {
    let text = std::fs::read_to_string(dir.join(BACKUP_MANIFEST_FILE))
        .map_err(|e| format!("manifest unreadable: {e}"))?;
    let m: BackupManifest =
        serde_json::from_str(&text).map_err(|e| format!("manifest does not parse: {e}"))?;
    if m.database_file.is_empty()
        || m.database_file.contains('/')
        || m.database_file.contains('\\')
        || m.database_file == ".."
    {
        return Err("manifest database_file must be a plain file name".into());
    }
    Ok(m)
}

fn failed(problem: String) -> BackupVerification {
    BackupVerification {
        ok: false,
        problems: vec![problem],
        manifest: None,
        authenticated: None,
        authentication: BackupAuthentication::NotChecked,
        contents: None,
    }
}

async fn verify_inner(
    dir: &Path,
    keys: &[AuditKey],
    allow_unauthenticated: bool,
) -> Result<BackupVerification> {
    let manifest = match read_manifest(dir) {
        Ok(m) => m,
        Err(p) => return Ok(failed(p)),
    };
    let db_file = dir.join(&manifest.database_file);
    verify_file(manifest, &db_file, keys, allow_unauthenticated).await
}

async fn verify_file(
    manifest: BackupManifest,
    db_file: &Path,
    keys: &[AuditKey],
    allow_unauthenticated: bool,
) -> Result<BackupVerification> {
    let mut problems = Vec::new();
    let mut authentication = BackupAuthentication::NotChecked;
    let fail = |problems: Vec<String>,
                manifest: Option<BackupManifest>,
                auth: Option<bool>,
                authentication: BackupAuthentication| {
        Ok(BackupVerification {
            ok: false,
            problems,
            manifest,
            authenticated: auth,
            authentication,
            contents: None,
        })
    };
    if manifest.format != BACKUP_FORMAT {
        problems.push(format!(
            "manifest format {} is not supported (expected {BACKUP_FORMAT})",
            manifest.format
        ));
    }
    let authenticated = if keys.is_empty() {
        None
    } else {
        match (&manifest.mac, &manifest.mac_key_id) {
            (Some(mac), Some(id)) => match keys.iter().find(|k| k.key_id() == id) {
                Some(k) if ct_eq(&manifest_mac(k, &manifest), mac) => {
                    authentication = BackupAuthentication::Verified { key_id: id.clone() };
                    Some(true)
                }
                Some(_) => {
                    problems.push("manifest MAC does not verify: the backup was altered".into());
                    authentication = BackupAuthentication::Invalid;
                    Some(false)
                }
                None => {
                    problems.push(format!(
                        "manifest MAC is under key {id:?}, which is not configured"
                    ));
                    authentication = BackupAuthentication::Invalid;
                    Some(false)
                }
            },
            _ => {
                if !allow_unauthenticated {
                    problems.push(
                        "the backup has no manifest MAC but an audit key is configured; \
                         refusing an unauthenticated backup (allow_unauthenticated overrides)"
                            .into(),
                    );
                }
                authentication = BackupAuthentication::Missing;
                Some(false)
            }
        }
    };
    if !problems.is_empty() {
        return fail(problems, Some(manifest), authenticated, authentication);
    }
    let (bytes, sha) = match hash_file(db_file) {
        Ok(v) => v,
        Err(e) => {
            problems.push(format!("database file unreadable: {e}"));
            return fail(problems, Some(manifest), authenticated, authentication);
        }
    };
    if bytes != manifest.database_bytes {
        problems.push(format!(
            "database file is {bytes} bytes, manifest says {}",
            manifest.database_bytes
        ));
    }
    if sha != manifest.database_sha256 {
        problems.push("database file SHA-256 does not match the manifest".into());
    }
    if !problems.is_empty() {
        return fail(problems, Some(manifest), authenticated, authentication);
    }
    let mut conn = open_immutable(db_file).await?;
    let check: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check(20)")
        .fetch_all(&mut conn)
        .await?;
    if check != ["ok"] {
        problems.push(format!("integrity_check: {}", check.join("; ")));
    }
    // The schema must be exactly what this binary's migrations produce at the file's version,
    // before any table is read.
    let version = file_schema_version(&mut conn).await?;
    let schema = match version {
        Some(v) if v > latest_schema_version() => {
            problems.push(format!(
                "schema version {v} is newer than this binary ({})",
                latest_schema_version()
            ));
            None
        }
        Some(v) => Some(expected_schema(v).await?),
        None => {
            problems.push("not an sfd state database (no migration table)".into());
            None
        }
    };
    if let Some(schema) = &schema
        && problems.is_empty()
    {
        problems.extend(schema_problems(&mut conn, schema).await?);
    }
    let contents = if problems.is_empty() {
        Some(contents_of(&mut conn, &manifest.tenants).await?)
    } else {
        None
    };
    conn.close().await?;
    if let (Some(schema), true) = (&schema, problems.is_empty()) {
        match describe(db_file, true, schema).await {
            Ok(actual) => {
                if actual.schema_version != manifest.schema_version
                    || actual.migrations != manifest.migrations
                {
                    problems.push("applied migrations differ from the manifest".into());
                }
                if actual.row_counts != manifest.row_counts {
                    problems.push("row counts differ from the manifest".into());
                }
                if actual.tenants != manifest.tenants {
                    problems.push("tenant list differs from the manifest".into());
                }
                for (t, c) in &actual.audit_chains {
                    let m = manifest.audit_chains.get(t);
                    if m.map(|m| (m.head_seq, &m.head_hash)) != Some((c.head_seq, &c.head_hash)) {
                        problems.push(format!(
                            "audit head of tenant {t} differs from the manifest"
                        ));
                    }
                    if c.verified_records.is_none() {
                        problems.push(format!("audit chain of tenant {t} does not verify"));
                    }
                }
                if actual.audit_chains.len() != manifest.audit_chains.len() {
                    problems.push("audit chain list differs from the manifest".into());
                }
            }
            Err(e) => problems.push(format!("reading the backup failed: {e}")),
        }
    }
    Ok(BackupVerification {
        ok: problems.is_empty(),
        problems,
        manifest: Some(manifest),
        authenticated,
        authentication,
        contents,
    })
}

fn manifest_mac(key: &AuditKey, m: &BackupManifest) -> String {
    let mut unsigned = m.clone();
    unsigned.mac = None;
    unsigned.mac_key_id = Some(key.key_id().to_owned());
    let v = serde_json::to_value(&unsigned).unwrap_or(serde_json::Value::Null);
    let mut msg = b"SFD-BACKUP-MANIFEST-V1\n".to_vec();
    msg.extend_from_slice(sfd_contracts::canonical::canonical_json(&v).as_bytes());
    key.mac_bytes(&msg)
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The schema this binary's migrations produce at `version`, and its tables.
pub(crate) struct ExpectedSchema {
    objects: std::collections::BTreeSet<(String, String, String, Option<String>)>,
    tables: Vec<(String, bool)>,
    migrations: BTreeMap<i64, String>,
}

pub(crate) async fn expected_schema(version: i64) -> Result<ExpectedSchema> {
    let mut c = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(":memory:")
            .in_memory(true),
    )
    .await?;
    crate::store::migrator()
        .run_to(version, &mut c)
        .await
        .map_err(StateError::Migration)?;
    let objects = schema_objects(&mut c).await?;
    let tables: Vec<(String, bool)> = sqlx::query_as(
        "SELECT m.name, EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'tenant_id') \
         FROM sqlite_master m WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' ORDER BY m.name",
    )
    .fetch_all(&mut c)
    .await?;
    c.close().await?;
    let migrations = crate::store::migrator()
        .iter()
        .filter(|m| m.version <= version)
        .map(|m| (m.version, hex::encode(&m.checksum)))
        .collect();
    Ok(ExpectedSchema {
        objects,
        tables,
        migrations,
    })
}

async fn schema_objects(
    c: &mut SqliteConnection,
) -> Result<std::collections::BTreeSet<(String, String, String, Option<String>)>> {
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT type, name, tbl_name, sql FROM sqlite_master \
         WHERE NOT (type = 'table' AND tbl_name = name \
                    AND name IN ('sqlite_stat1', 'sqlite_stat2', 'sqlite_stat3', 'sqlite_stat4'))",
    )
    .fetch_all(c)
    .await?;
    Ok(rows.into_iter().collect())
}

async fn file_schema_version(c: &mut SqliteConnection) -> Result<Option<i64>> {
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_optional(&mut *c)
    .await?;
    if exists.is_none() {
        return Ok(None);
    }
    Ok(
        sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
            .fetch_one(c)
            .await?,
    )
}

async fn schema_problems(
    c: &mut SqliteConnection,
    expected: &ExpectedSchema,
) -> Result<Vec<String>> {
    let actual = schema_objects(c).await?;
    let mut problems = Vec::new();
    for (ty, name, _, _) in actual.difference(&expected.objects) {
        if expected
            .objects
            .iter()
            .any(|(t, n, _, _)| t == ty && n == name)
        {
            problems.push(format!(
                "schema: {ty} {name:?} differs from this binary's definition"
            ));
        } else {
            problems.push(format!("schema: unexpected {ty} {name:?}"));
        }
    }
    for (ty, name, _, _) in expected.objects.difference(&actual) {
        if !actual.iter().any(|(t, n, _, _)| t == ty && n == name) {
            problems.push(format!("schema: missing {ty} {name:?}"));
        }
    }
    let rows: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&mut *c)
            .await?;
    for (v, sum) in rows {
        match expected.migrations.get(&v) {
            Some(s) if *s == hex::encode(&sum) => {}
            Some(_) => problems.push(format!("schema: migration {v} has a foreign checksum")),
            None => problems.push(format!("schema: unknown migration {v}")),
        }
    }
    Ok(problems)
}

async fn contents_of(c: &mut SqliteConnection, tenants: &[String]) -> Result<BackupContents> {
    let mut tenants: BTreeMap<String, TenantContents> = tenants
        .iter()
        .map(|t| (t.clone(), TenantContents::default()))
        .collect();
    let users: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT tenant_id, COUNT(*), SUM(role = 'administrator'), \
           SUM(role = 'administrator' AND disabled = 0) FROM users GROUP BY tenant_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (t, n, a, ea) in users {
        let e = tenants.entry(t).or_default();
        e.users = to_u64(n, "count")?;
        e.administrators = to_u64(a, "count")?;
        e.enabled_administrators = to_u64(ea, "count")?;
    }
    let tokens: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT tenant_id, COUNT(*), \
           SUM(EXISTS (SELECT 1 FROM json_each(scopes) WHERE value = 'admin')) \
         FROM service_tokens WHERE revoked_at IS NULL GROUP BY tenant_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (t, n, a) in tokens {
        let e = tenants.entry(t).or_default();
        e.live_tokens = to_u64(n, "count")?;
        e.admin_tokens = to_u64(a, "count")?;
    }
    let config: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT tenant_id, COUNT(*), MAX(revision) FROM config_revisions GROUP BY tenant_id",
    )
    .fetch_all(&mut *c)
    .await?;
    for (t, n, max) in config {
        let e = tenants.entry(t).or_default();
        e.config_revisions = to_u64(n, "count")?;
        e.current_config_revision = Some(to_u64(max, "revision")?);
    }
    Ok(BackupContents { tenants })
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

async fn open_immutable(path: &Path) -> Result<SqliteConnection> {
    Ok(SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .immutable(true)
            // The file is untrusted until checked: no functions with side effects from its schema
            // (views, triggers, defaults).
            .pragma("trusted_schema", "OFF"),
    )
    .await?)
}

async fn describe(
    db_file: &Path,
    verify_chains: bool,
    schema: &ExpectedSchema,
) -> Result<BackupManifest> {
    let (database_bytes, database_sha256) = hash_file(db_file)?;
    let mut conn = open_immutable(db_file).await?;
    let migrations: Vec<ManifestMigration> =
        sqlx::query("SELECT version, description, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&mut conn)
            .await?
            .iter()
            .map(|r| -> Result<ManifestMigration> {
                Ok(ManifestMigration {
                    version: r.try_get("version")?,
                    description: r.try_get("description")?,
                    checksum: hex::encode(r.try_get::<Vec<u8>, _>("checksum")?),
                })
            })
            .collect::<Result<_>>()?;
    let schema_version = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&mut conn)
        .await?;
    let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut conn)
        .await?;
    let tables = &schema.tables;
    let mut row_counts = BTreeMap::new();
    let mut tenants = std::collections::BTreeSet::new();
    for (table, has_tenant) in tables {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM \"{table}\""
        )))
        .fetch_one(&mut conn)
        .await?;
        row_counts.insert(table.clone(), to_u64(n, "row count")?);
        if *has_tenant && n > 0 {
            let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "WITH RECURSIVE t(id) AS ( \
                   SELECT MIN(tenant_id) FROM \"{table}\" \
                   UNION ALL \
                   SELECT (SELECT MIN(tenant_id) FROM \"{table}\" WHERE tenant_id > t.id) \
                   FROM t WHERE t.id IS NOT NULL) \
                 SELECT id FROM t WHERE id IS NOT NULL"
            )))
            .fetch_all(&mut conn)
            .await?;
            tenants.extend(ids);
        }
    }
    let mut audit_chains = BTreeMap::new();
    let heads: Vec<(String, i64, String)> =
        sqlx::query_as("SELECT tenant_id, last_seq, last_hash FROM audit_heads ORDER BY tenant_id")
            .fetch_all(&mut conn)
            .await?;
    let checkpoints = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT tenant_id, consumer, partition, updated_at FROM checkpoints \
         ORDER BY tenant_id, consumer, partition",
    )
    .fetch_all(&mut conn)
    .await?
    .into_iter()
    .map(
        |(tenant, consumer, partition, updated_at)| ManifestCheckpoint {
            tenant,
            consumer,
            partition,
            updated_at,
        },
    )
    .collect();
    let mut ro = Detached(conn);
    for (t, seq, hash) in heads {
        let tenant = TenantId::new(t.clone()).map_err(|e| StateError::Corrupt(e.to_string()))?;
        let anchor = AuditLog::anchor(&mut ro, &tenant).await?;
        let verified_records = if verify_chains {
            match AuditLog::verify_chain(&mut ro, &tenant).await? {
                ChainStatus::Intact { records, .. } => Some(records),
                ChainStatus::Broken { .. } => None,
            }
        } else {
            None
        };
        audit_chains.insert(
            t,
            ManifestAuditChain {
                head_seq: to_u64(seq, "seq")?,
                head_hash: hash,
                anchor_seq: anchor.as_ref().map(|a| a.seq),
                anchor_hash: anchor.map(|a| a.hash),
                verified_records,
            },
        );
    }
    ro.0.close().await?;
    Ok(BackupManifest {
        format: BACKUP_FORMAT,
        created_at: DateTime::<Utc>::UNIX_EPOCH,
        sfd_state_version: env!("CARGO_PKG_VERSION").to_owned(),
        schema_version,
        migrations,
        database_file: BACKUP_DATABASE_FILE.to_owned(),
        database_bytes,
        database_sha256,
        page_size: to_u64(page_size, "page size")?,
        auto_vacuum: crate::storage::auto_vacuum_name(auto_vacuum).to_owned(),
        tenants: tenants.into_iter().collect(),
        row_counts,
        audit_chains,
        checkpoints,
        not_included: NOT_INCLUDED.iter().map(|s| (*s).to_owned()).collect(),
        mac: None,
        mac_key_id: None,
    })
}

struct Detached(SqliteConnection);

impl crate::store::sealed::Sealed for Detached {
    fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.0
    }
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH
    }
}
impl crate::store::Db for Detached {}

fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((n, hex::encode(h.finalize())))
}

/// A new file readable and writable by this user only (0600 on Unix).
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// A new directory accessible to this user only (0700 on Unix).
pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

fn fsync_file(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

fn fsync_dir(path: &Path) -> std::io::Result<()> {
    match std::fs::File::open(path) {
        Ok(f) => match f.sync_all() {
            Ok(()) => Ok(()),
            Err(e) if cfg!(windows) => {
                let _ = e;
                Ok(())
            }
            Err(e) => Err(e),
        },
        Err(e) if cfg!(windows) => {
            let _ = e;
            Ok(())
        }
        Err(e) => Err(e),
    }
}
