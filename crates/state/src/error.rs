use crate::config::ValidationErrors;
use crate::kv::KvExpect;

/// Errors returned by the state store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StateError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("insecure database file permissions: {0}")]
    InsecurePermissions(String),

    #[error("backup failed: {0}")]
    Backup(String),

    #[error("backup is not valid: {0:?}")]
    BackupInvalid(Vec<String>),

    #[error("restore target {0} is not empty")]
    RestoreTargetNotEmpty(std::path::PathBuf),

    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    #[error(
        "database schema version {database} is newer than the newest version this binary supports ({binary})"
    )]
    SchemaTooNew { database: i64, binary: i64 },

    #[error("database journal mode is {0:?}, expected \"wal\"")]
    NotWal(String),

    #[error(
        "configuration revision conflict: expected current revision {expected:?}, found {actual:?}"
    )]
    RevisionConflict {
        expected: Option<u64>,
        actual: Option<u64>,
    },

    #[error(transparent)]
    InvalidConfig(#[from] ValidationErrors),

    #[error("configuration revision {0} not found")]
    RevisionNotFound(u64),

    #[error("invalid key-value name: {0}")]
    InvalidKvName(String),

    #[error("key-value value is {size} bytes, more than the maximum of {max}")]
    KvValueTooLarge { size: usize, max: usize },

    #[error(
        "key-value version conflict on {namespace}/{key:?}: expected {expected:?}, found {actual:?}"
    )]
    KvVersionConflict {
        namespace: String,
        key: String,
        expected: KvExpect,
        actual: Option<u64>,
    },

    #[error("stored data is corrupt: {0}")]
    Corrupt(String),

    #[error("{0} is out of range")]
    OutOfRange(&'static str),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid record: {0}")]
    InvalidRecord(String),

    #[error("record belongs to tenant {found:?}, not {expected:?}")]
    TenantMismatch { expected: String, found: String },

    #[error("{kind} {id} not found")]
    NotFound { kind: &'static str, id: String },

    #[error("finding {0} already exists")]
    FindingExists(String),

    #[error(
        "finding {finding_id} revision conflict: expected current revision {expected}, found {actual:?}"
    )]
    FindingRevisionConflict {
        finding_id: String,
        expected: u32,
        actual: Option<u32>,
    },

    #[error("another non-closed finding already has dedupe key {dedupe_key:?}")]
    ActiveFindingExists { dedupe_key: String },

    #[error("outbox delivery {event_id} is not leased by {worker} (attempt {attempt})")]
    LeaseLost {
        event_id: String,
        worker: String,
        attempt: u32,
    },

    #[error("outbox event id {0} is already used by a different delivery")]
    OutboxEventIdConflict(String),

    #[error("username {0:?} is already taken")]
    UsernameTaken(String),

    #[error("setup is already complete: the tenant has users")]
    SetupAlreadyDone,

    #[error("user {user_id} version conflict: expected {expected}, found {actual}")]
    UserVersionConflict {
        user_id: String,
        expected: u64,
        actual: u64,
    },

    #[error(
        "investigation {investigation_id} version conflict: expected {expected}, found {actual}"
    )]
    InvestigationVersionConflict {
        investigation_id: String,
        expected: u64,
        actual: u64,
    },

    #[error("refused: this would leave no enabled administrator")]
    LastAdministrator,
}

pub type Result<T, E = StateError> = std::result::Result<T, E>;

pub(crate) fn to_i64(value: u64, what: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| StateError::OutOfRange(what))
}

pub(crate) fn to_u64(value: i64, what: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| StateError::Corrupt(format!("negative {what}: {value}")))
}
