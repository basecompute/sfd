//! SQLite operational state store (spec 13.2, 24 "Operational state").

mod audit;
pub mod audit_integrity;
mod auth;
pub mod backup;
mod cases;
mod change_feed;
mod change_records;
mod checkpoint;
mod config;
mod dedupe;
mod entities;
mod error;
mod escalations;
mod evidence;
mod feedback;
mod findings;
mod incidents;
mod inference;
mod investigations;
mod knowledge;
mod kv;
mod metrics;
mod observations;
mod outbox;
mod overview;
#[cfg(test)]
mod query_plans;
mod rate;
mod raw_events;
mod records;
pub mod retention;
mod sessions;
pub mod storage;
mod store;
pub mod telemetry;
pub mod time;
mod tokens;
mod users;

pub use audit::{
    AuditAnchor, AuditFilter, AuditHashInput, AuditLog, AuditPage, AuditPrune, AuditRecord,
    BreakReason, ChainHead, ChainStatus, GENESIS_HASH, NewAuditRecord,
};
pub use audit_integrity::{
    AnchorSink, AuditKey, AuditProblem, AuditProblemKind, AuditVerifyOptions, AuditVerifyReport,
    AuditVerifySummary, ExportedAnchor, FileAnchorSink, LogAnchorSink,
};
pub use auth::{Role, TokenScope};
pub use backup::{
    BACKUP_DATABASE_FILE, BACKUP_FORMAT, BACKUP_MANIFEST_FILE, BackupAuthentication,
    BackupContents, BackupManifest, BackupOptions, BackupReport, BackupVerification,
    ManifestAuditChain, ManifestCheckpoint, ManifestMigration, NOT_INCLUDED, RestoreOptions,
    RestoreReport, TenantContents, restore_notice,
};
pub use cases::{
    Case, CaseContribution, CaseCursor, CasePage, CaseQuery, CaseSettings, CaseVerdict, Cases,
    DEFAULT_MAX_CASES, MAX_CASE_INDICATORS, MAX_CONCLUSION_CHARS, MAX_SIMILAR_CASES,
    ModelConclusion, SimilarCase,
};
pub use change_feed::{ChangeEntry, ChangeFeed, FeedRead, NewChange};
pub use change_records::{
    ChangeCursor, ChangePage, ChangeRecords, ChangeUpsert, DEFAULT_MAX_CHANGE_RECORDS,
    MAX_CHANGE_QUERY_LIMIT,
};
pub use checkpoint::{Checkpoint, Checkpoints};
pub use config::{
    AUDIT_ACTION_COMMIT, AUDIT_ACTION_ROLLBACK, AcceptAll, ConfigRevision, ConfigRevisionPage,
    ConfigRevisionSummary, ConfigRevisions, ConfigRollback, ConfigValidator, NewConfigRevision,
    ValidationErrors,
};
pub use dedupe::{ProcessedId, ProcessedIds};
pub use entities::{
    AliasMatch, Entities, EntityPage, EntityUpsert, IncomingRelationship,
    MAX_ENTITY_OBSERVATION_REFS,
};
pub use error::{Result, StateError};
pub use escalations::{
    Approval, ApprovalFilter, ApprovalVerdict, DecideOutcome, EscalationCursor, EscalationPage,
    EscalationStats, Escalations, MAX_ESCALATION_EXTENSION_BYTES, RequestOutcome, StoredEscalation,
};
pub use evidence::{EvidenceSet, EvidenceStore, EvidenceTombstone};
pub use feedback::{
    Feedback, FeedbackCounts, FeedbackGroupBy, FindingFeedback, MAX_FEEDBACK_NOTE_BYTES,
    NewFeedback, Verdict,
};
pub use findings::{
    DispositionFilter, FindingCount, FindingCursor, FindingFilter, FindingListCursor,
    FindingListPage, FindingPage, FindingQueryExtras, FindingSort, Findings,
};
pub use incidents::{
    DEFAULT_INCIDENT_WINDOW_SECS, DEFAULT_MAX_INCIDENT_MEMBERS, Incident, IncidentCursor,
    IncidentDetail, IncidentMember, IncidentPage, IncidentSettings, Incidents, LinkKind,
    LinkOutcome, LinkReason, MAX_INCIDENT_MEMBERS, MAX_INCIDENT_WINDOW_SECS,
};
pub use inference::{
    DayTotals, FORBIDDEN_USAGE_KEYS, InferenceBudget, InferenceUsage, LATENCY_BUCKET_BOUNDS_MS,
    LatencyStats, MAX_EXTRA_RESERVATION_SCOPES, MAX_USAGE_GROUPS, MAX_USAGE_RECORD_BYTES,
    NewReservation, RecoverySummary, Reservation, ReservationState, ReserveDenial, ReserveLimits,
    ReserveOutcome, Settlement, SpendTotals, UsageAggregation, UsageBucket, UsageCursor,
    UsageFilter, UsageGroupBy, UsagePage, UsageRow, UsageSummary, utc_day,
};
pub use investigations::{
    Backlog, BacklogEntry, CancelOutcome, CheckpointExtras, ClaimClass, ClaimOptions, ClaimPolicy,
    ClaimReason, ClaimedInvestigation, CreateOutcome, InvestigationCursor, InvestigationFilter,
    InvestigationPage, InvestigationPriority, Investigations, MAX_OPERATOR_REQUEST_BYTES,
    MAX_WORKING_STATE_BYTES, OperatorRequest, QueueState, StoredInvestigation,
};
pub use knowledge::{
    CachedLookup, DEFAULT_MAX_CACHE_ROWS, DEFAULT_MAX_ENVIRONMENT_FACTS, EnvironmentFact,
    EnvironmentFacts, FactCursor, FactDecision, FactPage, FactProvenance, FactScope, FactStatus,
    KnowledgeLoad, KnowledgeRecord, KnowledgeSourceState, KnowledgeStore, MAX_FACT_STATEMENT_CHARS,
    MAX_KNOWLEDGE_LOOKUP_LIMIT, MAX_KNOWLEDGE_RECORD_BYTES, MIN_FACT_PREFIX_CHARS,
    NewEnvironmentFact, NewKnowledgeRecord,
};
pub use kv::{
    KV_MAX_KEY_BYTES, KV_MAX_NAMESPACE_BYTES, KvEntry, KvExpect, KvNamespacePage, KvPage, KvState,
    validate_key, validate_namespace,
};
pub use metrics::{MAX_METRIC_POINTS, MetricCounters, MetricPoint, MetricSeries};
pub use observations::{
    MAX_OBSERVATION_QUERY_LIMIT, ObservationCursor, ObservationPage, ObservationQuery, Observations,
};
pub use outbox::{
    Delivery, DeliverySuccess, ExternalMapping, FailureOutcome, Lease, NewDelivery, Outbox,
    OutboxFilter, OutboxPage, OutboxState, RetryOutcome, SinkOutboxStats, SuccessOutcome,
};
pub use overview::{DeliveryFailures, MAX_OVERVIEW_BUCKETS, Overview, SeverityCounts, TimeBucket};
pub use rate::{RateCounters, RateOutcome};
pub use raw_events::{MAX_RAW_EVENT_BYTES, NewRawEvent, RawEvent, RawEventBuffer, RawPut};
pub use records::MAX_PAGE_SIZE;

pub fn random_id(prefix: &str, at: chrono::DateTime<chrono::Utc>) -> String {
    records::new_id(prefix, at)
}
pub use retention::{
    AuditRetention, ClassReport, EvidenceRetention, ExternalClassReport, ExternalPass,
    ExternalRetention, KvNamespaceRetention, MIN_AUDIT_RETENTION, ProcessedIdRetention,
    PurgeOptions, PurgeRecord, PurgeReport, RetentionBudget, RetentionClassStatus, RetentionEngine,
    RetentionPolicies, RetentionReport, purge_entity, purge_tenant, purges,
};
pub use sessions::{NewSession, Session, Sessions, TOKEN_HASH_BYTES, TouchOutcome, ValidSession};
pub use storage::{
    ClassUsage, DataClass, DatabaseUsage, Limit, PhysicalObject, PhysicalUsage, QuotaRefusal,
    QuotaScope, ReclaimOptions, ReclaimReport, StorageLevel, StorageProblem, StorageQuotas,
    StorageStatus, TenantUsage,
};
pub use store::{
    Db, Durability, ReadConn, Savepoint, Store, StoreOptions, WriteTx, latest_schema_version,
};
pub use telemetry::{
    BackupSummary, CheckpointMode, CheckpointReport, IntegrityReport, MaintenanceReport,
    MaintenanceSnapshot, ManualMonotonic, MonotonicClock, RetentionRunSummary, SystemMonotonic,
    TelemetryOptions, TelemetrySnapshot,
};
pub use tokens::{
    NewServiceToken, ServiceToken, ServiceTokenPage, ServiceTokens, SourcePermit, TokenDetails,
};
pub use users::{
    LockoutPolicy, MAX_USERNAME_BYTES, NewUser, User, UserChange, UserCredentials, UserPage,
    UserUpdate, Users, validate_username,
};
