//! Storage accounting, quotas and free-page reclamation.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sqlx::Row;

use crate::error::{Result, StateError};

/// A data class: the unit of retention policy and storage accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    RawEvents,
    Observations,
    Evidence,
    Entities,
    Findings,
    Investigations,
    Deliveries,
    ChangeFeed,
    Usage,
    Audit,
    ProcessedIds,
    Kv,
    Knowledge,
    Cases,
}

impl DataClass {
    pub const ALL: [DataClass; 14] = [
        DataClass::RawEvents,
        DataClass::Observations,
        DataClass::Evidence,
        DataClass::Entities,
        DataClass::Findings,
        DataClass::Investigations,
        DataClass::Deliveries,
        DataClass::ChangeFeed,
        DataClass::Usage,
        DataClass::Audit,
        DataClass::ProcessedIds,
        DataClass::Kv,
        DataClass::Knowledge,
        DataClass::Cases,
    ];

    /// The name stored in `storage_usage.class` and `retention_status.class`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawEvents => "raw_events",
            Self::Observations => "observations",
            Self::Evidence => "evidence",
            Self::Entities => "entities",
            Self::Findings => "findings",
            Self::Investigations => "investigations",
            Self::Deliveries => "deliveries",
            Self::ChangeFeed => "change_feed",
            Self::Usage => "usage",
            Self::Audit => "audit",
            Self::ProcessedIds => "processed_ids",
            Self::Kv => "kv",
            Self::Knowledge => "knowledge",
            Self::Cases => "cases",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    pub const fn sacrifice_rank(self) -> Option<u8> {
        match self {
            Self::RawEvents => Some(1),
            Self::Evidence => Some(2),
            Self::Usage => Some(3),
            _ => None,
        }
    }

    /// The tables whose rows count towards this class (physical breakdown).
    pub const fn tables(self) -> &'static [&'static str] {
        match self {
            Self::RawEvents => &["raw_event_buffer"],
            Self::Observations => &[
                "observations",
                "observation_entities",
                "change_records",
                "change_record_targets",
            ],
            Self::Evidence => &["evidence", "evidence_tombstones"],
            Self::Entities => &["entities", "entity_aliases", "entity_relationships"],
            Self::Findings => &[
                "findings",
                "finding_revisions",
                "finding_entities",
                "finding_external_refs",
                "finding_evidence",
                "finding_feedback",
                "finding_feedback_detectors",
                "incidents",
                "incident_members",
                "incident_keys",
                "incident_settings",
            ],
            Self::Investigations => &[
                "investigations",
                "investigation_steps",
                "investigation_entities",
                "investigation_findings",
                "investigation_operator_requests",
                "escalations",
                "escalation_attempts",
            ],
            Self::Deliveries => &["outbox"],
            Self::ChangeFeed => &["change_feed", "change_feed_heads"],
            Self::Usage => &[
                "inference_usage",
                "inference_budget_reservations",
                "inference_budget_reservation_scopes",
                "inference_budget_totals",
                "rate_counters",
                "metric_counters",
            ],
            Self::Audit => &["audit_log", "audit_heads", "audit_anchors"],
            Self::ProcessedIds => &["processed_ids"],
            Self::Kv => &["kv_state", "kv_namespaces"],
            Self::Knowledge => &[
                "knowledge_records",
                "knowledge_index",
                "knowledge_cache",
                "knowledge_sources",
            ],
            Self::Cases => &["cases", "case_keys", "environment_facts", "case_settings"],
        }
    }
}

impl std::fmt::Display for DataClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A soft and a hard limit, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub soft: u64,
    pub hard: u64,
}

impl Limit {
    fn level(self, used: u64) -> StorageLevel {
        if used >= self.hard {
            StorageLevel::Hard
        } else if used >= self.soft {
            StorageLevel::Soft
        } else {
            StorageLevel::Ok
        }
    }
}

/// Storage limits (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageQuotas {
    #[serde(default)]
    pub tenant_class: BTreeMap<DataClass, Limit>,
    #[serde(default)]
    pub tenant_total: Option<Limit>,
    #[serde(default)]
    pub database: Option<Limit>,
}

impl StorageQuotas {
    pub fn validate(&self) -> Result<()> {
        let all = self
            .tenant_class
            .values()
            .chain(self.tenant_total.iter())
            .chain(self.database.iter());
        for l in all {
            if l.soft > l.hard || l.hard == 0 {
                return Err(StateError::InvalidRecord(format!(
                    "storage limit {l:?}: need 0 < hard and soft <= hard"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageLevel {
    Ok,
    Soft,
    Hard,
}

/// What a problem is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuotaScope {
    TenantClass { tenant: String, class: DataClass },
    TenantTotal { tenant: String },
    Database,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageProblem {
    pub level: StorageLevel,
    pub scope: QuotaScope,
    pub used: u64,
    pub limit: u64,
}

/// Rows and logical bytes of one class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassUsage {
    pub rows: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant: String,
    pub classes: BTreeMap<DataClass, ClassUsage>,
    pub total_bytes: u64,
}

/// The database file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseUsage {
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub file_bytes: u64,
    pub live_bytes: u64,
    pub wal_bytes: Option<u64>,
    pub auto_vacuum: String,
}

/// Result of [`crate::Store::storage_status`]; also kept in the telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStatus {
    pub measured_at: DateTime<Utc>,
    pub database: DatabaseUsage,
    pub tenants: Vec<TenantUsage>,
    pub classes: BTreeMap<DataClass, ClassUsage>,
    pub level: StorageLevel,
    pub problems: Vec<StorageProblem>,
    pub raw_events_refused: u64,
    pub duration_us: u64,
}

impl StorageStatus {
    pub fn admits(&self, tenant: &TenantId, class: DataClass) -> bool {
        if class.sacrifice_rank().is_none() {
            return true;
        }
        !self.problems.iter().any(|p| {
            p.level == StorageLevel::Hard
                && match &p.scope {
                    QuotaScope::Database => true,
                    QuotaScope::TenantTotal { tenant: t } => t == tenant.as_str(),
                    QuotaScope::TenantClass {
                        tenant: t,
                        class: c,
                    } => t == tenant.as_str() && *c == class,
                }
        })
    }
}

/// Physical breakdown by table and index (dbstat).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalUsage {
    pub completed: bool,
    pub objects: Vec<PhysicalObject>,
    pub duration_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalObject {
    pub name: String,
    pub table: String,
    pub class: Option<DataClass>,
    pub pages: u64,
    pub bytes: u64,
    pub payload_bytes: u64,
}

/// Options for [`crate::Store::reclaim_free_pages`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimOptions {
    pub pages_per_step: u32,
    pub max_duration: std::time::Duration,
}

impl Default for ReclaimOptions {
    fn default() -> Self {
        Self {
            pages_per_step: 1024,
            max_duration: std::time::Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimReport {
    pub auto_vacuum: String,
    pub free_pages_before: u64,
    pub free_pages_after: u64,
    pub steps: u32,
    pub completed: bool,
    pub duration_us: u64,
    pub note: Option<String>,
}

/// Quotas and counters shared by a store and its write transactions.
#[derive(Debug, Default)]
pub(crate) struct StorageGate {
    quotas: RwLock<StorageQuotas>,
    pub(crate) raw_refused: AtomicU64,
}

impl StorageGate {
    pub(crate) fn new(quotas: StorageQuotas) -> Arc<Self> {
        Arc::new(Self {
            quotas: RwLock::new(quotas),
            raw_refused: AtomicU64::new(0),
        })
    }

    pub(crate) fn quotas(&self) -> StorageQuotas {
        self.quotas
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set(&self, q: StorageQuotas) {
        *self
            .quotas
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = q;
    }

    pub(crate) fn refused(&self) {
        self.raw_refused.fetch_add(1, Ordering::Relaxed);
    }
}

/// Why a write was refused at a hard limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaRefusal {
    pub scope: QuotaScope,
    pub would_be: u64,
    pub hard_limit: u64,
}

pub(crate) async fn check_admission(
    conn: &mut sqlx::SqliteConnection,
    quotas: &StorageQuotas,
    tenant: &TenantId,
    class: DataClass,
    bytes: u64,
) -> Result<Option<QuotaRefusal>> {
    if let Some(limit) = quotas.tenant_class.get(&class) {
        let used: Option<i64> =
            sqlx::query_scalar("SELECT bytes FROM storage_usage WHERE tenant_id = ? AND class = ?")
                .bind(tenant.as_str())
                .bind(class.as_str())
                .fetch_optional(&mut *conn)
                .await?;
        let would_be = clamp(used.unwrap_or(0)).saturating_add(bytes);
        if would_be > limit.hard {
            return Ok(Some(QuotaRefusal {
                scope: QuotaScope::TenantClass {
                    tenant: tenant.to_string(),
                    class,
                },
                would_be,
                hard_limit: limit.hard,
            }));
        }
    }
    if let Some(limit) = quotas.tenant_total {
        let used: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(bytes), 0) FROM storage_usage WHERE tenant_id = ?",
        )
        .bind(tenant.as_str())
        .fetch_one(&mut *conn)
        .await?;
        let would_be = clamp(used).saturating_add(bytes);
        if would_be > limit.hard {
            return Ok(Some(QuotaRefusal {
                scope: QuotaScope::TenantTotal {
                    tenant: tenant.to_string(),
                },
                would_be,
                hard_limit: limit.hard,
            }));
        }
    }
    if let Some(limit) = quotas.database {
        let live = database_usage(conn, None).await?.live_bytes;
        let would_be = live.saturating_add(bytes);
        if would_be > limit.hard {
            return Ok(Some(QuotaRefusal {
                scope: QuotaScope::Database,
                would_be,
                hard_limit: limit.hard,
            }));
        }
    }
    Ok(None)
}

fn clamp(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub(crate) async fn database_usage(
    conn: &mut sqlx::SqliteConnection,
    wal_bytes: Option<u64>,
) -> Result<DatabaseUsage> {
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&mut *conn)
        .await?;
    let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
        .fetch_one(&mut *conn)
        .await?;
    let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(&mut *conn)
        .await?;
    let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut *conn)
        .await?;
    let (page_size, page_count, freelist) = (clamp(page_size), clamp(page_count), clamp(freelist));
    Ok(DatabaseUsage {
        page_size,
        page_count,
        freelist_count: freelist,
        file_bytes: page_count * page_size,
        live_bytes: page_count.saturating_sub(freelist) * page_size,
        wal_bytes,
        auto_vacuum: auto_vacuum_name(auto_vacuum).to_owned(),
    })
}

pub(crate) fn auto_vacuum_name(v: i64) -> &'static str {
    match v {
        1 => "full",
        2 => "incremental",
        _ => "none",
    }
}

/// Reads `storage_usage` and evaluates `quotas`.
pub(crate) async fn measure(
    conn: &mut sqlx::SqliteConnection,
    quotas: &StorageQuotas,
    wal_bytes: Option<u64>,
    measured_at: DateTime<Utc>,
    raw_refused: u64,
) -> Result<StorageStatus> {
    let database = database_usage(conn, wal_bytes).await?;
    let rows = sqlx::query(
        "SELECT tenant_id, class, rows, bytes FROM storage_usage ORDER BY tenant_id, class",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut tenants: BTreeMap<String, TenantUsage> = BTreeMap::new();
    let mut classes: BTreeMap<DataClass, ClassUsage> = BTreeMap::new();
    for r in rows {
        let tenant: String = r.try_get("tenant_id")?;
        let class: String = r.try_get("class")?;
        let Some(class) = DataClass::parse(&class) else {
            continue;
        };
        let u = ClassUsage {
            rows: clamp(r.try_get("rows")?),
            bytes: clamp(r.try_get("bytes")?),
        };
        if u.rows == 0 && u.bytes == 0 {
            continue;
        }
        let t = tenants
            .entry(tenant.clone())
            .or_insert_with(|| TenantUsage {
                tenant,
                classes: BTreeMap::new(),
                total_bytes: 0,
            });
        t.classes.insert(class, u);
        t.total_bytes = t.total_bytes.saturating_add(u.bytes);
        let g = classes.entry(class).or_default();
        g.rows += u.rows;
        g.bytes = g.bytes.saturating_add(u.bytes);
    }
    let mut problems = Vec::new();
    for t in tenants.values() {
        for (class, limit) in &quotas.tenant_class {
            let used = t.classes.get(class).map_or(0, |u| u.bytes);
            let level = limit.level(used);
            if level != StorageLevel::Ok {
                problems.push(StorageProblem {
                    level,
                    scope: QuotaScope::TenantClass {
                        tenant: t.tenant.clone(),
                        class: *class,
                    },
                    used,
                    limit: if level == StorageLevel::Hard {
                        limit.hard
                    } else {
                        limit.soft
                    },
                });
            }
        }
        if let Some(limit) = quotas.tenant_total {
            let level = limit.level(t.total_bytes);
            if level != StorageLevel::Ok {
                problems.push(StorageProblem {
                    level,
                    scope: QuotaScope::TenantTotal {
                        tenant: t.tenant.clone(),
                    },
                    used: t.total_bytes,
                    limit: if level == StorageLevel::Hard {
                        limit.hard
                    } else {
                        limit.soft
                    },
                });
            }
        }
    }
    if let Some(limit) = quotas.database {
        let level = limit.level(database.live_bytes);
        if level != StorageLevel::Ok {
            problems.push(StorageProblem {
                level,
                scope: QuotaScope::Database,
                used: database.live_bytes,
                limit: if level == StorageLevel::Hard {
                    limit.hard
                } else {
                    limit.soft
                },
            });
        }
    }
    let level = problems
        .iter()
        .map(|p| p.level)
        .max()
        .unwrap_or(StorageLevel::Ok);
    Ok(StorageStatus {
        measured_at,
        database,
        tenants: tenants.into_values().collect(),
        classes,
        level,
        problems,
        raw_events_refused: raw_refused,
        duration_us: 0,
    })
}

/// The class a table's rows count towards, if any.
pub(crate) fn class_of_table(table: &str) -> Option<DataClass> {
    DataClass::ALL
        .into_iter()
        .find(|c| c.tables().contains(&table))
}
