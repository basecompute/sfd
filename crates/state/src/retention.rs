//! Retention and deletion by data class.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::TenantId;
use sfd_contracts::canonical::{canonical_json, sha256_hex};
use sqlx::Row;

use crate::audit::{AuditAnchor, AuditLog, NewAuditRecord};
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::evidence::EvidenceStore;
use crate::records::{new_id, ts};
use crate::storage::DataClass;
use crate::store::sealed::Sealed;
use crate::store::{ReadConn, Store, WriteTx};
use crate::time;

const OWNER: &str = "maintenance.retention";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRetention {
    pub excerpt_max_age: Option<Duration>,
    pub keep_active_finding_excerpts: bool,
    pub expired_record_max_age: Option<Duration>,
    pub tombstone_max_age: Option<Duration>,
}

/// Audit-log retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRetention {
    pub max_age: Option<Duration>,
    pub keep_min_records: u64,
}

/// Processed-id retention (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessedIdRetention {
    pub min_horizon: Duration,
}

/// Retention policy per data class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicies {
    pub observations: Option<Duration>,
    pub evidence: EvidenceRetention,
    pub entities: Option<Duration>,
    pub findings: Option<Duration>,
    pub investigations: Option<Duration>,
    pub deliveries: Option<Duration>,
    pub change_feed: Option<Duration>,
    pub usage: Option<Duration>,
    pub audit: AuditRetention,
    pub processed_ids: ProcessedIdRetention,
    #[serde(default)]
    pub kv_namespaces: BTreeMap<String, KvNamespaceRetention>,
    #[serde(default = "default_cases_retention")]
    pub cases: Option<Duration>,
}

fn default_cases_retention() -> Option<Duration> {
    Some(DAY * 365)
}

/// Bounds for one key-value namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvNamespaceRetention {
    pub max_age: Option<Duration>,
    pub max_entries: Option<u64>,
}

/// Shortest audit retention accepted.
pub const MIN_AUDIT_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

const DAY: Duration = Duration::from_secs(24 * 3600);

impl Default for RetentionPolicies {
    fn default() -> Self {
        Self {
            observations: Some(DAY * 30),
            evidence: EvidenceRetention {
                excerpt_max_age: Some(DAY * 30),
                keep_active_finding_excerpts: true,
                expired_record_max_age: Some(DAY * 90),
                tombstone_max_age: Some(DAY * 365),
            },
            entities: Some(DAY * 180),
            findings: Some(DAY * 365),
            investigations: Some(DAY * 90),
            deliveries: Some(DAY * 30),
            change_feed: Some(DAY * 7),
            usage: Some(DAY * 90),
            audit: AuditRetention {
                max_age: None,
                keep_min_records: 1000,
            },
            processed_ids: ProcessedIdRetention {
                min_horizon: DAY * 7,
            },
            kv_namespaces: BTreeMap::new(),
            cases: default_cases_retention(),
        }
    }
}

impl RetentionPolicies {
    pub fn validate(&self, events_stream_max_age: Option<Duration>) -> Result<()> {
        if let Some(age) = events_stream_max_age
            && self.processed_ids.min_horizon < age
        {
            return Err(StateError::InvalidRecord(format!(
                "processed_ids.min_horizon {:?} is shorter than the events stream max_age \
                 {age:?}: a committed message whose ack was lost could be redelivered after its \
                 processed id was deleted",
                self.processed_ids.min_horizon
            )));
        }
        if self.processed_ids.min_horizon.is_zero() {
            return Err(StateError::InvalidRecord(
                "processed_ids.min_horizon must be positive".into(),
            ));
        }
        if let Some(age) = self.audit.max_age
            && age < MIN_AUDIT_RETENTION
        {
            return Err(StateError::InvalidRecord(format!(
                "audit.max_age {age:?} is below the minimum audit retention of 30 days"
            )));
        }
        if self.audit.max_age.is_some() && self.audit.keep_min_records == 0 {
            return Err(StateError::InvalidRecord(
                "audit.keep_min_records must be at least 1".into(),
            ));
        }
        for ns in self.kv_namespaces.keys() {
            crate::auth::check_text("kv namespace", ns, 128)?;
        }
        Ok(())
    }

    fn describe(&self, class: DataClass) -> String {
        let v = match class {
            DataClass::RawEvents => json!({"delete": "past expires_at"}),
            DataClass::Observations => json!({"max_age_secs": secs(self.observations)}),
            DataClass::Evidence => json!({
                "excerpt_max_age_secs": secs(self.evidence.excerpt_max_age),
                "keep_active_finding_excerpts": self.evidence.keep_active_finding_excerpts,
                "expired_record_max_age_secs": secs(self.evidence.expired_record_max_age),
                "tombstone_max_age_secs": secs(self.evidence.tombstone_max_age),
            }),
            DataClass::Entities => json!({"max_age_secs": secs(self.entities)}),
            DataClass::Findings => json!({"max_age_secs": secs(self.findings)}),
            DataClass::Investigations => json!({"max_age_secs": secs(self.investigations)}),
            DataClass::Deliveries => json!({"max_age_secs": secs(self.deliveries)}),
            DataClass::ChangeFeed => json!({"max_age_secs": secs(self.change_feed)}),
            DataClass::Usage => json!({"max_age_secs": secs(self.usage)}),
            DataClass::Audit => json!({
                "max_age_secs": secs(self.audit.max_age),
                "keep_min_records": self.audit.keep_min_records,
            }),
            DataClass::ProcessedIds => {
                json!({"min_horizon_secs": self.processed_ids.min_horizon.as_secs()})
            }
            DataClass::Kv => json!({
                "delete": "past expires_at",
                "namespaces": self.kv_namespaces.iter().map(|(ns, r)| (ns.clone(), json!({
                    "max_age_secs": secs(r.max_age),
                    "max_entries": r.max_entries,
                }))).collect::<serde_json::Map<_, _>>(),
            }),
            DataClass::Knowledge => json!({"delete": "cached lookups past expires_at"}),
            DataClass::Cases => json!({
                "max_age_secs": secs(self.cases),
                "facts": "expired facts and proposals deleted at expires_at",
            }),
        };
        canonical_json(&v)
    }
}

fn secs(d: Option<Duration>) -> Option<u64> {
    d.map(|d| d.as_secs())
}

/// How hard retention may lean on the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionBudget {
    pub batch_rows: u32,
    pub max_tx_duration: Duration,
    pub max_run_duration: Duration,
    pub count_cap: u32,
}

impl Default for RetentionBudget {
    fn default() -> Self {
        Self {
            batch_rows: 500,
            max_tx_duration: Duration::from_millis(50),
            max_run_duration: Duration::from_secs(30),
            count_cap: 100_000,
        }
    }
}

/// One class in a [`RetentionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassReport {
    pub class: DataClass,
    pub policy: String,
    pub deleted: u64,
    pub expired: u64,
    pub complete: bool,
    pub backlog: u64,
    pub backlog_capped: bool,
    pub oldest_retained: Option<DateTime<Utc>>,
    pub transactions: u32,
    pub max_tx_us: u64,
}

/// Result of [`RetentionEngine::run`] or [`RetentionEngine::dry_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionReport {
    pub tenant: String,
    pub dry_run: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub complete: bool,
    pub classes: Vec<ClassReport>,
    pub external: Vec<ExternalClassReport>,
    pub audit_anchor: Option<AuditAnchor>,
    pub duration_us: u64,
}

impl RetentionReport {
    pub fn deleted(&self) -> u64 {
        self.classes.iter().map(|c| c.deleted).sum::<u64>()
            + self.external.iter().map(|e| e.deleted).sum::<u64>()
    }
}

/// The persisted outcome of the last run for one class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionClassStatus {
    pub class: DataClass,
    pub last_run_at: DateTime<Utc>,
    pub last_run_deleted: u64,
    pub last_run_complete: bool,
    pub total_deleted: u64,
    pub oldest_retained: Option<DateTime<Utc>>,
    pub backlog: u64,
    pub backlog_capped: bool,
    pub policy: String,
}

/// The retention engine (module docs).
#[derive(Clone)]
pub struct RetentionEngine {
    policies: RetentionPolicies,
    budget: RetentionBudget,
    external: Vec<Arc<dyn ExternalRetention>>,
    max_rows_per_run: Option<u64>,
    /// Age observations and entities by `stored_at` (write time) instead of event time.
    age_by_write_time: bool,
    cursors: Arc<Mutex<HashMap<(String, String), String>>>,
}

impl std::fmt::Debug for RetentionEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetentionEngine")
            .field("policies", &self.policies)
            .field("budget", &self.budget)
            .field(
                "external",
                &self.external.iter().map(|e| e.name()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

pub trait ExternalRetention: Send + Sync {
    /// Stable name: 1-64 bytes of `[a-z0-9_]`, unique per engine and not a built-in class name.
    fn name(&self) -> &str;
    /// Records older than `now - horizon` are deleted.
    fn horizon(&self) -> Duration;
    fn pass<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        tenant: &'a TenantId,
        cutoff: DateTime<Utc>,
        after: Option<String>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ExternalPass>>;
    /// For dry runs and backlog: how many records are older than `cutoff`, counting at most `cap`.
    fn count<'a>(
        &'a self,
        db: &'a mut ReadConn,
        tenant: &'a TenantId,
        cutoff: DateTime<Utc>,
        cap: u32,
    ) -> BoxFuture<'a, Result<Option<u64>>> {
        let _ = (db, tenant, cutoff, cap);
        Box::pin(async { Ok(None) })
    }
}

/// Result of one [`ExternalRetention::pass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPass {
    pub deleted: u64,
    pub next_after: Option<String>,
}

/// An external class in a [`RetentionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalClassReport {
    pub name: String,
    pub horizon_secs: u64,
    pub deleted: u64,
    pub due: Option<u64>,
    pub complete: bool,
    pub transactions: u32,
    pub max_tx_us: u64,
}

#[derive(Debug, Clone)]
enum Param {
    Now,
    Text(String),
    Before(Duration),
    DayBefore(Duration),
}

#[derive(Debug, Clone)]
struct RowStep {
    table: &'static str,
    key: &'static str,
    pred: &'static str,
    params: Vec<Param>,
}

#[derive(Debug, Clone)]
enum Step {
    Rows(RowStep),
    EvidenceExcerpts {
        cutoff: Option<Duration>,
        keep_active: bool,
    },
    EvidenceRecords {
        age: Duration,
    },
    Audit {
        age: Duration,
        keep_min: u64,
    },
    KvCap {
        namespace: String,
        keep: u64,
    },
}

impl RetentionEngine {
    pub fn new(policies: RetentionPolicies, budget: RetentionBudget) -> Result<Self> {
        policies.validate(None)?;
        if budget.batch_rows == 0 || budget.count_cap == 0 {
            return Err(StateError::InvalidRecord(
                "retention batch_rows and count_cap must be positive".into(),
            ));
        }
        Ok(Self {
            policies,
            budget,
            external: Vec::new(),
            max_rows_per_run: None,
            age_by_write_time: false,
            cursors: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn with_max_rows_per_run(mut self, rows: u64) -> Self {
        self.max_rows_per_run = Some(rows.max(1));
        self
    }

    pub fn age_by_write_time(mut self, on: bool) -> Self {
        self.age_by_write_time = on;
        self
    }

    /// Registers an external retention class ([`ExternalRetention`]).
    pub fn with_external(mut self, class: Arc<dyn ExternalRetention>) -> Result<Self> {
        let name = class.name();
        let ok = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !ok || DataClass::parse(name).is_some() {
            return Err(StateError::InvalidRecord(format!(
                "external retention class name {name:?}: need 1-64 of [a-z0-9_], not a \
                 built-in class"
            )));
        }
        if self.external.iter().any(|e| e.name() == name) {
            return Err(StateError::InvalidRecord(format!(
                "external retention class {name:?} registered twice"
            )));
        }
        if class.horizon().is_zero() {
            return Err(StateError::InvalidRecord(format!(
                "external retention class {name:?} needs a positive horizon"
            )));
        }
        self.external.push(class);
        Ok(self)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_external(
        &self,
        store: &Store,
        tenant: &TenantId,
        class: &Arc<dyn ExternalRetention>,
        now: DateTime<Utc>,
        deadline: Instant,
        dry_run: bool,
        left: &mut u64,
    ) -> Result<ExternalClassReport> {
        let cutoff = before(now, class.horizon());
        let mut rep = ExternalClassReport {
            name: class.name().to_owned(),
            horizon_secs: class.horizon().as_secs(),
            deleted: 0,
            due: None,
            complete: !dry_run,
            transactions: 0,
            max_tx_us: 0,
        };
        if dry_run {
            rep.due = self.external_due(store, tenant, class, cutoff).await?;
            return Ok(rep);
        }
        let key = (tenant.as_str().to_owned(), class.name().to_owned());
        let mut after = self
            .cursors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .cloned();
        let mut batch = self.budget.batch_rows;
        loop {
            if Instant::now() >= deadline || *left == 0 {
                rep.complete = false;
                break;
            }
            let this = batch.min(u32::try_from(*left).unwrap_or(u32::MAX));
            let t0 = Instant::now();
            let mut tx = store.begin_write_as(OWNER).await?;
            let pass = class
                .pass(&mut tx, tenant, cutoff, after.clone(), this)
                .await?;
            tx.commit().await?;
            *left = left.saturating_sub(pass.deleted);
            let took = t0.elapsed();
            rep.deleted += pass.deleted;
            rep.transactions += 1;
            rep.max_tx_us = rep.max_tx_us.max(micros(took));
            after = pass.next_after;
            if after.is_none() {
                break;
            }
            if took > self.budget.max_tx_duration {
                batch = (batch / 2).max(1);
            } else if took < self.budget.max_tx_duration / 4 {
                batch = batch.saturating_mul(2).min(self.budget.batch_rows);
            }
        }
        {
            let mut cursors = self.cursors.lock().unwrap_or_else(|p| p.into_inner());
            match &after {
                Some(a) if !rep.complete => {
                    cursors.insert(key, a.clone());
                }
                _ => {
                    cursors.remove(&key);
                }
            }
        }
        if !rep.complete {
            rep.due = self.external_due(store, tenant, class, cutoff).await?;
        }
        Ok(rep)
    }

    async fn external_due(
        &self,
        store: &Store,
        tenant: &TenantId,
        class: &Arc<dyn ExternalRetention>,
        cutoff: DateTime<Utc>,
    ) -> Result<Option<u64>> {
        let mut r = store.read().await?;
        class
            .count(&mut r, tenant, cutoff, self.budget.count_cap)
            .await
    }

    pub fn policies(&self) -> &RetentionPolicies {
        &self.policies
    }

    fn steps(&self, class: DataClass) -> Vec<Step> {
        let p = &self.policies;
        let rows = |table, key, pred, params: Vec<Param>| {
            Step::Rows(RowStep {
                table,
                key,
                pred,
                params,
            })
        };
        match class {
            DataClass::RawEvents => vec![rows(
                "raw_event_buffer",
                "rowid",
                "t.expires_at <= ?2",
                vec![Param::Now],
            )],
            DataClass::Observations => p
                .observations
                .map(|age| {
                    vec![
                        rows(
                            "observations",
                            "rowid",
                            if self.age_by_write_time {
                                "t.stored_at < ?2"
                            } else {
                                "t.window_end <= ?2 AND (t.window_end < ?2 OR t.window_start < t.window_end)"
                            },
                            vec![Param::Before(age)],
                        ),
                        rows(
                            "change_records",
                            "rowid",
                            if self.age_by_write_time {
                                "t.recorded_at < ?2"
                            } else {
                                "t.ends_at < ?2"
                            },
                            vec![Param::Before(age)],
                        ),
                    ]
                })
                .unwrap_or_default(),
            DataClass::Evidence => {
                let mut s = vec![Step::EvidenceExcerpts {
                    cutoff: p.evidence.excerpt_max_age,
                    keep_active: p.evidence.keep_active_finding_excerpts,
                }];
                if let Some(age) = p.evidence.expired_record_max_age {
                    s.push(Step::EvidenceRecords { age });
                }
                if let Some(age) = p.evidence.tombstone_max_age {
                    s.push(rows(
                        "evidence_tombstones",
                        "evidence_id",
                        "t.deleted_at < ?2",
                        vec![Param::Before(age)],
                    ));
                }
                s
            }
            DataClass::Entities => p
                .entities
                .map(|age| {
                    rows(
                        "entities",
                        "rowid",
                        if self.age_by_write_time {
                            "t.stored_at < ?2"
                        } else {
                            "t.last_seen < ?2"
                        },
                        vec![Param::Before(age)],
                    )
                })
                .into_iter()
                .collect(),
            DataClass::Findings => p
                .findings
                .map(|age| {
                    rows(
                        "findings",
                        "rowid",
                        "t.closed_at IS NOT NULL AND t.closed_at < ?2 \
                         AND t.status NOT IN ('open', 'acknowledged', 'investigating') \
                         AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.tenant_id = t.tenant_id \
                           AND o.finding_id = t.finding_id AND o.state IN ('pending', 'leased')) \
                         AND NOT EXISTS (SELECT 1 FROM investigation_findings i \
                           CROSS JOIN investigations v ON v.tenant_id = i.tenant_id \
                             AND v.investigation_id = i.investigation_id \
                           WHERE i.tenant_id = t.tenant_id AND i.finding_id = t.finding_id \
                             AND v.completed_at IS NULL)",
                        vec![Param::Before(age)],
                    )
                })
                .into_iter()
                .collect(),
            DataClass::Investigations => p
                .investigations
                .map(|age| {
                    rows(
                        "investigations",
                        "rowid",
                        "t.completed_at IS NOT NULL AND t.completed_at < ?2 \
                         AND t.status IN ('completed', 'failed', 'cancelled', 'budget_exhausted')",
                        vec![Param::Before(age)],
                    )
                })
                .into_iter()
                .collect(),
            DataClass::Deliveries => p
                .deliveries
                .map(|age| {
                    rows(
                        "outbox",
                        "rowid",
                        "t.state IN ('delivered', 'dead') AND t.updated_at < ?2",
                        vec![Param::Before(age)],
                    )
                })
                .into_iter()
                .collect(),
            DataClass::ChangeFeed => p
                .change_feed
                .map(|age| {
                    rows("change_feed", "rowid", "t.recorded_at < ?2", vec![Param::Before(age)])
                })
                .into_iter()
                .collect(),
            DataClass::Usage => match p.usage {
                None => Vec::new(),
                Some(age) => vec![
                    rows("inference_usage", "rowid", "t.at < ?2", vec![Param::Before(age)]),
                    rows(
                        "inference_budget_reservations",
                        "rowid",
                        "t.state IN ('reconciled', 'kept_unknown', 'released') AND t.updated_at < ?2",
                        vec![Param::Before(age)],
                    ),
                    rows(
                        "inference_budget_totals",
                        "kind, total_key",
                        "t.kind IN ('day', 'day_hosted') AND t.total_key < ?2 AND t.held = 0",
                        vec![Param::DayBefore(age)],
                    ),
                    rows(
                        "rate_counters",
                        "counter_key, window_start",
                        "t.window_end <= ?2",
                        vec![Param::Before(age)],
                    ),
                    rows(
                        "metric_counters",
                        "counter_key, bucket_start",
                        "t.bucket_start < ?2",
                        vec![Param::Before(age)],
                    ),
                ],
            },
            DataClass::Audit => p
                .audit
                .max_age
                .map(|age| Step::Audit {
                    age,
                    keep_min: p.audit.keep_min_records,
                })
                .into_iter()
                .collect(),
            DataClass::ProcessedIds => vec![rows(
                "processed_ids",
                "rowid",
                "t.expires_at <= ?2 AND t.first_seen_at <= ?3",
                vec![Param::Now, Param::Before(p.processed_ids.min_horizon)],
            )],
            DataClass::Kv => {
                let mut s = vec![rows(
                    "kv_state",
                    "namespace, key",
                    "t.expires_at IS NOT NULL AND t.expires_at <= ?2",
                    vec![Param::Now],
                )];
                for (ns, r) in &p.kv_namespaces {
                    if let Some(age) = r.max_age {
                        s.push(rows(
                            "kv_state",
                            "namespace, key",
                            "t.namespace = ?2 AND t.updated_at < ?3",
                            vec![Param::Text(ns.clone()), Param::Before(age)],
                        ));
                    }
                    if let Some(keep) = r.max_entries {
                        s.push(Step::KvCap {
                            namespace: ns.clone(),
                            keep,
                        });
                    }
                }
                s
            }
            DataClass::Knowledge => vec![rows(
                "knowledge_cache",
                "rowid",
                "t.expires_at <= ?2",
                vec![Param::Now],
            )],
            DataClass::Cases => {
                let mut s = vec![rows(
                    "environment_facts",
                    "rowid",
                    "t.expires_at IS NOT NULL AND t.expires_at <= ?2",
                    vec![Param::Now],
                )];
                if let Some(age) = p.cases {
                    s.push(rows(
                        "cases",
                        "rowid",
                        "t.updated_at < ?2",
                        vec![Param::Before(age)],
                    ));
                    s.push(rows(
                        "environment_facts",
                        "rowid",
                        "t.status = 'rejected' AND t.created_at < ?2",
                        vec![Param::Before(age)],
                    ));
                }
                s
            }
        }
    }

    /// Applies the policies to `tenant` (module docs).
    pub async fn run(&self, store: &Store, tenant: &TenantId) -> Result<RetentionReport> {
        self.execute(store, tenant, false).await
    }

    /// Counts what [`RetentionEngine::run`] would delete now, without writing anything.
    pub async fn dry_run(&self, store: &Store, tenant: &TenantId) -> Result<RetentionReport> {
        self.execute(store, tenant, true).await
    }

    /// [`RetentionEngine::run`] for every tenant with stored data or an audit chain.
    pub async fn run_all(&self, store: &Store) -> Result<Vec<RetentionReport>> {
        let mut out = Vec::new();
        for t in tenants(store).await? {
            out.push(self.run(store, &t).await?);
        }
        Ok(out)
    }

    /// The persisted status of the last run per class for `tenant`.
    pub async fn status(store: &Store, tenant: &TenantId) -> Result<Vec<RetentionClassStatus>> {
        let mut r = store.read().await?;
        let rows = sqlx::query(
            "SELECT class, last_run_at, last_run_deleted, last_run_complete, total_deleted, \
               oldest_retained, backlog, backlog_capped, policy \
             FROM retention_status WHERE tenant_id = ? ORDER BY class",
        )
        .bind(tenant.as_str())
        .fetch_all(r.conn())
        .await?;
        let mut out = Vec::new();
        for row in rows {
            let Some(class) = DataClass::parse(&row.try_get::<String, _>("class")?) else {
                continue;
            };
            out.push(RetentionClassStatus {
                class,
                last_run_at: time::decode(&row.try_get::<String, _>("last_run_at")?)?,
                last_run_deleted: to_u64(row.try_get("last_run_deleted")?, "count")?,
                last_run_complete: row.try_get::<i64, _>("last_run_complete")? != 0,
                total_deleted: to_u64(row.try_get("total_deleted")?, "count")?,
                oldest_retained: row
                    .try_get::<Option<String>, _>("oldest_retained")?
                    .map(|t| time::decode(&t))
                    .transpose()?,
                backlog: to_u64(row.try_get("backlog")?, "count")?,
                backlog_capped: row.try_get::<i64, _>("backlog_capped")? != 0,
                policy: row.try_get("policy")?,
            });
        }
        Ok(out)
    }

    async fn execute(
        &self,
        store: &Store,
        tenant: &TenantId,
        dry_run: bool,
    ) -> Result<RetentionReport> {
        let began = Instant::now();
        let now = store.clock().now();
        let deadline = began + self.budget.max_run_duration;
        let mut classes = Vec::new();
        let mut audit_pruned = 0u64;
        let mut left = self.max_rows_per_run.unwrap_or(u64::MAX);
        for class in DataClass::ALL {
            let mut report = ClassReport {
                class,
                policy: self.policies.describe(class),
                deleted: 0,
                expired: 0,
                complete: true,
                backlog: 0,
                backlog_capped: false,
                oldest_retained: None,
                transactions: 0,
                max_tx_us: 0,
            };
            for step in self.steps(class) {
                if dry_run {
                    let (n, capped) = self.count(store, tenant, &step, now).await?;
                    match step {
                        Step::EvidenceExcerpts { .. } => report.expired += n,
                        _ => report.deleted += n,
                    }
                    report.backlog_capped |= capped;
                    continue;
                }
                let done = self
                    .apply(store, tenant, &step, now, deadline, &mut report, &mut left)
                    .await?;
                if let Step::Audit { .. } = step {
                    audit_pruned += report.deleted;
                }
                if !done {
                    report.complete = false;
                    let (n, capped) = self.count(store, tenant, &step, now).await?;
                    report.backlog += n;
                    report.backlog_capped |= capped;
                }
            }
            if !dry_run {
                report.oldest_retained = oldest(store, tenant, class).await?;
            }
            classes.push(report);
        }
        let mut external = Vec::new();
        for class in &self.external {
            external.push(
                self.run_external(store, tenant, class, now, deadline, dry_run, &mut left)
                    .await?,
            );
        }
        let audit_anchor;
        if !dry_run {
            let mut tx = store.begin_write_as(OWNER).await?;
            if audit_pruned > 0 {
                let anchor = AuditLog::anchor(&mut tx, tenant).await?;
                AuditLog::append(
                    &mut tx,
                    tenant,
                    NewAuditRecord::new(
                        "system:retention",
                        "audit.pruned",
                        "audit_log",
                        json!({
                            "deleted": audit_pruned,
                            "anchor_seq": anchor.as_ref().map(|a| a.seq),
                            "anchor_hash": anchor.as_ref().map(|a| a.hash.clone()),
                            "policy": self.policies.describe(DataClass::Audit),
                        }),
                    ),
                )
                .await?;
            }
            for c in &classes {
                record_status(&mut tx, tenant, c, now, None).await?;
            }
            for e in &external {
                record_status(
                    &mut tx,
                    tenant,
                    &ClassReport {
                        class: DataClass::Kv,
                        policy: canonical_json(&json!({"horizon_secs": e.horizon_secs})),
                        deleted: e.deleted,
                        expired: 0,
                        complete: e.complete,
                        backlog: e.due.unwrap_or(0),
                        backlog_capped: e
                            .due
                            .is_some_and(|d| d >= u64::from(self.budget.count_cap)),
                        oldest_retained: None,
                        transactions: e.transactions,
                        max_tx_us: e.max_tx_us,
                    },
                    now,
                    Some(&format!("external:{}", e.name)),
                )
                .await?;
            }
            audit_anchor = AuditLog::anchor(&mut tx, tenant).await?;
            tx.commit().await?;
        } else {
            let mut r = store.read().await?;
            audit_anchor = AuditLog::anchor(&mut r, tenant).await?;
        }
        let report = RetentionReport {
            tenant: tenant.to_string(),
            dry_run,
            started_at: now,
            finished_at: store.clock().now(),
            complete: classes.iter().all(|c| c.complete) && external.iter().all(|e| e.complete),
            classes,
            external,
            audit_anchor,
            duration_us: micros(began.elapsed()),
        };
        if !dry_run {
            store.record_retention(&report);
        }
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply(
        &self,
        store: &Store,
        tenant: &TenantId,
        step: &Step,
        now: DateTime<Utc>,
        deadline: Instant,
        report: &mut ClassReport,
        left: &mut u64,
    ) -> Result<bool> {
        let mut batch_size = self.budget.batch_rows;
        loop {
            if Instant::now() >= deadline || *left == 0 {
                return Ok(false);
            }
            let batch = batch_size.min(u32::try_from(*left).unwrap_or(u32::MAX));
            let expired_before = report.expired;
            let t0 = Instant::now();
            let mut tx = store.begin_write_as(OWNER).await?;
            let (n, full) = match step {
                Step::Rows(s) => {
                    let n = delete_rows(&mut tx, tenant, s, now, batch).await?;
                    (n, n >= u64::from(batch))
                }
                Step::EvidenceExcerpts {
                    cutoff,
                    keep_active,
                } => {
                    let cutoff = cutoff.map(|a| before(now, a));
                    let n = EvidenceStore::expire_lapsed_with(
                        &mut tx,
                        tenant,
                        cutoff,
                        *keep_active,
                        batch,
                    )
                    .await?;
                    report.expired += n;
                    (0, n >= u64::from(batch))
                }
                Step::EvidenceRecords { age } => {
                    let n = EvidenceStore::prune_expired_as(
                        &mut tx,
                        tenant,
                        before(now, *age),
                        batch,
                        "retention.evidence",
                    )
                    .await?;
                    (n, n >= u64::from(batch))
                }
                Step::KvCap { namespace, keep } => {
                    let n = crate::kv::KvState::prune_namespace_to_count(
                        &mut tx, tenant, namespace, *keep, batch,
                    )
                    .await?;
                    (n, n >= u64::from(batch))
                }
                Step::Audit { age, keep_min } => {
                    let p = AuditLog::prune_before(
                        &mut tx,
                        tenant,
                        before(now, *age),
                        *keep_min,
                        batch,
                        "retention.audit",
                    )
                    .await?;
                    (p.deleted, p.deleted >= u64::from(batch))
                }
            };
            tx.commit().await?;
            let took = t0.elapsed();
            report.deleted += n;
            report.transactions += 1;
            report.max_tx_us = report.max_tx_us.max(micros(took));
            *left = left.saturating_sub(n + (report.expired - expired_before));
            if !full {
                return Ok(true);
            }
            if took > self.budget.max_tx_duration {
                batch_size = (batch / 2).max(1);
            } else if took < self.budget.max_tx_duration / 4 {
                batch_size = batch.saturating_mul(2).min(self.budget.batch_rows);
            }
        }
    }

    async fn count(
        &self,
        store: &Store,
        tenant: &TenantId,
        step: &Step,
        now: DateTime<Utc>,
    ) -> Result<(u64, bool)> {
        let cap = i64::from(self.budget.count_cap);
        let mut r = store.read().await?;
        let conn = r.conn();
        let n: i64 = match step {
            Step::Rows(s) => {
                let sql = format!(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM {} t WHERE t.tenant_id = ?1 AND {} LIMIT ?{})",
                    s.table,
                    s.pred,
                    s.params.len() + 2
                );
                let mut q = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(tenant.as_str());
                for p in &s.params {
                    q = q.bind(param(now, p));
                }
                q.bind(cap).fetch_one(conn).await?
            }
            Step::EvidenceExcerpts {
                cutoff,
                keep_active,
            } => {
                let protect = if *keep_active {
                    " AND NOT EXISTS (SELECT 1 FROM finding_evidence fe CROSS JOIN findings f \
                        ON f.tenant_id = fe.tenant_id AND f.finding_id = fe.finding_id \
                      WHERE fe.tenant_id = e.tenant_id AND fe.evidence_id = e.evidence_id \
                        AND f.status IN ('open', 'acknowledged', 'investigating'))"
                } else {
                    ""
                };
                let excerpt =
                    match cutoff {
                        Some(age) => sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                            "SELECT COUNT(*) FROM (SELECT 1 FROM evidence e WHERE e.tenant_id = ?1 \
                               AND e.expired_at IS NULL AND e.retrieved_at < ?2 \
                               AND e.excerpt_bytes > 0{protect} LIMIT ?3)"
                        )))
                        .bind(tenant.as_str())
                        .bind(ts(before(now, *age)))
                        .bind(cap)
                        .fetch_one(&mut *conn)
                        .await?,
                        None => 0i64,
                    };
                let source: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM evidence WHERE tenant_id = ?1 \
                       AND expired_at IS NULL AND source_expires_at IS NOT NULL \
                       AND source_expires_at <= ?2 AND excerpt_bytes = 0 LIMIT ?3)",
                )
                .bind(tenant.as_str())
                .bind(ts(now))
                .bind(cap)
                .fetch_one(&mut *conn)
                .await?;
                (excerpt + source).min(cap)
            }
            Step::EvidenceRecords { age } => {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM evidence e WHERE e.tenant_id = ?1 \
                       AND e.expired_at IS NOT NULL AND e.expired_at < ?2 \
                       AND NOT EXISTS (SELECT 1 FROM finding_evidence fe \
                                       WHERE fe.tenant_id = ?1 AND fe.evidence_id = e.evidence_id) \
                     LIMIT ?3)",
                )
                .bind(tenant.as_str())
                .bind(ts(before(now, *age)))
                .bind(cap)
                .fetch_one(conn)
                .await?
            }
            Step::KvCap { namespace, keep } => {
                let total: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM kv_state WHERE tenant_id = ? AND namespace = ?",
                )
                .bind(tenant.as_str())
                .bind(namespace)
                .fetch_one(conn)
                .await?;
                (total - to_i64(*keep, "count")?).clamp(0, cap)
            }
            Step::Audit { age, keep_min } => {
                let anchor = AuditLog::anchor(&mut r, tenant).await?;
                let head = AuditLog::head(&mut r, tenant).await?;
                let (Some(head), base) = (head, anchor.map_or(0, |a| a.seq)) else {
                    return Ok((0, false));
                };
                let upper = head.seq.saturating_sub(*keep_min);
                if upper <= base {
                    return Ok((0, false));
                }
                let first_kept: Option<i64> = sqlx::query_scalar(
                    "SELECT MIN(seq) FROM audit_log WHERE tenant_id = ? AND seq > ? AND recorded_at >= ?",
                )
                .bind(tenant.as_str())
                .bind(to_i64(base, "seq")?)
                .bind(ts(before(now, *age)))
                .fetch_one(r.conn())
                .await?;
                let mut upto = upper;
                if let Some(k) = first_kept {
                    upto = upto.min(to_u64(k, "seq")?.saturating_sub(1));
                }
                to_i64(upto.saturating_sub(base).min(cap as u64), "count")?
            }
        };
        let n = to_u64(n, "count")?;
        Ok((n, n >= cap as u64))
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn before(now: DateTime<Utc>, age: Duration) -> DateTime<Utc> {
    chrono::Duration::from_std(age)
        .ok()
        .and_then(|a| now.checked_sub_signed(a))
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

fn param(now: DateTime<Utc>, p: &Param) -> String {
    match p {
        Param::Now => ts(now),
        Param::Text(s) => s.clone(),
        Param::Before(age) => ts(before(now, *age)),
        Param::DayBefore(age) => crate::inference::utc_day(before(now, *age)),
    }
}

async fn delete_rows(
    tx: &mut WriteTx,
    tenant: &TenantId,
    s: &RowStep,
    now: DateTime<Utc>,
    limit: u32,
) -> Result<u64> {
    let key_t = s
        .key
        .split(',')
        .map(|c| format!("t.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let target = if s.key == "rowid" {
        "rowid".to_owned()
    } else {
        format!("({})", s.key)
    };
    let outer_tenant = if s.key == "rowid" {
        "?1 = ?1 AND"
    } else {
        "tenant_id = ?1 AND"
    };
    let sql = format!(
        "DELETE FROM {table} WHERE {outer_tenant} {target} IN ( \
           SELECT {key_t} FROM {table} t WHERE t.tenant_id = ?1 AND {pred} LIMIT ?{lim})",
        table = s.table,
        pred = s.pred,
        lim = s.params.len() + 2,
    );
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(tenant.as_str());
    for p in &s.params {
        q = q.bind(param(now, p));
    }
    let done = q.bind(i64::from(limit)).execute(tx.conn()).await?;
    Ok(done.rows_affected())
}

async fn oldest(
    store: &Store,
    tenant: &TenantId,
    class: DataClass,
) -> Result<Option<DateTime<Utc>>> {
    let sql = match class {
        DataClass::RawEvents => "SELECT MIN(expires_at) FROM raw_event_buffer WHERE tenant_id = ?",
        DataClass::Observations => "SELECT MIN(window_end) FROM observations WHERE tenant_id = ?",
        DataClass::Evidence => {
            "SELECT MIN(retrieved_at) FROM evidence WHERE tenant_id = ? AND expired_at IS NULL"
        }
        DataClass::Entities => "SELECT MIN(last_seen) FROM entities WHERE tenant_id = ?",
        DataClass::Findings => {
            "SELECT MIN(closed_at) FROM findings WHERE tenant_id = ? AND closed_at IS NOT NULL"
        }
        DataClass::Investigations => {
            "SELECT MIN(completed_at) FROM investigations WHERE tenant_id = ? \
             AND completed_at IS NOT NULL"
        }
        DataClass::ChangeFeed => "SELECT MIN(recorded_at) FROM change_feed WHERE tenant_id = ?",
        DataClass::Usage => "SELECT MIN(at) FROM inference_usage WHERE tenant_id = ?",
        DataClass::Audit => {
            "SELECT recorded_at FROM audit_log WHERE tenant_id = ? ORDER BY seq LIMIT 1"
        }
        DataClass::ProcessedIds => "SELECT MIN(expires_at) FROM processed_ids WHERE tenant_id = ?",
        DataClass::Cases => "SELECT MIN(updated_at) FROM cases WHERE tenant_id = ?",
        DataClass::Deliveries | DataClass::Kv | DataClass::Knowledge => return Ok(None),
    };
    let mut r = store.read().await?;
    let v: Option<Option<String>> = sqlx::query_scalar(sql)
        .bind(tenant.as_str())
        .fetch_optional(r.conn())
        .await?;
    v.flatten().map(|t| time::decode(&t)).transpose()
}

async fn record_status(
    tx: &mut WriteTx,
    tenant: &TenantId,
    c: &ClassReport,
    now: DateTime<Utc>,
    class_name: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO retention_status (tenant_id, class, last_run_at, last_run_deleted, \
           last_run_complete, total_deleted, oldest_retained, backlog, backlog_capped, policy) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?6, ?7, ?8, ?9) \
         ON CONFLICT (tenant_id, class) DO UPDATE SET last_run_at = ?3, last_run_deleted = ?4, \
           last_run_complete = ?5, total_deleted = total_deleted + ?4, oldest_retained = ?6, \
           backlog = ?7, backlog_capped = ?8, policy = ?9",
    )
    .bind(tenant.as_str())
    .bind(class_name.unwrap_or(c.class.as_str()))
    .bind(ts(now))
    .bind(to_i64(c.deleted, "count")?)
    .bind(i64::from(c.complete))
    .bind(c.oldest_retained.map(ts))
    .bind(to_i64(c.backlog, "count")?)
    .bind(i64::from(c.backlog_capped))
    .bind(&c.policy)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Tenants with stored data or an audit chain.
pub async fn tenants(store: &Store) -> Result<Vec<TenantId>> {
    let mut r = store.read().await?;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM storage_usage WHERE rows > 0 \
         UNION SELECT tenant_id FROM audit_heads \
         UNION SELECT tenant_id FROM config_revisions \
         ORDER BY 1",
    )
    .fetch_all(r.conn())
    .await?;
    ids.into_iter()
        .map(|t| TenantId::new(t).map_err(|e| StateError::Corrupt(e.to_string())))
        .collect()
}

/// Options for [`purge_tenant`] and [`purge_entity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeOptions {
    pub requested_by: String,
    pub reason: String,
    pub include_audit: bool,
    pub include_derived: bool,
    pub batch_rows: u32,
    pub max_duration: Duration,
}

impl Default for PurgeOptions {
    fn default() -> Self {
        Self {
            requested_by: "operator".into(),
            reason: String::new(),
            include_audit: false,
            include_derived: false,
            batch_rows: 500,
            max_duration: Duration::from_secs(30),
        }
    }
}

/// Result of a purge call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeReport {
    pub purge_id: String,
    pub tenant: String,
    pub kind: String,
    pub complete: bool,
    pub deleted: BTreeMap<String, u64>,
    /// What was deliberately not deleted, and why.
    pub retained: Vec<String>,
    pub audit_anchor: Option<AuditAnchor>,
}

const TENANT_TABLES: &[&str] = &[
    "raw_event_buffer",
    "observation_entities",
    "observations",
    "change_record_targets",
    "change_records",
    "case_keys",
    "cases",
    "environment_facts",
    "case_settings",
    "knowledge_index",
    "knowledge_records",
    "knowledge_cache",
    "knowledge_sources",
    "incident_keys",
    "incident_members",
    "incidents",
    "incident_settings",
    "finding_feedback_detectors",
    "finding_feedback",
    "finding_evidence",
    "finding_external_refs",
    "finding_entities",
    "finding_revisions",
    "outbox",
    "findings",
    "escalation_attempts",
    "escalations",
    "investigation_operator_requests",
    "investigation_steps",
    "investigation_entities",
    "investigation_findings",
    "investigations",
    "evidence",
    "evidence_tombstones",
    "entity_relationships",
    "entity_aliases",
    "entities",
    "change_feed",
    "change_feed_heads",
    "inference_usage",
    "inference_budget_reservation_scopes",
    "inference_budget_reservations",
    "inference_budget_totals",
    "rate_counters",
    "metric_counters",
    "processed_ids",
    "checkpoints",
    "kv_state",
    "kv_namespaces",
    "sessions",
    "service_tokens",
    "users",
    "retention_status",
];

const TENANT_RETAINED: &[&str] = &[
    "config_revisions: append-only configuration history (a trigger forbids deletion); holds \
     configuration, not telemetry",
    "audit_heads and audit_anchors: the chain's head and anchor (sequence number, hash, time) so \
     the chain stays verifiable; the purge itself is recorded as the next audit record",
    "data_purges: the record that this purge happened",
];

/// Deletes all of `tenant`'s data, in bounded batches (resumable: call again until `complete`).
pub async fn purge_tenant(
    store: &Store,
    tenant: &TenantId,
    opts: &PurgeOptions,
) -> Result<PurgeReport> {
    let began = Instant::now();
    let deadline = began + opts.max_duration;
    let batch = opts.batch_rows.max(1);
    let purge_id = start_purge(store, tenant, "tenant", tenant.as_str(), opts).await?;
    let mut deleted: BTreeMap<String, u64> = load_counts(store, &purge_id).await?;
    let mut complete = true;
    let mut tables: Vec<String> = TENANT_TABLES.iter().map(|t| (*t).to_owned()).collect();
    for t in tenant_tables(store).await? {
        if !tables.contains(&t) && !is_kept_table(&t) {
            tables.push(t);
        }
    }
    'tables: for table in &tables {
        let key = primary_key(store, table).await?;
        loop {
            if Instant::now() >= deadline {
                complete = false;
                break 'tables;
            }
            let mut tx = store.begin_write_as(OWNER).await?;
            let outer = if key == "rowid" {
                "?1 = ?1"
            } else {
                "tenant_id = ?1"
            };
            let sql = format!(
                "DELETE FROM {table} WHERE {outer} AND ({key}) IN ( \
                   SELECT {key} FROM {table} WHERE tenant_id = ?1 LIMIT ?2)"
            );
            let n = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(tenant.as_str())
                .bind(i64::from(batch))
                .execute(tx.conn())
                .await?
                .rows_affected();
            *deleted.entry(table.clone()).or_default() += n;
            save_counts(&mut tx, &purge_id, &deleted).await?;
            tx.commit().await?;
            if n < u64::from(batch) {
                break;
            }
        }
    }
    let mut retained: Vec<String> = TENANT_RETAINED.iter().map(|s| (*s).to_owned()).collect();
    if complete && opts.include_audit {
        loop {
            if Instant::now() >= deadline {
                complete = false;
                break;
            }
            let mut tx = store.begin_write_as(OWNER).await?;
            let p = AuditLog::prune_before(
                &mut tx,
                tenant,
                // Every record (the stored text form must stay four-digit-year comparable).
                DateTime::<Utc>::from_timestamp(253_402_300_799, 0).expect("9999-12-31T23:59:59Z"),
                0,
                batch,
                &format!("purge:{purge_id}"),
            )
            .await?;
            *deleted.entry("audit_log".into()).or_default() += p.deleted;
            save_counts(&mut tx, &purge_id, &deleted).await?;
            tx.commit().await?;
            if p.deleted < u64::from(batch) {
                break;
            }
        }
    } else if !opts.include_audit {
        retained.push("audit_log: not requested (include_audit = false)".into());
    }
    let audit_anchor = if complete {
        finish_purge(
            store,
            tenant,
            &purge_id,
            "tenant.purged",
            "tenant",
            &deleted,
        )
        .await?
    } else {
        None
    };
    Ok(PurgeReport {
        purge_id,
        tenant: tenant.to_string(),
        kind: "tenant".into(),
        complete,
        deleted,
        retained,
        audit_anchor,
    })
}

pub async fn purge_entity(
    store: &Store,
    tenant: &TenantId,
    entity_type: &str,
    entity_id: &str,
    opts: &PurgeOptions,
) -> Result<PurgeReport> {
    let began = Instant::now();
    let deadline = began + opts.max_duration;
    let batch = i64::from(opts.batch_rows.max(1));
    let digest = sha256_hex(format!("entity\0{entity_type}\0{entity_id}").as_bytes());
    let purge_id = start_purge(store, tenant, "entity", &digest, opts).await?;
    let mut deleted = load_counts(store, &purge_id).await?;
    let mut complete = true;
    let policy = format!("purge:{purge_id}");

    let mut passes: Vec<(&str, &str, &str)> =
        vec![("observations", "observation_entities", "observation_id")];
    if opts.include_derived {
        passes.push(("findings", "finding_entities", "finding_id"));
        passes.push((
            "investigations",
            "investigation_entities",
            "investigation_id",
        ));
    }
    'passes: for (parent, index, id_col) in passes {
        loop {
            if Instant::now() >= deadline {
                complete = false;
                break 'passes;
            }
            let mut tx = store.begin_write_as(OWNER).await?;
            let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT {id_col} FROM {index} WHERE tenant_id = ? AND entity_type = ? \
                 AND entity_id = ? LIMIT ?"
            )))
            .bind(tenant.as_str())
            .bind(entity_type)
            .bind(entity_id)
            .bind(batch)
            .fetch_all(tx.conn())
            .await?;
            if ids.is_empty() {
                tx.rollback().await?;
                break;
            }
            let list =
                serde_json::to_string(&ids).map_err(|e| StateError::Corrupt(e.to_string()))?;
            let cited: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT DISTINCT j.value FROM {parent} p, json_each(p.doc, '$.evidence_refs') j \
                 WHERE p.tenant_id = ? AND p.{id_col} IN (SELECT value FROM json_each(?)) \
                   AND j.type = 'text'"
            )))
            .bind(tenant.as_str())
            .bind(&list)
            .fetch_all(tx.conn())
            .await?;
            if parent == "findings" {
                let n = sqlx::query(
                    "DELETE FROM outbox WHERE tenant_id = ? AND finding_id IN (SELECT value FROM json_each(?))",
                )
                .bind(tenant.as_str())
                .bind(&list)
                .execute(tx.conn())
                .await?
                .rows_affected();
                *deleted.entry("outbox".into()).or_default() += n;
            }
            let n = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {parent} WHERE tenant_id = ? AND {id_col} IN (SELECT value FROM json_each(?))"
            )))
            .bind(tenant.as_str())
            .bind(&list)
            .execute(tx.conn())
            .await?
            .rows_affected();
            *deleted.entry(parent.to_owned()).or_default() += n;
            if !cited.is_empty() {
                let cited = serde_json::to_string(&cited)
                    .map_err(|e| StateError::Corrupt(e.to_string()))?;
                let rowids: Vec<i64> = sqlx::query_scalar(
                    "SELECT e.rowid FROM evidence e WHERE e.tenant_id = ?1 \
                       AND e.evidence_id IN (SELECT value FROM json_each(?2)) \
                       AND NOT EXISTS (SELECT 1 FROM finding_evidence fe \
                                       WHERE fe.tenant_id = ?1 AND fe.evidence_id = e.evidence_id)",
                )
                .bind(tenant.as_str())
                .bind(&cited)
                .fetch_all(tx.conn())
                .await?;
                let n = crate::evidence::delete_with_tombstones(
                    &mut tx,
                    &rowids,
                    &policy,
                    "entity purge",
                )
                .await?;
                *deleted.entry("evidence".into()).or_default() += n;
            }
            save_counts(&mut tx, &purge_id, &deleted).await?;
            tx.commit().await?;
        }
    }
    if complete {
        let mut tx = store.begin_write_as(OWNER).await?;
        for (table, sql) in [
            (
                "entity_relationships",
                "DELETE FROM entity_relationships WHERE tenant_id = ? AND \
                 ((from_type = ?2 AND from_id = ?3) OR (to_type = ?2 AND to_id = ?3))",
            ),
            (
                "entity_aliases",
                "DELETE FROM entity_aliases WHERE tenant_id = ? AND entity_type = ?2 AND entity_id = ?3",
            ),
            (
                "entities",
                "DELETE FROM entities WHERE tenant_id = ? AND entity_type = ?2 AND entity_id = ?3",
            ),
        ] {
            let n = sqlx::query(sql)
                .bind(tenant.as_str())
                .bind(entity_type)
                .bind(entity_id)
                .execute(tx.conn())
                .await?
                .rows_affected();
            *deleted.entry(table.into()).or_default() += n;
        }
        let (cases, facts) =
            crate::cases::Cases::purge_entity(&mut tx, tenant, entity_type, entity_id).await?;
        *deleted.entry("cases".into()).or_default() += cases;
        *deleted.entry("environment_facts".into()).or_default() += facts;
        let incidents =
            crate::incidents::Incidents::purge_entity(&mut tx, tenant, entity_type, entity_id)
                .await?;
        *deleted.entry("incidents".into()).or_default() += incidents;
        save_counts(&mut tx, &purge_id, &deleted).await?;
        tx.commit().await?;
    }
    let mut retained = vec![
        "audit_log: records mentioning the entity stay (the hash chain covers them); the purge \
         record names the entity only by digest"
            .to_owned(),
        "raw_event_buffer: no entity index; events expire with the buffer TTL".to_owned(),
        "change_feed: entries expire with the change-feed retention".to_owned(),
        "change_records: operational context naming the entity stays; records expire with \
         the observations retention"
            .to_owned(),
        "kv_state: opaque to the store".to_owned(),
        "environment_facts scoped by a prefix that covers the entity (they name a group, not \
         the entity) and knowledge datasets (asset inventory rows are replaced by the next \
         load of their source)"
            .to_owned(),
    ];
    if !opts.include_derived {
        retained.push(
            "findings and investigations naming the entity (include_derived = false)".to_owned(),
        );
    }
    let audit_anchor = if complete {
        finish_purge(
            store,
            tenant,
            &purge_id,
            "entity.purged",
            &format!("entity-digest:{digest}"),
            &deleted,
        )
        .await?
    } else {
        None
    };
    Ok(PurgeReport {
        purge_id,
        tenant: tenant.to_string(),
        kind: "entity".into(),
        complete,
        deleted,
        retained,
        audit_anchor,
    })
}

/// A purge as recorded in `data_purges`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeRecord {
    pub purge_id: String,
    pub kind: String,
    pub target_digest: String,
    pub requested_by: String,
    pub reason: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub deleted: BTreeMap<String, u64>,
}

/// Every purge of `tenant`, oldest first.
pub async fn purges(store: &Store, tenant: &TenantId) -> Result<Vec<PurgeRecord>> {
    let mut r = store.read().await?;
    let rows = sqlx::query(
        "SELECT purge_id, kind, target_digest, requested_by, reason, started_at, completed_at, \
           deleted FROM data_purges WHERE tenant_id = ? ORDER BY started_at, purge_id",
    )
    .bind(tenant.as_str())
    .fetch_all(r.conn())
    .await?;
    rows.iter()
        .map(|row| -> Result<PurgeRecord> {
            Ok(PurgeRecord {
                purge_id: row.try_get("purge_id")?,
                kind: row.try_get("kind")?,
                target_digest: row.try_get("target_digest")?,
                requested_by: row.try_get("requested_by")?,
                reason: row.try_get("reason")?,
                started_at: time::decode(&row.try_get::<String, _>("started_at")?)?,
                completed_at: row
                    .try_get::<Option<String>, _>("completed_at")?
                    .map(|t| time::decode(&t))
                    .transpose()?,
                deleted: serde_json::from_str(&row.try_get::<String, _>("deleted")?)
                    .map_err(|e| StateError::Corrupt(e.to_string()))?,
            })
        })
        .collect()
}

async fn start_purge(
    store: &Store,
    tenant: &TenantId,
    kind: &str,
    digest: &str,
    opts: &PurgeOptions,
) -> Result<String> {
    let mut tx = store.begin_write_as(OWNER).await?;
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT purge_id FROM data_purges WHERE tenant_id = ? AND kind = ? AND target_digest = ? \
           AND completed_at IS NULL ORDER BY started_at LIMIT 1",
    )
    .bind(tenant.as_str())
    .bind(kind)
    .bind(digest)
    .fetch_optional(tx.conn())
    .await?;
    let id = match existing {
        Some(id) => id,
        None => {
            let now = tx.now();
            let id = new_id("prg", now);
            sqlx::query(
                "INSERT INTO data_purges (purge_id, tenant_id, kind, target_digest, requested_by, \
                   reason, started_at, deleted) VALUES (?, ?, ?, ?, ?, ?, ?, '{}')",
            )
            .bind(&id)
            .bind(tenant.as_str())
            .bind(kind)
            .bind(digest)
            .bind(&opts.requested_by)
            .bind(&opts.reason)
            .bind(ts(now))
            .execute(tx.conn())
            .await?;
            id
        }
    };
    tx.commit().await?;
    Ok(id)
}

async fn load_counts(store: &Store, purge_id: &str) -> Result<BTreeMap<String, u64>> {
    let mut r = store.read().await?;
    let doc: String = sqlx::query_scalar("SELECT deleted FROM data_purges WHERE purge_id = ?")
        .bind(purge_id)
        .fetch_one(r.conn())
        .await?;
    serde_json::from_str(&doc).map_err(|e| StateError::Corrupt(e.to_string()))
}

async fn save_counts(
    tx: &mut WriteTx,
    purge_id: &str,
    deleted: &BTreeMap<String, u64>,
) -> Result<()> {
    let doc = serde_json::to_value(deleted).map_err(|e| StateError::Corrupt(e.to_string()))?;
    sqlx::query("UPDATE data_purges SET deleted = ? WHERE purge_id = ?")
        .bind(canonical_json(&doc))
        .bind(purge_id)
        .execute(tx.conn())
        .await?;
    Ok(())
}

async fn finish_purge(
    store: &Store,
    tenant: &TenantId,
    purge_id: &str,
    action: &str,
    target: &str,
    deleted: &BTreeMap<String, u64>,
) -> Result<Option<AuditAnchor>> {
    let mut tx = store.begin_write_as(OWNER).await?;
    let now = tx.now();
    let (requested_by, reason): (String, String) =
        sqlx::query_as("SELECT requested_by, reason FROM data_purges WHERE purge_id = ?")
            .bind(purge_id)
            .fetch_one(tx.conn())
            .await?;
    AuditLog::append(
        &mut tx,
        tenant,
        NewAuditRecord::new(
            requested_by,
            action,
            target,
            json!({"purge_id": purge_id, "reason": reason, "deleted": deleted}),
        ),
    )
    .await?;
    sqlx::query("DELETE FROM storage_usage WHERE tenant_id = ? AND rows = 0")
        .bind(tenant.as_str())
        .execute(tx.conn())
        .await?;
    sqlx::query("UPDATE data_purges SET completed_at = ? WHERE purge_id = ?")
        .bind(ts(now))
        .bind(purge_id)
        .execute(tx.conn())
        .await?;
    let anchor = AuditLog::anchor(&mut tx, tenant).await?;
    tx.commit().await?;
    Ok(anchor)
}

fn is_kept_table(t: &str) -> bool {
    matches!(
        t,
        "config_revisions"
            | "audit_log"
            | "audit_heads"
            | "audit_anchors"
            | "data_purges"
            | "storage_usage"
    )
}

async fn tenant_tables(store: &Store) -> Result<Vec<String>> {
    let mut r = store.read().await?;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT m.name FROM sqlite_master m WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' \
           AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) c WHERE c.name = 'tenant_id') \
         ORDER BY m.name",
    )
    .fetch_all(r.conn())
    .await?;
    Ok(names)
}

async fn primary_key(store: &Store, table: &str) -> Result<String> {
    let mut r = store.read().await?;
    let cols: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk")
            .bind(table)
            .fetch_all(r.conn())
            .await?;
    Ok(if cols.is_empty() {
        "rowid".into()
    } else {
        cols.join(", ")
    })
}
