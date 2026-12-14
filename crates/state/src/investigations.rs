//! Investigations and their work queue.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::common::EntityRef;
use sfd_contracts::investigation::{StepOutcome, StepRecord, Trigger, WaitingReason};
use sfd_contracts::{
    EscalationId, FindingId, Investigation, InvestigationId, InvestigationStatus, TenantId,
};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{Role, check_text};
use crate::change_feed::{ChangeFeed, NewChange};
use crate::error::{Result, StateError, to_u64};
use crate::findings::enum_str;
use crate::outbox::Lease;
use crate::records::{
    SqlArg, SqlBuilder, check_tenant, from_doc, invalid, opt_ts, page_limit, parse_opt_ts, to_doc,
    ts,
};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Scheduling class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationPriority {
    Urgent,
    Routine,
}

impl InvestigationPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Urgent => "urgent",
            Self::Routine => "routine",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "urgent" => Ok(Self::Urgent),
            "routine" => Ok(Self::Routine),
            other => Err(StateError::Corrupt(format!("unknown priority {other:?}"))),
        }
    }
}

/// Storage-side state that is not part of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueState {
    pub version: u64,
    pub priority: InvestigationPriority,
    pub enqueued_at: DateTime<Utc>,
    pub not_before: Option<DateTime<Utc>>,
    pub wake_at: Option<DateTime<Utc>>,
    pub lease: Option<Lease>,
    pub attempts: u32,
    pub cancel_requested_at: Option<DateTime<Utc>>,
    pub cancel_requested_by: Option<String>,
    pub awaiting_escalation_id: Option<EscalationId>,
}

/// An investigation with its queue state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredInvestigation {
    pub investigation: Investigation,
    pub queue: QueueState,
    pub working_state: Option<Value>,
}

/// Largest accepted working state (canonical JSON), in bytes: 128 KiB (also a CHECK constraint).
pub const MAX_WORKING_STATE_BYTES: usize = 128 * 1024;

/// Largest accepted operator request detail (canonical JSON), in bytes: 4 KiB.
pub const MAX_OPERATOR_REQUEST_BYTES: usize = 4 * 1024;

/// Which investigations a worker takes ([`ClaimPolicy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ClaimClass {
    #[default]
    Any,
    UrgentOnly,
}

/// Class filter and urgent reservation for [`Investigations::claim_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClaimPolicy {
    pub class: ClaimClass,
    pub reserve_urgent: u32,
}

/// An operator request recorded while an investigation is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRequest {
    pub seq: u64,
    pub kind: String,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub detail: Value,
}

/// What [`Investigations::update_with`] writes besides the contract document.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CheckpointExtras<'a> {
    pub working_state: Option<&'a Value>,
    pub consumed_operator_requests: Option<u64>,
}

/// Active investigations per (priority, status, waiting reason), computed at read time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacklogEntry {
    pub priority: InvestigationPriority,
    pub status: InvestigationStatus,
    pub waiting_reason: Option<WaitingReason>,
    pub count: u64,
    pub oldest_enqueued_at: DateTime<Utc>,
    pub oldest_age: Duration,
}

/// [`Investigations::backlog`]: the groups and their totals per priority class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backlog {
    pub groups: Vec<BacklogEntry>,
    pub by_priority: Vec<(InvestigationPriority, u64, Duration)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreateOutcome {
    Created(StoredInvestigation),
    Existing(StoredInvestigation),
}

impl CreateOutcome {
    pub fn stored(&self) -> &StoredInvestigation {
        match self {
            Self::Created(s) | Self::Existing(s) => s,
        }
    }
}

/// Why a claim returned an investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimReason {
    Ready,
    Reclaimed,
    WaitExpired,
    Woken,
    CancelRequested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedInvestigation {
    pub stored: StoredInvestigation,
    pub lease: Lease,
    pub reason: ClaimReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimOptions {
    pub worker: String,
    pub lease_for: Duration,
    pub limit: u32,
    pub max_concurrent: u32,
    pub starvation_bound: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelOutcome {
    Requested,
    AlreadyRequested,
    AlreadyFinished,
}

/// Filters for [`Investigations::list`]; empty lists and `None` match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationFilter {
    pub statuses: Vec<InvestigationStatus>,
    pub waiting_reasons: Vec<WaitingReason>,
    pub trigger_kinds: Vec<String>,
    pub pack_ids: Vec<sfd_contracts::PackId>,
    pub finding_id: Option<FindingId>,
    pub entity: Option<EntityRef>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationCursor {
    pub created_at: DateTime<Utc>,
    pub investigation_id: InvestigationId,
}

/// Newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationPage {
    pub items: Vec<StoredInvestigation>,
    pub next: Option<InvestigationCursor>,
}

/// Investigation repository and work queue.
#[derive(Debug, Clone, Copy)]
pub struct Investigations;

const COLUMNS: &str = "doc, investigation_id, working_state, version, priority, enqueued_at, not_before, wake_at, lease_owner, \
    leased_until, attempts, cancel_requested_at, cancel_requested_by, awaiting_escalation_id, created_at";

const ACTIVE: &str = "('queued', 'running', 'waiting')";

impl Investigations {
    /// Stores a new `queued` investigation inside `tx`, audited and announced on the change feed.
    pub async fn create(
        tx: &mut WriteTx,
        tenant: &TenantId,
        investigation: &Investigation,
        priority: InvestigationPriority,
        actor: &str,
    ) -> Result<CreateOutcome> {
        check_tenant(tenant, &investigation.tenant_id)?;
        check_text("actor", actor, 128)?;
        investigation.validate().map_err(invalid)?;
        if investigation.status != InvestigationStatus::Queued {
            return Err(StateError::InvalidRecord(
                "a new investigation must be queued".into(),
            ));
        }
        if let Some(existing) = Self::get(tx, tenant, &investigation.investigation_id).await? {
            return Ok(CreateOutcome::Existing(existing));
        }
        let now = tx.now();
        sqlx::query(
            "INSERT INTO investigations (tenant_id, investigation_id, status, trigger_kind, pack_id, \
               policy_id, config_revision, version, created_at, updated_at, priority, enqueued_at, doc) \
             VALUES (?, ?, 'queued', ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(investigation.investigation_id.as_str())
        .bind(trigger_kind(&investigation.trigger))
        .bind(investigation.scope.pack_id.as_ref().map(|p| p.as_str()))
        .bind(investigation.policy_id.as_str())
        .bind(investigation.config_revision.as_str())
        .bind(ts(investigation.created_at))
        .bind(ts(investigation.updated_at))
        .bind(priority.as_str())
        .bind(ts(now))
        .bind(stored_doc(investigation)?)
        .execute(tx.conn())
        .await?;
        write_indexes(tx, tenant, investigation).await?;
        for step in &investigation.step_records {
            insert_step(tx, tenant, &investigation.investigation_id, step).await?;
        }
        announce(tx, tenant, investigation, "investigation.created").await?;
        audit(
            tx,
            tenant,
            actor,
            "investigation.created",
            investigation,
            json!({"priority": priority.as_str()}),
        )
        .await?;
        Ok(CreateOutcome::Created(
            Self::require(tx, tenant, &investigation.investigation_id).await?,
        ))
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &InvestigationId,
    ) -> Result<Option<StoredInvestigation>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM investigations WHERE tenant_id = ? AND investigation_id = ?"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(id.as_str())
            .fetch_optional(db.conn())
            .await?;
        match row {
            Some(r) => Ok(Some(decode(db, tenant, &r).await?)),
            None => Ok(None),
        }
    }

    pub async fn update(
        tx: &mut WriteTx,
        tenant: &TenantId,
        expected_version: u64,
        investigation: &Investigation,
    ) -> Result<StoredInvestigation> {
        check_tenant(tenant, &investigation.tenant_id)?;
        investigation.validate().map_err(invalid)?;
        let id = &investigation.investigation_id;
        let current = Self::require(tx, tenant, id).await?;
        if current.queue.version != expected_version {
            return Err(StateError::InvestigationVersionConflict {
                investigation_id: id.to_string(),
                expected: expected_version,
                actual: current.queue.version,
            });
        }
        let from = current.investigation.status;
        let to = investigation.status;
        if from != to && !reachable(from, to) {
            return Err(StateError::InvalidRecord(format!(
                "investigation {id}: transition {} -> {} is not allowed",
                from.as_str(),
                to.as_str()
            )));
        }
        let stored_steps = current.investigation.step_records;
        for step in &investigation.step_records {
            match stored_steps.iter().find(|s| s.seq == step.seq) {
                None => {
                    if stored_steps.last().is_some_and(|l| step.seq <= l.seq) {
                        return Err(StateError::InvalidRecord(format!(
                            "step {} is older than the last stored step",
                            step.seq
                        )));
                    }
                    insert_step(tx, tenant, id, step).await?;
                }
                Some(stored) if stored == step => {}
                Some(stored) if stored.outcome == StepOutcome::InProgress => {
                    replace_step(tx, tenant, id, step).await?;
                }
                Some(_) => {
                    return Err(StateError::InvalidRecord(format!(
                        "step {} is already finished; steps are append-only",
                        step.seq
                    )));
                }
            }
        }
        let terminal = to.is_terminal();
        sqlx::query(
            "UPDATE investigations SET status = ?, pack_id = ?, policy_id = ?, config_revision = ?, \
               waiting_reason = ?, waiting_since = ?, wait_deadline = ?, \
               awaiting_escalation_id = CASE WHEN ? = 'waiting' THEN awaiting_escalation_id ELSE NULL END, \
               version = version + 1, updated_at = ?, completed_at = ?, doc = ?, \
               lease_owner = CASE WHEN ? THEN NULL ELSE lease_owner END, \
               leased_until = CASE WHEN ? THEN NULL ELSE leased_until END, \
               wake_at = CASE WHEN ? THEN NULL ELSE wake_at END, \
               not_before = CASE WHEN ? THEN NULL ELSE not_before END \
             WHERE tenant_id = ? AND investigation_id = ? AND version = ?",
        )
        .bind(to.as_str())
        .bind(investigation.scope.pack_id.as_ref().map(|p| p.as_str()))
        .bind(investigation.policy_id.as_str())
        .bind(investigation.config_revision.as_str())
        .bind(investigation.waiting_reason.map(|r| enum_str(&r)).transpose()?)
        .bind(opt_ts(investigation.waiting_since))
        .bind(opt_ts(investigation.wait_deadline))
        .bind(to.as_str())
        .bind(ts(investigation.updated_at))
        .bind(opt_ts(investigation.completed_at))
        .bind(stored_doc(investigation)?)
        .bind(terminal)
        .bind(terminal)
        .bind(terminal)
        .bind(terminal)
        .bind(tenant.as_str())
        .bind(id.as_str())
        .bind(i64::try_from(expected_version).map_err(|_| StateError::OutOfRange("version"))?)
        .execute(tx.conn())
        .await?;
        write_indexes(tx, tenant, investigation).await?;
        if from != to {
            let kind = match to {
                InvestigationStatus::Waiting => Some("investigation.waiting"),
                InvestigationStatus::Completed => Some("investigation.completed"),
                InvestigationStatus::Failed => Some("investigation.failed"),
                InvestigationStatus::Cancelled => Some("investigation.cancelled"),
                InvestigationStatus::BudgetExhausted => Some("investigation.budget_exhausted"),
                _ => None,
            };
            if let Some(kind) = kind {
                announce(tx, tenant, investigation, kind).await?;
            }
            audit(
                tx,
                tenant,
                "orchestrator",
                "investigation.status_changed",
                investigation,
                json!({"from": from.as_str(), "to": to.as_str()}),
            )
            .await?;
        }
        Self::require(tx, tenant, id).await
    }

    pub async fn append_step(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        step: &StepRecord,
    ) -> Result<()> {
        let stored = Self::steps(tx, tenant, id).await?;
        if Self::get(tx, tenant, id).await?.is_none() {
            return Err(not_found(id));
        }
        match stored.iter().find(|s| s.seq == step.seq) {
            None if stored.last().is_none_or(|l| step.seq > l.seq) => {
                insert_step(tx, tenant, id, step).await
            }
            None => Err(StateError::InvalidRecord(format!(
                "step {} is out of order",
                step.seq
            ))),
            Some(s) if s == step => Ok(()),
            Some(s) if s.outcome == StepOutcome::InProgress => {
                replace_step(tx, tenant, id, step).await
            }
            Some(_) => Err(StateError::InvalidRecord(format!(
                "step {} is already finished",
                step.seq
            ))),
        }
    }

    /// Steps in order.
    pub async fn steps<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &InvestigationId,
    ) -> Result<Vec<StepRecord>> {
        let records: Vec<String> = sqlx::query_scalar(
            "SELECT record FROM investigation_steps WHERE tenant_id = ? AND investigation_id = ? ORDER BY seq",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_all(db.conn())
        .await?;
        records.iter().map(|r| from_doc(r, "step record")).collect()
    }

    /// Filtered listing, newest first, keyset-paginated by (created_at, id).
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
    ) -> Result<InvestigationPage> {
        Self::list_inner(db, tenant, filter, after, limit, None).await
    }

    pub async fn list_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<InvestigationPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_inner(db, tenant, filter, after, limit, Some(rank)).await
    }

    async fn list_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<InvestigationPage> {
        let limit = page_limit(limit);
        let rows = investigation_list_sql(tenant, filter, after, limit, max_rank)?
            .query()
            .fetch_all(db.conn())
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(decode(db, tenant, r).await?);
        }
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|s| InvestigationCursor {
                created_at: s.investigation.created_at,
                investigation_id: s.investigation.investigation_id.clone(),
            })
        } else {
            None
        };
        Ok(InvestigationPage { items, next })
    }

    /// Investigations whose results include this finding, newest first.
    pub async fn for_finding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        finding_id: &FindingId,
        after: Option<&InvestigationCursor>,
        limit: u32,
    ) -> Result<InvestigationPage> {
        let filter = InvestigationFilter {
            finding_id: Some(finding_id.clone()),
            ..Default::default()
        };
        Self::list(db, tenant, &filter, after, limit).await
    }

    /// Investigations whose scope includes this entity, newest first.
    pub async fn for_entity<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        after: Option<&InvestigationCursor>,
        limit: u32,
    ) -> Result<InvestigationPage> {
        let filter = InvestigationFilter {
            entity: Some(entity.clone()),
            ..Default::default()
        };
        Self::list(db, tenant, &filter, after, limit).await
    }

    /// Count per status (statuses with none are omitted).
    pub async fn counts_by_status<D: Db>(
        db: &mut D,
        tenant: &TenantId,
    ) -> Result<Vec<(InvestigationStatus, u64)>> {
        let rows = sqlx::query(
            "SELECT status, COUNT(*) AS n FROM investigations WHERE tenant_id = ? GROUP BY status",
        )
        .bind(tenant.as_str())
        .fetch_all(db.conn())
        .await?;
        let mut out = Vec::new();
        for r in rows {
            let status = parse_status(&r.try_get::<String, _>("status")?)?;
            out.push((status, to_u64(r.try_get("n")?, "count")?));
        }
        out.sort_by_key(|(s, _)| InvestigationStatus::ALL.iter().position(|x| x == s));
        Ok(out)
    }

    pub async fn counts_by_status_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<(InvestigationStatus, u64)>> {
        let rows = sqlx::query(
            "SELECT i.status AS status, COUNT(*) AS n FROM investigations i \
             WHERE i.tenant_id = ?1 AND i.classification_rank <= ?2 \
               AND NOT EXISTS (SELECT 1 FROM investigation_findings y \
                 CROSS JOIN findings g ON g.tenant_id = y.tenant_id AND g.finding_id = y.finding_id \
                 WHERE y.tenant_id = i.tenant_id AND y.investigation_id = i.investigation_id \
                   AND g.classification_rank > ?2) \
             GROUP BY i.status",
        )
        .bind(tenant.as_str())
        .bind(crate::records::clearance_rank(max))
        .fetch_all(db.conn())
        .await?;
        let mut out = Vec::new();
        for r in rows {
            let status = parse_status(&r.try_get::<String, _>("status")?)?;
            out.push((status, to_u64(r.try_get("n")?, "count")?));
        }
        out.sort_by_key(|(s, _)| InvestigationStatus::ALL.iter().position(|x| x == s));
        Ok(out)
    }

    pub async fn claim(
        tx: &mut WriteTx,
        tenant: &TenantId,
        opts: &ClaimOptions,
    ) -> Result<Vec<ClaimedInvestigation>> {
        Self::claim_with(tx, tenant, opts, &ClaimPolicy::default()).await
    }

    pub async fn claim_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        opts: &ClaimOptions,
        policy: &ClaimPolicy,
    ) -> Result<Vec<ClaimedInvestigation>> {
        check_text("worker", &opts.worker, 128)?;
        if policy.reserve_urgent > opts.max_concurrent {
            return Err(StateError::InvalidRecord(
                "reserve_urgent cannot exceed max_concurrent".into(),
            ));
        }
        let now = tx.now();
        let now_s = ts(now);
        let live = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS total, COALESCE(SUM(priority = 'routine'), 0) AS routine \
             FROM investigations WHERE tenant_id = ? AND status IN {ACTIVE} \
               AND lease_owner IS NOT NULL AND leased_until > ?"
        )))
        .bind(tenant.as_str())
        .bind(&now_s)
        .fetch_one(tx.conn())
        .await?;
        let live_total: i64 = live.try_get("total")?;
        let live_routine: i64 = live.try_get("routine")?;
        let mut room = i64::from(opts.max_concurrent) - live_total;
        let mut room_routine =
            i64::from(opts.max_concurrent - policy.reserve_urgent) - live_routine;
        let wanted = i64::from(page_limit(opts.limit));
        if room <= 0 || wanted <= 0 {
            return Ok(Vec::new());
        }
        let candidates = if policy.reserve_urgent == 0 {
            room.min(wanted)
        } else {
            i64::from(crate::records::MAX_PAGE_SIZE)
        };
        let urgent_only = policy.class == ClaimClass::UrgentOnly;
        let sql = format!(
            "SELECT investigation_id, status, priority, lease_owner, cancel_requested_at, wait_deadline \
             FROM investigations \
             WHERE tenant_id = ?1 AND status IN {ACTIVE} \
               AND (?5 = 0 OR priority = 'urgent') \
               AND (lease_owner IS NULL OR leased_until <= ?2) \
               AND (lease_owner IS NOT NULL \
                    OR cancel_requested_at IS NOT NULL \
                    OR (status IN ('queued', 'running') AND (not_before IS NULL OR not_before <= ?2)) \
                    OR (status = 'waiting' AND ((wait_deadline IS NOT NULL AND wait_deadline <= ?2) \
                                                OR (wake_at IS NOT NULL AND wake_at <= ?2)))) \
             ORDER BY CASE WHEN priority = 'urgent' OR enqueued_at <= ?3 THEN 0 ELSE 1 END, \
                      enqueued_at, investigation_id \
             LIMIT ?4"
        );
        let candidates = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(&now_s)
            .bind(ts(now - opts.starvation_bound))
            .bind(candidates)
            .bind(i64::from(urgent_only))
            .fetch_all(tx.conn())
            .await?;
        let mut rows = Vec::new();
        for r in candidates {
            if rows.len() as i64 >= wanted || room <= 0 {
                break;
            }
            let routine = r.try_get::<String, _>("priority")? == "routine";
            if routine && room_routine <= 0 {
                continue;
            }
            room -= 1;
            if routine {
                room_routine -= 1;
            }
            rows.push(r);
        }
        let until = now + opts.lease_for;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: String = r.try_get("investigation_id")?;
            let status: String = r.try_get("status")?;
            let had_lease = r.try_get::<Option<String>, _>("lease_owner")?.is_some();
            let cancel = r
                .try_get::<Option<String>, _>("cancel_requested_at")?
                .is_some();
            let deadline = parse_opt_ts(r.try_get("wait_deadline")?)?;
            let reason = if had_lease {
                ClaimReason::Reclaimed
            } else if cancel {
                ClaimReason::CancelRequested
            } else if status == "waiting" && deadline.is_some_and(|d| d <= now) {
                ClaimReason::WaitExpired
            } else if status == "waiting" {
                ClaimReason::Woken
            } else {
                ClaimReason::Ready
            };
            let attempts: i64 = sqlx::query_scalar(
                "UPDATE investigations SET lease_owner = ?, leased_until = ?, attempts = attempts + 1, \
                   wake_at = NULL, not_before = NULL \
                 WHERE tenant_id = ? AND investigation_id = ? RETURNING attempts",
            )
            .bind(&opts.worker)
            .bind(ts(until))
            .bind(tenant.as_str())
            .bind(&id)
            .fetch_one(tx.conn())
            .await?;
            let id = InvestigationId::new(id).map_err(|e| StateError::Corrupt(e.to_string()))?;
            let lease = Lease {
                worker: opts.worker.clone(),
                attempt: u32::try_from(attempts)
                    .map_err(|_| StateError::Corrupt("attempts".into()))?,
                leased_until: until,
            };
            out.push(ClaimedInvestigation {
                stored: Self::require(tx, tenant, &id).await?,
                lease,
                reason,
            });
        }
        Ok(out)
    }

    /// Extends a held lease.
    pub async fn renew(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        lease: &Lease,
        extend_to: DateTime<Utc>,
    ) -> Result<Lease> {
        let now = tx.now();
        held(tx, tenant, id, lease).await?;
        if extend_to <= now {
            return Err(StateError::InvalidRecord(
                "a lease can only be extended into the future".into(),
            ));
        }
        sqlx::query("UPDATE investigations SET leased_until = ? WHERE tenant_id = ? AND investigation_id = ?")
            .bind(ts(extend_to))
            .bind(tenant.as_str())
            .bind(id.as_str())
            .execute(tx.conn())
            .await?;
        Ok(Lease {
            leased_until: extend_to,
            ..lease.clone()
        })
    }

    pub async fn release(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        lease: &Lease,
        not_before: Option<DateTime<Utc>>,
    ) -> Result<()> {
        held(tx, tenant, id, lease).await?;
        sqlx::query(
            "UPDATE investigations SET lease_owner = NULL, leased_until = NULL, not_before = ? \
             WHERE tenant_id = ? AND investigation_id = ?",
        )
        .bind(opt_ts(not_before))
        .bind(tenant.as_str())
        .bind(id.as_str())
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    pub async fn wake(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE investigations SET wake_at = CASE WHEN wake_at IS NULL OR wake_at > ?1 THEN ?1 ELSE wake_at END \
             WHERE tenant_id = ?2 AND investigation_id = ?3 AND status IN {ACTIVE}"
        )))
        .bind(ts(at))
        .bind(tenant.as_str())
        .bind(id.as_str())
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn await_escalation(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        escalation_id: &EscalationId,
    ) -> Result<()> {
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE investigations SET awaiting_escalation_id = ? WHERE tenant_id = ? AND investigation_id = ? \
               AND status IN {ACTIVE}"
        )))
        .bind(escalation_id.as_str())
        .bind(tenant.as_str())
        .bind(id.as_str())
        .execute(tx.conn())
        .await?;
        if done.rows_affected() == 0 {
            return Err(not_found(id));
        }
        Ok(())
    }

    /// Requests cancellation, audited.
    pub async fn request_cancel(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        actor: &str,
    ) -> Result<CancelOutcome> {
        check_text("actor", actor, 128)?;
        let stored = Self::require(tx, tenant, id).await?;
        if stored.investigation.status.is_terminal() {
            return Ok(CancelOutcome::AlreadyFinished);
        }
        if stored.queue.cancel_requested_at.is_some() {
            return Ok(CancelOutcome::AlreadyRequested);
        }
        let now = tx.now();
        sqlx::query(
            "UPDATE investigations SET cancel_requested_at = ?1, cancel_requested_by = ?2, wake_at = ?1 \
             WHERE tenant_id = ?3 AND investigation_id = ?4",
        )
        .bind(ts(now))
        .bind(actor)
        .bind(tenant.as_str())
        .bind(id.as_str())
        .execute(tx.conn())
        .await?;
        audit(
            tx,
            tenant,
            actor,
            "investigation.cancel_requested",
            &stored.investigation,
            json!({}),
        )
        .await?;
        Ok(CancelOutcome::Requested)
    }

    /// Cheap check for a running worker.
    pub async fn is_cancel_requested<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &InvestigationId,
    ) -> Result<bool> {
        let v: Option<Option<String>> = sqlx::query_scalar(
            "SELECT cancel_requested_at FROM investigations WHERE tenant_id = ? AND investigation_id = ?",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_optional(db.conn())
        .await?;
        Ok(v.flatten().is_some())
    }

    pub async fn update_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        expected_version: u64,
        investigation: &Investigation,
        lease: &Lease,
        extras: &CheckpointExtras<'_>,
    ) -> Result<StoredInvestigation> {
        let id = &investigation.investigation_id;
        held(tx, tenant, id, lease).await?;
        let working = match extras.working_state {
            None => None,
            Some(Value::Null) => Some(None),
            Some(v) => Some(Some(crate::records::check_opaque_json(
                v,
                MAX_WORKING_STATE_BYTES,
                "working state",
            )?)),
        };
        Self::update(tx, tenant, expected_version, investigation).await?;
        if let Some(w) = working {
            sqlx::query("UPDATE investigations SET working_state = ? WHERE tenant_id = ? AND investigation_id = ?")
                .bind(w)
                .bind(tenant.as_str())
                .bind(id.as_str())
                .execute(tx.conn())
                .await?;
        }
        if let Some(upto) = extras.consumed_operator_requests {
            sqlx::query(
                "DELETE FROM investigation_operator_requests WHERE tenant_id = ? AND investigation_id = ? AND seq <= ?",
            )
            .bind(tenant.as_str())
            .bind(id.as_str())
            .bind(i64::try_from(upto).map_err(|_| StateError::OutOfRange("seq"))?)
            .execute(tx.conn())
            .await?;
        }
        Self::require(tx, tenant, id).await
    }

    pub async fn add_operator_request(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
        kind: &str,
        requested_by: &str,
        detail: &Value,
    ) -> Result<OperatorRequest> {
        crate::auth::check_dotted("kind", kind)?;
        check_text("requested_by", requested_by, 128)?;
        let detail_text = crate::records::check_opaque_json(
            detail,
            MAX_OPERATOR_REQUEST_BYTES,
            "operator request detail",
        )?;
        let stored = Self::require(tx, tenant, id).await?;
        if stored.investigation.status.is_terminal() {
            return Err(StateError::InvalidRecord(format!(
                "investigation {id} is already finished"
            )));
        }
        let now = tx.now();
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO investigation_operator_requests \
               (tenant_id, investigation_id, seq, kind, requested_by, requested_at, detail) \
             VALUES (?1, ?2, (SELECT COALESCE(MAX(seq), 0) + 1 FROM investigation_operator_requests \
                              WHERE tenant_id = ?1 AND investigation_id = ?2), ?3, ?4, ?5, ?6) \
             RETURNING seq",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .bind(kind)
        .bind(requested_by)
        .bind(ts(now))
        .bind(detail_text)
        .fetch_one(tx.conn())
        .await?;
        Self::wake(tx, tenant, id, now).await?;
        audit(
            tx,
            tenant,
            requested_by,
            "investigation.operator_request",
            &stored.investigation,
            json!({"kind": kind}),
        )
        .await?;
        Ok(OperatorRequest {
            seq: to_u64(seq, "seq")?,
            kind: kind.to_owned(),
            requested_by: requested_by.to_owned(),
            requested_at: now,
            detail: detail.clone(),
        })
    }

    /// Pending operator requests, oldest first.
    pub async fn operator_requests<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &InvestigationId,
    ) -> Result<Vec<OperatorRequest>> {
        let rows = sqlx::query(
            "SELECT seq, kind, requested_by, requested_at, detail FROM investigation_operator_requests \
             WHERE tenant_id = ? AND investigation_id = ? ORDER BY seq LIMIT 1000",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_all(db.conn())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(OperatorRequest {
                    seq: to_u64(r.try_get("seq")?, "seq")?,
                    kind: r.try_get("kind")?,
                    requested_by: r.try_get("requested_by")?,
                    requested_at: time::decode(&r.try_get::<String, _>("requested_at")?)?,
                    detail: from_doc(&r.try_get::<String, _>("detail")?, "operator request")?,
                })
            })
            .collect()
    }

    pub async fn backlog<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Backlog> {
        let now = db.now();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT priority, status, waiting_reason, COUNT(*) AS n, MIN(enqueued_at) AS oldest \
             FROM investigations WHERE tenant_id = ? AND status IN {ACTIVE} \
             GROUP BY priority, status, waiting_reason"
        )))
        .bind(tenant.as_str())
        .fetch_all(db.conn())
        .await?;
        let mut groups = Vec::with_capacity(rows.len());
        for r in rows {
            let oldest = time::decode(&r.try_get::<String, _>("oldest")?)?;
            groups.push(BacklogEntry {
                priority: InvestigationPriority::parse(&r.try_get::<String, _>("priority")?)?,
                status: parse_status(&r.try_get::<String, _>("status")?)?,
                waiting_reason: r
                    .try_get::<Option<String>, _>("waiting_reason")?
                    .map(|w| from_doc::<WaitingReason>(&format!("\"{w}\""), "waiting reason"))
                    .transpose()?,
                count: to_u64(r.try_get("n")?, "count")?,
                oldest_enqueued_at: oldest,
                oldest_age: now - oldest,
            });
        }
        let rank = |p: InvestigationPriority| matches!(p, InvestigationPriority::Routine);
        groups.sort_by_key(|g| {
            (
                rank(g.priority),
                InvestigationStatus::ALL.iter().position(|s| *s == g.status),
                g.waiting_reason.map(|w| enum_str(&w).unwrap_or_default()),
            )
        });
        let mut by_priority: Vec<(InvestigationPriority, u64, Duration)> = Vec::new();
        for g in &groups {
            match by_priority.iter_mut().find(|(p, _, _)| *p == g.priority) {
                Some(slot) => {
                    slot.1 += g.count;
                    slot.2 = slot.2.max(g.oldest_age);
                }
                None => by_priority.push((g.priority, g.count, g.oldest_age)),
            }
        }
        Ok(Backlog {
            groups,
            by_priority,
        })
    }

    pub async fn delete_finished_before(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM investigations WHERE rowid IN ( \
               SELECT rowid FROM investigations WHERE tenant_id = ? AND completed_at IS NOT NULL \
                 AND completed_at < ? AND status IN ('completed', 'failed', 'cancelled', 'budget_exhausted') LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    async fn require(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &InvestigationId,
    ) -> Result<StoredInvestigation> {
        Self::get(tx, tenant, id)
            .await?
            .ok_or_else(|| not_found(id))
    }
}

/// The listing query: only the filters present become predicates (fixed fragments, values bound).
pub(crate) fn investigation_list_sql(
    tenant: &TenantId,
    filter: &InvestigationFilter,
    after: Option<&InvestigationCursor>,
    limit: u32,
    max_rank: Option<i64>,
) -> Result<SqlBuilder> {
    let t = || SqlArg::Text(tenant.as_str().to_owned());
    let cols = COLUMNS
        .split(',')
        .map(|c| format!("i.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let mut q = if let Some(f) = &filter.finding_id {
        let mut q = SqlBuilder::new(&format!(
            "SELECT {cols} FROM investigation_findings x CROSS JOIN investigations i \
             ON i.tenant_id = x.tenant_id AND i.investigation_id = x.investigation_id \
             WHERE x.tenant_id = ? AND x.finding_id = ? AND i.tenant_id = ?"
        ));
        q.push("", [t(), SqlArg::Text(f.to_string()), t()]);
        q
    } else if let Some(e) = &filter.entity {
        let mut q = SqlBuilder::new(&format!(
            "SELECT {cols} FROM investigation_entities x CROSS JOIN investigations i \
             ON i.tenant_id = x.tenant_id AND i.investigation_id = x.investigation_id \
             WHERE x.tenant_id = ? AND x.entity_type = ? AND x.entity_id = ? AND i.tenant_id = ?"
        ));
        q.push(
            "",
            [
                t(),
                SqlArg::Text(e.entity_type.to_string()),
                SqlArg::Text(e.id.to_string()),
                t(),
            ],
        );
        q
    } else {
        let mut q = SqlBuilder::new(&format!(
            "SELECT {cols} FROM investigations i WHERE i.tenant_id = ?"
        ));
        q.push("", [t()]);
        q
    };
    q.and_in(
        "i.status",
        filter
            .statuses
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect(),
        false,
    );
    q.and_in(
        "i.waiting_reason",
        filter
            .waiting_reasons
            .iter()
            .map(enum_str)
            .collect::<Result<Vec<_>>>()?,
        false,
    );
    q.and_in("i.trigger_kind", filter.trigger_kinds.clone(), false);
    q.and_in(
        "i.pack_id",
        filter.pack_ids.iter().map(|p| p.to_string()).collect(),
        false,
    );
    if let (Some(_), Some(e)) = (&filter.finding_id, &filter.entity) {
        q.push(
            " AND i.investigation_id IN (SELECT investigation_id FROM investigation_entities \
               WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?)",
            [
                t(),
                SqlArg::Text(e.entity_type.to_string()),
                SqlArg::Text(e.id.to_string()),
            ],
        );
    }
    if let Some(from) = filter.from {
        q.push(" AND i.created_at >= ?", [SqlArg::Text(ts(from))]);
    }
    if let Some(to) = filter.to {
        q.push(" AND i.created_at < ?", [SqlArg::Text(ts(to))]);
    }
    if let Some(r) = max_rank {
        // Its own classification, and that of every finding it produced (an investigation of a
        // withheld finding must not reveal it).
        q.push(
            " AND i.classification_rank <= ? AND NOT EXISTS (SELECT 1 FROM investigation_findings y \
               CROSS JOIN findings g ON g.tenant_id = y.tenant_id AND g.finding_id = y.finding_id \
               WHERE y.tenant_id = i.tenant_id AND y.investigation_id = i.investigation_id \
                 AND g.classification_rank > ?)",
            [SqlArg::Int(r), SqlArg::Int(r)],
        );
    }
    if let Some(c) = after {
        q.push(
            " AND (i.created_at, i.investigation_id) < (?, ?)",
            [
                SqlArg::Text(ts(c.created_at)),
                SqlArg::Text(c.investigation_id.to_string()),
            ],
        );
    }
    q.push(
        " ORDER BY i.created_at DESC, i.investigation_id DESC LIMIT ?",
        [SqlArg::Int(i64::from(limit) + 1)],
    );
    Ok(q)
}

fn not_found(id: &InvestigationId) -> StateError {
    StateError::NotFound {
        kind: "investigation",
        id: id.to_string(),
    }
}

async fn held(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &InvestigationId,
    lease: &Lease,
) -> Result<()> {
    let stored = Investigations::get(tx, tenant, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    let ok = !stored.investigation.status.is_terminal()
        && stored.queue.attempts == lease.attempt
        && stored
            .queue
            .lease
            .as_ref()
            .is_some_and(|l| l.worker == lease.worker);
    if ok {
        Ok(())
    } else {
        Err(StateError::LeaseLost {
            event_id: id.to_string(),
            worker: lease.worker.clone(),
            attempt: lease.attempt,
        })
    }
}

pub(crate) fn trigger_kind(t: &Trigger) -> &'static str {
    match t {
        Trigger::Observation { .. } => "observation",
        Trigger::ExternalAlert { .. } => "external_alert",
        Trigger::Schedule { .. } => "schedule",
        Trigger::Manual { .. } => "manual",
    }
}

fn reachable(from: InvestigationStatus, to: InvestigationStatus) -> bool {
    let mut seen = vec![from];
    let mut i = 0;
    while i < seen.len() {
        let cur = seen[i];
        for next in InvestigationStatus::ALL {
            if cur.can_transition_to(next) && !seen.contains(&next) {
                if next == to {
                    return true;
                }
                seen.push(next);
            }
        }
        i += 1;
    }
    false
}

fn parse_status(s: &str) -> Result<InvestigationStatus> {
    InvestigationStatus::ALL
        .into_iter()
        .find(|x| x.as_str() == s)
        .ok_or_else(|| StateError::Corrupt(format!("unknown investigation status {s:?}")))
}

fn stored_doc(i: &Investigation) -> Result<String> {
    let mut copy = i.clone();
    copy.step_records.clear();
    to_doc(&copy)
}

async fn decode<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    r: &SqliteRow,
) -> Result<StoredInvestigation> {
    let id: String = r.try_get("investigation_id")?;
    // A document this build cannot read (e.g. an enum value from a newer build) fails this record
    // with a clear error naming it; nothing is guessed.
    let mut investigation: Investigation =
        from_doc(&r.try_get::<String, _>("doc")?, "investigation")
            .map_err(|e| StateError::Corrupt(format!("investigation {id}: {e}")))?;
    check_tenant(tenant, &investigation.tenant_id)?;
    let working_state = r
        .try_get::<Option<String>, _>("working_state")?
        .map(|w| from_doc::<Value>(&w, "working state"))
        .transpose()?;
    investigation.step_records =
        Investigations::steps(db, tenant, &investigation.investigation_id).await?;
    let attempts = u32::try_from(r.try_get::<i64, _>("attempts")?)
        .map_err(|_| StateError::Corrupt("attempts".into()))?;
    let lease = match (
        r.try_get::<Option<String>, _>("lease_owner")?,
        parse_opt_ts(r.try_get("leased_until")?)?,
    ) {
        (Some(worker), Some(leased_until)) => Some(Lease {
            worker,
            attempt: attempts,
            leased_until,
        }),
        _ => None,
    };
    Ok(StoredInvestigation {
        investigation,
        working_state,
        queue: QueueState {
            version: to_u64(r.try_get("version")?, "version")?,
            priority: InvestigationPriority::parse(&r.try_get::<String, _>("priority")?)?,
            enqueued_at: time::decode(&r.try_get::<String, _>("enqueued_at")?)?,
            not_before: parse_opt_ts(r.try_get("not_before")?)?,
            wake_at: parse_opt_ts(r.try_get("wake_at")?)?,
            lease,
            attempts,
            cancel_requested_at: parse_opt_ts(r.try_get("cancel_requested_at")?)?,
            cancel_requested_by: r.try_get("cancel_requested_by")?,
            awaiting_escalation_id: r
                .try_get::<Option<String>, _>("awaiting_escalation_id")?
                .map(EscalationId::new)
                .transpose()
                .map_err(|e| StateError::Corrupt(e.to_string()))?,
        },
    })
}

async fn insert_step(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &InvestigationId,
    s: &StepRecord,
) -> Result<()> {
    if s.seq == 0 {
        return Err(StateError::InvalidRecord("step seq starts at 1".into()));
    }
    sqlx::query(
        "INSERT INTO investigation_steps (tenant_id, investigation_id, seq, kind, outcome, started_at, \
           finished_at, provider_id, model, tool, escalation_id, attempt_id, input_tokens, output_tokens, record) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(tenant.as_str())
    .bind(id.as_str())
    .bind(i64::from(s.seq))
    .bind(enum_str(&s.kind)?)
    .bind(enum_str(&s.outcome)?)
    .bind(ts(s.started_at))
    .bind(opt_ts(s.finished_at))
    .bind(s.model.as_ref().map(|m| m.provider_id.as_str()))
    .bind(s.model.as_ref().map(|m| m.model.as_str()))
    .bind(s.tool.as_ref().map(|t| t.as_str()))
    .bind(s.escalation_id.as_ref().map(|e| e.as_str()))
    .bind(s.attempt_id.as_ref().map(|a| a.as_str()))
    .bind(s.usage.map(|u| i64::try_from(u.input_tokens).unwrap_or(i64::MAX)))
    .bind(s.usage.map(|u| i64::try_from(u.output_tokens).unwrap_or(i64::MAX)))
    .bind(to_doc(s)?)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn replace_step(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &InvestigationId,
    s: &StepRecord,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM investigation_steps WHERE tenant_id = ? AND investigation_id = ? AND seq = ?",
    )
    .bind(tenant.as_str())
    .bind(id.as_str())
    .bind(i64::from(s.seq))
    .execute(tx.conn())
    .await?;
    insert_step(tx, tenant, id, s).await
}

async fn write_indexes(tx: &mut WriteTx, tenant: &TenantId, i: &Investigation) -> Result<()> {
    let id = i.investigation_id.as_str();
    sqlx::query("DELETE FROM investigation_entities WHERE tenant_id = ? AND investigation_id = ?")
        .bind(tenant.as_str())
        .bind(id)
        .execute(tx.conn())
        .await?;
    for e in &i.scope.entities {
        sqlx::query(
            "INSERT INTO investigation_entities (tenant_id, entity_type, entity_id, investigation_id) \
             VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(e.entity_type.as_str())
        .bind(e.id.as_str())
        .bind(id)
        .execute(tx.conn())
        .await?;
    }
    sqlx::query("DELETE FROM investigation_findings WHERE tenant_id = ? AND investigation_id = ?")
        .bind(tenant.as_str())
        .bind(id)
        .execute(tx.conn())
        .await?;
    for f in &i.result_refs {
        sqlx::query(
            "INSERT INTO investigation_findings (tenant_id, finding_id, investigation_id) VALUES (?, ?, ?) \
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(f.as_str())
        .bind(id)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

async fn announce(
    tx: &mut WriteTx,
    tenant: &TenantId,
    i: &Investigation,
    kind: &str,
) -> Result<()> {
    ChangeFeed::append_classified(
        tx,
        tenant,
        &NewChange {
            kind: kind.to_owned(),
            subject_type: "investigation".to_owned(),
            subject_id: i.investigation_id.to_string(),
            revision: None,
            pack_id: i.scope.pack_id.clone(),
            severity: None,
            status: Some(i.status.as_str().to_owned()),
            entities: i.scope.entities.clone(),
            min_role: Role::Viewer,
            detail: json!({
                "trigger_kind": trigger_kind(&i.trigger),
                "waiting_reason": i.waiting_reason.map(|r| enum_str(&r)).transpose()?,
                "incomplete_reason": i.incomplete_reason.map(|r| enum_str(&r)).transpose()?,
                "finding_ids": i.result_refs.iter().map(|f| f.as_str()).collect::<Vec<_>>(),
            }),
        },
        i.classification,
    )
    .await?;
    Ok(())
}

async fn audit(
    tx: &mut WriteTx,
    tenant: &TenantId,
    actor: &str,
    action: &str,
    i: &Investigation,
    mut detail: serde_json::Value,
) -> Result<()> {
    detail["status"] = json!(i.status.as_str());
    AuditLog::append(
        tx,
        tenant,
        NewAuditRecord::new(
            actor,
            action,
            format!("investigation/{}", i.investigation_id),
            detail,
        ),
    )
    .await?;
    Ok(())
}
