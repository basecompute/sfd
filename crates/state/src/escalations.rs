//! Model escalations: requests, decisions, operator approvals and dispatch
//! attempts.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::escalation::{
    AttemptOutcome, EscalationAttempt, EscalationDecisionKind, EscalationStatus,
};
use sfd_contracts::{
    EntityId, EntityType, EscalationDecision, EscalationId, EscalationRequest, IdempotencyKey,
    InvestigationId, PackId, ReasonCode, TenantId,
};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{Role, check_opt_text, check_text};
use crate::change_feed::{ChangeFeed, NewChange};
use crate::error::{Result, StateError, to_u64};
use crate::findings::enum_str;
use crate::investigations::Investigations;
use crate::records::{
    check_tenant, from_doc, invalid, json_list, opt_ts, page_limit, parse_opt_ts, to_doc, ts,
};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// An escalation with its decision (if any).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEscalation {
    pub request: EscalationRequest,
    pub idempotency_key: IdempotencyKey,
    pub decision: Option<EscalationDecision>,
    pub decided_by: Option<String>,
    pub pack_id: Option<PackId>,
    pub updated_at: DateTime<Utc>,
    pub extension: Option<serde_json::Value>,
}

pub const MAX_ESCALATION_EXTENSION_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestOutcome {
    Created(StoredEscalation),
    Existing(StoredEscalation),
}

impl RequestOutcome {
    pub fn stored(&self) -> &StoredEscalation {
        match self {
            Self::Created(s) | Self::Existing(s) => s,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalVerdict {
    Approve,
    Reject,
}

/// An operator's decision on an `approval_required` escalation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub verdict: ApprovalVerdict,
    pub actor: String,
    pub reason_codes: Vec<ReasonCode>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecideOutcome {
    Decided(Box<StoredEscalation>),
    /// The escalation is not awaiting approval (already decided, or never needed approval).
    NotPending {
        current: Option<EscalationDecisionKind>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalFilter {
    pub pack_ids: Vec<PackId>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationCursor {
    pub created_at: DateTime<Utc>,
    pub escalation_id: EscalationId,
}

/// Oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationPage {
    pub items: Vec<StoredEscalation>,
    pub next: Option<EscalationCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EscalationStats {
    pub requests: u64,
    pub undecided: u64,
    pub approved: u64,
    pub denied: u64,
    pub queued: u64,
    pub approval_required: u64,
    pub operator_approved: u64,
    pub operator_rejected: u64,
    pub dispatched: u64,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub denials_by_reason: Vec<(String, u64)>,
    pub pending_approvals: u64,
    pub oldest_pending_approval_age: Option<Duration>,
}

/// Escalation repository.
#[derive(Debug, Clone, Copy)]
pub struct Escalations;

const COLUMNS: &str = "escalation_id, request_doc, idempotency_key, decision_doc, decided_by, pack_id, updated_at, extension";

impl Escalations {
    /// Stores a request inside `tx`, audited as `escalation.requested`.
    pub async fn request(
        tx: &mut WriteTx,
        tenant: &TenantId,
        request: &EscalationRequest,
        key: Option<&IdempotencyKey>,
    ) -> Result<RequestOutcome> {
        check_tenant(tenant, &request.tenant_id)?;
        request.validate().map_err(invalid)?;
        let key = key.cloned().unwrap_or_else(|| request.idempotency_key());
        if let Some(existing) = Self::get_by_key(tx, tenant, &key).await? {
            return Ok(RequestOutcome::Existing(existing));
        }
        if Self::get(tx, tenant, &request.escalation_id)
            .await?
            .is_some()
        {
            return Err(StateError::InvalidRecord(format!(
                "escalation {} already exists under another idempotency key",
                request.escalation_id
            )));
        }
        let pack: Option<Option<String>> = sqlx::query_scalar(
            "SELECT pack_id FROM investigations WHERE tenant_id = ? AND investigation_id = ?",
        )
        .bind(tenant.as_str())
        .bind(request.investigation_id.as_str())
        .fetch_optional(tx.conn())
        .await?;
        let Some(pack) = pack else {
            return Err(StateError::NotFound {
                kind: "investigation",
                id: request.investigation_id.to_string(),
            });
        };
        let now = tx.now();
        sqlx::query(
            "INSERT INTO escalations (tenant_id, escalation_id, investigation_id, idempotency_key, from_stage, \
               requested_capability, origin_kind, pack_id, created_at, request_doc, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(request.escalation_id.as_str())
        .bind(request.investigation_id.as_str())
        .bind(key.as_str())
        .bind(request.from_stage.as_str())
        .bind(request.requested_capability.as_str())
        .bind(enum_str(&request.origin.kind)?)
        .bind(&pack)
        .bind(ts(request.created_at))
        .bind(to_doc(request)?)
        .bind(ts(now))
        .execute(tx.conn())
        .await?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                format!("{}:{}", enum_str(&request.origin.kind)?, request.origin.id.as_deref().unwrap_or("-")),
                "escalation.requested",
                format!("escalation/{}", request.escalation_id),
                json!({
                    "investigation_id": request.investigation_id.as_str(),
                    "from_stage": request.from_stage.as_str(),
                    "requested_capability": request.requested_capability.as_str(),
                    "reason_codes": request.reason_codes.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                }),
            ),
        )
        .await?;
        Ok(RequestOutcome::Created(
            Self::require(tx, tenant, &request.escalation_id).await?,
        ))
    }

    /// Records the policy gate's decision inside `tx`, audited.
    pub async fn record_decision(
        tx: &mut WriteTx,
        tenant: &TenantId,
        decision: &EscalationDecision,
    ) -> Result<StoredEscalation> {
        check_tenant(tenant, &decision.tenant_id)?;
        decision.validate().map_err(invalid)?;
        let stored = Self::require(tx, tenant, &decision.escalation_id).await?;
        if decision.idempotency_key != stored.idempotency_key {
            return Err(StateError::InvalidRecord(
                "decision idempotency key does not match the request".into(),
            ));
        }
        match &stored.decision {
            Some(d) if d == decision => return Ok(stored),
            Some(d) if d.decision != EscalationDecisionKind::Queued => {
                return Err(StateError::InvalidRecord(format!(
                    "escalation {} is already decided ({})",
                    decision.escalation_id,
                    enum_str(&d.decision)?
                )));
            }
            _ => {}
        }
        write_decision(tx, tenant, decision, None, false).await?;
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                format!("policy:{}", decision.policy_id),
                "escalation.decided",
                format!("escalation/{}", decision.escalation_id),
                json!({
                    "decision": enum_str(&decision.decision)?,
                    "status": decision.status.as_str(),
                    "reason_codes": decision.reason_codes.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "policy_revision": decision.policy_revision.as_str(),
                }),
            ),
        )
        .await?;
        let after = Self::require(tx, tenant, &decision.escalation_id).await?;
        if decision.decision == EscalationDecisionKind::ApprovalRequired {
            announce(tx, tenant, &after, "escalation.approval_required").await?;
        }
        Ok(after)
    }

    /// An operator approves or rejects an `approval_required` escalation, exactly once.
    pub async fn decide(
        tx: &mut WriteTx,
        tenant: &TenantId,
        escalation_id: &EscalationId,
        approval: &Approval,
    ) -> Result<DecideOutcome> {
        check_text("actor", &approval.actor, 128)?;
        check_opt_text("comment", approval.comment.as_deref(), 1000, true)?;
        let stored = Self::require(tx, tenant, escalation_id).await?;
        let Some(current) = stored.decision.clone() else {
            return Ok(DecideOutcome::NotPending { current: None });
        };
        if current.decision != EscalationDecisionKind::ApprovalRequired {
            return Ok(DecideOutcome::NotPending {
                current: Some(current.decision),
            });
        }
        let now = tx.now();
        let mut next = current;
        next.decided_at = now;
        for code in &approval.reason_codes {
            if !next.reason_codes.contains(code) {
                next.reason_codes.push(code.clone());
            }
        }
        match approval.verdict {
            ApprovalVerdict::Approve => next.decision = EscalationDecisionKind::Approved,
            ApprovalVerdict::Reject => {
                if approval.reason_codes.is_empty() {
                    return Err(StateError::InvalidRecord(
                        "a rejection needs a reason code".into(),
                    ));
                }
                next.decision = EscalationDecisionKind::Denied;
                next.status = next
                    .status
                    .transition(EscalationStatus::Cancelled)
                    .map_err(invalid)?;
            }
        }
        next.validate().map_err(invalid)?;
        if !write_decision(tx, tenant, &next, Some(&approval.actor), true).await? {
            // Unreachable under the single writer; kept as a backstop.
            return Ok(DecideOutcome::NotPending {
                current: Some(next.decision),
            });
        }
        Investigations::wake(tx, tenant, &stored.request.investigation_id, now).await?;
        let (action, kind) = match approval.verdict {
            ApprovalVerdict::Approve => ("escalation.approved", "escalation.approved"),
            ApprovalVerdict::Reject => ("escalation.rejected", "escalation.rejected"),
        };
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                &approval.actor,
                action,
                format!("escalation/{escalation_id}"),
                json!({
                    "investigation_id": stored.request.investigation_id.as_str(),
                    "reason_codes": approval.reason_codes.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "comment": approval.comment,
                }),
            ),
        )
        .await?;
        let after = Self::require(tx, tenant, escalation_id).await?;
        announce(tx, tenant, &after, kind).await?;
        Ok(DecideOutcome::Decided(Box::new(after)))
    }

    /// Moves the dispatch status along the contract's state machine.
    pub async fn set_status(
        tx: &mut WriteTx,
        tenant: &TenantId,
        escalation_id: &EscalationId,
        next: EscalationStatus,
    ) -> Result<StoredEscalation> {
        let stored = Self::require(tx, tenant, escalation_id).await?;
        let Some(mut decision) = stored.decision else {
            return Err(StateError::InvalidRecord(
                "escalation has no decision yet".into(),
            ));
        };
        decision.status = decision.status.transition(next).map_err(invalid)?;
        decision.validate().map_err(invalid)?;
        write_decision(tx, tenant, &decision, None, false).await?;
        Self::require(tx, tenant, escalation_id).await
    }

    pub async fn record_attempt(
        tx: &mut WriteTx,
        tenant: &TenantId,
        attempt: &EscalationAttempt,
    ) -> Result<()> {
        check_tenant(tenant, &attempt.tenant_id)?;
        attempt.validate_shape()?;
        let stored = Self::require(tx, tenant, &attempt.escalation_id).await?;
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT outcome FROM escalation_attempts WHERE tenant_id = ? AND attempt_id = ?",
        )
        .bind(tenant.as_str())
        .bind(attempt.attempt_id.as_str())
        .fetch_optional(tx.conn())
        .await?;
        match existing.as_deref() {
            None => {}
            Some("in_progress") => {
                sqlx::query(
                    "DELETE FROM escalation_attempts WHERE tenant_id = ? AND attempt_id = ?",
                )
                .bind(tenant.as_str())
                .bind(attempt.attempt_id.as_str())
                .execute(tx.conn())
                .await?;
            }
            Some(_) => {
                let same: Option<String> = sqlx::query_scalar(
                    "SELECT doc FROM escalation_attempts WHERE tenant_id = ? AND attempt_id = ?",
                )
                .bind(tenant.as_str())
                .bind(attempt.attempt_id.as_str())
                .fetch_optional(tx.conn())
                .await?;
                if same.as_deref() == Some(to_doc(attempt)?.as_str()) {
                    return Ok(());
                }
                return Err(StateError::InvalidRecord(format!(
                    "attempt {} is already finished",
                    attempt.attempt_id
                )));
            }
        }
        sqlx::query(
            "INSERT INTO escalation_attempts (tenant_id, attempt_id, escalation_id, provider_id, model, \
               trust_zone, started_at, finished_at, outcome, input_tokens, output_tokens, doc) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(attempt.attempt_id.as_str())
        .bind(attempt.escalation_id.as_str())
        .bind(attempt.route.provider_id.as_str())
        .bind(&attempt.route.model)
        .bind(enum_str(&attempt.route.trust_zone)?)
        .bind(ts(attempt.started_at))
        .bind(opt_ts(attempt.finished_at))
        .bind(enum_str(&attempt.outcome)?)
        .bind(attempt.usage.map(|u| i64::try_from(u.input_tokens).unwrap_or(i64::MAX)))
        .bind(attempt.usage.map(|u| i64::try_from(u.output_tokens).unwrap_or(i64::MAX)))
        .bind(to_doc(attempt)?)
        .execute(tx.conn())
        .await?;
        if let Some(mut decision) = stored.decision
            && !decision.attempt_refs.contains(&attempt.attempt_id)
        {
            decision.attempt_refs.push(attempt.attempt_id.clone());
            write_decision(tx, tenant, &decision, None, false).await?;
        }
        Ok(())
    }

    pub async fn request_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        request: &EscalationRequest,
        key: Option<&IdempotencyKey>,
        extension: Option<&serde_json::Value>,
    ) -> Result<RequestOutcome> {
        let ext = check_extension(extension)?;
        let out = Self::request(tx, tenant, request, key).await?;
        match (out, ext) {
            (RequestOutcome::Created(_), Some(ext)) => {
                write_extension(tx, tenant, &request.escalation_id, &ext).await?;
                Ok(RequestOutcome::Created(
                    Self::require(tx, tenant, &request.escalation_id).await?,
                ))
            }
            (out, _) => Ok(out),
        }
    }

    /// [`Escalations::record_decision`] that also replaces the extension document.
    pub async fn record_decision_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        decision: &EscalationDecision,
        extension: Option<&serde_json::Value>,
    ) -> Result<StoredEscalation> {
        let ext = check_extension(extension)?;
        let out = Self::record_decision(tx, tenant, decision).await?;
        match ext {
            Some(ext) => {
                write_extension(tx, tenant, &decision.escalation_id, &ext).await?;
                Self::require(tx, tenant, &decision.escalation_id).await
            }
            None => Ok(out),
        }
    }

    /// [`Escalations::record_attempt`] that also replaces the extension document.
    pub async fn record_attempt_with(
        tx: &mut WriteTx,
        tenant: &TenantId,
        attempt: &EscalationAttempt,
        extension: Option<&serde_json::Value>,
    ) -> Result<()> {
        let ext = check_extension(extension)?;
        Self::record_attempt(tx, tenant, attempt).await?;
        if let Some(ext) = ext {
            write_extension(tx, tenant, &attempt.escalation_id, &ext).await?;
        }
        Ok(())
    }

    /// Replaces the extension document on its own.
    pub async fn set_extension(
        tx: &mut WriteTx,
        tenant: &TenantId,
        escalation_id: &EscalationId,
        extension: &serde_json::Value,
    ) -> Result<StoredEscalation> {
        let ext = crate::records::check_opaque_json(
            extension,
            MAX_ESCALATION_EXTENSION_BYTES,
            "escalation extension",
        )?;
        Self::require(tx, tenant, escalation_id).await?;
        write_extension(tx, tenant, escalation_id, &ext).await?;
        Self::require(tx, tenant, escalation_id).await
    }

    /// Attempts of an escalation, in start order.
    pub async fn attempts<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        escalation_id: &EscalationId,
    ) -> Result<Vec<EscalationAttempt>> {
        let docs: Vec<String> = sqlx::query_scalar(
            "SELECT doc FROM escalation_attempts WHERE tenant_id = ? AND escalation_id = ? \
             ORDER BY started_at, attempt_id",
        )
        .bind(tenant.as_str())
        .bind(escalation_id.as_str())
        .fetch_all(db.conn())
        .await?;
        docs.iter()
            .map(|d| from_doc(d, "escalation attempt"))
            .collect()
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &EscalationId,
    ) -> Result<Option<StoredEscalation>> {
        let sql =
            format!("SELECT {COLUMNS} FROM escalations WHERE tenant_id = ? AND escalation_id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(id.as_str())
            .fetch_optional(db.conn())
            .await?;
        row.map(|r| decode(&r, tenant)).transpose()
    }

    pub async fn get_by_key<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        key: &IdempotencyKey,
    ) -> Result<Option<StoredEscalation>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM escalations WHERE tenant_id = ? AND idempotency_key = ?"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(key.as_str())
            .fetch_optional(db.conn())
            .await?;
        row.map(|r| decode(&r, tenant)).transpose()
    }

    /// The stage history of an investigation: its escalations in request order (at most 1000).
    pub async fn list_for_investigation<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        investigation_id: &InvestigationId,
    ) -> Result<Vec<StoredEscalation>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM escalations WHERE tenant_id = ? AND investigation_id = ? \
             ORDER BY created_at, escalation_id LIMIT 1000"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(investigation_id.as_str())
            .fetch_all(db.conn())
            .await?;
        rows.iter().map(|r| decode(r, tenant)).collect()
    }

    /// The approval queue: escalations whose decision is `approval_required`, oldest first.
    pub async fn pending_approvals<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &ApprovalFilter,
        after: Option<&EscalationCursor>,
        limit: u32,
    ) -> Result<EscalationPage> {
        Self::pending_inner(db, tenant, filter, after, limit, None).await
    }

    pub async fn pending_approvals_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &ApprovalFilter,
        after: Option<&EscalationCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<EscalationPage> {
        let rank = crate::records::clearance_rank(max);
        Self::pending_inner(db, tenant, filter, after, limit, Some(rank)).await
    }

    async fn pending_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &ApprovalFilter,
        after: Option<&EscalationCursor>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<EscalationPage> {
        let limit = page_limit(limit);
        let sql = pending_sql();
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(json_list(filter.pack_ids.iter().map(|p| p.as_str())))
            .bind(opt_ts(filter.from))
            .bind(opt_ts(filter.to))
            .bind(after.map(|c| ts(c.created_at)))
            .bind(after.map(|c| c.escalation_id.as_str()))
            .bind(i64::from(limit) + 1)
            .bind(max_rank)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows
            .iter()
            .map(|r| decode(r, tenant))
            .collect::<Result<Vec<_>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|s| EscalationCursor {
                created_at: s.request.created_at,
                escalation_id: s.request.escalation_id.clone(),
            })
        } else {
            None
        };
        Ok(EscalationPage { items, next })
    }

    pub async fn stats<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        range: TimeRange,
    ) -> Result<EscalationStats> {
        let now = db.now();
        let (from, to) = (ts(range.start), ts(range.end));
        let r = sqlx::query(
            "SELECT COUNT(*) AS requests, \
               COALESCE(SUM(decision IS NULL), 0) AS undecided, \
               COALESCE(SUM(decision = 'approved'), 0) AS approved, \
               COALESCE(SUM(decision = 'denied'), 0) AS denied, \
               COALESCE(SUM(decision = 'queued'), 0) AS queued, \
               COALESCE(SUM(decision = 'approval_required'), 0) AS approval_required, \
               COALESCE(SUM(decision = 'approved' AND decided_by IS NOT NULL), 0) AS op_approved, \
               COALESCE(SUM(decision = 'denied' AND decided_by IS NOT NULL), 0) AS op_rejected, \
               COALESCE(SUM(status = 'dispatched'), 0) AS dispatched, \
               COALESCE(SUM(status = 'completed'), 0) AS completed, \
               COALESCE(SUM(status = 'failed'), 0) AS failed, \
               COALESCE(SUM(status = 'cancelled'), 0) AS cancelled \
             FROM escalations WHERE tenant_id = ?1 AND created_at >= ?2 AND created_at < ?3",
        )
        .bind(tenant.as_str())
        .bind(&from)
        .bind(&to)
        .fetch_one(db.conn())
        .await?;
        let n = |c: &str| -> Result<u64> { to_u64(r.try_get(c)?, "count") };
        let mut stats = EscalationStats {
            requests: n("requests")?,
            undecided: n("undecided")?,
            approved: n("approved")?,
            denied: n("denied")?,
            queued: n("queued")?,
            approval_required: n("approval_required")?,
            operator_approved: n("op_approved")?,
            operator_rejected: n("op_rejected")?,
            dispatched: n("dispatched")?,
            completed: n("completed")?,
            failed: n("failed")?,
            cancelled: n("cancelled")?,
            ..Default::default()
        };
        let reasons = sqlx::query(
            "SELECT j.value AS reason, COUNT(*) AS n FROM escalations e, json_each(e.decision_doc, '$.reason_codes') j \
             WHERE e.tenant_id = ?1 AND e.created_at >= ?2 AND e.created_at < ?3 AND e.decision = 'denied' \
             GROUP BY j.value ORDER BY n DESC, reason LIMIT 50",
        )
        .bind(tenant.as_str())
        .bind(&from)
        .bind(&to)
        .fetch_all(db.conn())
        .await?;
        for row in reasons {
            stats
                .denials_by_reason
                .push((row.try_get("reason")?, to_u64(row.try_get("n")?, "count")?));
        }
        let q = sqlx::query(
            "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM escalations \
             WHERE tenant_id = ? AND decision = 'approval_required'",
        )
        .bind(tenant.as_str())
        .fetch_one(db.conn())
        .await?;
        stats.pending_approvals = to_u64(q.try_get("n")?, "count")?;
        stats.oldest_pending_approval_age = parse_opt_ts(q.try_get("oldest")?)?.map(|o| now - o);
        Ok(stats)
    }

    async fn require(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &EscalationId,
    ) -> Result<StoredEscalation> {
        Self::get(tx, tenant, id)
            .await?
            .ok_or_else(|| StateError::NotFound {
                kind: "escalation",
                id: id.to_string(),
            })
    }
}

fn check_extension(v: Option<&serde_json::Value>) -> Result<Option<String>> {
    v.map(|v| {
        crate::records::check_opaque_json(v, MAX_ESCALATION_EXTENSION_BYTES, "escalation extension")
    })
    .transpose()
}

async fn write_extension(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &EscalationId,
    ext: &str,
) -> Result<()> {
    sqlx::query("UPDATE escalations SET extension = ? WHERE tenant_id = ? AND escalation_id = ?")
        .bind(ext)
        .bind(tenant.as_str())
        .bind(id.as_str())
        .execute(tx.conn())
        .await?;
    Ok(())
}

trait AttemptShape {
    fn validate_shape(&self) -> Result<()>;
}

impl AttemptShape for EscalationAttempt {
    fn validate_shape(&self) -> Result<()> {
        self.schema_version.check_supported().map_err(invalid)?;
        check_opt_text("error", self.error.as_deref(), 1000, false)?;
        if self.finished_at.is_some_and(|f| f < self.started_at) {
            return Err(StateError::InvalidRecord(
                "attempt finished before it started".into(),
            ));
        }
        if self.outcome != AttemptOutcome::InProgress && self.finished_at.is_none() {
            return Err(StateError::InvalidRecord(
                "a finished attempt needs finished_at".into(),
            ));
        }
        Ok(())
    }
}

async fn write_decision(
    tx: &mut WriteTx,
    tenant: &TenantId,
    d: &EscalationDecision,
    decided_by: Option<&str>,
    only_if_pending: bool,
) -> Result<bool> {
    let now = tx.now();
    let done = sqlx::query(
        "UPDATE escalations SET decision = ?1, status = ?2, decided_at = ?3, decided_by = COALESCE(?4, decided_by), \
           selected_provider = ?5, selected_model = ?6, trust_zone = ?7, decision_doc = ?8, updated_at = ?9 \
         WHERE tenant_id = ?10 AND escalation_id = ?11 \
           AND (?12 = 0 OR decision = 'approval_required')",
    )
    .bind(enum_str(&d.decision)?)
    .bind(d.status.as_str())
    .bind(ts(d.decided_at))
    .bind(decided_by)
    .bind(d.selected_route.as_ref().map(|r| r.provider_id.as_str()))
    .bind(d.selected_route.as_ref().map(|r| r.model.as_str()))
    .bind(d.selected_route.as_ref().map(|r| enum_str(&r.trust_zone)).transpose()?)
    .bind(to_doc(d)?)
    .bind(ts(now))
    .bind(tenant.as_str())
    .bind(d.escalation_id.as_str())
    .bind(i64::from(only_if_pending))
    .execute(tx.conn())
    .await?;
    Ok(done.rows_affected() == 1)
}

fn decode(r: &SqliteRow, tenant: &TenantId) -> Result<StoredEscalation> {
    let id: String = r.try_get("escalation_id")?;
    // A document this build cannot read (e.g. an enum value from a newer build) fails this record
    // with a clear error naming it.
    let context = |e: StateError| StateError::Corrupt(format!("escalation {id}: {e}"));
    let request: EscalationRequest = from_doc(
        &r.try_get::<String, _>("request_doc")?,
        "escalation request",
    )
    .map_err(context)?;
    check_tenant(tenant, &request.tenant_id)?;
    let decision = r
        .try_get::<Option<String>, _>("decision_doc")?
        .map(|d| from_doc::<EscalationDecision>(&d, "escalation decision"))
        .transpose()
        .map_err(context)?;
    Ok(StoredEscalation {
        request,
        idempotency_key: IdempotencyKey::new(r.try_get::<String, _>("idempotency_key")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        decision,
        decided_by: r.try_get("decided_by")?,
        pack_id: r
            .try_get::<Option<String>, _>("pack_id")?
            .map(PackId::new)
            .transpose()
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        updated_at: time::decode(&r.try_get::<String, _>("updated_at")?)?,
        extension: r
            .try_get::<Option<String>, _>("extension")?
            .map(|x| from_doc::<serde_json::Value>(&x, "escalation extension"))
            .transpose()
            .map_err(context)?,
    })
}

async fn announce(
    tx: &mut WriteTx,
    tenant: &TenantId,
    e: &StoredEscalation,
    kind: &str,
) -> Result<()> {
    let inv = e.request.investigation_id.as_str();
    let entities: Vec<(String, String)> = sqlx::query_as(
        "SELECT entity_type, entity_id FROM investigation_entities WHERE tenant_id = ? AND investigation_id = ? \
         ORDER BY entity_type, entity_id LIMIT 100",
    )
    .bind(tenant.as_str())
    .bind(inv)
    .fetch_all(tx.conn())
    .await?;
    let findings: Vec<String> = sqlx::query_scalar(
        "SELECT finding_id FROM investigation_findings WHERE tenant_id = ? AND investigation_id = ? \
         ORDER BY finding_id LIMIT 100",
    )
    .bind(tenant.as_str())
    .bind(inv)
    .fetch_all(tx.conn())
    .await?;
    let entities = entities
        .into_iter()
        .filter_map(|(t, i)| {
            Some(EntityRef::new(
                EntityType::new(t).ok()?,
                EntityId::new(i).ok()?,
            ))
        })
        .collect();
    let decision = e.decision.as_ref();
    ChangeFeed::append_classified(
        tx,
        tenant,
        &NewChange {
            kind: kind.to_owned(),
            subject_type: "escalation".to_owned(),
            subject_id: e.request.escalation_id.to_string(),
            revision: None,
            pack_id: e.pack_id.clone(),
            severity: e.request.severity_estimate,
            status: decision.map(|d| d.status.as_str().to_owned()),
            entities,
            min_role: Role::Operator,
            detail: json!({
                "investigation_id": inv,
                "finding_ids": findings,
                "decision": decision.map(|d| enum_str(&d.decision)).transpose()?,
                "requested_capability": e.request.requested_capability.as_str(),
                "decided_by": e.decided_by,
            }),
        },
        e.request.classification,
    )
    .await?;
    Ok(())
}

/// The approvals queue; `?8` is the reader's clearance rank, or NULL for none.
pub(crate) fn pending_sql() -> String {
    format!(
        "SELECT {COLUMNS}, created_at FROM escalations e \
         WHERE tenant_id = ?1 AND decision = 'approval_required' \
           AND (?2 = '[]' OR pack_id IN (SELECT value FROM json_each(?2))) \
           AND (?3 IS NULL OR created_at >= ?3) AND (?4 IS NULL OR created_at < ?4) \
           AND (?5 IS NULL OR (created_at, escalation_id) > (?5, ?6)) \
           AND (?8 IS NULL OR (e.classification_rank <= ?8 \
             AND COALESCE((SELECT i.classification_rank FROM investigations i \
               WHERE i.tenant_id = e.tenant_id AND i.investigation_id = e.investigation_id), 3) <= ?8 \
             AND NOT EXISTS (SELECT 1 FROM investigation_findings y \
               CROSS JOIN findings g ON g.tenant_id = y.tenant_id AND g.finding_id = y.finding_id \
               WHERE y.tenant_id = e.tenant_id AND y.investigation_id = e.investigation_id \
                 AND g.classification_rank > ?8))) \
         ORDER BY created_at, escalation_id LIMIT ?7"
    )
}
