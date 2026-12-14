//! Operator feedback on findings.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::{DetectorId, FindingId, FindingType, PackId, TenantId};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::audit::{AuditLog, NewAuditRecord};
use crate::auth::{check_opt_text, check_text};
use crate::error::{Result, StateError, to_u64};
use crate::records::{new_id, opt_ts, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Longest feedback note, in bytes.
pub const MAX_FEEDBACK_NOTE_BYTES: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    BenignTruePositive,
    Unsure,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::TruePositive => "true_positive",
            Verdict::FalsePositive => "false_positive",
            Verdict::BenignTruePositive => "benign_true_positive",
            Verdict::Unsure => "unsure",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "true_positive" => Verdict::TruePositive,
            "false_positive" => Verdict::FalsePositive,
            "benign_true_positive" => Verdict::BenignTruePositive,
            "unsure" => Verdict::Unsure,
            other => return Err(StateError::Corrupt(format!("unknown verdict {other:?}"))),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFeedback {
    pub finding_id: FindingId,
    pub revision: u32,
    pub verdict: Verdict,
    pub note: Option<String>,
    pub actor: String,
    pub detector_ids: Vec<DetectorId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feedback {
    pub tenant_id: TenantId,
    pub feedback_id: String,
    pub finding_id: FindingId,
    pub revision: u32,
    pub verdict: Verdict,
    pub note: Option<String>,
    pub actor: String,
    pub recorded_at: DateTime<Utc>,
    pub finding_type: FindingType,
    pub pack_id: PackId,
    pub detector_ids: Vec<DetectorId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeedbackGroupBy {
    FindingType,
    Pack,
    Detector,
}

/// Verdict counts for one group key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackCounts {
    pub key: String,
    pub true_positive: u64,
    pub false_positive: u64,
    pub benign_true_positive: u64,
    pub unsure: u64,
    pub total: u64,
}

/// Feedback repository.
#[derive(Debug, Clone, Copy)]
pub struct FindingFeedback;

impl FindingFeedback {
    /// Appends feedback inside `tx`, audited as `finding.feedback` by its actor.
    pub async fn record(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewFeedback,
    ) -> Result<Feedback> {
        check_text("actor", &new.actor, 128)?;
        check_opt_text("note", new.note.as_deref(), MAX_FEEDBACK_NOTE_BYTES, true)?;
        let row = sqlx::query(
            "SELECT revision, finding_type, pack_id FROM findings WHERE tenant_id = ? AND finding_id = ?",
        )
        .bind(tenant.as_str())
        .bind(new.finding_id.as_str())
        .fetch_optional(tx.conn())
        .await?
        .ok_or_else(|| StateError::NotFound { kind: "finding", id: new.finding_id.to_string() })?;
        let current: i64 = row.try_get("revision")?;
        if new.revision == 0 || i64::from(new.revision) > current {
            return Err(StateError::InvalidRecord(format!(
                "feedback revision {} is not a revision of {} (current {current})",
                new.revision, new.finding_id
            )));
        }
        let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
        let finding_type =
            FindingType::new(row.try_get::<String, _>("finding_type")?).map_err(corrupt)?;
        let pack_id = PackId::new(row.try_get::<String, _>("pack_id")?).map_err(corrupt)?;
        let now = tx.now();
        let feedback_id = new_id("fbk_", now);
        sqlx::query(
            "INSERT INTO finding_feedback (tenant_id, feedback_id, finding_id, revision, verdict, \
               note, actor, recorded_at, finding_type, pack_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(&feedback_id)
        .bind(new.finding_id.as_str())
        .bind(i64::from(new.revision))
        .bind(new.verdict.as_str())
        .bind(&new.note)
        .bind(&new.actor)
        .bind(ts(now))
        .bind(finding_type.as_str())
        .bind(pack_id.as_str())
        .execute(tx.conn())
        .await?;
        let mut detectors = new.detector_ids.clone();
        detectors.sort();
        detectors.dedup();
        for d in &detectors {
            sqlx::query(
                "INSERT INTO finding_feedback_detectors (tenant_id, feedback_id, detector_id) VALUES (?, ?, ?)",
            )
            .bind(tenant.as_str())
            .bind(&feedback_id)
            .bind(d.as_str())
            .execute(tx.conn())
            .await?;
        }
        AuditLog::append(
            tx,
            tenant,
            NewAuditRecord::new(
                &new.actor,
                "finding.feedback",
                format!("finding/{}", new.finding_id),
                json!({
                    "feedback_id": feedback_id,
                    "revision": new.revision,
                    "verdict": new.verdict.as_str(),
                    "has_note": new.note.is_some(),
                }),
            ),
        )
        .await?;
        crate::cases::Cases::refresh(tx, tenant, &new.finding_id, None).await?;
        Ok(Feedback {
            tenant_id: tenant.clone(),
            feedback_id,
            finding_id: new.finding_id.clone(),
            revision: new.revision,
            verdict: new.verdict,
            note: new.note.clone(),
            actor: new.actor.clone(),
            recorded_at: now,
            finding_type,
            pack_id,
            detector_ids: detectors,
        })
    }

    /// All feedback on a finding, oldest first.
    pub async fn list_for_finding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        finding_id: &FindingId,
    ) -> Result<Vec<Feedback>> {
        let rows = sqlx::query(
            "SELECT f.*, (SELECT json_group_array(detector_id) FROM \
                 (SELECT detector_id FROM finding_feedback_detectors d \
                  WHERE d.tenant_id = f.tenant_id AND d.feedback_id = f.feedback_id ORDER BY detector_id)) \
               AS detectors \
             FROM finding_feedback f WHERE f.tenant_id = ? AND f.finding_id = ? \
             ORDER BY f.recorded_at, f.feedback_id",
        )
        .bind(tenant.as_str())
        .bind(finding_id.as_str())
        .fetch_all(db.conn())
        .await?;
        rows.iter().map(|r| decode(r, tenant)).collect()
    }

    pub async fn aggregate<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        group_by: FeedbackGroupBy,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> Result<Vec<FeedbackCounts>> {
        let (key, join) = match group_by {
            FeedbackGroupBy::FindingType => ("f.finding_type", ""),
            FeedbackGroupBy::Pack => ("f.pack_id", ""),
            FeedbackGroupBy::Detector => (
                "d.detector_id",
                "JOIN finding_feedback_detectors d ON d.tenant_id = f.tenant_id AND d.feedback_id = f.feedback_id",
            ),
        };
        // `key` and `join` are fixed strings chosen above, never caller input.
        let sql = format!(
            "SELECT {key} AS k, \
               SUM(f.verdict = 'true_positive') AS tp, SUM(f.verdict = 'false_positive') AS fp, \
               SUM(f.verdict = 'benign_true_positive') AS btp, SUM(f.verdict = 'unsure') AS unsure, \
               COUNT(*) AS total \
             FROM finding_feedback f {join} \
             WHERE f.tenant_id = ?1 AND (?2 IS NULL OR f.recorded_at >= ?2) AND (?3 IS NULL OR f.recorded_at < ?3) \
             GROUP BY {key} ORDER BY {key}"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_str())
            .bind(opt_ts(from))
            .bind(opt_ts(to))
            .fetch_all(db.conn())
            .await?;
        rows.iter()
            .map(|r| {
                Ok(FeedbackCounts {
                    key: r.try_get("k")?,
                    true_positive: to_u64(r.try_get("tp")?, "count")?,
                    false_positive: to_u64(r.try_get("fp")?, "count")?,
                    benign_true_positive: to_u64(r.try_get("btp")?, "count")?,
                    unsure: to_u64(r.try_get("unsure")?, "count")?,
                    total: to_u64(r.try_get("total")?, "count")?,
                })
            })
            .collect()
    }
}

fn decode(r: &SqliteRow, tenant: &TenantId) -> Result<Feedback> {
    let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
    let detectors: Vec<String> = serde_json::from_str(&r.try_get::<String, _>("detectors")?)
        .map_err(|e| StateError::Corrupt(e.to_string()))?;
    Ok(Feedback {
        tenant_id: tenant.clone(),
        feedback_id: r.try_get("feedback_id")?,
        finding_id: FindingId::new(r.try_get::<String, _>("finding_id")?).map_err(corrupt)?,
        revision: u32::try_from(r.try_get::<i64, _>("revision")?)
            .map_err(|_| StateError::Corrupt("revision out of range".into()))?,
        verdict: Verdict::parse(&r.try_get::<String, _>("verdict")?)?,
        note: r.try_get("note")?,
        actor: r.try_get("actor")?,
        recorded_at: time::decode(&r.try_get::<String, _>("recorded_at")?)?,
        finding_type: FindingType::new(r.try_get::<String, _>("finding_type")?).map_err(corrupt)?,
        pack_id: PackId::new(r.try_get::<String, _>("pack_id")?).map_err(corrupt)?,
        detector_ids: detectors
            .into_iter()
            .map(DetectorId::new)
            .collect::<std::result::Result<_, _>>()
            .map_err(corrupt)?,
    })
}
