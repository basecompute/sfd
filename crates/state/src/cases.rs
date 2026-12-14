//! Case memory (migration 0019, data class `cases`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::common::EntityRef;
use sfd_contracts::finding::{AttributedRevision, DispositionState, RevisionActor, RevisionChange};
use sfd_contracts::indicator::{Indicator, extract_json, extract_text};
use sfd_contracts::{
    Classification, EffectiveClassification, Finding, FindingId, FindingStatus, PackId, TenantId,
};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::Result;
use crate::feedback::{FindingFeedback, Verdict};
use crate::records::{clearance_rank, from_doc, page_limit, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};

pub const DEFAULT_MAX_CASES: u32 = 20_000;
pub const MAX_CASE_INDICATORS: usize = 32;
pub const MAX_CASE_ENTITIES: usize = 16;
pub const MAX_CASE_SIGNALS: usize = 8;
pub const MAX_SIMILAR_CASES: u32 = 16;
pub const SIMILAR_PROBE_LIMIT: u32 = 32;
const MAX_EVIDENCE_READ: usize = 16;
pub const MAX_CONCLUSION_CHARS: usize = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseVerdict {
    TruePositive,
    Benign,
    FalsePositive,
}

impl CaseVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruePositive => "true_positive",
            Self::Benign => "benign",
            Self::FalsePositive => "false_positive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConclusion {
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub case_id: String,
    pub finding_id: FindingId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_id: Option<String>,
    pub pack_id: PackId,
    pub finding_type: String,
    #[serde(default)]
    pub signal_types: Vec<String>,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    #[serde(default)]
    pub indicators: Vec<String>,
    pub severity: String,
    pub finding_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_conclusion: Option<ModelConclusion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<CaseVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Value>,
    pub classification: Classification,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Case {
    pub fn review_status(&self) -> &'static str {
        if self.verdict.is_some() {
            "operator_verdict"
        } else {
            "unreviewed"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaseContribution {
    pub investigation_id: Option<String>,
    pub model_conclusion: Option<ModelConclusion>,
    pub signal_types: Vec<String>,
    pub indicators: Vec<Indicator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSettings {
    pub enabled: bool,
    pub max_rows: u32,
}

impl Default for CaseSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_rows: DEFAULT_MAX_CASES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaseQuery {
    pub finding_type: Option<String>,
    pub pack_id: Option<PackId>,
    pub signal_types: Vec<String>,
    pub entities: Vec<EntityRef>,
    pub indicators: Vec<Indicator>,
    pub exclude_finding: Option<FindingId>,
    pub packs: Option<Vec<PackId>>,
    pub max: Option<EffectiveClassification>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarCase {
    pub case: Case,
    pub score: u32,
    pub shared: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseCursor {
    pub updated_at: DateTime<Utc>,
    pub case_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasePage {
    pub items: Vec<Case>,
    pub next: Option<CaseCursor>,
}

#[derive(Debug, Clone, Copy)]
pub struct Cases;

fn entity_key(e: &EntityRef) -> String {
    format!("{}:{}", e.entity_type.as_str(), e.id.as_str())
}

fn case_id_of(finding: &FindingId) -> String {
    // One case per finding: the id is derived, so a rewrite never changes it.
    format!("case_{}", finding.as_str().trim_start_matches("fnd_"))
}

impl Cases {
    pub async fn settings<D: Db>(db: &mut D, tenant: &TenantId) -> Result<CaseSettings> {
        let row = sqlx::query("SELECT enabled, max_rows FROM case_settings WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_optional(db.conn())
            .await?;
        Ok(match row {
            None => CaseSettings::default(),
            Some(r) => CaseSettings {
                enabled: r.try_get::<i64, _>("enabled")? != 0,
                max_rows: u32::try_from(r.try_get::<i64, _>("max_rows")?)
                    .unwrap_or(1)
                    .max(1),
            },
        })
    }

    pub async fn configure(tx: &mut WriteTx, tenant: &TenantId, s: CaseSettings) -> Result<()> {
        sqlx::query(
            "INSERT INTO case_settings (tenant_id, enabled, max_rows) VALUES (?, ?, ?) \
             ON CONFLICT (tenant_id) DO UPDATE SET enabled = excluded.enabled, \
               max_rows = excluded.max_rows",
        )
        .bind(tenant.as_str())
        .bind(i64::from(s.enabled))
        .bind(i64::from(s.max_rows.max(1)))
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    pub(crate) async fn on_finding_update(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
        previous_status: Option<&str>,
        revisions: &[AttributedRevision],
    ) -> Result<()> {
        let status_changed = previous_status != Some(finding.status.as_str());
        let was_closed = previous_status
            .is_some_and(|s| matches!(s, "resolved" | "suppressed" | "false_positive"));
        let closes_or_reopens = status_changed && (finding.status.is_closed() || was_closed);
        if !closes_or_reopens {
            let has: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM cases WHERE tenant_id = ? AND finding_id = ?")
                    .bind(tenant.as_str())
                    .bind(finding.finding_id.as_str())
                    .fetch_optional(tx.conn())
                    .await?;
            if has.is_none() {
                return Ok(());
            }
        }
        let closed_by = revisions
            .iter()
            .rev()
            .find(|r| matches!(&r.revision.change, RevisionChange::StatusChanged { to, .. } if to.is_closed()))
            .map(|r| match &r.actor {
                Some(RevisionActor::Operator { id }) => ("operator", Some(id.clone())),
                Some(RevisionActor::SinkReconciliation { .. }) => ("external", None),
                _ => ("system", None),
            });
        Self::refresh_inner(tx, tenant, finding, None, closed_by).await?;
        Ok(())
    }

    pub async fn refresh(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding_id: &FindingId,
        contribution: Option<&CaseContribution>,
    ) -> Result<Option<Case>> {
        let Some(finding) = crate::Findings::get(tx, tenant, finding_id).await? else {
            return Ok(None);
        };
        Self::refresh_inner(tx, tenant, &finding, contribution, None).await
    }

    async fn refresh_inner(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
        contribution: Option<&CaseContribution>,
        closed_by: Option<(&str, Option<String>)>,
    ) -> Result<Option<Case>> {
        let settings = Self::settings(tx, tenant).await?;
        if !settings.enabled {
            return Ok(None);
        }
        let now = tx.now();
        let existing = Self::get_by_finding(tx, tenant, &finding.finding_id, None).await?;

        let mut indicators: BTreeSet<Indicator> = BTreeSet::new();
        for e in &finding.entities {
            if let Some(i) = Indicator::parse_hinted(e.id.as_str(), false) {
                indicators.insert(i);
            }
        }
        if let Some(c) = contribution {
            indicators.extend(c.indicators.iter().cloned());
        }
        let ids: Vec<_> = finding
            .evidence_refs
            .iter()
            .take(MAX_EVIDENCE_READ)
            .cloned()
            .collect();
        if !ids.is_empty() {
            let set = crate::EvidenceStore::get_many(tx, tenant, &ids).await?;
            for rec in &set.records {
                if let Some(x) = &rec.excerpt {
                    extract_json(&x.content, &mut indicators, MAX_CASE_INDICATORS * 2);
                }
            }
        }
        extract_text(
            &finding.summary,
            false,
            &mut indicators,
            MAX_CASE_INDICATORS * 2,
        );
        let mut keys: BTreeSet<String> = existing
            .as_ref()
            .map(|c| c.indicators.iter().cloned().collect())
            .unwrap_or_default();
        keys.extend(indicators.iter().map(Indicator::key));
        let indicators: Vec<String> = keys.into_iter().take(MAX_CASE_INDICATORS).collect();

        let mut signals: BTreeSet<String> = existing
            .as_ref()
            .map(|c| c.signal_types.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(c) = contribution {
            signals.extend(c.signal_types.iter().cloned());
        }

        // Never from a model.
        let feedback = FindingFeedback::list_for_finding(tx, tenant, &finding.finding_id).await?;
        let from_feedback = feedback
            .iter()
            .rev()
            .find(|f| f.verdict != Verdict::Unsure)
            .map(|f| {
                (
                    match f.verdict {
                        Verdict::TruePositive => CaseVerdict::TruePositive,
                        Verdict::FalsePositive => CaseVerdict::FalsePositive,
                        Verdict::BenignTruePositive | Verdict::Unsure => CaseVerdict::Benign,
                    },
                    Some(f.actor.clone()),
                    f.recorded_at,
                )
            });
        let closed_by_kind = match (&closed_by, finding.status.is_closed()) {
            (Some((k, _)), true) => Some((*k).to_owned()),
            (None, true) => existing.as_ref().and_then(|c| c.closed_by.clone()),
            (_, false) => None,
        };
        let from_disposition = finding
            .disposition
            .as_ref()
            .filter(|d| d.state == DispositionState::Confirmed)
            .and_then(|d| d.confirmed.as_ref())
            .map(|c| (CaseVerdict::Benign, Some(c.by.clone()), c.at));
        let from_close = (finding.status == FindingStatus::FalsePositive
            && closed_by_kind.as_deref() == Some("operator"))
        .then(|| {
            (
                CaseVerdict::FalsePositive,
                closed_by
                    .as_ref()
                    .and_then(|(_, id)| id.clone())
                    .or_else(|| existing.as_ref().and_then(|c| c.verdict_by.clone())),
                finding.closed_at.unwrap_or(now),
            )
        });
        let verdict = from_feedback.or(from_disposition).or(from_close);

        let disposition = finding.disposition.as_ref().and_then(|d| {
            let mut v = serde_json::to_value(d).ok()?;
            if let Some(m) = v.as_object_mut() {
                m.remove("basis");
            }
            Some(v)
        });
        let case = Case {
            case_id: existing
                .as_ref()
                .map_or_else(|| case_id_of(&finding.finding_id), |c| c.case_id.clone()),
            finding_id: finding.finding_id.clone(),
            investigation_id: contribution
                .and_then(|c| c.investigation_id.clone())
                .or_else(|| existing.as_ref().and_then(|c| c.investigation_id.clone()))
                .or_else(|| finding.investigation_id.as_ref().map(|i| i.to_string())),
            pack_id: finding.pack_id.clone(),
            finding_type: finding.finding_type.to_string(),
            signal_types: signals.into_iter().take(MAX_CASE_SIGNALS).collect(),
            entities: finding
                .entities
                .iter()
                .take(MAX_CASE_ENTITIES)
                .cloned()
                .collect(),
            indicators,
            severity: finding.severity.as_str().to_owned(),
            finding_status: finding.status.as_str().to_owned(),
            model_conclusion: contribution
                .and_then(|c| c.model_conclusion.clone())
                .or_else(|| existing.as_ref().and_then(|c| c.model_conclusion.clone())),
            verdict: verdict.as_ref().map(|v| v.0),
            verdict_by: verdict.as_ref().and_then(|v| v.1.clone()),
            verdict_at: verdict.as_ref().map(|v| v.2),
            closed_by: closed_by_kind,
            disposition,
            classification: finding.classification.join(Classification::Internal),
            created_at: existing.as_ref().map_or(now, |c| c.created_at),
            updated_at: now,
        };
        if existing.as_ref().is_some_and(|e| {
            Case {
                updated_at: e.updated_at,
                ..case.clone()
            } == *e
        }) {
            return Ok(existing);
        }
        Self::write(tx, tenant, &case, settings.max_rows).await?;
        Ok(Some(case))
    }

    async fn write(tx: &mut WriteTx, tenant: &TenantId, case: &Case, max_rows: u32) -> Result<()> {
        let doc = to_doc(case)?;
        let updated = ts(case.updated_at);
        sqlx::query(
            "INSERT INTO cases (tenant_id, case_id, finding_id, pack_id, finding_type, verdict, \
               created_at, updated_at, doc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, case_id) DO UPDATE SET pack_id = excluded.pack_id, \
               finding_type = excluded.finding_type, verdict = excluded.verdict, \
               updated_at = excluded.updated_at, doc = excluded.doc",
        )
        .bind(tenant.as_str())
        .bind(&case.case_id)
        .bind(case.finding_id.as_str())
        .bind(case.pack_id.as_str())
        .bind(&case.finding_type)
        .bind(case.verdict.map(CaseVerdict::as_str))
        .bind(ts(case.created_at))
        .bind(&updated)
        .bind(&doc)
        .execute(tx.conn())
        .await?;
        sqlx::query("DELETE FROM case_keys WHERE tenant_id = ? AND case_id = ?")
            .bind(tenant.as_str())
            .bind(&case.case_id)
            .execute(tx.conn())
            .await?;
        let rank = clearance_rank(case.classification.effective());
        let keys = std::iter::once(("type", case.finding_type.clone()))
            .chain(case.signal_types.iter().map(|s| ("signal", s.clone())))
            .chain(case.entities.iter().map(|e| ("entity", entity_key(e))))
            .chain(case.indicators.iter().map(|i| ("indicator", i.clone())));
        for (kind, key) in keys {
            sqlx::query(
                "INSERT INTO case_keys (tenant_id, key_kind, key, updated_at, case_id, pack_id, \
                   classification_rank) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(tenant.as_str())
            .bind(kind)
            .bind(&key)
            .bind(&updated)
            .bind(&case.case_id)
            .bind(case.pack_id.as_str())
            .bind(rank)
            .execute(tx.conn())
            .await?;
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cases WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one(tx.conn())
            .await?;
        let over = count - i64::from(max_rows.max(1));
        if over > 0 {
            // Unreviewed cases go first; the case just written is never evicted.
            sqlx::query(
                "DELETE FROM cases WHERE tenant_id = ?1 AND case_id IN ( \
                   SELECT case_id FROM cases WHERE tenant_id = ?1 AND case_id <> ?2 \
                   ORDER BY verdict IS NOT NULL, updated_at, case_id LIMIT ?3)",
            )
            .bind(tenant.as_str())
            .bind(&case.case_id)
            .bind(over)
            .execute(tx.conn())
            .await?;
        }
        Ok(())
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        case_id: &str,
        max: Option<EffectiveClassification>,
    ) -> Result<Option<Case>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM cases WHERE tenant_id = ?1 AND case_id = ?2 \
               AND (?3 IS NULL OR classification_rank <= ?3)",
        )
        .bind(tenant.as_str())
        .bind(case_id)
        .bind(max.map(clearance_rank))
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| from_doc(&d, "case")).transpose()
    }

    pub async fn get_by_finding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        finding_id: &FindingId,
        max: Option<EffectiveClassification>,
    ) -> Result<Option<Case>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM cases INDEXED BY cases_by_finding \
             WHERE tenant_id = ?1 AND finding_id = ?2 \
               AND (?3 IS NULL OR classification_rank <= ?3)",
        )
        .bind(tenant.as_str())
        .bind(finding_id.as_str())
        .bind(max.map(clearance_rank))
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| from_doc(&d, "case")).transpose()
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: Option<EffectiveClassification>,
        before: Option<&CaseCursor>,
        limit: u32,
    ) -> Result<CasePage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(list_sql())
            .bind(tenant.as_str())
            .bind(before.map(|c| ts(c.updated_at)))
            .bind(before.map(|c| c.case_id.as_str()))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items = rows
            .iter()
            .map(|r| from_doc(&r.try_get::<String, _>("doc")?, "case"))
            .collect::<Result<Vec<Case>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|c| CaseCursor {
                updated_at: c.updated_at,
                case_id: c.case_id.clone(),
            })
        } else {
            None
        };
        Ok(CasePage { items, next })
    }

    pub async fn count<D: Db>(db: &mut D, tenant: &TenantId) -> Result<u64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cases WHERE tenant_id = ?")
            .bind(tenant.as_str())
            .fetch_one(db.conn())
            .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    pub async fn similar<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        q: &CaseQuery,
    ) -> Result<Vec<SimilarCase>> {
        let limit = q.limit.clamp(1, MAX_SIMILAR_CASES) as usize;
        let packs = q
            .packs
            .as_ref()
            .map(|p| serde_json::to_string(&p.iter().map(|x| x.as_str()).collect::<Vec<_>>()))
            .transpose()
            .map_err(|e| crate::error::StateError::InvalidRecord(e.to_string()))?;
        if q.packs.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        let rank = q.max.map(clearance_rank);
        let probes = q
            .finding_type
            .iter()
            .map(|t| ("type", t.clone(), 4u32, "finding_type"))
            .chain(
                q.indicators
                    .iter()
                    .take(MAX_CASE_INDICATORS)
                    .map(|i| ("indicator", i.key(), 5, "indicator")),
            )
            .chain(
                q.entities
                    .iter()
                    .take(MAX_CASE_ENTITIES)
                    .map(|e| ("entity", entity_key(e), 3, "entity")),
            )
            .chain(
                q.signal_types
                    .iter()
                    .take(MAX_CASE_SIGNALS)
                    .map(|s| ("signal", s.clone(), 2, "signal")),
            );
        let mut scores: BTreeMap<String, (u32, BTreeSet<&'static str>)> = BTreeMap::new();
        for (kind, key, weight, label) in probes {
            let ids: Vec<String> = sqlx::query_scalar(similar_probe_sql())
                .bind(tenant.as_str())
                .bind(kind)
                .bind(&key)
                .bind(rank)
                .bind(packs.as_deref())
                .bind(i64::from(SIMILAR_PROBE_LIMIT))
                .fetch_all(db.conn())
                .await?;
            for id in ids {
                let e = scores.entry(id).or_default();
                e.0 += weight;
                e.1.insert(label);
            }
        }
        let mut ranked: Vec<(String, u32, BTreeSet<&'static str>)> =
            scores.into_iter().map(|(id, (s, l))| (id, s, l)).collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(limit * 4 + 4);
        let mut out = Vec::new();
        for (id, mut score, labels) in ranked {
            let Some(case) = Self::get(db, tenant, &id, q.max).await? else {
                continue;
            };
            if q.exclude_finding.as_ref() == Some(&case.finding_id) {
                continue;
            }
            if q.packs.as_ref().is_some_and(|p| !p.contains(&case.pack_id)) {
                continue;
            }
            let mut shared: Vec<String> = labels.iter().map(|l| (*l).to_owned()).collect();
            if q.pack_id.as_ref() == Some(&case.pack_id) {
                score += 1;
                shared.push("pack".into());
            }
            shared.sort();
            out.push(SimilarCase {
                case,
                score,
                shared,
            });
        }
        out.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.case.verdict.is_some().cmp(&a.case.verdict.is_some()))
                .then_with(|| b.case.updated_at.cmp(&a.case.updated_at))
                .then_with(|| a.case.case_id.cmp(&b.case.case_id))
        });
        out.truncate(limit);
        Ok(out)
    }

    pub(crate) async fn purge_entity(
        tx: &mut WriteTx,
        tenant: &TenantId,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<(u64, u64)> {
        let cases = sqlx::query(
            "DELETE FROM cases WHERE tenant_id = ?1 AND case_id IN ( \
               SELECT case_id FROM case_keys INDEXED BY case_keys_recent \
               WHERE tenant_id = ?1 AND key_kind = 'entity' AND key = ?2)",
        )
        .bind(tenant.as_str())
        .bind(format!("{entity_type}:{entity_id}"))
        .execute(tx.conn())
        .await?
        .rows_affected();
        let facts = sqlx::query(
            "DELETE FROM environment_facts WHERE tenant_id = ? AND entity_type = ? \
               AND match_kind = 'exact' AND value = ?",
        )
        .bind(tenant.as_str())
        .bind(entity_type)
        .bind(entity_id)
        .execute(tx.conn())
        .await?
        .rows_affected();
        Ok((cases, facts))
    }
}

pub(crate) fn list_sql() -> &'static str {
    "SELECT doc FROM cases INDEXED BY cases_by_updated \
     WHERE tenant_id = ?1 AND (?2 IS NULL OR (updated_at, case_id) < (?2, ?3)) \
       AND (?4 IS NULL OR classification_rank <= ?4) \
     ORDER BY updated_at DESC, case_id DESC LIMIT ?5"
}

pub(crate) fn similar_probe_sql() -> &'static str {
    "SELECT case_id FROM case_keys INDEXED BY case_keys_recent \
     WHERE tenant_id = ?1 AND key_kind = ?2 AND key = ?3 \
       AND (?4 IS NULL OR classification_rank <= ?4) \
       AND (?5 IS NULL OR pack_id IN (SELECT value FROM json_each(?5))) \
     ORDER BY updated_at DESC, case_id LIMIT ?6"
}
