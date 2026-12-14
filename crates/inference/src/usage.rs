//! Usage and decision records (spec 9.4: "Record provider/model identity, configuration revision,
//! policy decision, latency, tokens, estimated cost where available and failures.

use chrono::{DateTime, Duration as ChronoDuration, DurationRound, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::escalation::{BudgetReservation, SelectedRoute};
use sfd_contracts::{
    AttemptId, Classification, ConfigRevision, EvidenceId, PackId, TenantId, UsdMicros,
};
use sfd_state::{InferenceUsage, StateError, Store, UsageRow};
use std::collections::BTreeMap;

use crate::budget::BudgetDenial;
use crate::policy::PolicyDecision;
use crate::provider::{ErrorKind, FinishReason, RouteTarget};
use crate::request::Priority;
use crate::routing::Ineligible;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Generate,
    Embed,
    Rerank,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AttemptOutcome {
    Succeeded,
    Failed {
        error: ErrorKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    Denied,
    BudgetDenied {
        denial: BudgetDenial,
    },
    Ineligible {
        reason: Ineligible,
    },
    Cancelled,
}

impl AttemptOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed { .. } => "failed",
            Self::Denied => "denied",
            Self::BudgetDenied { .. } => "budget_denied",
            Self::Ineligible { .. } => "ineligible",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub attempt_id: AttemptId,
    pub tenant: TenantId,
    pub at: DateTime<Utc>,
    pub config_revision: ConfigRevision,
    pub kind: CallKind,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackId>,
    pub target: RouteTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reported: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_revision: Option<String>,
    pub priority: Priority,
    pub route_index: usize,
    pub retry: u32,
    #[serde(flatten)]
    pub outcome: AttemptOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyDecision>,
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceId>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_refs_omitted: usize,
    pub request_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation: Option<BudgetReservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost: Option<UsdMicros>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub queue_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish: Option<FinishReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replayed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tokenized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<crate::grant::GrantRef>,
}

impl UsageRecord {
    /// The contract form of the route.
    pub fn selected_route(&self) -> SelectedRoute {
        SelectedRoute {
            provider_id: self.target.provider.clone(),
            model: self.target.model.clone(),
            trust_zone: self.target.trust_zone,
            stage: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UsageStore {
    store: Store,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

const RECORD_BUDGET: usize = sfd_state::MAX_USAGE_RECORD_BYTES - 512;

fn json_len(rec: &UsageRecord) -> usize {
    serde_json::to_value(rec)
        .map(|v| sfd_contracts::canonical::canonical_json(&v).len())
        .unwrap_or(usize::MAX)
}

fn fit(rec: &UsageRecord) -> UsageRecord {
    let mut r = rec.clone();
    if json_len(&r) <= RECORD_BUDGET {
        return r;
    }
    if let Some(p) = r.policy.as_mut() {
        p.summarise_parts();
    }
    while json_len(&r) > RECORD_BUDGET && !r.evidence_refs.is_empty() {
        let keep = r.evidence_refs.len() / 2;
        r.evidence_refs_omitted += r.evidence_refs.len() - keep;
        r.evidence_refs.truncate(keep);
    }
    r
}

fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct UsageQuery {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub bucket: ChronoDuration,
    pub max_records: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UsageGroup {
    pub provider: String,
    pub model: String,
    pub role: String,
    pub bucket_start: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Percentiles {
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
}

impl Percentiles {
    fn of(mut v: Vec<u64>) -> Option<Self> {
        if v.is_empty() {
            return None;
        }
        v.sort_unstable();
        let at = |q: f64| v[(((v.len() as f64) * q).ceil() as usize).clamp(1, v.len()) - 1];
        Some(Self {
            p50: at(0.50),
            p95: at(0.95),
            p99: at(0.99),
            max: *v.last().unwrap_or(&0),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct UsageStats {
    pub attempts: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub denied: u64,
    pub budget_denied: u64,
    pub ineligible: u64,
    pub cancelled: u64,
    pub errors: BTreeMap<String, u64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost: UsdMicros,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<Percentiles>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_ms: Option<Percentiles>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageSummary {
    pub groups: Vec<(UsageGroup, UsageStats)>,
    pub records: usize,
    pub truncated: bool,
}

impl UsageStore {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// Stores one record (shrunk to the storage bound if necessary).
    pub async fn append(&self, rec: &UsageRecord) -> Result<(), StateError> {
        let rec = fit(rec);
        let record =
            serde_json::to_value(&rec).map_err(|e| StateError::InvalidRecord(e.to_string()))?;
        let error_kind = match &rec.outcome {
            AttemptOutcome::Failed { error, .. } => Some(label(error)),
            _ => None,
        };
        let row = UsageRow {
            attempt_id: rec.attempt_id.clone(),
            at: rec.at,
            provider_id: rec.target.provider.clone(),
            model: rec.target.model.clone(),
            trust_zone: rec.target.trust_zone,
            role: rec.role.clone(),
            call_kind: label(&rec.kind),
            pack_id: rec.pack.clone(),
            priority: rec.priority.as_str().to_owned(),
            outcome: rec.outcome.label().to_owned(),
            error_kind,
            input_tokens: rec.input_tokens,
            output_tokens: rec.output_tokens,
            estimated_cost: rec.estimated_cost,
            latency_ms: rec.latency_ms,
            queue_ms: rec.queue_ms,
            config_revision: rec.config_revision.clone(),
            scope: rec.scope.clone(),
            record,
        };
        let mut tx = self.store.begin_write_as("inference.usage").await?;
        InferenceUsage::insert(&mut tx, &rec.tenant, &row).await?;
        tx.commit().await
    }

    /// Records in `[from, to)`, oldest first, at most `limit` (the flag says if more exist).
    pub async fn list(
        &self,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        limit: usize,
    ) -> Result<(Vec<UsageRecord>, bool), StateError> {
        let mut out = Vec::new();
        let mut conn = self.store.read().await?;
        let mut after: Option<sfd_state::UsageCursor> = None;
        let filter = sfd_state::UsageFilter::default();
        loop {
            let page =
                InferenceUsage::list(&mut conn, tenant, from, to, &filter, after.as_ref(), 500)
                    .await?;
            for row in page.items {
                if out.len() >= limit {
                    return Ok((out, true));
                }
                let rec: UsageRecord = serde_json::from_value(row.record)
                    .map_err(|err| StateError::Corrupt(format!("usage record: {err}")))?;
                out.push(rec);
            }
            match page.next {
                Some(c) => after = Some(c),
                None => return Ok((out, false)),
            }
        }
    }

    pub async fn page(
        &self,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        filter: &sfd_state::UsageFilter,
        after: Option<&sfd_state::UsageCursor>,
        limit: u32,
    ) -> Result<sfd_state::UsagePage, StateError> {
        let mut conn = self.store.read().await?;
        InferenceUsage::list(&mut conn, tenant, from, to, filter, after, limit).await
    }

    /// Server-side aggregation (two bounded queries; latency as a fixed histogram).
    pub async fn aggregate(
        &self,
        tenant: &TenantId,
        q: &sfd_state::UsageAggregation,
    ) -> Result<sfd_state::UsageSummary, StateError> {
        let mut conn = self.store.read().await?;
        InferenceUsage::aggregate(&mut conn, tenant, q).await
    }

    /// Aggregates by provider, model, role and time bucket.
    pub async fn summarise(
        &self,
        tenant: &TenantId,
        q: &UsageQuery,
    ) -> Result<UsageSummary, StateError> {
        let (records, truncated) = self.list(tenant, q.from, q.to, q.max_records).await?;
        let mut groups: BTreeMap<UsageGroup, (UsageStats, Vec<u64>, Vec<u64>)> = BTreeMap::new();
        for r in &records {
            let bucket_start = r.at.duration_trunc(q.bucket).unwrap_or(r.at);
            let g = UsageGroup {
                provider: r.target.provider.to_string(),
                model: r.target.model.clone(),
                role: r.role.clone(),
                bucket_start,
            };
            let (s, lat, queue) = groups.entry(g).or_default();
            s.attempts += 1;
            match &r.outcome {
                AttemptOutcome::Succeeded => s.succeeded += 1,
                AttemptOutcome::Failed { error, .. } => {
                    s.failed += 1;
                    let k = serde_json::to_value(error)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    *s.errors.entry(k).or_default() += 1;
                }
                AttemptOutcome::Denied => s.denied += 1,
                AttemptOutcome::BudgetDenied { .. } => s.budget_denied += 1,
                AttemptOutcome::Ineligible { .. } => s.ineligible += 1,
                AttemptOutcome::Cancelled => s.cancelled += 1,
            }
            s.input_tokens += r.input_tokens.unwrap_or(0);
            s.output_tokens += r.output_tokens.unwrap_or(0);
            if let Some(c) = r.estimated_cost {
                s.estimated_cost = s.estimated_cost.saturating_add(c);
            }
            if let Some(l) = r.latency_ms {
                lat.push(l);
            }
            queue.push(r.queue_ms);
        }
        let groups = groups
            .into_iter()
            .map(|(g, (mut s, lat, queue))| {
                s.latency_ms = Percentiles::of(lat);
                s.queue_ms = Percentiles::of(queue);
                (g, s)
            })
            .collect();
        Ok(UsageSummary {
            groups,
            records: records.len(),
            truncated,
        })
    }
}
