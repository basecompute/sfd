use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::finding::{AttributedRevision, Fact, FindingUpdate, Hypothesis, RevisionActor};
use sfd_contracts::{Classification, EvidenceId, Finding, FindingId, ObservationId, TenantId};
use sfd_plugins::FindingEventType;
use sfd_state::{Db, KvExpect, KvState, WriteTx};

use crate::error::FindingsError;
use crate::record::{Delivery, Write, write_finding};
use crate::routing::RoutingPolicy;

/// Pending content applied by a flush never moves a finding's times beyond the clock plus this.
pub const FLUSH_FUTURE_LIMIT: chrono::Duration = chrono::Duration::minutes(5);

/// Key-value namespace of the engine's per-finding state.
pub const LEDGER_NAMESPACE: &str = "findings.engine/v1";

/// Engine bookkeeping per finding: what was attached, held back or not attached, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FindingLedger {
    pub rule: String,
    pub observations: u64,
    pub coalesced: u64,
    pub unchanged: u64,
    pub evidence_omitted: u64,
    pub facts_omitted: u64,
    pub entities_omitted: u64,
    pub hypotheses_omitted: u64,
    pub recurrences_recorded: u64,
    pub stale_ignored: u64,
    pub mandatory_observations: u64,
    pub mandatory_capped: u64,
    pub mandatory_not_attached: u64,
    pub mandatory_while_suppressed: u64,
    pub mandatory_while_false_positive: u64,
    pub mandatory_stale: u64,
    pub last_recurrence_bucket: Option<i64>,
    pub last_mandatory_bucket: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub future_skew_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub benign_ineligible: std::collections::BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub peers_overflow: bool,
}

impl FindingLedger {
    pub(crate) fn note_for_disposition(
        &mut self,
        obs: &sfd_contracts::Observation,
        ineligible: Option<&'static str>,
    ) {
        if let Some(why) = ineligible {
            *self.benign_ineligible.entry(why.to_owned()).or_default() += 1;
        }
        if let Some(p) = crate::disposition::peer_of(obs)
            && !self.peers.contains(&p)
        {
            self.peers.push(p);
            self.peers.sort();
            if self.peers.len() > crate::disposition::MAX_LEDGER_PEERS {
                self.peers.truncate(crate::disposition::MAX_LEDGER_PEERS);
                self.peers_overflow = true;
            }
        }
    }
}

/// Coalesced routine content of one time bucket, waiting to be applied as one revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub bucket: i64,
    pub bucket_end: DateTime<Utc>,
    pub component: String,
    pub first_observed_at: DateTime<Utc>,
    pub last_observed_at: DateTime<Utc>,
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceId>,
    #[serde(default)]
    pub facts: Vec<Fact>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub classification: Classification,
    pub observations: u64,
}

impl Pending {
    pub(crate) fn into_update(self) -> FindingUpdate {
        FindingUpdate {
            first_observed_at: Some(self.first_observed_at),
            last_observed_at: Some(self.last_observed_at),
            add_evidence_refs: self.evidence_refs,
            add_facts: self.facts,
            add_hypotheses: self.hypotheses,
            classification: Some(self.classification),
            ..FindingUpdate::default()
        }
    }
}

fn ledger_key(id: &FindingId) -> String {
    format!("f/{id}")
}

/// Bucket ends sort as fixed-width non-negative numbers (micros since 1970 plus 2^62).
pub(crate) fn pending_key(bucket_end: DateTime<Utc>, id: &FindingId) -> String {
    let micros = bucket_end.timestamp_micros();
    let shifted = (i128::from(micros) + (1i128 << 62)).clamp(0, i128::from(u64::MAX));
    format!("p/{shifted:020}/{id}")
}

fn attach_key(obs: &ObservationId) -> String {
    format!("o/{obs}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingNotes {
    pub observations: u64,
    pub evidence_omitted: u64,
    pub facts_omitted: u64,
    pub entities_omitted: u64,
    pub hypotheses_omitted: u64,
    pub recurrences_recorded: u64,
    pub stale_ignored: u64,
    pub mandatory_observations: u64,
    pub mandatory_capped: u64,
    pub mandatory_while_suppressed: u64,
    pub mandatory_while_false_positive: u64,
    pub mandatory_stale: u64,
    pub pending_observations: u64,
    pub messages: Vec<String>,
}

impl FindingLedger {
    /// The detail-view summary of this ledger.
    pub fn notes(&self) -> FindingNotes {
        let mut messages = Vec::new();
        let plural =
            |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        if self.mandatory_while_suppressed > 0 {
            messages.push(format!(
                "{} arrived while suppressed; the suppression stands (operator decision).",
                plural(
                    self.mandatory_while_suppressed,
                    "mandatory-rule observation",
                    "mandatory-rule observations"
                )
            ));
        }
        if self.mandatory_while_false_positive > 0 {
            messages.push(format!(
                "{} arrived while marked false positive; the verdict stands (operator decision).",
                plural(
                    self.mandatory_while_false_positive,
                    "mandatory-rule observation",
                    "mandatory-rule observations"
                )
            ));
        }
        if self.mandatory_capped > 0 {
            messages.push(format!(
                "{} had content cut by a size limit.",
                plural(
                    self.mandatory_capped,
                    "mandatory-rule observation",
                    "mandatory-rule observations"
                )
            ));
        }
        if self.recurrences_recorded > 0 {
            messages.push(format!(
                "{} while closed (recorded only).",
                plural(self.recurrences_recorded, "recurrence", "recurrences")
            ));
        }
        let omitted = self.evidence_omitted
            + self.facts_omitted
            + self.entities_omitted
            + self.hypotheses_omitted;
        if omitted > 0 {
            messages.push(format!(
                "Size limits left out {} evidence references, {} facts, {} entities and {} hypotheses.",
                self.evidence_omitted,
                self.facts_omitted,
                self.entities_omitted,
                self.hypotheses_omitted
            ));
        }
        FindingNotes {
            observations: self.observations,
            evidence_omitted: self.evidence_omitted,
            facts_omitted: self.facts_omitted,
            entities_omitted: self.entities_omitted,
            hypotheses_omitted: self.hypotheses_omitted,
            recurrences_recorded: self.recurrences_recorded,
            stale_ignored: self.stale_ignored,
            mandatory_observations: self.mandatory_observations,
            mandatory_capped: self.mandatory_capped,
            mandatory_while_suppressed: self.mandatory_while_suppressed,
            mandatory_while_false_positive: self.mandatory_while_false_positive,
            mandatory_stale: self.mandatory_stale,
            pending_observations: self.pending.as_ref().map_or(0, |p| p.observations),
            messages,
        }
    }
}

/// The finding-detail notes of a finding (all zero for a finding the engine never touched).
pub async fn finding_notes<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<FindingNotes, FindingsError> {
    Ok(read_ledger(db, tenant, id)
        .await?
        .map(|l| l.notes())
        .unwrap_or_default())
}

/// Reads a finding's ledger.
pub async fn read_ledger<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<Option<FindingLedger>, FindingsError> {
    match KvState::get(db, tenant, LEDGER_NAMESPACE, &ledger_key(id)).await? {
        None => Ok(None),
        Some(e) => serde_json::from_slice(&e.value)
            .map(Some)
            .map_err(|e| FindingsError::Invalid(format!("ledger: {e}"))),
    }
}

/// Writes the ledger and keeps the pending index in step with `previous_pending`.
pub(crate) async fn write_ledger(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
    ledger: &FindingLedger,
    previous_pending: Option<DateTime<Utc>>,
) -> Result<(), FindingsError> {
    let now_pending = ledger.pending.as_ref().map(|p| p.bucket_end);
    if previous_pending != now_pending {
        if let Some(old) = previous_pending {
            KvState::delete(
                tx,
                tenant,
                LEDGER_NAMESPACE,
                &pending_key(old, id),
                KvExpect::Any,
            )
            .await?;
        }
        if let Some(new) = now_pending {
            KvState::put(
                tx,
                tenant,
                LEDGER_NAMESPACE,
                &pending_key(new, id),
                b"",
                KvExpect::Any,
            )
            .await?;
        }
    }
    let value =
        serde_json::to_value(ledger).map_err(|e| FindingsError::Invalid(format!("ledger: {e}")))?;
    let bytes = sfd_contracts::canonical::canonical_json(&value);
    KvState::put(
        tx,
        tenant,
        LEDGER_NAMESPACE,
        &ledger_key(id),
        bytes.as_bytes(),
        KvExpect::Any,
    )
    .await?;
    Ok(())
}

/// Removes an index entry whose ledger no longer has pending content (defensive).
pub(crate) async fn drop_index_key(
    tx: &mut WriteTx,
    tenant: &TenantId,
    key: &str,
) -> Result<(), FindingsError> {
    KvState::delete(tx, tenant, LEDGER_NAMESPACE, key, KvExpect::Any).await?;
    Ok(())
}

/// Records that `obs` was attached to `finding`.
pub(crate) async fn record_attachment(
    tx: &mut WriteTx,
    tenant: &TenantId,
    obs: &ObservationId,
    finding: &FindingId,
) -> Result<(), FindingsError> {
    KvState::put(
        tx,
        tenant,
        LEDGER_NAMESPACE,
        &attach_key(obs),
        finding.as_str().as_bytes(),
        KvExpect::Any,
    )
    .await?;
    Ok(())
}

/// The finding an observation was attached to, if any.
pub async fn attached_finding<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    obs: &ObservationId,
) -> Result<Option<FindingId>, FindingsError> {
    match KvState::get(db, tenant, LEDGER_NAMESPACE, &attach_key(obs)).await? {
        None => Ok(None),
        Some(e) => {
            let s = String::from_utf8(e.value)
                .map_err(|_| FindingsError::Invalid("attachment index is not UTF-8".into()))?;
            Ok(Some(FindingId::new(s)?))
        }
    }
}

pub(crate) async fn due_pending(
    tx: &mut WriteTx,
    tenant: &TenantId,
    watermark: DateTime<Utc>,
    limit: u32,
) -> Result<Vec<(String, FindingId)>, FindingsError> {
    let page = KvState::scan(tx, tenant, LEDGER_NAMESPACE, "p/", None, limit).await?;
    let bound = pending_key(watermark, &FindingId::new("fnd_0")?);
    let bound_prefix = &bound[..bound.rfind('/').unwrap_or(bound.len())];
    let mut out = Vec::new();
    for e in page.entries {
        let Some((prefix, id)) = e.key.rsplit_once('/') else {
            continue;
        };
        if prefix > bound_prefix {
            break;
        }
        out.push((e.key.clone(), FindingId::new(id)?));
    }
    Ok(out)
}

pub(crate) async fn flush_pending(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    finding: &mut Finding,
) -> Result<bool, FindingsError> {
    Ok(flush_pending_counted(tx, tenant, routing, finding, None)
        .await?
        .0)
}

pub(crate) async fn flush_pending_counted(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    finding: &mut Finding,
    engine_limit: Option<chrono::Duration>,
) -> Result<(bool, bool), FindingsError> {
    let limit = match engine_limit {
        Some(l) => l,
        None => flush_limit(tx, tenant, &finding.finding_id).await?,
    };
    let mut repaired = false;
    if let Some(bound) = tx.now().checked_add_signed(limit) {
        repaired = repair_observed_times(tx, tenant, routing, finding, bound).await?;
    }
    let flushed = flush_after_repair(tx, tenant, routing, finding, limit).await?;
    Ok((flushed, repaired))
}

async fn flush_limit(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<chrono::Duration, FindingsError> {
    Ok(read_ledger(tx, tenant, id)
        .await?
        .and_then(|l| l.future_skew_seconds)
        .and_then(chrono::Duration::try_seconds)
        .map_or(FLUSH_FUTURE_LIMIT, |s| s.max(FLUSH_FUTURE_LIMIT)))
}

async fn flush_after_repair(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    finding: &mut Finding,
    limit: chrono::Duration,
) -> Result<bool, FindingsError> {
    let Some(mut ledger) = read_ledger(tx, tenant, &finding.finding_id).await? else {
        return Ok(false);
    };
    let Some(pending) = ledger.pending.take() else {
        return Ok(false);
    };
    let previous = Some(pending.bucket_end);
    let mut pending = pending;
    if let Some(limit) = tx.now().checked_add_signed(limit) {
        pending.last_observed_at = pending.last_observed_at.min(limit);
        pending.first_observed_at = pending.first_observed_at.min(pending.last_observed_at);
    }
    let actor = RevisionActor::Engine {
        component: Some(pending.component.clone()),
    };
    let component = pending.component.clone();
    let rev = apply_pending(finding, pending, tx.now(), actor)?;
    if let Some(rev) = rev {
        write_revisions(
            tx,
            tenant,
            routing,
            finding,
            finding.revision - 1,
            std::slice::from_ref(&rev),
            &component,
        )
        .await?;
    }
    write_ledger(tx, tenant, &finding.finding_id, &ledger, previous).await?;
    Ok(true)
}

pub async fn repair_observed_times(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    finding: &mut Finding,
    bound: DateTime<Utc>,
) -> Result<bool, FindingsError> {
    let expected = finding.revision;
    let actor = RevisionActor::Engine {
        component: Some(sfd_contracts::finding::OBSERVED_TIME_REPAIR_COMPONENT.into()),
    };
    let Some(rev) = finding.clamp_observed_times_by(bound, tx.now(), actor) else {
        return Ok(false);
    };
    write_finding(
        tx,
        tenant,
        finding,
        Write::Update {
            expected_revision: expected,
            revisions: std::slice::from_ref(&rev),
        },
        Delivery {
            event: None,
            exclude: None,
        },
        routing,
        sfd_contracts::finding::OBSERVED_TIME_REPAIR_COMPONENT,
    )
    .await?;
    Ok(true)
}

pub(crate) fn apply_pending(
    finding: &mut Finding,
    pending: Pending,
    at: DateTime<Utc>,
    actor: RevisionActor,
) -> Result<Option<AttributedRevision>, FindingsError> {
    Ok(finding.apply_update_by(pending.into_update(), at, actor)?)
}

pub(crate) async fn write_revisions(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    finding: &Finding,
    expected_revision: u32,
    revisions: &[AttributedRevision],
    audit_actor: &str,
) -> Result<(), FindingsError> {
    let event = (!finding.status.is_closed()).then_some(FindingEventType::Updated);
    write_finding(
        tx,
        tenant,
        finding,
        Write::Update {
            expected_revision,
            revisions,
        },
        Delivery {
            event,
            exclude: None,
        },
        routing,
        audit_actor,
    )
    .await?;
    Ok(())
}
