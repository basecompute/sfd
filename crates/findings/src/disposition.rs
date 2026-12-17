//! The `likely_benign` disposition: what the host checks before recording one, how a later
//! observation clears it, and the operator's confirm and clear.

use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::finding::{
    Disposition, DispositionBasis, DispositionClearReason, RevisionActor,
};
use sfd_contracts::{Finding, FindingId, Observation, Severity, TenantId};
use sfd_plugins::FindingEventType;
use sfd_state::{AuditLog, Db, Findings, NewAuditRecord, WriteTx};

use crate::error::{FindingsError, LifecycleError};
use crate::lifecycle::FindingOps;
use crate::record::{Delivery, Write, write_finding};

/// Prefix of the `LifecycleError::Invalid` message when a disposition is refused by [`guard`].
pub const DISPOSITION_REFUSED_ERROR: &str = "disposition refused";

/// Entity types that name the other end of an activity.
pub const PEER_ENTITY_TYPES: &[&str] = &[
    "destination",
    "peer",
    "remote_host",
    "remote_address",
    "domain",
];
/// String attributes that name the other end of an activity.
pub const PEER_ATTRIBUTES: &[&str] = &["destination", "dst", "peer"];
/// Distinct peers remembered per finding (ledger `peers`).
pub const MAX_LEDGER_PEERS: usize = 8;

/// The destination or peer an observation names (module docs).
pub fn peer_of(obs: &Observation) -> Option<String> {
    if let Some(e) = obs
        .entities
        .iter()
        .skip(1)
        .find(|e| PEER_ENTITY_TYPES.contains(&e.entity_type.as_str()))
    {
        return Some(format!("{}:{}", e.entity_type, e.id));
    }
    PEER_ATTRIBUTES.iter().find_map(|k| {
        obs.attributes
            .get(*k)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && s.chars().count() <= 256)
            .map(|s| format!("attr:{}", sfd_contracts::text::neutralise_inline(s)))
    })
}

/// The magnitude an observation measured (module docs).
pub fn magnitude_of(obs: &Observation) -> Option<f64> {
    obs.observed_value
        .as_ref()
        .and_then(serde_json::Value::as_f64)
        .filter(|x| x.is_finite())
}

/// Minute of the UTC day of `t` (0..1440).
pub fn minute_of_day(t: DateTime<Utc>) -> u16 {
    (t.hour() * 60 + t.minute()) as u16
}

/// Circular distance between two minutes of the day (0..=720).
pub fn minutes_apart(a: u16, b: u16) -> u16 {
    let d = a.abs_diff(b) % 1440;
    d.min(1440 - d)
}

pub fn within_factor(value: f64, reference: f64, factor: f64) -> bool {
    if !value.is_finite() || !reference.is_finite() || !factor.is_finite() || factor < 1.0 {
        return false;
    }
    if value == 0.0 || reference == 0.0 {
        return value == reference;
    }
    if (value > 0.0) != (reference > 0.0) {
        return false;
    }
    let (a, b) = (value.abs(), reference.abs());
    a.max(b) <= a.min(b) * factor
}

/// Thousandths of a magnitude, saturating (how a median is stored on a disposition).
pub fn to_milli(x: f64) -> i64 {
    let v = (x * 1000.0).round();
    if v >= i64::MAX as f64 {
        i64::MAX
    } else if v <= i64::MIN as f64 {
        i64::MIN
    } else {
        v as i64
    }
}

pub fn contradiction(
    basis: &DispositionBasis,
    obs: &Observation,
) -> Option<(DispositionClearReason, String)> {
    let id = obs.observation_id.as_str();
    match basis {
        DispositionBasis::Recurrence {
            signal_type,
            minute_of_day: minute,
            time_of_day_tolerance_minutes,
            peer,
            magnitude_median_milli,
            magnitude_factor_milli,
            ..
        } => {
            let same_signal = &obs.signal_type == signal_type;
            let seen = peer_of(obs);
            if seen.is_some() && seen != *peer {
                return Some((
                    DispositionClearReason::DifferentPeer,
                    format!("observation {id} names another destination or peer"),
                ));
            }
            if !same_signal {
                return None;
            }
            if peer.is_some() && seen.is_none() {
                return Some((
                    DispositionClearReason::DifferentPeer,
                    format!("observation {id} names no destination or peer"),
                ));
            }
            let at = minute_of_day(obs.window.start);
            let apart = minutes_apart(at, *minute);
            if apart > *time_of_day_tolerance_minutes {
                return Some((
                    DispositionClearReason::TimeOfDayOutOfRange,
                    format!(
                        "observation {id} starts {apart} min from the recurring time of day (tolerance {time_of_day_tolerance_minutes} min)"
                    ),
                ));
            }
            if let Some(median) = magnitude_median_milli {
                let factor = f64::from(*magnitude_factor_milli) / 1000.0;
                let reference = *median as f64 / 1000.0;
                match magnitude_of(obs) {
                    Some(m) if within_factor(m, reference, factor) => {}
                    Some(_) => {
                        return Some((
                            DispositionClearReason::MagnitudeOutOfRange,
                            format!(
                                "observation {id} is outside a factor of {factor} of the recurring magnitude"
                            ),
                        ));
                    }
                    None => {
                        return Some((
                            DispositionClearReason::MagnitudeOutOfRange,
                            format!("observation {id} carries no magnitude"),
                        ));
                    }
                }
            }
            None
        }
        DispositionBasis::ModelAssessment { .. } => None,
        DispositionBasis::ChangeRecord {
            change_id,
            starts_at,
            ends_at,
            ..
        } => {
            let window = TimeRange {
                start: *starts_at,
                end: *ends_at,
            };
            (!window.overlaps(&obs.window)).then(|| {
                (
                    DispositionClearReason::OutsideChangeWindow,
                    format!(
                        "observation {id} lies outside the window of change record {change_id}"
                    ),
                )
            })
        }
    }
}

pub async fn guard<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
) -> Result<Option<&'static str>, FindingsError> {
    if finding.status.is_closed() {
        return Ok(Some("finding_closed"));
    }
    if finding.severity >= Severity::Critical {
        return Ok(Some("critical_severity"));
    }
    let ledger = crate::pending::read_ledger(db, tenant, &finding.finding_id).await?;
    let Some(l) = ledger else {
        // A finding the engine never touched: nothing says its rule is eligible.
        return Ok(Some("no_engine_record"));
    };
    if l.mandatory_observations > 0 {
        return Ok(Some("mandatory_rule"));
    }
    Ok(l.benign_ineligible
        .keys()
        .next()
        .map(|k| crate::policy::ineligibility_code(k)))
}

/// Why a `low_priority` disposition in force no longer holds: the severity rose after it.
pub fn low_priority_outgrown(finding: &Finding) -> Option<String> {
    let d = finding.disposition.as_ref().filter(|d| d.in_force())?;
    match &d.basis {
        DispositionBasis::ModelAssessment { severity, .. } if finding.severity > *severity => {
            Some(format!(
                "severity rose from {} to {} after the priority was lowered",
                severity.as_str(),
                finding.severity.as_str()
            ))
        }
        _ => None,
    }
}

/// The bounds on a `low_priority` disposition that do not depend on configuration. A rule's
/// `benign_disposition: never` does not apply: that concerns the benign mark.
pub async fn guard_low_priority<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
) -> Result<Option<&'static str>, FindingsError> {
    if finding.status.is_closed() {
        return Ok(Some("finding_closed"));
    }
    if finding.severity >= Severity::Critical {
        return Ok(Some("critical_severity"));
    }
    if finding.disposition_in_force() {
        return Ok(Some("disposition_in_force"));
    }
    let ledger = crate::pending::read_ledger(db, tenant, &finding.finding_id).await?;
    let Some(l) = ledger else {
        return Ok(Some("no_engine_record"));
    };
    if l.mandatory_observations > 0 {
        return Ok(Some("mandatory_rule"));
    }
    Ok(None)
}

/// [`guard`] or [`guard_low_priority`], by the disposition's kind.
pub async fn guard_for<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
    kind: sfd_contracts::finding::DispositionKind,
) -> Result<Option<&'static str>, FindingsError> {
    match kind {
        sfd_contracts::finding::DispositionKind::LikelyBenign => guard(db, tenant, finding).await,
        sfd_contracts::finding::DispositionKind::LowPriority => {
            guard_low_priority(db, tenant, finding).await
        }
    }
}

/// What an operator does with a disposition in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionAction {
    Confirm,
    Clear,
}

impl FindingOps {
    pub async fn disposition(
        &self,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        action: DispositionAction,
        operator: &str,
    ) -> Result<Finding, LifecycleError> {
        let mut tx = self.store().begin_write_as("findings.disposition").await?;
        let f = self
            .disposition_in(&mut tx, tenant, id, expected_revision, action, operator)
            .await?;
        tx.commit().await?;
        Ok(f)
    }

    /// [`FindingOps::disposition`] inside the caller's transaction.
    pub async fn disposition_in(
        &self,
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &FindingId,
        expected_revision: u32,
        action: DispositionAction,
        operator: &str,
    ) -> Result<Finding, LifecycleError> {
        let mut finding = Findings::get(tx, tenant, id)
            .await?
            .ok_or_else(|| LifecycleError::NotFound(id.to_string()))?;
        if expected_revision != finding.revision {
            return Err(LifecycleError::RevisionConflict {
                finding_id: id.to_string(),
                expected: expected_revision,
                actual: finding.revision,
            });
        }
        crate::pending::flush_pending(tx, tenant, self.routing(), &mut finding)
            .await
            .map_err(LifecycleError::Internal)?;
        let expected = finding.revision;
        let now = tx.now();
        let actor = RevisionActor::Operator {
            id: operator.to_owned(),
        };
        let rev = match action {
            DispositionAction::Confirm => finding.confirm_disposition(operator, now),
            DispositionAction::Clear => finding.clear_disposition(
                DispositionClearReason::Operator,
                None,
                actor.clone(),
                now,
            ),
        };
        let Some(rev) = rev else {
            return Err(LifecycleError::Conflict(format!(
                "finding {id} has no disposition {}",
                match action {
                    DispositionAction::Confirm => "that can be confirmed",
                    DispositionAction::Clear => "in force",
                }
            )));
        };
        let rev = rev.by(actor);
        write_disposition_revision(
            tx,
            tenant,
            self.routing(),
            &finding,
            expected,
            &rev,
            &format!("operator:{operator}"),
            match action {
                DispositionAction::Confirm => "confirmed",
                DispositionAction::Clear => "cleared",
            },
        )
        .await
        .map_err(|e| match e {
            FindingsError::State(s) => LifecycleError::from(s),
            FindingsError::Contract(c) => LifecycleError::from(c),
            other => LifecycleError::Internal(other),
        })?;
        Ok(finding)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn write_disposition_revision(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &crate::routing::RoutingPolicy,
    finding: &Finding,
    expected_revision: u32,
    rev: &sfd_contracts::finding::AttributedRevision,
    audit_actor: &str,
    what: &str,
) -> Result<(), FindingsError> {
    write_finding(
        tx,
        tenant,
        finding,
        Write::Update {
            expected_revision,
            revisions: std::slice::from_ref(rev),
        },
        Delivery {
            event: (!finding.status.is_closed()).then_some(FindingEventType::Updated),
            exclude: None,
        },
        routing,
        audit_actor,
    )
    .await?;
    audit_disposition(tx, tenant, finding, audit_actor, what).await
}

/// The `finding.disposition` audit record: what happened to the disposition and its basis.
pub(crate) async fn audit_disposition(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    audit_actor: &str,
    what: &str,
) -> Result<(), FindingsError> {
    let d: Option<&Disposition> = finding.disposition.as_ref();
    AuditLog::append(
        tx,
        tenant,
        NewAuditRecord::new(
            audit_actor,
            "finding.disposition",
            format!("finding/{}", finding.finding_id),
            json!({
                "revision": finding.revision,
                "what": what,
                "kind": d.map(|d| d.kind.as_str()),
                "state": d.map(|d| d.state.as_str()),
                "basis": d.map(|d| d.basis.kind_str()),
                "fact_ref": d.map(|d| d.fact_ref.as_str()),
                "recommended_by": d.map(|d| json!({
                    "stage": d.recommended_by.stage,
                    "model": d.recommended_by.model,
                    "investigation_id": d.recommended_by.investigation_id,
                })),
                "cleared_reason": d.and_then(|d| d.cleared.as_ref()).map(|c| c.reason.as_str()),
                "severity": finding.severity.as_str(),
                "status": finding.status.as_str(),
                "priority": finding.priority.as_str(),
            }),
        ),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_comparison_is_small_and_symmetric() {
        assert_eq!(minutes_apart(10, 1430), 20);
        assert_eq!(minutes_apart(120, 180), 60);
        assert_eq!(minutes_apart(0, 720), 720);
        assert!(within_factor(4.2e9, 4.1e9, 2.0));
        assert!(within_factor(2.0, 4.0, 2.0) && within_factor(8.0, 4.0, 2.0));
        assert!(!within_factor(42.0e9, 4.2e9, 2.0), "ten times larger");
        assert!(!within_factor(1.9, 4.0, 2.0));
        assert!(!within_factor(-4.0, 4.0, 2.0), "another sign");
        assert!(within_factor(0.0, 0.0, 2.0) && !within_factor(0.0, 1.0, 2.0));
        assert!(!within_factor(f64::NAN, 1.0, 2.0) && !within_factor(1.0, 1.0, 0.5));
        assert_eq!(to_milli(62.0), 62_000);
        assert_eq!(to_milli(f64::MAX), i64::MAX);
    }
}
