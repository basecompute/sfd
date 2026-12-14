//! Host-computed facts placed in the incident packet: the **recurrence** of a finding's activity
//! and the **change records** that overlap it.

use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::finding::{DispositionBasis, HypothesisStatus, RevisionActor, RevisionChange};
use sfd_contracts::{ChangeRecord, Classification, Finding, Observation, SourceId, TenantId};
use sfd_findings::disposition::{
    magnitude_of, minute_of_day, minutes_apart, peer_of, to_milli, within_factor,
};
use sfd_state::{ChangeRecords, Db, FindingFeedback, Findings, Observations, Verdict};
use std::collections::BTreeSet;

use crate::config::BenignDispositionConfig;
use crate::error::Result;
use crate::query::ReaderVisibility;

/// Packet reference of the recurrence fact.
pub const RECURRENCE_REF: &str = "k1";
/// Prefix of the change-record packet references (`g1`, `g2`, ...)
pub const CHANGE_REF_PREFIX: char = 'g';
/// Observation index rows of the entity scanned at most.
pub const SCAN_CAP: u32 = 2000;
/// Earlier observations read at most.
pub const MAX_PRIOR: u32 = 512;
/// Findings of the dedupe key whose outcome is reported at most.
pub const MAX_OUTCOMES: u32 = 8;
/// Change records placed in a packet at most.
pub const MAX_CHANGES: u32 = 4;
pub const MAX_HISTORY_READ: u32 = 512;

/// The deterministic thresholds (from `investigations.benign_disposition`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub lookback: chrono::Duration,
    pub min_occurrences: u32,
    pub min_distinct_days: u32,
    pub tolerance_minutes: u16,
    pub magnitude_factor: f64,
}

impl From<&BenignDispositionConfig> for Thresholds {
    fn from(c: &BenignDispositionConfig) -> Self {
        Self {
            lookback: crate::config::chrono_of(c.lookback),
            min_occurrences: c.min_occurrences,
            min_distinct_days: c.min_distinct_days,
            tolerance_minutes: u16::try_from(c.time_of_day_tolerance.0.as_secs() / 60)
                .unwrap_or(u16::MAX)
                .min(720),
            magnitude_factor: c.magnitude_factor,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum History {
    None,
    Short,
    Established,
}

/// How an attribute of the occurrence compares with the earlier observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    NotApplicable,
    Same,
    Different,
    Unknown,
}

/// The outcome of one finding with the same dedupe key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorOutcome {
    pub this_finding: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feedback: Option<String>,
    pub confirmed_true_positive: bool,
}

/// The recurrence fact of one occurrence (module docs).
#[derive(Debug, Clone, PartialEq)]
pub struct RecurrenceFact {
    pub signal_type: sfd_contracts::SignalType,
    pub entity: EntityRef,
    pub occurrence: sfd_contracts::ObservationId,
    pub occurrence_window: TimeRange,
    pub lookback_days: u32,
    pub prior_occurrences: u32,
    pub distinct_days: u32,
    pub days_at_same_time_of_day: u32,
    pub history: History,
    pub destination: Comparison,
    pub magnitude: Comparison,
    /// The occurrence's peer (never rendered).
    pub peer: Option<String>,
    pub magnitude_median: Option<f64>,
    pub occurrence_magnitude: Option<f64>,
    pub first_prior_at: Option<DateTime<Utc>>,
    pub last_prior_at: Option<DateTime<Utc>>,
    pub truncated: bool,
    pub outcomes: Vec<PriorOutcome>,
    pub prior_true_positive: bool,
    pub classification: Classification,
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

impl RecurrenceFact {
    pub fn compute(
        occurrence: &Observation,
        entity: &EntityRef,
        priors: &[Observation],
        outcomes: Vec<PriorOutcome>,
        truncated: bool,
        th: &Thresholds,
    ) -> Self {
        let at = minute_of_day(occurrence.window.start);
        let day = |o: &Observation| o.window.start.num_days_from_ce();
        let days: BTreeSet<i32> = priors.iter().map(day).collect();
        let same: Vec<&Observation> = priors
            .iter()
            .filter(|o| minutes_apart(minute_of_day(o.window.start), at) <= th.tolerance_minutes)
            .collect();
        let same_days: BTreeSet<i32> = same.iter().map(|o| day(o)).collect();
        let peer = peer_of(occurrence);
        let prior_peers: Vec<Option<String>> = same.iter().map(|o| peer_of(o)).collect();
        let destination = if peer.is_none() && prior_peers.iter().all(Option::is_none) {
            Comparison::NotApplicable
        } else if peer.is_some()
            && prior_peers
                .iter()
                .any(|p| p.is_some() && p.as_ref() != peer.as_ref())
        {
            Comparison::Different
        } else if peer.is_some()
            && !prior_peers.is_empty()
            && prior_peers.iter().all(|p| *p == peer)
        {
            Comparison::Same
        } else {
            Comparison::Unknown
        };
        let m = magnitude_of(occurrence);
        let prior_m: Vec<Option<f64>> = same.iter().map(|o| magnitude_of(o)).collect();
        let med = median(prior_m.iter().flatten().copied().collect());
        let magnitude = match (m, med) {
            (None, None) => Comparison::NotApplicable,
            (Some(x), Some(md)) if prior_m.iter().all(Option::is_some) => {
                if within_factor(x, md, th.magnitude_factor) {
                    Comparison::Same
                } else {
                    Comparison::Different
                }
            }
            _ => Comparison::Unknown,
        };
        let history = if priors.is_empty() {
            History::None
        } else if (days.len() as u32) < th.min_distinct_days {
            History::Short
        } else {
            History::Established
        };
        let classification = priors.iter().fold(
            occurrence.classification.join(Classification::Internal),
            |c, o| c.join(o.classification),
        );
        Self {
            signal_type: occurrence.signal_type.clone(),
            entity: entity.clone(),
            occurrence: occurrence.observation_id.clone(),
            occurrence_window: occurrence.window,
            lookback_days: u32::try_from(th.lookback.num_days()).unwrap_or(0),
            prior_occurrences: priors.len() as u32,
            distinct_days: days.len() as u32,
            days_at_same_time_of_day: same_days.len() as u32,
            history,
            destination,
            magnitude,
            peer,
            magnitude_median: med,
            occurrence_magnitude: m,
            first_prior_at: priors.iter().map(|o| o.window.start).min(),
            last_prior_at: priors.iter().map(|o| o.window.start).max(),
            truncated,
            prior_true_positive: outcomes.iter().any(|o| o.confirmed_true_positive),
            outcomes,
            classification,
        }
    }

    pub fn supports(&self, th: &Thresholds) -> std::result::Result<(), &'static str> {
        if self.prior_true_positive {
            return Err("prior_confirmed_true_positive");
        }
        if self.history == History::None {
            return Err("no_history");
        }
        if self.prior_occurrences < th.min_occurrences {
            return Err("too_few_occurrences");
        }
        if self.distinct_days < th.min_distinct_days {
            return Err("too_few_distinct_days");
        }
        if self.days_at_same_time_of_day < th.min_distinct_days {
            return Err("different_time_of_day");
        }
        match self.destination {
            Comparison::Different => return Err("different_destination"),
            Comparison::Unknown => return Err("destination_not_comparable"),
            Comparison::Same | Comparison::NotApplicable => {}
        }
        match self.magnitude {
            Comparison::Different => return Err("magnitude_out_of_range"),
            Comparison::Unknown => return Err("magnitude_not_comparable"),
            Comparison::Same | Comparison::NotApplicable => {}
        }
        Ok(())
    }

    /// The basis recorded on a disposition this fact supports.
    pub fn basis(&self, th: &Thresholds) -> DispositionBasis {
        DispositionBasis::Recurrence {
            signal_type: self.signal_type.clone(),
            prior_occurrences: self.prior_occurrences,
            distinct_days: self.distinct_days,
            days_at_same_time_of_day: self.days_at_same_time_of_day,
            minute_of_day: minute_of_day(self.occurrence_window.start),
            time_of_day_tolerance_minutes: th.tolerance_minutes,
            peer: self.peer.clone(),
            magnitude_median_milli: self.magnitude_median.map(to_milli),
            magnitude_factor_milli: (th.magnitude_factor * 1000.0).round() as u32,
            first_prior_at: self.first_prior_at,
            last_prior_at: self.last_prior_at,
        }
    }

    /// The packet part's data: host-written, without telemetry-derived text (module docs).
    pub fn render(&self, th: &Thresholds) -> Value {
        let word = |c: Comparison, same: &str, different: &str| match c {
            Comparison::NotApplicable => "not_applicable".to_owned(),
            Comparison::Same => same.to_owned(),
            Comparison::Different => different.to_owned(),
            Comparison::Unknown => "unknown".to_owned(),
        };
        let ratio = match (self.occurrence_magnitude, self.magnitude_median) {
            (Some(m), Some(md)) if md != 0.0 => {
                let r = (m / md * 100.0).round() / 100.0;
                r.is_finite().then_some(r)
            }
            _ => None,
        };
        let supports = self.supports(th);
        if self.history == History::None {
            let mut v = json!({
                "note": "computed by the host from its stored observations and findings (no model, no telemetry text)",
                "signal": self.signal_type.as_str(),
                "lookback_days": self.lookback_days,
                "history": "none",
                "history_note": "no history: the host has no earlier observation of this signal on this entity in the lookback; that is not evidence of anything",
                "prior_occurrences": 0,
                "prior_confirmed_true_positive": self.prior_true_positive,
                "within_host_thresholds": false,
                "outside_host_thresholds_because": supports.err(),
            });
            if self
                .outcomes
                .iter()
                .any(|o| !o.this_finding || o.feedback.is_some())
            {
                v["prior_findings"] = json!(self.outcomes);
            }
            return v;
        }
        json!({
            "note": "computed by the host from its stored observations and findings (no model, no telemetry text): earlier observations of the same signal on the same entity, before this occurrence",
            "signal": self.signal_type.as_str(),
            "lookback_days": self.lookback_days,
            "history": match self.history {
                History::None => "none",
                History::Short => "short",
                History::Established => "established",
            },
            "history_note": match self.history {
                History::None => Some("no history: the host has no earlier observation of this signal on this entity in the lookback; that is not evidence of anything"),
                History::Short => Some("short history: fewer distinct days than the host's threshold"),
                History::Established => None,
            },
            "prior_occurrences": self.prior_occurrences,
            "distinct_days": self.distinct_days,
            "days_at_same_time_of_day": self.days_at_same_time_of_day,
            "time_of_day_tolerance_minutes": th.tolerance_minutes,
            "destination_vs_prior": word(self.destination, "same", "different"),
            "magnitude_vs_prior_median": word(self.magnitude, "within_factor", "outside_factor"),
            "magnitude_factor": th.magnitude_factor,
            "magnitude_ratio_to_prior_median": ratio,
            "first_prior_at": self.first_prior_at.map(|t| t.to_rfc3339()),
            "last_prior_at": self.last_prior_at.map(|t| t.to_rfc3339()),
            "history_truncated": self.truncated,
            "prior_findings": self.outcomes,
            "prior_confirmed_true_positive": self.prior_true_positive,
            "within_host_thresholds": supports.is_ok(),
            "outside_host_thresholds_because": supports.err(),
        })
    }
}

/// The occurrence of an investigation: the latest of its observations (window, then id).
pub fn occurrence_of(observations: &[Observation]) -> Option<&Observation> {
    observations.iter().max_by(|a, b| {
        (a.window.start, a.window.end, &a.observation_id).cmp(&(
            b.window.start,
            b.window.end,
            &b.observation_id,
        ))
    })
}

/// The subject entity of `occurrence` (module docs): its first entity, the detector's key.
pub fn subject_of(_finding: &Finding, occurrence: &Observation) -> Option<EntityRef> {
    occurrence.entities.first().cloned()
}

pub fn episode_of(finding: &Finding, occurrence: &Observation) -> TimeRange {
    TimeRange {
        start: occurrence.window.start,
        end: occurrence.window.end.max(finding.last_observed_at),
    }
}

async fn outcomes<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
    vis: &ReaderVisibility,
) -> Result<(Vec<PriorOutcome>, Classification)> {
    let mut out = Vec::new();
    let mut classification = Classification::Internal;
    let found = Findings::by_dedupe_key(db, tenant, &finding.dedupe_key, MAX_OUTCOMES + 1).await?;
    for f in found.iter().filter(|f| vis.sees_finding(f)) {
        classification = classification.join(f.classification);
        let closed_by = if f.status.is_closed() && f.revision > MAX_HISTORY_READ {
            Some("unknown".to_owned())
        } else if f.status.is_closed() {
            let history = Findings::history_attributed(db, tenant, &f.finding_id).await?;
            history
                .iter()
                .rev()
                .find(|r| matches!(&r.revision.change, RevisionChange::StatusChanged { to, .. } if to.is_closed()))
                .map(|r| match &r.actor {
                    Some(RevisionActor::Operator { .. }) => "operator",
                    Some(RevisionActor::SinkReconciliation { .. }) => "external",
                    _ => "system",
                })
                .map(str::to_owned)
        } else {
            None
        };
        let feedback = FindingFeedback::list_for_finding(db, tenant, &f.finding_id)
            .await?
            .last()
            .map(|x| x.verdict);
        let confirmed = feedback == Some(Verdict::TruePositive)
            || f.hypotheses
                .iter()
                .any(|h| h.status == HypothesisStatus::Confirmed);
        out.push(PriorOutcome {
            this_finding: f.finding_id == finding.finding_id,
            status: f.status.as_str().to_owned(),
            closed_by,
            feedback: feedback.map(|v| v.as_str().to_owned()),
            confirmed_true_positive: confirmed,
        });
    }
    Ok((out, classification))
}

/// Reads and computes the recurrence fact of `occurrence` on `finding` (module docs).
pub async fn recurrence<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
    occurrence: &Observation,
    exclude: &[sfd_contracts::ObservationId],
    vis: &ReaderVisibility,
    th: &Thresholds,
) -> Result<Option<RecurrenceFact>> {
    let Some(entity) = subject_of(finding, occurrence) else {
        return Ok(None);
    };
    let before = occurrence.window.start;
    let since = before - th.lookback;
    let (found, truncated) = Observations::recent_for_entity_signal(
        db,
        tenant,
        &entity,
        &occurrence.signal_type,
        since,
        before,
        SCAN_CAP,
        MAX_PRIOR + 1,
    )
    .await?;
    let mut priors: Vec<Observation> = found
        .into_iter()
        .filter(|o| {
            o.observation_id != occurrence.observation_id
                && !exclude.contains(&o.observation_id)
                && o.pack_id == occurrence.pack_id
                && vis.sees_observation(o)
        })
        .collect();
    let truncated = truncated || priors.len() > MAX_PRIOR as usize;
    priors.truncate(MAX_PRIOR as usize);
    let (outcomes, class) = outcomes(db, tenant, finding, vis).await?;
    let mut fact = RecurrenceFact::compute(occurrence, &entity, &priors, outcomes, truncated, th);
    fact.classification = fact.classification.join(class);
    Ok(Some(fact))
}

/// A change record placed in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeFact {
    pub packet_ref: String,
    pub record: ChangeRecord,
    pub contains_episode: bool,
}

impl ChangeFact {
    pub fn classification(&self) -> Classification {
        self.record.classification.join(Classification::Internal)
    }

    /// The packet part's data.
    pub fn render(&self) -> Value {
        let r = &self.record;
        json!({
            "note": "a change record stored by the host from a source the administrator trusts for operational context; it names this finding's entity and overlaps its time window",
            "change_id": r.change_id,
            "change_kind": r.kind.as_str(),
            "start": r.starts_at.to_rfc3339(),
            "end": r.ends_at.to_rfc3339(),
            "covers_entity": true,
            "overlaps_finding_window": true,
            "contains_finding_window": self.contains_episode,
            "recorded_by_source": r.source_id.as_str(),
            "description": {"untrusted_text": r.description},
            "stated_recorder": {"untrusted_text": r.recorded_by},
        })
    }

    pub fn basis(&self) -> DispositionBasis {
        DispositionBasis::ChangeRecord {
            change_id: self.record.change_id.clone(),
            change_kind: self.record.kind.as_str().to_owned(),
            starts_at: self.record.starts_at,
            ends_at: self.record.ends_at,
            source_id: self.record.source_id.clone(),
        }
    }
}

pub fn change_supports(
    record: &ChangeRecord,
    entity: &EntityRef,
    episode: &TimeRange,
    trusted: &BTreeSet<SourceId>,
    max_window: chrono::Duration,
) -> std::result::Result<(), &'static str> {
    if !trusted.contains(&record.source_id) {
        return Err("change_source_not_trusted");
    }
    if record.ends_at - record.starts_at > max_window {
        return Err("change_window_too_long");
    }
    if !record.covers(entity) {
        return Err("change_does_not_cover_entity");
    }
    if !record.overlaps(episode) {
        return Err("change_does_not_overlap");
    }
    Ok(())
}

/// The change records for the packet of `occurrence` on `finding` (module docs).
pub async fn changes<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    finding: &Finding,
    occurrence: &Observation,
    trusted: &BTreeSet<SourceId>,
    max_window: chrono::Duration,
) -> Result<Vec<ChangeFact>> {
    if trusted.is_empty() {
        return Ok(Vec::new());
    }
    let Some(entity) = subject_of(finding, occurrence) else {
        return Ok(Vec::new());
    };
    let episode = episode_of(finding, occurrence);
    let (found, _) =
        ChangeRecords::for_entity(db, tenant, &entity, &episode, None, MAX_CHANGES * 4).await?;
    Ok(found
        .into_iter()
        .filter(|r| change_supports(r, &entity, &episode, trusted, max_window).is_ok())
        .take(MAX_CHANGES as usize)
        .enumerate()
        .map(|(i, record)| ChangeFact {
            packet_ref: format!("{CHANGE_REF_PREFIX}{}", i + 1),
            contains_episode: record.starts_at <= episode.start && record.ends_at >= episode.end,
            record,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medians() {
        assert_eq!(median(vec![]), None);
        assert_eq!(median(vec![3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(vec![4.0, 1.0, 2.0, 3.0]), Some(2.5));
    }
}
