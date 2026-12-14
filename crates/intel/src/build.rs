//! Turning plugin drafts into stored records: validation, deterministic ids, classification
//! derivation and the evidence snapshot policy.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::evidence::{EvidenceReference, Excerpt};
use sfd_contracts::{
    CapabilityName, Classification, ContentHash, DedupeKey, DetectorId, EntityRef, Evidence,
    EvidenceAvailability, EvidenceId, Observation, ObservationId, SchemaVersion, TenantId,
    TimeRange,
};
use sfd_plugins::{
    CompositeDraft, CorrelatorDescriptor, DetectorDescriptor, EvidenceDraft, ObservationDraft,
};

use crate::config::{EvidencePolicy, PluginLimits};

pub const AGGREGATE_CAPABILITY: &str = "detector_aggregate";

#[derive(Debug, Clone)]
pub(crate) struct BuiltEvidence {
    pub evidence: Evidence,
    pub snapshotted: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct BuiltObservation {
    pub observation: Observation,
    pub evidence: Vec<BuiltEvidence>,
    pub bytes: usize,
    pub raised: u64,
}

/// The marker of a refusal for a window in the future (counted separately).
pub(crate) const FUTURE_WINDOW: &str = "ends beyond the clock";

fn check_not_future(
    what: &str,
    end: DateTime<Utc>,
    latest_end: DateTime<Utc>,
) -> Result<(), String> {
    if end > latest_end {
        Err(format!(
            "{what} {FUTURE_WINDOW} plus the allowed skew: ends at {}, latest allowed {}",
            end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            latest_end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ))
    } else {
        Ok(())
    }
}

fn check_common(
    window: &TimeRange,
    score: f64,
    dedupe_key: &DedupeKey,
    entities: &[EntityRef],
    limits: &PluginLimits,
    latest_end: DateTime<Utc>,
) -> Result<(), String> {
    window.validate().map_err(|e| format!("window: {e}"))?;
    check_not_future("window", window.end, latest_end)?;
    if !score.is_finite() {
        return Err(format!("score {score} is not finite"));
    }
    if dedupe_key.as_str().trim().is_empty() {
        return Err("dedupe key is blank".into());
    }
    if entities.len() > limits.max_entities_per_observation {
        return Err(format!(
            "{} entities, more than the maximum of {}",
            entities.len(),
            limits.max_entities_per_observation
        ));
    }
    Ok(())
}

fn check_final(observation: &Observation, limits: &PluginLimits) -> Result<usize, String> {
    observation.validate().map_err(|e| e.to_string())?;
    let value = serde_json::to_value(observation).map_err(|e| e.to_string())?;
    let size = canonical_json(&value).len();
    if size > limits.max_observation_bytes {
        return Err(format!(
            "observation is {size} bytes, more than the maximum of {}",
            limits.max_observation_bytes
        ));
    }
    Ok(size)
}

fn derive_id(
    tenant: &TenantId,
    id: &DetectorId,
    version: &str,
    dedupe_key: &DedupeKey,
    window: &TimeRange,
) -> Result<ObservationId, String> {
    ObservationId::derive(tenant, id, version, dedupe_key, window).map_err(|e| e.to_string())
}

/// Builds one evidence record from its draft, see [`EvidencePolicy`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_evidence(
    tenant: &TenantId,
    detector: &DetectorId,
    dedupe_key: &DedupeKey,
    draft: &EvidenceDraft,
    floor: Classification,
    now: DateTime<Utc>,
    latest_end: DateTime<Utc>,
    policy: &EvidencePolicy,
) -> Result<BuiltEvidence, String> {
    // A plugin may raise a classification, never lower it (`crate::classes`).
    let class = draft.classification.join(floor);
    if let Some(r) = &draft.time_range {
        r.validate()
            .map_err(|e| format!("evidence time range: {e}"))?;
        check_not_future("evidence time range", r.end, latest_end)?;
    }
    let reference = match (&draft.event_id, &draft.time_range) {
        (Some(event_id), _) => EvidenceReference::Event {
            event_id: event_id.clone(),
        },
        (None, Some(_)) => EvidenceReference::Query {
            capability: CapabilityName::new(AGGREGATE_CAPABILITY).map_err(|e| e.to_string())?,
            query: format!("{detector}:{dedupe_key}"),
        },
        (None, None) => {
            return Err("evidence names neither an event nor a time range".into());
        }
    };
    let content_hash = draft.excerpt.as_ref().map(ContentHash::of_json);
    let excerpt_bytes = draft
        .excerpt
        .as_ref()
        .map_or(0, |e| canonical_json(e).len());
    let allowed = class.permits(policy.snapshot_ceiling);
    let fits = excerpt_bytes <= policy.max_excerpt_bytes;
    let snapshotted = draft.excerpt.is_some() && allowed && fits;
    let expires = now
        .checked_add_signed(policy.source_retention)
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    let availability_note = match (&draft.excerpt, snapshotted) {
        (Some(_), false) if !allowed => Some(format!(
            "excerpt not snapshotted: classification {} is above the snapshot ceiling {}; \
             reference and content hash only, source data expires at {}",
            class,
            Classification::from(policy.snapshot_ceiling),
            expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        )),
        (Some(_), false) => Some(format!(
            "excerpt not snapshotted: {excerpt_bytes} bytes exceeds the maximum of {}; \
             reference and content hash only, source data expires at {}",
            policy.max_excerpt_bytes,
            expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        )),
        _ => None,
    };
    let evidence_id = EvidenceId::derive(
        tenant,
        &draft.source_id,
        &reference,
        draft.time_range.as_ref(),
        content_hash.as_ref(),
    );
    let evidence = Evidence {
        schema_version: SchemaVersion::CURRENT,
        evidence_id,
        tenant_id: tenant.clone(),
        source_id: draft.source_id.clone(),
        reference,
        time_range: draft.time_range,
        retrieved_at: now,
        content_hash,
        classification: class,
        excerpt: if snapshotted {
            draft.excerpt.clone().map(|content| Excerpt {
                content,
                truncated: false,
            })
        } else {
            None
        },
        availability: EvidenceAvailability::Available,
        availability_note,
        source_expires_at: Some(expires),
    };
    evidence.validate().map_err(|e| e.to_string())?;
    Ok(BuiltEvidence {
        evidence,
        snapshotted,
    })
}

/// Validates a detector's draft and builds the observation and its evidence records.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_observation(
    tenant: &TenantId,
    descriptor: &DetectorDescriptor,
    draft: ObservationDraft,
    floors: &[Classification],
    observation_floor: Classification,
    now: DateTime<Utc>,
    latest_end: DateTime<Utc>,
    limits: &PluginLimits,
    policy: &EvidencePolicy,
) -> Result<BuiltObservation, String> {
    check_common(
        &draft.window,
        draft.score,
        &draft.dedupe_key,
        &draft.entities,
        limits,
        latest_end,
    )?;
    if !descriptor.signals.contains(&draft.signal_type) {
        return Err(format!(
            "signal type {} is not declared by the detector",
            draft.signal_type
        ));
    }
    if draft.evidence.len() > limits.max_evidence_per_observation {
        return Err(format!(
            "{} evidence drafts, more than the maximum of {}",
            draft.evidence.len(),
            limits.max_evidence_per_observation
        ));
    }
    let mut evidence: Vec<BuiltEvidence> = Vec::with_capacity(draft.evidence.len());
    let mut refs: Vec<EvidenceId> = Vec::with_capacity(draft.evidence.len());
    let mut classification = draft.classification.join(observation_floor);
    let mut raised = 0u64;
    for (i, e) in draft.evidence.iter().enumerate() {
        let floor = floors.get(i).copied().unwrap_or(Classification::Unknown);
        let built = build_evidence(
            tenant,
            &descriptor.id,
            &draft.dedupe_key,
            e,
            floor,
            now,
            latest_end,
            policy,
        )?;
        raised += u64::from(built.evidence.classification != e.classification);
        classification = classification.join(built.evidence.classification);
        if !refs.contains(&built.evidence.evidence_id) {
            refs.push(built.evidence.evidence_id.clone());
            evidence.push(built);
        }
    }
    let observation = Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id: derive_id(
            tenant,
            &descriptor.id,
            &descriptor.version,
            &draft.dedupe_key,
            &draft.window,
        )?,
        tenant_id: tenant.clone(),
        detector_id: descriptor.id.clone(),
        detector_version: descriptor.version.clone(),
        window: draft.window,
        entities: draft.entities,
        signal_type: draft.signal_type,
        score: draft.score,
        score_calibrated: draft.score_calibrated,
        evidence_refs: refs,
        dedupe_key: draft.dedupe_key,
        created_at: now,
        observation_refs: Vec::new(),
        join_confidence: None,
        expected_value: draft.expected_value,
        observed_value: draft.observed_value,
        threshold: draft.threshold,
        severity: draft.severity,
        pack_id: None,
        classification,
        attributes: draft.attributes,
    };
    raised += u64::from(observation.classification != draft.classification);
    let bytes = check_final(&observation, limits)?;
    Ok(BuiltObservation {
        observation,
        evidence,
        bytes,
        raised,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_composite(
    tenant: &TenantId,
    descriptor: &CorrelatorDescriptor,
    draft: CompositeDraft,
    refs: Vec<ObservationId>,
    inputs: &[Observation],
    now: DateTime<Utc>,
    latest_end: DateTime<Utc>,
    limits: &PluginLimits,
) -> Result<(Observation, usize), String> {
    check_common(
        &draft.window,
        draft.score,
        &draft.dedupe_key,
        &draft.entities,
        limits,
        latest_end,
    )?;
    if !descriptor.output_signals.contains(&draft.signal_type) {
        return Err(format!(
            "signal type {} is not an output signal of the correlator",
            draft.signal_type
        ));
    }
    if !(0.0..=1.0).contains(&draft.join_confidence) {
        return Err(format!(
            "join confidence {} is not within [0, 1]",
            draft.join_confidence
        ));
    }
    let evidence_refs: BTreeSet<EvidenceId> = inputs
        .iter()
        .flat_map(|o| o.evidence_refs.iter().cloned())
        .collect();
    let classification = Classification::join_all(inputs.iter().map(|o| o.classification));
    let observation_id = ObservationId::derive_composite(
        tenant,
        &descriptor.id,
        &descriptor.version,
        &draft.dedupe_key,
        &draft.window,
        &refs,
    )
    .map_err(|e| e.to_string())?;
    if refs.contains(&observation_id) {
        return Err("composite references itself".into());
    }
    let observation = Observation {
        schema_version: SchemaVersion::CURRENT,
        observation_id,
        tenant_id: tenant.clone(),
        detector_id: descriptor.id.clone(),
        detector_version: descriptor.version.clone(),
        window: draft.window,
        entities: draft.entities,
        signal_type: draft.signal_type,
        score: draft.score,
        score_calibrated: false,
        evidence_refs: evidence_refs.into_iter().collect(),
        dedupe_key: draft.dedupe_key,
        created_at: now,
        observation_refs: refs,
        join_confidence: Some(draft.join_confidence),
        expected_value: None,
        observed_value: None,
        threshold: None,
        severity: draft.severity,
        pack_id: None,
        classification,
        attributes: draft.attributes,
    };
    let bytes = check_final(&observation, limits)?;
    Ok((observation, bytes))
}
