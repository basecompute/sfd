//! Synthetic test findings (the setup checklist's end-to-end check, spec 15.1).

use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{Finding, FindingId, FindingStatus, FindingType, PackId, TenantId};
use sfd_state::{FindingFilter, FindingSort, Findings, Outbox, OutboxFilter, OutboxState, WriteTx};

use crate::error::LifecycleError;
use crate::routing::RoutingPolicy;

/// Pack id of synthetic test findings.
pub const SYNTHETIC_PACK_ID: &str = "sfd-test";
/// Finding type of synthetic test findings.
pub const SYNTHETIC_FINDING_TYPE: &str = "sfd.synthetic_test";
/// Engine component that resolves synthetic findings (revision actor).
pub const SYNTHETIC_CHECK_ACTOR: &str = "synthetic-check";
/// Default self-resolution deadline after creation.
pub const SYNTHETIC_DEADLINE: chrono::Duration = chrono::Duration::hours(1);

/// Whether `finding` is a synthetic test finding (pack id AND type).
pub fn is_synthetic(finding: &Finding) -> bool {
    finding.pack_id.as_str() == SYNTHETIC_PACK_ID
        && finding.finding_type.as_str() == SYNTHETIC_FINDING_TYPE
}

pub(crate) fn is_reserved(pack: &PackId, finding_type: &FindingType) -> bool {
    pack.as_str() == SYNTHETIC_PACK_ID || finding_type.as_str() == SYNTHETIC_FINDING_TYPE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntheticCheckCapability {
    _private: (),
}

impl SyntheticCheckCapability {
    /// For the daemon's built-in setup check.
    pub fn built_in_setup_check() -> Self {
        Self { _private: () }
    }
}

pub async fn resolve_due_synthetic_in(
    tx: &mut WriteTx,
    tenant: &TenantId,
    routing: &RoutingPolicy,
    deadline: chrono::Duration,
    limit: u32,
) -> Result<Vec<FindingId>, LifecycleError> {
    let filter = FindingFilter {
        statuses: vec![
            FindingStatus::Open,
            FindingStatus::Acknowledged,
            FindingStatus::Investigating,
        ],
        pack_ids: vec![
            PackId::new(SYNTHETIC_PACK_ID).map_err(|e| LifecycleError::Invalid(e.to_string()))?,
        ],
        finding_types: vec![
            FindingType::new(SYNTHETIC_FINDING_TYPE)
                .map_err(|e| LifecycleError::Invalid(e.to_string()))?,
        ],
        ..FindingFilter::default()
    };
    let candidates = Findings::list(tx, tenant, &filter, FindingSort::CreatedDesc, None, limit)
        .await?
        .items;
    let now = tx.now();
    let mut resolved = Vec::new();
    for f in candidates {
        if !is_synthetic(&f) {
            continue;
        }
        let expired = f
            .created_at
            .checked_add_signed(deadline)
            .is_none_or(|d| now >= d);
        if !expired && !settled(tx, tenant, &f.finding_id).await? {
            continue;
        }
        let id = f.finding_id.clone();
        crate::lifecycle::transition_in(
            tx,
            tenant,
            routing,
            f,
            FindingStatus::Resolved,
            RevisionActor::Engine {
                component: Some(SYNTHETIC_CHECK_ACTOR.to_owned()),
            },
            None,
            None,
        )
        .await?;
        resolved.push(id);
    }
    Ok(resolved)
}

async fn settled(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<bool, LifecycleError> {
    for state in [OutboxState::Pending, OutboxState::Leased] {
        let filter = OutboxFilter {
            state: Some(state),
            sink_id: None,
            finding_id: Some(id.clone()),
        };
        if !Outbox::list(tx, tenant, &filter, None, 1)
            .await?
            .items
            .is_empty()
        {
            return Ok(false);
        }
    }
    Ok(true)
}
