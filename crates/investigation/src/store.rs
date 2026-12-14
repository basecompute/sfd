use chrono::Duration;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{EscalationId, InvestigationId, TenantId};
use sfd_state::{Db, Escalations, MetricCounters, Store, StoredInvestigation, WriteTx};
use std::collections::BTreeMap;

use crate::error::{InvestigationError, Result};
use crate::model::{EscalationExt, RunState};

/// Prefix of this crate's metric counter keys.
pub const METRIC_PREFIX: &str = "inv/";

/// Bucket of the metric counters.
pub fn metric_bucket() -> Duration {
    Duration::hours(1)
}

pub fn escalation_id(inv: &InvestigationId, ordinal: u32) -> EscalationId {
    let h = sfd_contracts::canonical::sha256_hex(
        format!("sfd.escalation.v1\n{inv}\n{ordinal}").as_bytes(),
    );
    EscalationId::new(format!("esc_{}", &h[..32])).expect("valid escalation id")
}

/// The working state stored with an investigation, if any.
pub fn run_of(s: &StoredInvestigation) -> Result<Option<RunState>> {
    match &s.working_state {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| {
            InvestigationError::Corrupt(format!(
                "{}: working state: {e}",
                s.investigation.investigation_id
            ))
        }),
    }
}

/// Repository helpers.
#[derive(Debug, Clone)]
pub struct Repo {
    pub store: Store,
    pub tenant: TenantId,
}

impl Repo {
    pub fn new(store: Store, tenant: TenantId) -> Self {
        Self { store, tenant }
    }

    /// The orchestrator's extension document of an escalation.
    pub async fn ext<D: Db>(&self, db: &mut D, id: &EscalationId) -> Result<Option<EscalationExt>> {
        let Some(s) = Escalations::get(db, &self.tenant, id).await? else {
            return Ok(None);
        };
        match s.extension {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| InvestigationError::Corrupt(format!("{id}: extension: {e}"))),
        }
    }

    pub async fn put_ext(
        &self,
        tx: &mut WriteTx,
        id: &EscalationId,
        e: &EscalationExt,
    ) -> Result<()> {
        let v =
            serde_json::to_value(e).map_err(|err| InvestigationError::Corrupt(err.to_string()))?;
        Escalations::set_extension(tx, &self.tenant, id, &v).await?;
        Ok(())
    }

    pub async fn bump(&self, tx: &mut WriteTx, name: &str, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        MetricCounters::add(
            tx,
            &self.tenant,
            &format!("{METRIC_PREFIX}{name}"),
            metric_bucket(),
            n,
        )
        .await?;
        Ok(())
    }

    /// Counter totals over `range` (names without the prefix).
    pub async fn metrics<D: Db>(
        &self,
        db: &mut D,
        range: TimeRange,
    ) -> Result<BTreeMap<String, u64>> {
        Ok(
            MetricCounters::totals(db, &self.tenant, METRIC_PREFIX, range)
                .await?
                .into_iter()
                .map(|(k, v)| (k.trim_start_matches(METRIC_PREFIX).to_owned(), v))
                .collect(),
        )
    }
}
