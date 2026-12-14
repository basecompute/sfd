//! Alert-loop prevention in replay: raw and OTLP inputs can run behind the ingest
//! crate's [`sfd_ingest::LoopGuard`] exactly as a live source does.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sfd_contracts::{EventKind, FindingId, SourceId, TenantId};
use sfd_ingest::loop_guard::ExternalRefMatch;
use sfd_ingest::{ExternalRefLookup, LoopGuard, ReconcileError, ReconciliationSink};

/// The manifest's `loop_guard` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopGuardSpec {
    pub deployment_id: String,
    #[serde(default)]
    pub protect_kinds: BTreeSet<EventKind>,
    #[serde(default)]
    pub sources: BTreeSet<SourceId>,
    #[serde(default)]
    pub external_refs: BTreeMap<String, Option<RecordedRefMatch>>,
}

/// One recorded external-reference lookup result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedRefMatch {
    pub finding_id: FindingId,
    #[serde(default)]
    pub revision: Option<u64>,
}

impl LoopGuardSpec {
    pub fn new(deployment_id: impl Into<String>) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            protect_kinds: BTreeSet::new(),
            sources: BTreeSet::new(),
            external_refs: BTreeMap::new(),
        }
    }

    /// The protected kinds (builder form of [`LoopGuardSpec::protect_kinds`]).
    pub fn protecting(mut self, kinds: impl IntoIterator<Item = EventKind>) -> Self {
        self.protect_kinds = kinds.into_iter().collect();
        self
    }

    pub fn for_sources(mut self, sources: impl IntoIterator<Item = SourceId>) -> Self {
        self.sources = sources.into_iter().collect();
        self
    }

    /// Whether the guard applies to a raw, OTLP or capture input of `source`.
    pub fn applies_to(&self, source: &SourceId) -> bool {
        self.sources.is_empty() || self.sources.contains(source)
    }

    pub fn guard(&self) -> LoopGuard {
        LoopGuard::new(self.deployment_id.clone())
            .protect_kinds(self.protect_kinds.iter().cloned())
            .with_external_refs(Arc::new(RecordedLookup(self.external_refs.clone())))
    }

    /// [`LoopGuardSpec::guard`] with `reconciliation` as its reconciliation sink.
    pub fn to_guard(&self, reconciliation: Arc<dyn ReconciliationSink>) -> LoopGuard {
        self.guard().with_reconciliation(reconciliation)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        let n = self.deployment_id.chars().count();
        if !(1..=128).contains(&n) || self.deployment_id.chars().any(char::is_control) {
            return Err("loop_guard.deployment_id must be 1-128 characters".into());
        }
        Ok(())
    }
}

struct RecordedLookup(BTreeMap<String, Option<RecordedRefMatch>>);

#[async_trait]
impl ExternalRefLookup for RecordedLookup {
    async fn find_by_external_ref(
        &self,
        _tenant: &TenantId,
        external_ref: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError> {
        Ok(self
            .0
            .get(external_ref)
            .cloned()
            .flatten()
            .map(|m| ExternalRefMatch {
                finding_id: m.finding_id,
                revision: m.revision,
            }))
    }
}
