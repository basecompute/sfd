//! Pack isolation enforced by the stage itself, independent of the pack loader.

use std::collections::BTreeSet;

use sfd_contracts::{Observation, PackId, SignalType};

/// Which producers a pack correlator may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProducerRule {
    pub own: PackId,
    pub grants: BTreeSet<(SignalType, PackId)>,
}

impl ProducerRule {
    pub(crate) fn allows(&self, o: &Observation) -> bool {
        match &o.pack_id {
            Some(p) if *p == self.own => true,
            Some(p) => self.grants.contains(&(o.signal_type.clone(), p.clone())),
            None => false,
        }
    }
}

/// The registered pack whose namespace `signal` lies in, if any.
pub(crate) fn namespace_owner<'a>(
    signal: &SignalType,
    packs: &'a BTreeSet<PackId>,
) -> Option<&'a PackId> {
    let s = signal.as_str();
    packs.iter().find(|p| {
        s.strip_prefix(p.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
    })
}
