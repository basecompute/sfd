//! Registration errors.

use sfd_contracts::{DetectorId, PackId, SignalType};

/// Why a set of plugins could not be registered with an [`crate::IntelStage`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    #[error("plugin id {0} is registered more than once")]
    DuplicateId(DetectorId),
    #[error("plugin {0} has an empty version")]
    EmptyVersion(DetectorId),
    #[error("observation consumer {0:?} is registered more than once")]
    DuplicateConsumer(String),
    #[error("correlator {id} consumes its own output signal {signal}")]
    SelfLoop { id: DetectorId, signal: SignalType },
    #[error("correlator graph has a cycle: {}", fmt_cycle(.cycle))]
    CorrelatorCycle { cycle: Vec<DetectorId> },
    #[error("correlator {0} declares no input signals")]
    NoInputSignals(DetectorId),
    #[error("correlator {0} declares no output signals")]
    NoOutputSignals(DetectorId),
    #[error("correlator {0} has a negative max_lookback")]
    NegativeLookback(DetectorId),
    #[error("plugin {id} declares signal {signal}, which is in the namespace of pack {pack}")]
    ForeignNamespace {
        id: DetectorId,
        signal: SignalType,
        pack: PackId,
    },
    #[error("invalid configuration: {0}")]
    Config(String),
}

fn fmt_cycle(cycle: &[DetectorId]) -> String {
    cycle
        .iter()
        .map(DetectorId::as_str)
        .collect::<Vec<_>>()
        .join(" -> ")
}
