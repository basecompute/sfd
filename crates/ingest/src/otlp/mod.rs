//! OTLP: the OTLP-to-event mapping and the OTLP/HTTP + OTLP/gRPC receiver.

pub(crate) mod budget;
mod mapping;
pub mod presets;
mod receiver;
pub mod rules;

pub(crate) use mapping::hex as hex_bytes;

pub use mapping::{
    AttributeScope, Expanded, ExternalRefCandidate, OtlpEntityRule, OtlpLimits, OtlpMappingConfig,
    OtlpNormaliser, OtlpPayload, OtlpRecordContext, ReturnedItem, Signal, SpanIdentity,
    TooManyItems, decode_otlp_json,
};
pub use receiver::{OtlpReceiver, OtlpReceiverConfig, OtlpSource, RpcStatus};
pub use rules::{
    AttrCondition, DerivedKind, KindRule, KindRules, KindSource, KindSpec, Layout, RuleMatch,
};

#[cfg(test)]
mod tests;
