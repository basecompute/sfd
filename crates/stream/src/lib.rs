//! Durable event transport for Superfluid Defence (spec sections 13.2, 13.3, 24, 24.1).

mod connect;
mod error;
mod jetstream;
mod ledger;
mod memory;
mod names;
mod transport;

pub use connect::{ConnectionSettings, Credentials, NatsPermissions, TlsSettings};
pub use error::{FullReason, StreamError};
pub use jetstream::{INCARNATION_KEY, JetStreamConfig, JetStreamStream, Storage};
pub use memory::{InProcessConfig, InProcessStream};
pub use names::{
    ConsumerName, Headers, MessageId, PartitionKey, SUBJECT_PREFIX, StreamAddress, StreamKind,
    TenantId,
};
pub use transport::{
    Acknowledger, Batch, ConsumerConfig, ConsumerStats, Delivery, EventStream, OnFull,
    OutboundMessage, PublishOutcome, ReceivedMessage, Recovery, Retention, RetentionLimits,
    Settlement, StreamConsumer, StreamIncarnation, StreamSpec, StreamStats, TransportMetrics,
};
