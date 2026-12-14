use crate::names::StreamAddress;

/// Which retention limit made a stream refuse a publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullReason {
    Messages,
    Bytes,
}

#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    #[error("invalid name: {0}")]
    InvalidName(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("stream {0} does not exist; call ensure_stream first")]
    StreamNotFound(StreamAddress),

    #[error("stream {address} is full ({reason:?}); message refused, not stored")]
    Full {
        address: StreamAddress,
        reason: FullReason,
    },

    #[error("message of {size} bytes exceeds the limit of {limit} bytes")]
    MessageTooLarge { size: usize, limit: usize },

    #[error("timed out: {0}")]
    Timeout(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("stale delivery: {0}")]
    StaleDelivery(String),

    #[error("protocol error: {0}")]
    Protocol(String),
}
