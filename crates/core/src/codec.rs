//! How events travel through the stream: addresses, partitions, message ids, payload and headers.

use bytes::Bytes;
use sfd_contracts::{Event, SourceId, TenantId};
use sfd_stream::{
    Headers, MessageId, OutboundMessage, PartitionKey, StreamAddress, StreamError, StreamKind,
};

/// Header naming the payload encoding of an event message.
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
/// Content type of event payloads: the `Event` contract as JSON.
pub const EVENT_CONTENT_TYPE: &str = "application/vnd.sfd.event+json";

/// Dead-letter headers (spec 13.3: nothing is dropped silently).
pub const HEADER_DLQ_REASON: &str = "Sfd-Dlq-Reason";
pub const HEADER_DLQ_DETAIL: &str = "Sfd-Dlq-Detail";
pub const HEADER_DLQ_ORIGINAL_SEQUENCE: &str = "Sfd-Dlq-Original-Sequence";
pub const HEADER_DLQ_ORIGINAL_MESSAGE_ID: &str = "Sfd-Dlq-Original-Message-Id";
pub const HEADER_DLQ_ORIGINAL_STREAM: &str = "Sfd-Dlq-Original-Stream";
pub const HEADER_DLQ_DELIVERY_COUNT: &str = "Sfd-Dlq-Delivery-Count";
pub const HEADER_DLQ_CONSUMER: &str = "Sfd-Dlq-Consumer";

/// The tenant's normalised-event stream.
pub fn events_address(tenant: &TenantId) -> StreamAddress {
    StreamAddress::new(tenant.clone(), StreamKind::events())
}

/// Stream kind of the dead-letter stream for events.
pub fn dead_letter_kind() -> StreamKind {
    StreamKind::new("events-dlq").expect("constant stream kind is valid")
}

/// The tenant's dead-letter stream for events.
pub fn dead_letter_address(tenant: &TenantId) -> StreamAddress {
    StreamAddress::new(tenant.clone(), dead_letter_kind())
}

/// Partition (ordering) key of a source's events: the source id.
pub fn partition_for(source: &SourceId) -> Result<PartitionKey, StreamError> {
    PartitionKey::encode(source.as_str())
}

pub fn encode_event(
    address: &StreamAddress,
    event: &Event,
) -> Result<OutboundMessage, EncodeError> {
    let payload = serde_json::to_vec(event).map_err(|e| EncodeError(e.to_string()))?;
    let partition = partition_for(&event.source_id).map_err(|e| EncodeError(e.to_string()))?;
    let message_id =
        MessageId::new(event.event_id.as_str()).map_err(|e| EncodeError(e.to_string()))?;
    let mut headers = Headers::new();
    headers
        .insert(HEADER_CONTENT_TYPE, EVENT_CONTENT_TYPE)
        .map_err(|e| EncodeError(e.to_string()))?;
    Ok(
        OutboundMessage::new(address.clone(), partition, message_id, Bytes::from(payload))
            .with_headers(headers),
    )
}

#[derive(Debug, thiserror::Error)]
#[error("event cannot be encoded: {0}")]
pub struct EncodeError(pub String);

/// Why a delivered message could not be turned into an event for this tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeFailure {
    pub reason: &'static str,
    pub detail: String,
}

/// Decodes and validates an event payload delivered on `tenant`'s events stream.
pub fn decode_event(tenant: &TenantId, payload: &[u8]) -> Result<Event, DecodeFailure> {
    let event: Event = serde_json::from_slice(payload).map_err(|e| DecodeFailure {
        reason: "undecodable",
        detail: e.to_string(),
    })?;
    event.validate().map_err(|e| DecodeFailure {
        reason: "invalid_event",
        detail: e.to_string(),
    })?;
    if &event.tenant_id != tenant {
        return Err(DecodeFailure {
            reason: "wrong_tenant",
            detail: format!(
                "event {} belongs to tenant {}, stream belongs to {}",
                event.event_id, event.tenant_id, tenant
            ),
        });
    }
    Ok(event)
}

pub(crate) fn header_safe(text: &str) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if out.len() > Headers::MAX_VALUE_LEN {
        let mut cut = Headers::MAX_VALUE_LEN;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}
