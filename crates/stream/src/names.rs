use std::collections::BTreeMap;
use std::fmt;

pub use sfd_contracts::TenantId;

use crate::error::StreamError;

/// Prefix of every SFD stream subject.
pub const SUBJECT_PREFIX: &str = "sfd";

fn is_lower_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The kind of stream inside a tenant, e.g. `events` or `observations`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamKind(String);

impl StreamKind {
    pub const MAX_LEN: usize = 32;

    pub fn new(value: impl Into<String>) -> Result<Self, StreamError> {
        let value = value.into();
        if is_lower_token(&value, Self::MAX_LEN) {
            Ok(Self(value))
        } else {
            Err(StreamError::InvalidName(format!(
                "stream kind {value:?}: must be 1-{} chars of [a-z0-9_-]",
                Self::MAX_LEN
            )))
        }
    }

    /// Normalised events (spec section 6.1).
    pub fn events() -> Self {
        Self("events".to_owned())
    }

    /// Observations (spec section 6.2).
    pub fn observations() -> Self {
        Self("observations".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A tenant-scoped stream: the unit of retention, dedupe and consumer naming.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamAddress {
    pub tenant: TenantId,
    pub kind: StreamKind,
}

impl StreamAddress {
    pub fn new(tenant: TenantId, kind: StreamKind) -> Self {
        Self { tenant, kind }
    }

    /// The concrete subject for one partition: `sfd.<tenant>.<kind>.<partition>`.
    pub fn subject(&self, partition: &PartitionKey) -> String {
        format!(
            "{SUBJECT_PREFIX}.{}.{}.{}",
            self.tenant.as_str(),
            self.kind.as_str(),
            partition.as_str()
        )
    }

    pub fn subject_filter(&self) -> String {
        format!(
            "{SUBJECT_PREFIX}.{}.{}.*",
            self.tenant.as_str(),
            self.kind.as_str()
        )
    }

    /// Backend stream name, e.g. `SFD_tenant-a_K_events`.
    pub fn stream_name(&self) -> String {
        format!("SFD_{}_K_{}", self.tenant.as_str(), self.kind.as_str())
    }

    /// Parses `sfd.<tenant>.<kind>.<partition>` back into its parts.
    pub fn parse_subject(subject: &str) -> Result<(StreamAddress, PartitionKey), StreamError> {
        let mut parts = subject.split('.');
        let (Some(prefix), Some(tenant), Some(kind), Some(partition), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(StreamError::Protocol(format!(
                "subject {subject:?} is not sfd.<tenant>.<kind>.<partition>"
            )));
        };
        if prefix != SUBJECT_PREFIX {
            return Err(StreamError::Protocol(format!(
                "subject {subject:?} does not start with {SUBJECT_PREFIX}."
            )));
        }
        let tenant = TenantId::new(tenant).map_err(|e| StreamError::Protocol(e.to_string()))?;
        Ok((
            StreamAddress::new(tenant, StreamKind::new(kind)?),
            PartitionKey::new(partition)?,
        ))
    }
}

impl fmt::Display for StreamAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.tenant, self.kind)
    }
}

/// Partition (ordering) key, typically the source id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PartitionKey(String);

impl PartitionKey {
    pub const MAX_LEN: usize = 128;

    fn allowed(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'@' | b'=' | b'+')
    }

    pub fn new(value: impl Into<String>) -> Result<Self, StreamError> {
        let value = value.into();
        let ok = !value.is_empty()
            && value.len() <= Self::MAX_LEN
            && value.bytes().all(|b| Self::allowed(b) || b == b'%');
        if ok {
            Ok(Self(value))
        } else {
            Err(StreamError::InvalidName(format!(
                "partition key {value:?}: must be 1-{} chars of [A-Za-z0-9_:@%=+-]",
                Self::MAX_LEN
            )))
        }
    }

    /// Percent-encodes any string (bytes outside the alphabet, and `%` itself, become `%XX`).
    pub fn encode(raw: &str) -> Result<Self, StreamError> {
        let mut out = String::with_capacity(raw.len());
        for b in raw.bytes() {
            if Self::allowed(b) {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        Self::new(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PartitionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable, publisher-chosen message id used for publish-side dedupe (`Nats-Msg-Id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(String);

impl MessageId {
    pub const MAX_LEN: usize = 256;

    pub fn new(value: impl Into<String>) -> Result<Self, StreamError> {
        let value = value.into();
        let ok = !value.is_empty()
            && value.len() <= Self::MAX_LEN
            && value.bytes().all(|b| b.is_ascii_graphic());
        if ok {
            Ok(Self(value))
        } else {
            Err(StreamError::InvalidName(format!(
                "message id {value:?}: must be 1-{} bytes of visible ASCII",
                Self::MAX_LEN
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Durable consumer name, scoped to one [`StreamAddress`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConsumerName(String);

impl ConsumerName {
    pub const MAX_LEN: usize = 64;

    pub fn new(value: impl Into<String>) -> Result<Self, StreamError> {
        let value = value.into();
        if is_lower_token(&value, Self::MAX_LEN) {
            Ok(Self(value))
        } else {
            Err(StreamError::InvalidName(format!(
                "consumer name {value:?}: must be 1-{} chars of [a-z0-9_-]",
                Self::MAX_LEN
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ConsumerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Application headers carried with a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(BTreeMap<String, String>);

impl Headers {
    pub const MAX_NAME_LEN: usize = 64;
    pub const MAX_VALUE_LEN: usize = 4096;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn validate_name(name: &str) -> Result<(), StreamError> {
        let ok = !name.is_empty()
            && name.len() <= Self::MAX_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !name.to_ascii_lowercase().starts_with("nats-");
        if ok {
            Ok(())
        } else {
            Err(StreamError::InvalidName(format!(
                "header name {name:?}: must be 1-{} chars of [A-Za-z0-9_-] and not start with Nats-",
                Self::MAX_NAME_LEN
            )))
        }
    }

    pub fn validate_value(value: &str) -> Result<(), StreamError> {
        if value.len() <= Self::MAX_VALUE_LEN && !value.chars().any(char::is_control) {
            Ok(())
        } else {
            Err(StreamError::InvalidName(format!(
                "header value {value:?}: at most {} bytes, no control characters",
                Self::MAX_VALUE_LEN
            )))
        }
    }

    /// Inserts or replaces a header.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<&mut Self, StreamError> {
        let (name, value) = (name.into(), value.into());
        Self::validate_name(&name)?;
        Self::validate_value(&value)?;
        self.0.insert(name, value);
        Ok(self)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Approximate encoded size, used for byte accounting.
    pub(crate) fn encoded_len(&self) -> usize {
        self.0.iter().map(|(k, v)| k.len() + v.len() + 4).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(t: &str, k: &str) -> StreamAddress {
        StreamAddress::new(TenantId::new(t).unwrap(), StreamKind::new(k).unwrap())
    }

    #[test]
    fn subject_round_trip_and_no_wildcards() {
        let a = addr("tenant_a", "events");
        let p = PartitionKey::new("zeek-office").unwrap();
        assert_eq!(a.subject(&p), "sfd.tenant_a.events.zeek-office");
        assert_eq!(a.subject_filter(), "sfd.tenant_a.events.*");
        let (back, bp) = StreamAddress::parse_subject(&a.subject(&p)).unwrap();
        assert_eq!(back, a);
        assert_eq!(bp, p);
        for bad in ["*", ">", "a.b", "a b", ""] {
            assert!(PartitionKey::new(bad).is_err(), "{bad}");
            assert!(StreamKind::new(bad).is_err(), "{bad}");
            assert!(TenantId::new(bad).is_err(), "{bad}");
        }
        assert!(StreamAddress::parse_subject("sfd.a.events.x.y").is_err());
        assert!(StreamAddress::parse_subject("other.a.events.x").is_err());
    }

    #[test]
    fn stream_names_are_injective() {
        assert_ne!(
            addr("a_b", "c").stream_name(),
            addr("a", "b_c").stream_name()
        );
        assert_ne!(
            addr("a-k", "c").stream_name(),
            addr("a", "k-c").stream_name()
        );
    }

    #[test]
    fn partition_encode() {
        let p = PartitionKey::encode("zeek.office 1%").unwrap();
        assert_eq!(p.as_str(), "zeek%2Eoffice%201%25");
        assert!(PartitionKey::encode("").is_err());
    }

    #[test]
    fn header_validation() {
        let mut h = Headers::new();
        assert!(h.insert("Content-Type", "application/json").is_ok());
        assert!(h.insert("Nats-Msg-Id", "x").is_err());
        assert!(h.insert("nats-anything", "x").is_err());
        assert!(h.insert("bad name", "x").is_err());
        assert!(h.insert("ok", "line\nbreak").is_err());
        assert!(MessageId::new("evt 1").is_err());
        assert!(MessageId::new("evt_001").is_ok());
    }
}
