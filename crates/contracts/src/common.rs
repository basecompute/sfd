//! Small value types shared by several contracts.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::canonical::{canonical_json, sha256_hex};
use crate::error::{ContractError, InvalidId};
use crate::ids::{EntityId, EntityType, ProviderId, SourceId};

/// Free-form, forward-compatible attributes.
pub type Attributes = serde_json::Map<String, serde_json::Value>;

/// A reference to an entity: `{"type": "host", "id": "host_042"}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityRef {
    #[serde(rename = "type")]
    pub entity_type: EntityType,
    pub id: EntityId,
}

impl EntityRef {
    pub fn new(entity_type: EntityType, id: EntityId) -> Self {
        Self { entity_type, id }
    }
}

/// A time interval with `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawTimeRange")]
pub struct TimeRange {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[derive(Deserialize)]
struct RawTimeRange {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl TryFrom<RawTimeRange> for TimeRange {
    type Error = ContractError;
    fn try_from(r: RawTimeRange) -> Result<Self, Self::Error> {
        TimeRange::new(r.start, r.end)
    }
}

impl TimeRange {
    pub fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Result<Self, ContractError> {
        let r = Self { start, end };
        r.validate()?;
        Ok(r)
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        if self.start > self.end {
            return Err(ContractError::invalid("time_range", "start is after end"));
        }
        Ok(())
    }

    /// A degenerate range with `start == end`.
    pub fn is_instant(&self) -> bool {
        self.start == self.end
    }

    /// Whether `t` lies in the range: `start <= t < end`, or `t == start` for an instant.
    pub fn contains(&self, t: DateTime<Utc>) -> bool {
        t == self.start || (self.start < t && t < self.end)
    }

    /// Whether the two ranges share at least one instant (see the type docs).
    pub fn overlaps(&self, other: &TimeRange) -> bool {
        let s = self.start.max(other.start);
        self.contains(s) && other.contains(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PayloadRef {
    pub source: SourceId,
    pub id: String,
}

/// `sha256:<64 lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContentHash(String);

impl ContentHash {
    const PREFIX: &'static str = "sha256:";

    pub fn parse(value: impl Into<String>) -> Result<Self, InvalidId> {
        let value = value.into();
        let ok = value.strip_prefix(Self::PREFIX).is_some_and(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if ok {
            Ok(Self(value))
        } else {
            Err(InvalidId::new(
                "ContentHash",
                value,
                "expected sha256:<64 lowercase hex>",
            ))
        }
    }

    /// Hash of raw bytes.
    pub fn sha256(bytes: &[u8]) -> Self {
        Self(format!("{}{}", Self::PREFIX, sha256_hex(bytes)))
    }

    /// Hash of a JSON value in canonical form (see [`crate::canonical`]).
    pub fn of_json(value: &serde_json::Value) -> Self {
        Self::sha256(canonical_json(value).as_bytes())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ContentHash {
    type Error = InvalidId;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(s)
    }
}

impl From<ContentHash> for String {
    fn from(h: ContentHash) -> String {
        h.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An amount of US dollars in millionths.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UsdMicros(pub u64);

impl UsdMicros {
    pub const ZERO: UsdMicros = UsdMicros(0);

    pub fn saturating_add(self, other: UsdMicros) -> UsdMicros {
        UsdMicros(self.0.saturating_add(other.0))
    }
}

/// Trust zone of an inference route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustZone {
    Local,
    PrivateDatacentre,
    ExternalHosted,
}

/// A concrete model on a provider, as resolved by routing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelRef {
    pub provider_id: ProviderId,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Token usage and estimated cost of one model call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost: Option<UsdMicros>,
}

impl TokenUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}
