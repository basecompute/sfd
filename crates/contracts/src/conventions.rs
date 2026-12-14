//! Shared conventions (spec section 6.0, normative): severity, confidence, data classification and
//! the schema version carried by every persisted contract.

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

use crate::error::ContractError;

/// `"<major>.<minor>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl SchemaVersion {
    /// The version this build writes.
    pub const CURRENT: SchemaVersion = SchemaVersion { major: 1, minor: 0 };

    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// True when this build can read a record of this version.
    pub fn is_supported(self) -> bool {
        self.major == Self::CURRENT.major
    }

    /// Errors with [`ContractError::UnsupportedSchemaVersion`] for an unreadable major version.
    pub fn check_supported(self) -> Result<(), ContractError> {
        if self.is_supported() {
            Ok(())
        } else {
            Err(ContractError::UnsupportedSchemaVersion {
                found: self,
                supported_major: Self::CURRENT.major,
            })
        }
    }
}

impl Default for SchemaVersion {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Error parsing a [`SchemaVersion`].
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("invalid schema version {0:?}: expected \"<major>.<minor>\"")]
pub struct InvalidSchemaVersion(pub String);

impl FromStr for SchemaVersion {
    type Err = InvalidSchemaVersion;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || InvalidSchemaVersion(s.to_owned());
        let (major, minor) = s.split_once('.').ok_or_else(err)?;
        let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if !digits(major) || !digits(minor) {
            return Err(err());
        }
        Ok(Self {
            major: major.parse().map_err(|_| err())?,
            minor: minor.parse().map_err(|_| err())?,
        })
    }
}

impl Serialize for SchemaVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The single ordered severity vocabulary: `info < low < medium < high < critical`.
/// Sinks map it to their own vocabulary; no other severity values appear in SFD contracts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Evidential strength. Independent of severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            ConfidenceLevel::Low => "low",
            ConfidenceLevel::Medium => "medium",
            ConfidenceLevel::High => "high",
        }
    }
}

/// Confidence level plus whether it is a calibrated probability band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Confidence {
    pub level: ConfidenceLevel,
    #[serde(default)]
    pub calibrated: bool,
}

impl Confidence {
    pub const fn uncalibrated(level: ConfidenceLevel) -> Self {
        Self {
            level,
            calibrated: false,
        }
    }
}

/// A model's or detector's self-reported uncertainty (spec 9.5: "uncertainty (or unknown)").
/// This is advisory, never a calibrated probability, so it has no ordering with `unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Uncertainty {
    Low,
    Medium,
    High,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Classification {
    Public,
    Internal,
    Confidential,
    Restricted,
    #[default]
    Unknown,
}

/// A classification after resolving `unknown` to `restricted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

/// An attempt to lower a classification outside an allowlisted projection.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("classification may only be raised: {from} -> {to} would lower it")]
pub struct ClassificationLowered {
    pub from: Classification,
    pub to: Classification,
}

impl Classification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Classification::Public => "public",
            Classification::Internal => "internal",
            Classification::Confidential => "confidential",
            Classification::Restricted => "restricted",
            Classification::Unknown => "unknown",
        }
    }

    /// Parses a label.
    pub fn from_label(label: &str) -> Self {
        match label {
            "public" => Classification::Public,
            "internal" => Classification::Internal,
            "confidential" => Classification::Confidential,
            "restricted" => Classification::Restricted,
            _ => Classification::Unknown,
        }
    }

    pub const fn is_unknown(&self) -> bool {
        matches!(self, Classification::Unknown)
    }

    /// The level used for every policy decision: `unknown` is `restricted`.
    pub const fn effective(self) -> EffectiveClassification {
        match self {
            Classification::Public => EffectiveClassification::Public,
            Classification::Internal => EffectiveClassification::Internal,
            Classification::Confidential => EffectiveClassification::Confidential,
            Classification::Restricted | Classification::Unknown => {
                EffectiveClassification::Restricted
            }
        }
    }

    pub fn join(self, other: Classification) -> Classification {
        match self.effective().cmp(&other.effective()) {
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Equal => {
                if self.is_unknown() {
                    other
                } else {
                    self
                }
            }
        }
    }

    /// [`join`](Self::join) over any number of parts.
    pub fn join_all<I: IntoIterator<Item = Classification>>(parts: I) -> Classification {
        parts
            .into_iter()
            .reduce(Classification::join)
            .unwrap_or(Classification::Unknown)
    }

    /// True when data with this classification may go to a destination cleared up to `ceiling`.
    pub fn permits(self, ceiling: EffectiveClassification) -> bool {
        self.effective() <= ceiling
    }

    /// Processors and packs may raise a classification, never lower it.
    pub fn raise_to(self, to: Classification) -> Result<Classification, ClassificationLowered> {
        if to.effective() >= self.effective() {
            Ok(to)
        } else {
            Err(ClassificationLowered { from: self, to })
        }
    }
}

impl fmt::Display for Classification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<EffectiveClassification> for Classification {
    fn from(c: EffectiveClassification) -> Self {
        match c {
            EffectiveClassification::Public => Classification::Public,
            EffectiveClassification::Internal => Classification::Internal,
            EffectiveClassification::Confidential => Classification::Confidential,
            EffectiveClassification::Restricted => Classification::Restricted,
        }
    }
}

impl Serialize for Classification {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Classification {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Classification;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a classification label")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Classification, E> {
                Ok(Classification::from_label(v))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Classification, E> {
                Ok(Classification::Unknown)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Classification, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Classification::Unknown)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Classification, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(Classification::Unknown)
            }
        }
        // `deserialize_any` so that a label of the wrong JSON type is also `unknown` rather than an
        // error: a missing or unrecognised label is `unknown`.
        d.deserialize_any(V)
    }
}

macro_rules! display_via_serde_name {
    ($($t:ty),*) => {$(
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl FromStr for $t {
            type Err = crate::error::ContractError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                serde_json::from_value(serde_json::Value::String(s.to_owned())).map_err(|_| {
                    crate::error::ContractError::invalid(stringify!($t), format!("{s:?}"))
                })
            }
        }
    )*};
}

display_via_serde_name!(Severity, ConfidenceLevel);
