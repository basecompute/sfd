//! Identifiers (spec sections 6.0-6.6).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::canonical::{IdHasher, canonical_json};
use crate::clock::Clock;
use crate::error::InvalidId;

/// Serialised as a plain string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TenantId(String);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid tenant id {0:?}: must be 1-64 chars of [a-z0-9_-]")]
pub struct InvalidTenantId(pub String);

impl TenantId {
    /// Tenant ids are used in stream subjects and storage keys, so the alphabet is restricted.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidTenantId> {
        let value = value.into();
        let ok = !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if ok {
            Ok(Self(value))
        } else {
            Err(InvalidTenantId(value))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for TenantId {
    type Err = InvalidTenantId;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for TenantId {
    type Error = InvalidTenantId;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl From<TenantId> for String {
    fn from(t: TenantId) -> String {
        t.0
    }
}

impl AsRef<str> for TenantId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn is_slug_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
}

fn check_name(v: &str) -> Result<(), &'static str> {
    if v.is_empty() || v.len() > 64 {
        return Err("must be 1-64 chars");
    }
    if !v.bytes().all(is_slug_byte) {
        return Err("allowed characters are [a-z0-9_-]");
    }
    Ok(())
}

fn check_dotted(v: &str) -> Result<(), &'static str> {
    if v.is_empty() || v.len() > 128 {
        return Err("must be 1-128 chars");
    }
    if !v
        .split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(is_slug_byte))
    {
        return Err("must be dot-separated non-empty segments of [a-z0-9_-]");
    }
    Ok(())
}

fn check_opaque(v: &str, max: usize) -> Result<(), &'static str> {
    if v.is_empty() {
        return Err("must not be empty");
    }
    if v.len() > max {
        return Err("too long");
    }
    if v.chars().any(char::is_control) {
        return Err("must not contain control characters");
    }
    if v.trim() != v {
        return Err("must not have leading or trailing whitespace");
    }
    Ok(())
}

fn check_token(v: &str) -> Result<(), &'static str> {
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.as_bytes()[0].is_ascii_lowercase()
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err("must match ^[a-z][a-z0-9_]{0,63}$")
    }
}

fn check_prefixed(v: &str, prefix: &str) -> Result<(), &'static str> {
    let Some(body) = v.strip_prefix(prefix) else {
        return Err("missing type prefix");
    };
    if body.is_empty() || body.len() > 96 {
        return Err("body must be 1-96 chars");
    }
    if !body.bytes().all(is_slug_byte) {
        return Err("body characters must be [a-z0-9_-]");
    }
    Ok(())
}

/// Shared impls for a validated string newtype.
macro_rules! string_newtype {
    ($(#[$m:meta])* $name:ident, $check:expr) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, InvalidId> {
                let value = value.into();
                let check: fn(&str) -> Result<(), &'static str> = $check;
                match check(&value) {
                    Ok(()) => Ok(Self(value)),
                    Err(reason) => Err(InvalidId::new(stringify!($name), value, reason)),
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl std::str::FromStr for $name {
            type Err = InvalidId;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

/// A prefixed record id.
macro_rules! prefixed_id {
    ($(#[$m:meta])* $name:ident, $prefix:literal) => {
        string_newtype!($(#[$m])* $name, |v| check_prefixed(v, $prefix));

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            /// The part after the type prefix.
            pub fn body(&self) -> &str {
                &self.0[Self::PREFIX.len()..]
            }
        }
    };
}

/// Host-assigned ids: generated from a UUIDv7 whose timestamp comes from the injected clock.
macro_rules! generated_id {
    ($name:ident) => {
        impl $name {
            /// Wraps an existing UUID (e.g. from a seeded generator in tests).
            pub fn from_uuid(uuid: uuid::Uuid) -> Self {
                Self(format!("{}{}", Self::PREFIX, uuid.simple()))
            }

            /// A new UUIDv7-based id timestamped `at`.
            pub fn generate_at(at: DateTime<Utc>) -> Self {
                Self::from_uuid(uuid_v7_at(at))
            }

            /// A new id timestamped with `clock.now()`.
            pub fn generate(clock: &dyn Clock) -> Self {
                Self::generate_at(clock.now())
            }
        }
    };
}

fn uuid_v7_at(at: DateTime<Utc>) -> uuid::Uuid {
    let secs = u64::try_from(at.timestamp()).unwrap_or(0);
    let ts = uuid::Timestamp::from_unix(uuid::NoContext, secs, at.timestamp_subsec_nanos());
    uuid::Uuid::new_v7(ts)
}

prefixed_id!(
    /// Deterministic event id. Build with [`EventId::derive`].
    EventId,
    "evt_"
);
prefixed_id!(ObservationId, "obs_");
prefixed_id!(InvestigationId, "inv_");
prefixed_id!(FindingId, "fnd_");
prefixed_id!(
    /// Evidence record id. The spec's `ev_001` (6.4) is canonical; `ev-101` in the 9.5 model
    /// output example is a model citation, carried as a [`CitedRef`].
    EvidenceId,
    "ev_"
);
prefixed_id!(EscalationId, "esc_");
prefixed_id!(
    /// One dispatch attempt of an escalation.
    AttemptId,
    "att_"
);

generated_id!(ObservationId);
generated_id!(InvestigationId);
generated_id!(FindingId);
generated_id!(EvidenceId);
generated_id!(EscalationId);
generated_id!(AttemptId);

/// What an [`EventId`] is derived from, in order of preference.
#[derive(Debug, Clone, Copy)]
pub enum EventIdBasis<'a> {
    NativeRecordId(&'a str),
    Offset {
        partition: &'a str,
        offset: u64,
    },
    Content {
        payload: &'a serde_json::Value,
        event_time: DateTime<Utc>,
    },
}

impl EventId {
    /// Derives the deterministic event id.
    pub fn derive(
        tenant: &TenantId,
        source: &SourceId,
        basis: EventIdBasis<'_>,
    ) -> Result<EventId, InvalidId> {
        let mut h = IdHasher::new("sfd.event_id.v1");
        h.field(tenant.as_str().as_bytes());
        h.field(source.as_str().as_bytes());
        match basis {
            EventIdBasis::NativeRecordId(id) => {
                if id.is_empty() {
                    return Err(InvalidId::new("EventId", "", "native record id is empty"));
                }
                h.field(b"native");
                h.field(id.as_bytes());
            }
            EventIdBasis::Offset { partition, offset } => {
                if partition.is_empty() {
                    return Err(InvalidId::new("EventId", "", "offset partition is empty"));
                }
                h.field(b"offset");
                h.field(partition.as_bytes());
                h.field(&offset.to_be_bytes());
            }
            EventIdBasis::Content {
                payload,
                event_time,
            } => {
                h.field(b"content");
                h.field(canonical_json(payload).as_bytes());
                let t = event_time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                h.field(t.as_bytes());
            }
        }
        Ok(EventId(format!(
            "{}{}",
            Self::PREFIX,
            &h.finish_hex()[..32]
        )))
    }
}

fn derived_body(h: IdHasher) -> String {
    h.finish_hex()[..32].to_owned()
}

impl FindingId {
    /// Deterministic finding id.
    pub fn derive(
        tenant: &TenantId,
        dedupe_key: &DedupeKey,
        incarnation: &str,
    ) -> Result<FindingId, InvalidId> {
        if incarnation.is_empty() {
            return Err(InvalidId::new("FindingId", "", "incarnation is empty"));
        }
        let mut h = IdHasher::new("sfd.finding_id.v1");
        h.field(tenant.as_str().as_bytes());
        h.field(dedupe_key.as_str().as_bytes());
        h.field(incarnation.as_bytes());
        Ok(FindingId(format!("{}{}", Self::PREFIX, derived_body(h))))
    }
}

impl ObservationId {
    /// Deterministic observation id: one detector version, one dedupe key, one window.
    pub fn derive(
        tenant: &TenantId,
        detector_id: &DetectorId,
        detector_version: &str,
        dedupe_key: &DedupeKey,
        window: &crate::common::TimeRange,
    ) -> Result<ObservationId, InvalidId> {
        if detector_version.is_empty() {
            return Err(InvalidId::new(
                "ObservationId",
                "",
                "detector version is empty",
            ));
        }
        let mut h = IdHasher::new("sfd.observation_id.v1");
        h.field(tenant.as_str().as_bytes());
        h.field(detector_id.as_str().as_bytes());
        h.field(detector_version.as_bytes());
        h.field(dedupe_key.as_str().as_bytes());
        h.time(window.start);
        h.time(window.end);
        Ok(ObservationId(format!(
            "{}{}",
            Self::PREFIX,
            derived_body(h)
        )))
    }

    /// Deterministic id of a correlator's composite observation.
    pub fn derive_composite(
        tenant: &TenantId,
        detector_id: &DetectorId,
        detector_version: &str,
        dedupe_key: &DedupeKey,
        window: &crate::common::TimeRange,
        observation_refs: &[ObservationId],
    ) -> Result<ObservationId, InvalidId> {
        if detector_version.is_empty() {
            return Err(InvalidId::new(
                "ObservationId",
                "",
                "detector version is empty",
            ));
        }
        if observation_refs.is_empty() {
            return Err(InvalidId::new(
                "ObservationId",
                "",
                "a composite needs at least one observation ref",
            ));
        }
        let mut refs: Vec<&str> = observation_refs.iter().map(|r| r.as_str()).collect();
        refs.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        refs.dedup();
        let mut h = IdHasher::new("sfd.observation_composite_id.v1");
        h.field(tenant.as_str().as_bytes());
        h.field(detector_id.as_str().as_bytes());
        h.field(detector_version.as_bytes());
        h.field(dedupe_key.as_str().as_bytes());
        h.time(window.start);
        h.time(window.end);
        h.field(&(refs.len() as u64).to_be_bytes());
        for r in refs {
            h.field(r.as_bytes());
        }
        Ok(ObservationId(format!(
            "{}{}",
            Self::PREFIX,
            derived_body(h)
        )))
    }
}

impl EvidenceId {
    /// Deterministic evidence id.
    pub fn derive(
        tenant: &TenantId,
        source: &SourceId,
        reference: &crate::evidence::EvidenceReference,
        time_range: Option<&crate::common::TimeRange>,
        content_hash: Option<&crate::common::ContentHash>,
    ) -> EvidenceId {
        use crate::evidence::EvidenceReference as R;
        let mut h = IdHasher::new("sfd.evidence_id.v1");
        h.field(tenant.as_str().as_bytes());
        h.field(source.as_str().as_bytes());
        match reference {
            R::Event { event_id } => {
                h.field(b"event");
                h.field(event_id.as_str().as_bytes());
            }
            R::Observation { observation_id } => {
                h.field(b"observation");
                h.field(observation_id.as_str().as_bytes());
            }
            R::Query { capability, query } => {
                h.field(b"query");
                h.field(capability.as_str().as_bytes());
                h.field(query.as_bytes());
            }
            R::External { uri } => {
                h.field(b"external");
                h.field(uri.as_bytes());
            }
        }
        h.option(time_range, |h, r| {
            h.time(r.start);
            h.time(r.end);
        });
        h.option(content_hash, |h, c| h.field(c.as_str().as_bytes()));
        EvidenceId(format!("{}{}", Self::PREFIX, derived_body(h)))
    }
}

impl InvestigationId {
    pub fn derive(
        tenant: &TenantId,
        trigger: &crate::investigation::Trigger,
        incarnation: &str,
    ) -> Result<InvestigationId, InvalidId> {
        use crate::investigation::Trigger as T;
        if incarnation.is_empty() {
            return Err(InvalidId::new(
                "InvestigationId",
                "",
                "incarnation is empty",
            ));
        }
        let mut h = IdHasher::new("sfd.investigation_id.v1");
        h.field(tenant.as_str().as_bytes());
        match trigger {
            T::Observation { observation_id } => {
                h.field(b"observation");
                h.field(observation_id.as_str().as_bytes());
            }
            T::ExternalAlert {
                source_id,
                external_id,
            } => {
                h.field(b"external_alert");
                h.field(source_id.as_str().as_bytes());
                h.field(external_id.as_bytes());
            }
            T::Schedule { monitor_id } => {
                h.field(b"schedule");
                h.field(monitor_id.as_str().as_bytes());
            }
            T::Manual { requested_by } => {
                h.field(b"manual");
                h.field(requested_by.as_bytes());
            }
        }
        h.field(incarnation.as_bytes());
        Ok(InvestigationId(format!(
            "{}{}",
            Self::PREFIX,
            derived_body(h)
        )))
    }
}

string_newtype!(
    /// A configured source, e.g. `zeek-office`.
    SourceId,
    check_name
);
string_newtype!(DetectorId, check_name);
string_newtype!(
    /// An intelligence pack, e.g. `network-security`.
    PackId,
    check_name
);
string_newtype!(PolicyId, check_name);
string_newtype!(
    /// An output adapter instance, e.g. `local-workflow`.
    SinkId,
    check_name
);
string_newtype!(
    /// A registered inference provider, e.g. `local`, `datacentre`.
    ProviderId,
    check_name
);
string_newtype!(MonitorId, check_name);
string_newtype!(
    /// An escalation stage, e.g. `deep-local`. The initial triage stage is
    /// conventionally named after its role, e.g. `classifier`.
    StageId,
    check_name
);

string_newtype!(
    /// Event kind, e.g. `network.flow`.
    EventKind,
    check_dotted
);
string_newtype!(
    /// Finding type, e.g. `security.suspected_data_exfiltration`.
    FindingType,
    check_dotted
);
string_newtype!(SignalType, check_dotted);
string_newtype!(
    /// Entity type, e.g. `host`. Packs may define new types without a core change.
    EntityType,
    check_dotted
);
string_newtype!(
    /// Relationship kind between entities, e.g. `owns`, `possibly_same_as`.
    RelationKind,
    check_dotted
);

string_newtype!(
    /// Tenant-scoped entity id, e.g. `host_042`. Opaque text up to 256 bytes.
    EntityId,
    |v| check_opaque(v, 256)
);
string_newtype!(
    /// Deduplication key, e.g. `network-security:host_042:outbound-volume`. Up to 512 bytes.
    DedupeKey,
    |v| check_opaque(v, 512)
);
string_newtype!(
    /// A versioned configuration or policy revision. Up to 128 bytes.
    ConfigRevision,
    |v| check_opaque(v, 128)
);
string_newtype!(
    /// Idempotency key for dispatch and delivery. Up to 512 bytes.
    IdempotencyKey,
    |v| check_opaque(v, 512)
);

impl IdempotencyKey {
    /// One key per investigation / stage / escalation request.
    pub fn for_escalation(
        tenant: &TenantId,
        investigation: &InvestigationId,
        stage: &StageId,
        escalation: &EscalationId,
    ) -> Self {
        Self(format!(
            "escalation:{tenant}:{investigation}:{stage}:{escalation}"
        ))
    }
}

string_newtype!(
    /// A reason code, e.g. `cross_source_complexity`. The vocabulary is open (policy
    /// configuration decides what each code means); the format is strict.
    ReasonCode,
    check_token
);

impl ReasonCode {
    pub const HIGH_POTENTIAL_IMPACT: &'static str = "high_potential_impact";
    pub const CROSS_SOURCE_COMPLEXITY: &'static str = "cross_source_complexity";
    pub const CONTRADICTORY_EVIDENCE: &'static str = "contradictory_evidence";
    pub const NOVELTY: &'static str = "novelty";
    pub const INSUFFICIENT_CONFIDENCE: &'static str = "insufficient_confidence";
    pub const LONG_CONTEXT: &'static str = "long_context";
    pub const TOOL_REQUIREMENTS: &'static str = "tool_requirements";
    pub const HIGH_VALUE_INCIDENT: &'static str = "high_value_incident";
}

string_newtype!(
    /// A logical capability name, e.g. `deep_investigation` or an evidence query capability
    /// offered in an incident packet.
    CapabilityName,
    check_token
);

fn check_cited(v: &str) -> Result<(), &'static str> {
    let ok = !v.is_empty()
        && v.len() <= 128
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err("must match ^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
    }
}

string_newtype!(
    /// A reference cited by a model (spec 9.5 `evidence_refs`, e.g. `"ev-101"`). It names an
    /// item of the incident packet the model was shown; the host resolves it to an
    /// [`EvidenceId`] and rejects citations that do not resolve. Models never mint ids.
    CitedRef,
    check_cited
);

impl CitedRef {
    /// The cited text if it is literally a canonical [`EvidenceId`].
    pub fn as_evidence_id(&self) -> Option<EvidenceId> {
        EvidenceId::new(self.0.clone()).ok()
    }
}

macro_rules! token_schema {
    ($name:ident, $pattern:literal, $max:literal, $desc:literal) => {
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "pattern": $pattern,
                    "minLength": 1,
                    "maxLength": $max,
                    "description": $desc,
                })
            }
        }
    };
}

token_schema!(
    ReasonCode,
    "^[a-z][a-z0-9_]{0,63}$",
    64,
    "snake_case reason code"
);
token_schema!(
    CapabilityName,
    "^[a-z][a-z0-9_]{0,63}$",
    64,
    "snake_case capability name"
);
token_schema!(
    CitedRef,
    "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$",
    128,
    "reference to an item of the incident packet"
);
