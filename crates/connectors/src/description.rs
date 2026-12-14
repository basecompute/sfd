//! Static, secret-free description of a configured sink, for the dashboard (`GET /v1/outputs`) and
//! the egress audit ("an external SaaS integration is an explicit data egress decision", spec 8.2).

use serde::Serialize;
use sfd_contracts::{EffectiveClassification, SinkId};

use crate::egress::AddressClass;
use crate::payload::RedactionAction;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SinkDescription {
    pub id: SinkId,
    pub kind: &'static str,
    /// `scheme://host:port` only; never a path, query or credential.
    pub destination: String,
    pub address_class: AddressClass,
    pub leaves_trust_boundary: bool,
    pub max_classification: EffectiveClassification,
    pub on_exceed: RedactionAction,
    pub signed: bool,
}
