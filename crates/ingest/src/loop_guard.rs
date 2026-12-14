//! Alert-loop prevention: recognise SFD's own findings coming back through a source and
//! route them to finding reconciliation instead of detection.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Map, Value};
use sfd_contracts::{Event, EventKind, FindingId, SourceId, TenantId};

use crate::normalise::{NormaliseError, Normaliser, RecordContext};

/// Wire names of the origin marker, as written by the sinks (`sfd_connectors::origin`).
pub mod marker {
    /// OTLP log-record attributes.
    pub const OTLP_DEPLOYMENT_ID: &str = "sfd.origin.deployment_id";
    pub const OTLP_FINDING_ID: &str = "sfd.origin.finding_id";
    pub const OTLP_REVISION: &str = "sfd.origin.revision";
    pub const OTLP_RESOURCE_DEPLOYMENT_ID: &str = "sfd.deployment.id";
    pub const OTLP_RESOURCE_TENANT_ID: &str = "sfd.tenant.id";
    pub const OTLP_FINDING_ID_ATTR: &str = "sfd.finding.id";
    pub const OTLP_FINDING_REVISION_ATTR: &str = "sfd.finding.revision";
    pub const OTLP_EVENT_TYPE_ATTR: &str = "sfd.event.type";
    pub const OTLP_SCOPE_NAME: &str = "sfd.findings";
    /// Webhook CloudEvent JSON pointers.
    pub const WEBHOOK_DEPLOYMENT_ID: &str = "/data/origin/deployment_id";
    pub const WEBHOOK_FINDING_ID: &str = "/data/origin/finding_id";
    pub const WEBHOOK_REVISION: &str = "/data/origin/revision";
    pub const WEBHOOK_SOURCE_PREFIX: &str = "/sfd/deployments/";
}

/// The event attribute carrying the loop-recognition flag.
pub const ORIGIN_FLAG_ATTR: &str = "sfd.origin";

const EVENT_TYPES: [&str; 3] = ["finding.created", "finding.updated", "finding.resolved"];

/// A recognised origin marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OriginMarker {
    pub deployment_id: String,
    pub finding_id: FindingId,
    pub revision: u64,
}

/// How a returned finding arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arrival {
    HttpJson,
    JsonlFile,
    OtlpHttp,
    OtlpGrpc,
    Syslog,
    Kafka,
    Nats,
}

/// Which recognition applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnedShape {
    CloudEvent,
    OtlpLog,
    ExternalRef,
}

/// One of this deployment's findings, seen again on input.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReturnedFinding {
    pub tenant_id: TenantId,
    pub source_id: SourceId,
    pub arrival: Arrival,
    pub shape: ReturnedShape,
    pub deployment_id: String,
    pub finding_id: FindingId,
    pub revision: Option<u64>,
    pub external_ref: Option<String>,
    pub suppressed: bool,
    pub received_at: DateTime<Utc>,
    pub record: Value,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum ReconcileError {
    #[error("retryable: {0}")]
    Retryable(String),
    #[error("permanent: {0}")]
    Permanent(String),
}

/// Where returned findings go.
#[async_trait]
pub trait ReconciliationSink: Send + Sync + 'static {
    async fn reconcile(&self, returned: ReturnedFinding) -> Result<(), ReconcileError>;
}

/// A finding that an external reference belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRefMatch {
    pub finding_id: FindingId,
    pub revision: Option<u64>,
}

#[async_trait]
pub trait ExternalRefLookup: Send + Sync + 'static {
    async fn find_by_external_ref(
        &self,
        tenant: &TenantId,
        external_ref: &str,
    ) -> Result<Option<ExternalRefMatch>, ReconcileError>;
}

/// Loop-prevention settings for a source.
#[derive(Clone)]
pub struct LoopGuard {
    deployment_id: String,
    protected: Arc<BTreeSet<EventKind>>,
    reconciliation: Option<Arc<dyn ReconciliationSink>>,
    external_refs: Option<Arc<dyn ExternalRefLookup>>,
}

impl std::fmt::Debug for LoopGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopGuard")
            .field("deployment_id", &self.deployment_id)
            .field("protected", &self.protected)
            .field("reconciliation", &self.reconciliation.is_some())
            .field("external_refs", &self.external_refs.is_some())
            .finish()
    }
}

/// The result of inspecting one record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Verdict {
    None,
    Own(OriginMarker),
    Foreign(Map<String, Value>),
    Unverified(Map<String, Value>),
}

impl LoopGuard {
    pub fn new(deployment_id: impl Into<String>) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            protected: Arc::new(BTreeSet::new()),
            reconciliation: None,
            external_refs: None,
        }
    }

    /// Kinds consumed by a loaded detector, rule or monitor: never suppressed.
    pub fn protect_kinds(mut self, kinds: impl IntoIterator<Item = EventKind>) -> Self {
        self.protected = Arc::new(kinds.into_iter().collect());
        self
    }

    pub fn with_reconciliation(mut self, sink: Arc<dyn ReconciliationSink>) -> Self {
        self.reconciliation = Some(sink);
        self
    }

    pub fn with_external_refs(mut self, lookup: Arc<dyn ExternalRefLookup>) -> Self {
        self.external_refs = Some(lookup);
        self
    }

    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    pub fn protects(&self, kind: &EventKind) -> bool {
        self.protected.contains(kind)
    }

    pub(crate) fn has_reconciliation(&self) -> bool {
        self.reconciliation.is_some()
    }

    pub(crate) fn external_refs(&self) -> Option<&Arc<dyn ExternalRefLookup>> {
        self.external_refs.as_ref()
    }

    /// Hands a returned finding to the reconciliation sink, if any.
    pub(crate) async fn reconcile(&self, r: ReturnedFinding) -> Result<(), ReconcileError> {
        match &self.reconciliation {
            Some(s) => s.reconcile(r).await,
            None => Ok(()),
        }
    }

    /// Inspects a JSON record for the webhook CloudEvent marker.
    pub(crate) fn inspect_json(&self, record: &Value, tenant: &TenantId) -> Verdict {
        let Some(origin) = record.pointer("/data/origin").and_then(Value::as_object) else {
            return Verdict::None;
        };
        let claim = claim(
            origin.get("deployment_id"),
            origin.get("finding_id"),
            origin.get("revision"),
        );
        let valid = (|| {
            let s = |p: &str| record.pointer(p).and_then(Value::as_str);
            if s("/specversion")? != "1.0" {
                return None;
            }
            let ty = s("/type")?;
            if !EVENT_TYPES.contains(&ty) || s("/data/event_type")? != ty {
                return None;
            }
            let dep = deployment(origin.get("deployment_id"))?;
            let fid = finding(origin.get("finding_id"))?;
            let rev = origin.get("revision").and_then(Value::as_u64)?;
            if s("/subject")? != fid.as_str()
                || record.pointer("/sfdrevision").and_then(Value::as_u64)? != rev
            {
                return None;
            }
            let rest = s("/source")?.strip_prefix(marker::WEBHOOK_SOURCE_PREFIX)?;
            let (enc_dep, src_tenant) = rest.split_once("/tenants/")?;
            if percent_decode(enc_dep)? != dep {
                return None;
            }
            let rec_tenant = s("/sfdtenant")?;
            if s("/data/tenant_id")? != rec_tenant || src_tenant != rec_tenant {
                return None;
            }
            Some((dep, fid, rev, rec_tenant == tenant.as_str()))
        })();
        self.decide(valid, claim)
    }

    /// Inspects an OTLP log record (maps already converted to JSON).
    pub(crate) fn inspect_otlp_log(
        &self,
        resource: &Map<String, Value>,
        scope_name: &str,
        record: &Map<String, Value>,
        event_name: &str,
        tenant: &TenantId,
    ) -> Verdict {
        if !record.contains_key(marker::OTLP_DEPLOYMENT_ID) {
            return Verdict::None;
        }
        let claim = claim(
            record.get(marker::OTLP_DEPLOYMENT_ID),
            record.get(marker::OTLP_FINDING_ID),
            record.get(marker::OTLP_REVISION),
        );
        let valid = (|| {
            let dep = deployment(record.get(marker::OTLP_DEPLOYMENT_ID))?;
            let fid = finding(record.get(marker::OTLP_FINDING_ID))?;
            let rev = record.get(marker::OTLP_REVISION).and_then(Value::as_u64)?;
            if record
                .get(marker::OTLP_FINDING_ID_ATTR)
                .and_then(Value::as_str)?
                != fid.as_str()
                || record
                    .get(marker::OTLP_FINDING_REVISION_ATTR)
                    .and_then(Value::as_u64)?
                    != rev
            {
                return None;
            }
            let ty = record
                .get(marker::OTLP_EVENT_TYPE_ATTR)
                .and_then(Value::as_str)?;
            if !EVENT_TYPES.contains(&ty) || event_name.strip_prefix("sfd.")? != ty {
                return None;
            }
            if scope_name != marker::OTLP_SCOPE_NAME
                || resource
                    .get(marker::OTLP_RESOURCE_DEPLOYMENT_ID)
                    .and_then(Value::as_str)?
                    != dep
            {
                return None;
            }
            let rec_tenant = resource
                .get(marker::OTLP_RESOURCE_TENANT_ID)
                .and_then(Value::as_str)?;
            Some((dep, fid, rev, rec_tenant == tenant.as_str()))
        })();
        self.decide(valid, claim)
    }

    fn decide(
        &self,
        valid: Option<(String, FindingId, u64, bool)>,
        claim: Map<String, Value>,
    ) -> Verdict {
        match valid {
            Some((dep, finding_id, revision, same_tenant)) => {
                if dep != self.deployment_id {
                    Verdict::Foreign(claim)
                } else if same_tenant {
                    Verdict::Own(OriginMarker {
                        deployment_id: dep,
                        finding_id,
                        revision,
                    })
                } else {
                    Verdict::Unverified(claim)
                }
            }
            None => Verdict::Unverified(claim),
        }
    }
}

fn cut(s: &str) -> String {
    s.chars().take(128).collect()
}

fn claim(dep: Option<&Value>, fid: Option<&Value>, rev: Option<&Value>) -> Map<String, Value> {
    let mut m = Map::new();
    if let Some(s) = dep.and_then(Value::as_str) {
        m.insert("deployment_id".into(), cut(s).into());
    }
    if let Some(s) = fid.and_then(Value::as_str) {
        m.insert("finding_id".into(), cut(s).into());
    }
    if let Some(r) = rev.and_then(Value::as_u64) {
        m.insert("revision".into(), r.into());
    }
    m
}

fn deployment(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    let ok = (1..=128).contains(&s.chars().count()) && !s.chars().any(char::is_control);
    ok.then(|| s.to_owned())
}

fn finding(v: Option<&Value>) -> Option<FindingId> {
    FindingId::new(v?.as_str()?).ok()
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Adds the `sfd.origin` flag to event attributes.
pub(crate) fn flag(attrs: &mut Map<String, Value>, status: &str, claim: Map<String, Value>) {
    let mut m = claim;
    m.insert("status".into(), status.into());
    attrs.insert(ORIGIN_FLAG_ATTR.into(), Value::Object(m));
}

pub(crate) fn marker_claim(m: &OriginMarker) -> Map<String, Value> {
    let mut c = Map::new();
    c.insert("deployment_id".into(), cut(&m.deployment_id).into());
    c.insert("finding_id".into(), m.finding_id.as_str().into());
    c.insert("revision".into(), m.revision.into());
    c
}

/// What happens to one mapped record under the guard.
#[derive(Debug)]
pub(crate) enum Mapped {
    Event(Event, Option<&'static str>),
    Returned {
        event: Option<Event>,
        marker: OriginMarker,
    },
    /// Ordinary so far; its external reference must be looked up.
    Candidate {
        event: Event,
        external_ref: String,
    },
    Dropped,
}

/// Inspects and normalises one record, as [`Normaliser::expand`] produced it.
pub(crate) fn map_record(
    guard: Option<&LoopGuard>,
    n: &Normaliser,
    record: &Value,
    rc: &RecordContext<'_>,
) -> Result<Mapped, NormaliseError> {
    let Some(g) = guard else {
        return n.map_one(record, rc).map(|e| match e {
            Some(e) => Mapped::Event(e, None),
            None => Mapped::Dropped,
        });
    };
    match g.inspect_json(record, n.tenant_id()) {
        Verdict::Own(marker) => {
            let event = match n.map_one(record, rc) {
                Ok(Some(mut e)) if g.protects(&e.kind) => {
                    flag(
                        &mut e.attributes,
                        "own_protected_kind",
                        marker_claim(&marker),
                    );
                    Some(e)
                }
                _ => None,
            };
            Ok(Mapped::Returned { event, marker })
        }
        Verdict::Foreign(c) => {
            let Some(mut e) = n.map_one(record, rc)? else {
                return Ok(Mapped::Dropped);
            };
            flag(&mut e.attributes, "foreign", c);
            Ok(Mapped::Event(e, Some("foreign")))
        }
        Verdict::Unverified(c) => {
            let Some(mut e) = n.map_one(record, rc)? else {
                return Ok(Mapped::Dropped);
            };
            flag(&mut e.attributes, "unverified", c);
            Ok(Mapped::Event(e, Some("unverified")))
        }
        Verdict::None => {
            let Some(e) = n.map_one(record, rc)? else {
                return Ok(Mapped::Dropped);
            };
            let external_ref = g
                .external_refs()
                .and(n.mapping().external_ref_field.as_ref())
                .and_then(|f| f.lookup(record))
                .and_then(|v| crate::normalise::scalar_id(v, 512).ok());
            Ok(match external_ref {
                Some(external_ref) => Mapped::Candidate {
                    event: e,
                    external_ref,
                },
                None => Mapped::Event(e, None),
            })
        }
    }
}

/// Retries `f` while it fails with a retryable error, with the pull sources' backoff.
pub(crate) async fn with_backoff<T, F, Fut>(
    policy: &crate::delivery::RetryPolicy,
    shutdown: &tokio_util::sync::CancellationToken,
    mut f: F,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ReconcileError>>,
{
    let mut delay = policy.initial_backoff_ms;
    loop {
        match f().await {
            Ok(v) => return Some(v),
            Err(e) => {
                tracing::warn!(error = %e, retry_in_ms = delay, "loop reconciliation unavailable; backing off");
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(delay)) => {}
                }
                delay = delay.saturating_mul(2).min(policy.max_backoff_ms);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("prod%2Deu").as_deref(), Some("prod-eu"));
        assert_eq!(percent_decode("a%2"), None);
        assert_eq!(percent_decode("%ZZ"), None);
        assert_eq!(percent_decode("%C3%A9").as_deref(), Some("é"));
    }
}
