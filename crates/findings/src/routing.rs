//! Routing policy: which sinks receive which finding events (spec 8.2, 15, 16 `outputs`).

use serde::{Deserialize, Serialize};
use sfd_contracts::{AnalysisState, Finding, FindingType, PackId, Severity, SinkId};
use sfd_plugins::FindingEventType;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkRoute {
    #[serde(alias = "id")]
    pub sink: SinkId,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default)]
    pub packs: Vec<PackId>,
    #[serde(default)]
    pub types: Vec<FindingType>,
    #[serde(default = "all_events")]
    pub events: Vec<FindingEventType>,
    #[serde(default = "default_true")]
    pub deliver_preliminary: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deliver_likely_benign: bool,
}

fn default_min_severity() -> Severity {
    Severity::Info
}

fn all_events() -> Vec<FindingEventType> {
    vec![
        FindingEventType::Created,
        FindingEventType::Updated,
        FindingEventType::Resolved,
    ]
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrictSinkRoute {
    pub sink: SinkId,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default)]
    pub packs: Vec<PackId>,
    #[serde(default)]
    pub types: Vec<FindingType>,
    #[serde(default = "all_events")]
    pub events: Vec<FindingEventType>,
    #[serde(default = "default_true")]
    pub deliver_preliminary: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deliver_likely_benign: bool,
}

impl From<StrictSinkRoute> for SinkRoute {
    fn from(r: StrictSinkRoute) -> Self {
        Self {
            sink: r.sink,
            min_severity: r.min_severity,
            packs: r.packs,
            types: r.types,
            events: r.events,
            deliver_preliminary: r.deliver_preliminary,
            deliver_likely_benign: r.deliver_likely_benign,
        }
    }
}

impl SinkRoute {
    /// A route that takes every event of every finding.
    pub fn all(sink: SinkId) -> Self {
        Self {
            sink,
            min_severity: Severity::Info,
            packs: Vec::new(),
            types: Vec::new(),
            events: all_events(),
            deliver_preliminary: true,
            deliver_likely_benign: false,
        }
    }

    fn passes_filters(&self, f: &Finding) -> bool {
        let preliminary = matches!(
            f.analysis_state,
            AnalysisState::Pending | AnalysisState::Incomplete | AnalysisState::Denied
        );
        f.severity >= self.min_severity
            && (self.packs.is_empty() || self.packs.contains(&f.pack_id))
            && (self.types.is_empty() || self.types.contains(&f.finding_type))
            && (self.deliver_preliminary || !preliminary)
    }

    fn wants(&self, e: FindingEventType) -> bool {
        self.events.contains(&e)
    }
}

/// The routes; a sink may have several (alternatives).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RoutingPolicy {
    routes: Vec<SinkRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid routing policy: {0}")]
pub struct RoutingError(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDelivery {
    pub sink: SinkId,
    pub event_type: FindingEventType,
}

impl RoutingPolicy {
    /// Every route must take at least one event type.
    pub fn new(routes: Vec<SinkRoute>) -> Result<Self, RoutingError> {
        for r in &routes {
            if r.events.is_empty() {
                return Err(RoutingError(format!(
                    "a route to {} takes no events",
                    r.sink
                )));
            }
        }
        Ok(Self { routes })
    }

    /// Lenient parse (runtime `outputs` entries; unknown keys ignored).
    pub fn from_yaml(text: &str) -> Result<Self, RoutingError> {
        let routes: Vec<SinkRoute> =
            yaml_serde::from_str(text).map_err(|e| RoutingError(e.to_string()))?;
        Self::new(routes)
    }

    /// Strict parse (pack-supplied routes; unknown keys are errors).
    pub fn from_yaml_strict(text: &str) -> Result<Self, RoutingError> {
        let routes: Vec<StrictSinkRoute> =
            yaml_serde::from_str(text).map_err(|e| RoutingError(e.to_string()))?;
        Self::new(routes.into_iter().map(SinkRoute::from).collect())
    }

    /// Appends routes (e.g. a pack's recommendations to the administrator's).
    pub fn extend(
        &mut self,
        routes: impl IntoIterator<Item = SinkRoute>,
    ) -> Result<(), RoutingError> {
        let more: Vec<SinkRoute> = routes.into_iter().collect();
        Self::new(more.clone())?;
        self.routes.extend(more);
        Ok(())
    }

    pub fn routes(&self) -> &[SinkRoute] {
        &self.routes
    }

    /// The distinct sinks, in order of first appearance.
    pub fn sinks(&self) -> Vec<&SinkId> {
        let mut out: Vec<&SinkId> = Vec::new();
        for r in &self.routes {
            if !out.contains(&&r.sink) {
                out.push(&r.sink);
            }
        }
        out
    }

    /// The first route to `sink`.
    pub fn route(&self, sink: &SinkId) -> Option<&SinkRoute> {
        self.routes.iter().find(|r| &r.sink == sink)
    }

    /// Every route to `sink`.
    pub fn routes_for<'a>(&'a self, sink: &'a SinkId) -> impl Iterator<Item = &'a SinkRoute> {
        self.routes.iter().filter(move |r| &r.sink == sink)
    }

    /// Plans the deliveries of one finding revision whose own event is `event`.
    pub fn plan(
        &self,
        finding: &Finding,
        event: FindingEventType,
        already_sent: impl Fn(&SinkId) -> bool,
        exclude: Option<&SinkId>,
    ) -> Vec<PlannedDelivery> {
        self.plan_revision(finding, event, already_sent, exclude, false)
    }

    pub fn plan_revision(
        &self,
        finding: &Finding,
        event: FindingEventType,
        already_sent: impl Fn(&SinkId) -> bool,
        exclude: Option<&SinkId>,
        disposition_changed: bool,
    ) -> Vec<PlannedDelivery> {
        // An unconfirmed mark lowers priority and is shown on the finding, but the finding is still
        // delivered: a model's recommendation alone never silences an output.
        let marked = finding
            .disposition
            .as_ref()
            .is_some_and(|d| d.state == sfd_contracts::finding::DispositionState::Confirmed);
        let mut out = Vec::new();
        for sink in self.sinks() {
            if exclude == Some(sink) {
                continue;
            }
            let event_type = if already_sent(sink) {
                let e = match event {
                    FindingEventType::Created => FindingEventType::Updated,
                    other => other,
                };
                if !self.routes_for(sink).any(|r| r.wants(e)) {
                    continue;
                }
                if marked
                    && e != FindingEventType::Resolved
                    && !disposition_changed
                    && !self.routes_for(sink).any(|r| r.deliver_likely_benign)
                {
                    continue;
                }
                e
            } else {
                if event == FindingEventType::Resolved {
                    continue;
                }
                let matching: Vec<&SinkRoute> = self
                    .routes_for(sink)
                    .filter(|r| r.passes_filters(finding))
                    .filter(|r| !marked || r.deliver_likely_benign)
                    .collect();
                if matching.iter().any(|r| r.wants(FindingEventType::Created)) {
                    FindingEventType::Created
                } else if matching.iter().any(|r| r.wants(FindingEventType::Updated)) {
                    FindingEventType::Updated
                } else {
                    continue;
                }
            };
            out.push(PlannedDelivery {
                sink: sink.clone(),
                event_type,
            });
        }
        out
    }
}

/// The serde name of an event type, e.g. `finding.created` (as stored in the outbox).
pub fn event_name(e: FindingEventType) -> &'static str {
    match e {
        FindingEventType::Created => "finding.created",
        FindingEventType::Updated => "finding.updated",
        FindingEventType::Resolved => "finding.resolved",
    }
}

pub fn parse_event_name(s: &str) -> Option<FindingEventType> {
    match s {
        "finding.created" => Some(FindingEventType::Created),
        "finding.updated" => Some(FindingEventType::Updated),
        "finding.resolved" => Some(FindingEventType::Resolved),
        _ => None,
    }
}
