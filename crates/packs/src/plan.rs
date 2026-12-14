//! The compiled, inspectable plan of a pack (spec 12: "a versioned, inspectable monitor
//! definition").

use serde::Serialize;
use sfd_contracts::{DetectorId, EventKind, PackId, Severity, SignalType, SinkId};
use sfd_findings::policy::FindingPolicy;
use sfd_findings::routing::SinkRoute;
use sfd_plugins::{Correlator, Detector};

use crate::coverage::Needs;
use crate::manifest::CapabilityReport;
use crate::monitor_join::{MONITOR_JOIN_TYPE, MonitorJoin, MonitorJoinConfig};

/// Which building block constructs a plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Factory {
    Detection,
    Rules,
    Correlation,
    MonitorJoin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginRole {
    Detector,
    Correlator,
}

/// Where a plugin comes from in the pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PluginOrigin {
    pub component: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monitor_part: Option<String>,
}

/// One plugin instance, fully resolved.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PluginSpec {
    pub id: DetectorId,
    pub pack_id: PackId,
    pub role: PluginRole,
    pub factory: Factory,
    pub type_name: String,
    pub version: String,
    pub config_hash: String,
    pub effective_config: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_config: Option<serde_json::Value>,
    pub origin: PluginOrigin,
    pub required_kinds: Vec<EventKind>,
    pub optional_kinds: Vec<EventKind>,
    pub input_signals: Vec<SignalType>,
    pub output_signals: Vec<SignalType>,
}

impl PluginSpec {
    /// Builds a detector instance.
    pub fn build_detector(&self) -> Result<Box<dyn Detector>, String> {
        match self.factory {
            Factory::Detection => sfd_detection::Registry::builtin()
                .create(&self.type_name, self.id.clone(), &self.effective_config)
                .map_err(|e| e.to_string()),
            Factory::Rules => sfd_rules::create_detector(&self.type_name, &self.effective_config)
                .map_err(|e| e.to_string()),
            _ => Err(format!("{} is not a detector", self.id)),
        }
    }

    pub fn build_correlator(&self) -> Result<Box<dyn Correlator>, String> {
        self.build_correlator_with(&sfd_correlation::BuildOptions::default())
    }

    pub fn build_correlator_with(
        &self,
        options: &sfd_correlation::BuildOptions,
    ) -> Result<Box<dyn Correlator>, String> {
        match self.factory {
            Factory::Correlation => sfd_correlation::build_correlator_with(
                &self.type_name,
                &self.effective_config,
                options,
            )
            .map_err(|e| e.to_string()),
            Factory::MonitorJoin => {
                debug_assert_eq!(self.type_name, MONITOR_JOIN_TYPE);
                let cfg: MonitorJoinConfig = serde_json::from_value(self.effective_config.clone())
                    .map_err(|e| e.to_string())?;
                Ok(Box::new(MonitorJoin::new(cfg)?))
            }
            _ => Err(format!("{} is not a correlator", self.id)),
        }
    }
}

/// One outcome of a monitor and what it becomes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MonitorOutcomePlan {
    pub outcome: String,
    pub policy_rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    pub record_only: bool,
    pub explanation: String,
}

/// The investigation block of a monitor.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvestigationPlan {
    pub status: &'static str,
    pub workflow: String,
    pub evidence: Vec<EventKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_role: Option<String>,
    pub note: &'static str,
}

/// A compiled monitor.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MonitorPlan {
    pub id: String,
    pub version: String,
    pub file: String,
    pub description: Option<String>,
    pub scope_entity_type: String,
    pub requires: Vec<EventKind>,
    pub trigger: DetectorId,
    pub conditions: Vec<ConditionPlan>,
    pub composition: DetectorId,
    pub output_signal: SignalType,
    pub window: String,
    pub hop: String,
    pub condition_wait: String,
    pub outcomes: Vec<MonitorOutcomePlan>,
    pub route_severity: Severity,
    pub route_sinks: Vec<SinkId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub investigation: Option<InvestigationPlan>,
    pub compiler_notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConditionPlan {
    pub name: String,
    pub written_as: String,
    pub detector: DetectorId,
    pub signal: SignalType,
}

/// The whole compiled pack.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackPlan {
    pub pack_id: PackId,
    pub pack_version: String,
    pub content_hash: String,
    pub runtime_contract: String,
    pub detectors: Vec<PluginSpec>,
    pub correlators: Vec<PluginSpec>,
    pub monitors: Vec<MonitorPlan>,
    pub finding_policy: FindingPolicy,
    pub recommended_routes: Vec<SinkRoute>,
    pub capabilities: Vec<CapabilityReport>,
    pub external_signals: Vec<SignalType>,
    pub investigators: Vec<crate::investigators::InvestigatorReport>,
    pub sigma_rule_ids: Vec<String>,
}

impl PackPlan {
    pub fn plugin(&self, id: &str) -> Option<&PluginSpec> {
        self.detectors
            .iter()
            .chain(&self.correlators)
            .find(|p| p.id.as_str() == id)
    }

    /// Pretty JSON of the plan.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
}

/// A component's data requirements, for coverage (kept next to the plan, not serialised).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ComponentNeeds {
    pub component: String,
    pub kind: crate::coverage::ComponentKind,
    pub plugins: Vec<DetectorId>,
    pub produces: Vec<SignalType>,
    pub needs: Needs,
    pub notes: Vec<String>,
}
