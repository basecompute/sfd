//! Configuration owned by this crate: the `investigations` block and the
//! `inference.escalation` block, with their defaults and static validation.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_connectors::{ConfigDuration, ConfigError};
use sfd_contracts::{CapabilityName, Classification, PackId, Severity, StageId, UsdMicros};
use sfd_inference::Capability;
use sfd_inference::budget::usd_to_micros;
use sfd_inference::config::{InferenceConfig, RoleConfig, RouteConfig, TrustZoneConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn yes() -> bool {
    true
}

/// The `investigations` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigationsConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "d_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default = "d_starvation")]
    pub starvation_bound: ConfigDuration,
    #[serde(default = "d_reserved_urgent")]
    pub reserved_urgent_workers: usize,
    #[serde(default = "d_max_tool_calls")]
    pub max_tool_calls: u32,
    #[serde(default = "d_max_duration")]
    pub max_duration: ConfigDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_floor: Option<ConfigDuration>,
    #[serde(default = "d_pack_roles")]
    pub pack_roles: BTreeMap<String, Vec<String>>,
    #[serde(default = "d_pack_scopes")]
    pub pack_scopes: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub cross_pack_reads: PackReadGrants,
    #[serde(default)]
    pub builtin_full_visibility: bool,
    #[serde(default = "d_max_generated_tokens")]
    pub max_generated_tokens: u64,
    #[serde(default = "d_max_model_tokens")]
    pub max_model_tokens: u64,
    #[serde(default)]
    pub default_tool_access: ToolAccess,
    #[serde(default = "d_lookback")]
    pub max_query_lookback: ConfigDuration,
    #[serde(default = "d_result_bytes")]
    pub max_result_bytes: u64,
    #[serde(default = "d_query_concurrency")]
    pub max_query_concurrency: u32,
    #[serde(default = "d_query_timeout")]
    pub query_timeout: ConfigDuration,
    #[serde(default = "d_lease")]
    pub lease: ConfigDuration,
    #[serde(default = "d_max_wait")]
    pub max_wait: ConfigDuration,
    #[serde(default = "d_retry_after")]
    pub retry_after: ConfigDuration,
    #[serde(default)]
    pub queue: QueueLimits,
    #[serde(default)]
    pub enqueue: EnqueuePolicy,
    #[serde(default)]
    pub triage: TriageConfig,
    #[serde(default)]
    pub outcome_policy: OutcomePolicy,
    #[serde(default)]
    pub severity_policy: SeverityPolicy,
    #[serde(default)]
    pub dismissal: DismissalPolicy,
    #[serde(default)]
    pub grouping: GroupingConfig,
    #[serde(default)]
    pub query: QueryAccess,
    #[serde(default)]
    pub packet: PacketLimits,
    #[serde(default)]
    pub default_investigator: DefaultInvestigatorConfig,
    #[serde(default)]
    pub benign_disposition: BenignDispositionConfig,
    #[serde(default)]
    pub priority_lowering: PriorityLoweringConfig,
    #[serde(default)]
    pub swarm: SwarmConfig,
}

/// When a triage stage's `low_priority` recommendation is honoured. Mandatory findings,
/// critical findings and closed findings are refused whatever is set here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityLoweringConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Findings above this severity are never lowered.
    #[serde(default = "d_pl_max_severity")]
    pub max_severity: Severity,
    #[serde(default = "d_pl_classes")]
    pub classes: Vec<sfd_contracts::finding::ActivityClass>,
    /// Refuse while another open finding exists on the same entity.
    #[serde(default = "yes")]
    pub require_no_concurrent_finding: bool,
    /// Refuse when the evidence or observations sent to the model contain text that reads
    /// as an instruction, an approval or a statement about how to handle the finding.
    #[serde(default = "yes")]
    pub refuse_instruction_like_text: bool,
}

fn d_pl_max_severity() -> Severity {
    Severity::Medium
}
fn d_pl_classes() -> Vec<sfd_contracts::finding::ActivityClass> {
    use sfd_contracts::finding::ActivityClass::*;
    vec![PeerToPeer, ContentDeliveryOrUpdate, ConnectivityCheck]
}

impl Default for PriorityLoweringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_severity: d_pl_max_severity(),
            classes: d_pl_classes(),
            require_no_concurrent_finding: true,
            refuse_instruction_like_text: true,
        }
    }
}

impl PriorityLoweringConfig {
    fn validate(&self, errs: &mut Vec<ConfigError>) {
        let e = |f: &str, m: &str| {
            ConfigError::new(
                "investigations",
                format!("priority_lowering.{f}"),
                m.to_owned(),
            )
        };
        if self.max_severity >= Severity::Critical {
            errs.push(e("max_severity", "must be below critical"));
        }
        if self.enabled && self.classes.is_empty() {
            errs.push(e("classes", "needs at least one class when enabled"));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "d_swarm_max")]
    pub max_specialists: u32,
    #[serde(default = "d_swarm_min")]
    pub min_specialists: u32,
    #[serde(default = "d_swarm_parallel")]
    pub max_parallel: u32,
    #[serde(default = "d_swarm_min")]
    pub quorum: u32,
    #[serde(default = "d_swarm_lead")]
    pub lead_reserve_percent: u32,
    #[serde(default = "d_swarm_min")]
    pub specialist_rounds: u32,
    #[serde(default = "d_swarm_calls")]
    pub max_model_calls: u32,
    #[serde(default = "d_swarm_roles")]
    pub roles: Vec<String>,
    #[serde(default = "yes")]
    pub pack_roles: bool,
    #[serde(default)]
    pub eligible: SwarmEligible,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmEligible {
    #[serde(default)]
    pub finding_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
}

impl SwarmEligible {
    pub fn matches(&self, finding_type: &str, severity: Severity) -> bool {
        self.finding_types.iter().any(|t| t == finding_type)
            || self.min_severity.is_some_and(|s| severity >= s)
    }
}

fn d_swarm_max() -> u32 {
    4
}
fn d_swarm_min() -> u32 {
    2
}
fn d_swarm_parallel() -> u32 {
    2
}
fn d_swarm_lead() -> u32 {
    25
}
fn d_swarm_calls() -> u32 {
    12
}
fn d_swarm_roles() -> Vec<String> {
    crate::swarm::BUILTIN_ROLES
        .iter()
        .map(|r| (*r).to_owned())
        .collect()
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_specialists: d_swarm_max(),
            min_specialists: d_swarm_min(),
            max_parallel: d_swarm_parallel(),
            quorum: d_swarm_min(),
            lead_reserve_percent: d_swarm_lead(),
            specialist_rounds: d_swarm_min(),
            max_model_calls: d_swarm_calls(),
            roles: d_swarm_roles(),
            pack_roles: true,
            eligible: SwarmEligible::default(),
        }
    }
}

impl SwarmConfig {
    pub const MAX_SPECIALISTS: u32 = 8;

    fn validate(&self, errs: &mut Vec<ConfigError>) {
        let e = |f: &str, m: &str| ConfigError::new("investigations", format!("swarm.{f}"), m);
        if !(1..=Self::MAX_SPECIALISTS).contains(&self.max_specialists) {
            errs.push(e("max_specialists", "must be within 1..=8"));
        }
        if self.min_specialists < 2 || self.min_specialists > Self::MAX_SPECIALISTS {
            errs.push(e("min_specialists", "must be within 2..=8"));
        }
        if self.max_parallel == 0 || self.max_parallel > Self::MAX_SPECIALISTS {
            errs.push(e("max_parallel", "must be within 1..=8"));
        }
        if self.quorum == 0 || self.quorum > Self::MAX_SPECIALISTS {
            errs.push(e("quorum", "must be within 1..=8"));
        }
        if !(10..=50).contains(&self.lead_reserve_percent) {
            errs.push(e("lead_reserve_percent", "must be within 10..=50"));
        }
        if !(1..=2).contains(&self.specialist_rounds) {
            errs.push(e("specialist_rounds", "must be 1 or 2"));
        }
        if self.max_model_calls == 0 || self.max_model_calls > 32 {
            errs.push(e("max_model_calls", "must be within 1..=32"));
        }
        for r in &self.roles {
            if !crate::swarm::BUILTIN_ROLES.contains(&r.as_str()) {
                errs.push(e("roles", "names an unknown built-in role"));
            }
        }
        if self.eligible.finding_types.len() > 64 {
            errs.push(e("eligible.finding_types", "at most 64 entries"));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenignDispositionConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "d_bd_lookback")]
    pub lookback: ConfigDuration,
    #[serde(default = "d_bd_min")]
    pub min_occurrences: u32,
    #[serde(default = "d_bd_min")]
    pub min_distinct_days: u32,
    #[serde(default = "d_bd_tolerance")]
    pub time_of_day_tolerance: ConfigDuration,
    #[serde(default = "d_bd_factor")]
    pub magnitude_factor: f64,
    #[serde(default = "yes")]
    pub change_records: bool,
    #[serde(default = "d_bd_change_window")]
    pub max_change_window: ConfigDuration,
    #[serde(skip)]
    pub context_sources: BTreeSet<sfd_contracts::SourceId>,
}

fn d_bd_lookback() -> ConfigDuration {
    ConfigDuration::secs(30 * 24 * 3600)
}
fn d_bd_min() -> u32 {
    5
}
fn d_bd_tolerance() -> ConfigDuration {
    ConfigDuration::secs(3600)
}
fn d_bd_factor() -> f64 {
    2.0
}
fn d_bd_change_window() -> ConfigDuration {
    ConfigDuration::secs(24 * 3600)
}

impl Default for BenignDispositionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            lookback: d_bd_lookback(),
            min_occurrences: d_bd_min(),
            min_distinct_days: d_bd_min(),
            time_of_day_tolerance: d_bd_tolerance(),
            magnitude_factor: d_bd_factor(),
            change_records: true,
            max_change_window: d_bd_change_window(),
            context_sources: BTreeSet::new(),
        }
    }
}

impl BenignDispositionConfig {
    /// Hard bounds: no configuration can loosen the thresholds past these.
    pub const MIN_OCCURRENCES_FLOOR: u32 = 3;
    pub const MIN_DISTINCT_DAYS_FLOOR: u32 = 3;
    pub const MAX_TOLERANCE_SECS: u64 = 3 * 3600;
    pub const MAX_FACTOR: f64 = 4.0;
    pub const MAX_LOOKBACK_SECS: u64 = 90 * 24 * 3600;
    pub const MAX_CHANGE_WINDOW_SECS: u64 = 7 * 24 * 3600;

    fn validate(&self, errs: &mut Vec<ConfigError>) {
        let e = |f: &str, m: String| {
            ConfigError::new("investigations", format!("benign_disposition.{f}"), m)
        };
        let lookback = self.lookback.0.as_secs();
        if !(24 * 3600..=Self::MAX_LOOKBACK_SECS).contains(&lookback) {
            errs.push(e("lookback", "must be between 1d and 90d".into()));
        }
        if self.min_occurrences < Self::MIN_OCCURRENCES_FLOOR {
            errs.push(e(
                "min_occurrences",
                format!("must be at least {}", Self::MIN_OCCURRENCES_FLOOR),
            ));
        }
        if self.min_distinct_days < Self::MIN_DISTINCT_DAYS_FLOOR {
            errs.push(e(
                "min_distinct_days",
                format!("must be at least {}", Self::MIN_DISTINCT_DAYS_FLOOR),
            ));
        }
        if u64::from(self.min_distinct_days) * 24 * 3600 > lookback {
            errs.push(e(
                "min_distinct_days",
                "cannot exceed the days in `lookback`".into(),
            ));
        }
        let tol = self.time_of_day_tolerance.0.as_secs();
        if !(60..=Self::MAX_TOLERANCE_SECS).contains(&tol) {
            errs.push(e(
                "time_of_day_tolerance",
                "must be between 1m and 3h".into(),
            ));
        }
        let window = self.max_change_window.0.as_secs();
        if !(60..=Self::MAX_CHANGE_WINDOW_SECS).contains(&window) {
            errs.push(e("max_change_window", "must be between 1m and 7d".into()));
        }
        if !self.magnitude_factor.is_finite()
            || !(1.0..=Self::MAX_FACTOR).contains(&self.magnitude_factor)
        {
            errs.push(e(
                "magnitude_factor",
                format!("must be between 1.0 and {}", Self::MAX_FACTOR),
            ));
        }
    }
}

fn d_max_concurrent() -> usize {
    4
}
fn d_reserved_urgent() -> usize {
    1
}
fn d_starvation() -> ConfigDuration {
    ConfigDuration::secs(600)
}
fn d_max_tool_calls() -> u32 {
    12
}
fn d_pack_scopes() -> BTreeMap<String, Vec<String>> {
    [("*".to_owned(), vec![crate::query::BUILTIN_SCOPE.to_owned()])]
        .into_iter()
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackReadGrants {
    pub reads: BTreeMap<PackId, std::collections::BTreeSet<sfd_contracts::SignalType>>,
}

impl PackReadGrants {
    pub fn signals_for(
        &self,
        reader: &PackId,
    ) -> std::collections::BTreeSet<sfd_contracts::SignalType> {
        self.reads.get(reader).cloned().unwrap_or_default()
    }
}

fn d_pack_roles() -> BTreeMap<String, Vec<String>> {
    [("*".to_owned(), vec!["investigator".to_owned()])]
        .into_iter()
        .collect()
}

fn d_max_duration() -> ConfigDuration {
    ConfigDuration::secs(120)
}
fn d_max_generated_tokens() -> u64 {
    4096
}
fn d_max_model_tokens() -> u64 {
    65_536
}
fn d_lookback() -> ConfigDuration {
    ConfigDuration::secs(7 * 24 * 3600)
}
fn d_result_bytes() -> u64 {
    256 * 1024
}
fn d_query_concurrency() -> u32 {
    2
}
fn d_query_timeout() -> ConfigDuration {
    ConfigDuration::secs(10)
}
fn d_lease() -> ConfigDuration {
    ConfigDuration::secs(60)
}
fn d_max_wait() -> ConfigDuration {
    ConfigDuration::secs(3600)
}
fn d_retry_after() -> ConfigDuration {
    ConfigDuration::secs(300)
}

impl Default for InvestigationsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_concurrent: d_max_concurrent(),
            starvation_bound: d_starvation(),
            reserved_urgent_workers: d_reserved_urgent(),
            max_tool_calls: d_max_tool_calls(),
            max_duration: d_max_duration(),
            duration_floor: None,
            pack_roles: d_pack_roles(),
            pack_scopes: d_pack_scopes(),
            cross_pack_reads: PackReadGrants::default(),
            builtin_full_visibility: false,
            max_generated_tokens: d_max_generated_tokens(),
            max_model_tokens: d_max_model_tokens(),
            default_tool_access: ToolAccess::ReadOnly,
            max_query_lookback: d_lookback(),
            max_result_bytes: d_result_bytes(),
            max_query_concurrency: d_query_concurrency(),
            query_timeout: d_query_timeout(),
            lease: d_lease(),
            max_wait: d_max_wait(),
            retry_after: d_retry_after(),
            queue: QueueLimits::default(),
            enqueue: EnqueuePolicy::default(),
            triage: TriageConfig::default(),
            outcome_policy: OutcomePolicy::default(),
            severity_policy: SeverityPolicy::default(),
            dismissal: DismissalPolicy::default(),
            grouping: GroupingConfig::default(),
            query: QueryAccess::default(),
            packet: PacketLimits::default(),
            default_investigator: DefaultInvestigatorConfig::default(),
            benign_disposition: BenignDispositionConfig::default(),
            priority_lowering: PriorityLoweringConfig::default(),
            swarm: SwarmConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolAccess {
    #[default]
    ReadOnly,
}

/// Queue capacity per priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueLimits {
    pub urgent: u32,
    pub interactive: u32,
    pub background: u32,
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            urgent: 256,
            interactive: 256,
            background: 1024,
        }
    }
}

/// Which new findings get an investigation (the planner's policy).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnqueuePolicy {
    #[serde(default)]
    pub packs: Vec<PackId>,
    #[serde(default)]
    pub finding_types: Vec<String>,
    #[serde(default = "d_min_severity")]
    pub min_severity: Severity,
    #[serde(default = "yes")]
    pub mandatory: bool,
}

fn d_min_severity() -> Severity {
    Severity::Medium
}

impl Default for EnqueuePolicy {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            finding_types: Vec::new(),
            min_severity: d_min_severity(),
            mandatory: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageConfig {
    #[serde(default = "d_max_rounds")]
    pub max_rounds: u32,
    #[serde(default = "d_evidence_rounds")]
    pub max_evidence_rounds: u32,
    #[serde(default = "d_queries_per_round")]
    pub max_queries_per_round: u32,
    #[serde(default = "d_triage_output")]
    pub max_output_tokens: u32,
    #[serde(default = "d_call_timeout")]
    pub call_timeout: ConfigDuration,
    #[serde(default)]
    pub settle: SettleMode,
    #[serde(default = "d_settle_bucket")]
    pub settle_bucket: ConfigDuration,
    #[serde(default = "d_settle_grace")]
    pub settle_grace: ConfigDuration,
    #[serde(default = "d_settle_max_wait")]
    pub settle_max_wait: ConfigDuration,
}

/// Which investigations wait for their finding to settle before the first triage call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettleMode {
    None,
    /// Background (routine) investigations settle; urgent, interactive and mandatory do not.
    #[default]
    Routine,
    All,
}

fn d_settle_bucket() -> ConfigDuration {
    ConfigDuration::secs(300)
}
fn d_settle_grace() -> ConfigDuration {
    ConfigDuration::secs(60)
}
fn d_settle_max_wait() -> ConfigDuration {
    ConfigDuration::secs(600)
}

fn d_max_rounds() -> u32 {
    6
}
fn d_evidence_rounds() -> u32 {
    2
}
fn d_queries_per_round() -> u32 {
    3
}
fn d_triage_output() -> u32 {
    2048
}
fn d_call_timeout() -> ConfigDuration {
    ConfigDuration::secs(180)
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            max_rounds: d_max_rounds(),
            max_evidence_rounds: d_evidence_rounds(),
            max_queries_per_round: d_queries_per_round(),
            max_output_tokens: d_triage_output(),
            call_timeout: d_call_timeout(),
            settle: SettleMode::Routine,
            settle_bucket: d_settle_bucket(),
            settle_grace: d_settle_grace(),
            settle_max_wait: d_settle_max_wait(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRule {
    #[serde(default)]
    pub retries: u32,
    pub then: FailureAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureAction {
    Escalate,
    Incomplete,
    Wait,
    Denied,
}

/// The failure/abstention policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomePolicy {
    #[serde(default = "d_invalid")]
    pub invalid_output: OutcomeRule,
    #[serde(default = "d_timeout")]
    pub timeout: OutcomeRule,
    #[serde(default = "d_abstain")]
    pub abstain: OutcomeRule,
    #[serde(default = "d_no_route")]
    pub no_eligible_route: OutcomeRule,
    #[serde(default = "d_all_failed")]
    pub all_routes_failed: OutcomeRule,
    #[serde(default = "d_budget")]
    pub budget_denied: OutcomeRule,
    #[serde(default = "d_queue")]
    pub queue_rejected: OutcomeRule,
    #[serde(default = "d_policy")]
    pub policy_denied: OutcomeRule,
}

fn d_invalid() -> OutcomeRule {
    OutcomeRule {
        retries: 1,
        then: FailureAction::Escalate,
    }
}
fn d_timeout() -> OutcomeRule {
    OutcomeRule {
        retries: 1,
        then: FailureAction::Incomplete,
    }
}
fn d_abstain() -> OutcomeRule {
    OutcomeRule {
        retries: 0,
        then: FailureAction::Escalate,
    }
}
fn d_no_route() -> OutcomeRule {
    OutcomeRule {
        retries: 0,
        then: FailureAction::Wait,
    }
}
fn d_all_failed() -> OutcomeRule {
    OutcomeRule {
        retries: 1,
        then: FailureAction::Incomplete,
    }
}
fn d_budget() -> OutcomeRule {
    OutcomeRule {
        retries: 0,
        then: FailureAction::Incomplete,
    }
}
fn d_queue() -> OutcomeRule {
    OutcomeRule {
        retries: 2,
        then: FailureAction::Incomplete,
    }
}
fn d_policy() -> OutcomeRule {
    OutcomeRule {
        retries: 0,
        then: FailureAction::Denied,
    }
}

impl Default for OutcomePolicy {
    fn default() -> Self {
        Self {
            invalid_output: d_invalid(),
            timeout: d_timeout(),
            abstain: d_abstain(),
            no_eligible_route: d_no_route(),
            all_routes_failed: d_all_failed(),
            budget_denied: d_budget(),
            queue_rejected: d_queue(),
            policy_denied: d_policy(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeverityLimits {
    #[serde(default = "d_raise")]
    pub max_raise_steps: u8,
    #[serde(default)]
    pub max_lower_steps: u8,
}

fn d_raise() -> u8 {
    1
}

impl Default for SeverityLimits {
    fn default() -> Self {
        Self {
            max_raise_steps: d_raise(),
            max_lower_steps: 0,
        }
    }
}

/// Severity policy: a default and per-pack overrides.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeverityPolicy {
    #[serde(default)]
    pub default: SeverityLimits,
    #[serde(default)]
    pub packs: BTreeMap<String, SeverityLimits>,
}

impl SeverityPolicy {
    pub fn for_pack(&self, pack: &PackId) -> SeverityLimits {
        self.packs
            .get(pack.as_str())
            .copied()
            .unwrap_or(self.default)
    }
}

/// What a (non-mandatory) dismissal may do beyond recording the disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DismissalEffect {
    #[default]
    None,
    /// Also lower the finding's confidence by one level (never below `low`).
    LowerConfidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DismissalPolicy {
    #[serde(default)]
    pub effect: DismissalEffect,
    #[serde(default = "d_sample")]
    pub sample_rate: f64,
}

fn d_sample() -> f64 {
    0.1
}

impl Default for DismissalPolicy {
    fn default() -> Self {
        Self {
            effect: DismissalEffect::None,
            sample_rate: d_sample(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupingConfig {
    #[serde(default = "d_group_window")]
    pub window: ConfigDuration,
    #[serde(default = "d_group_max")]
    pub max_admitted_per_window: u32,
    #[serde(default = "d_group_max")]
    pub max_recorded_refusals_per_window: u32,
}

fn d_group_window() -> ConfigDuration {
    ConfigDuration::secs(600)
}
fn d_group_max() -> u32 {
    20
}

impl Default for GroupingConfig {
    fn default() -> Self {
        Self {
            window: d_group_window(),
            max_admitted_per_window: d_group_max(),
            max_recorded_refusals_per_window: d_group_max(),
        }
    }
}

/// Administrator restriction of query capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryAccess {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_capabilities: Option<Vec<CapabilityName>>,
    #[serde(default = "yes")]
    pub builtin: bool,
}

impl Default for QueryAccess {
    fn default() -> Self {
        Self {
            allowed_capabilities: None,
            builtin: true,
        }
    }
}

/// Administrator ceilings on the incident packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketLimits {
    #[serde(default = "d_packet_bytes")]
    pub max_packet_bytes: usize,
    #[serde(default = "d_evidence_items")]
    pub max_evidence_items: usize,
    #[serde(default = "d_observations")]
    pub max_observations: usize,
    #[serde(default = "d_excerpt_chars")]
    pub max_excerpt_chars: usize,
    #[serde(default = "d_value_chars")]
    pub max_value_chars: usize,
}

fn d_packet_bytes() -> usize {
    32 * 1024
}
fn d_evidence_items() -> usize {
    24
}
fn d_observations() -> usize {
    8
}
fn d_excerpt_chars() -> usize {
    1024
}
fn d_value_chars() -> usize {
    256
}

impl Default for PacketLimits {
    fn default() -> Self {
        Self {
            max_packet_bytes: d_packet_bytes(),
            max_evidence_items: d_evidence_items(),
            max_observations: d_observations(),
            max_excerpt_chars: d_excerpt_chars(),
            max_value_chars: d_value_chars(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultInvestigatorConfig {
    #[serde(default)]
    pub enabled: bool,
}

impl InvestigationsConfig {
    pub fn from_value(v: Value) -> Result<Self, ConfigError> {
        serde_path_to_error::deserialize::<_, Self>(v).map_err(|e| {
            let path = e.path().to_string();
            ConfigError::new("investigations", path, e.into_inner().to_string())
        })
    }

    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let v: Value = yaml_serde::from_str(text)
            .map_err(|e| ConfigError::new("investigations", "", e.to_string()))?;
        Self::from_value(v)
    }

    pub fn validate(&self) -> Result<(), Vec<ConfigError>> {
        let mut errs = Vec::new();
        let e = |f: &str, m: &str| ConfigError::new("investigations", f, m);
        if self
            .pack_roles
            .values()
            .flatten()
            .any(|r| r.starts_with(crate::investigator::RESERVED_ROLE_PREFIX))
        {
            errs.push(e(
                "pack_roles",
                "roles starting with `sfd-` are reserved for the escalation stages",
            ));
        }
        if self.max_concurrent == 0 {
            errs.push(e("max_concurrent", "must be positive"));
        } else if self.reserved_urgent_workers >= self.max_concurrent {
            errs.push(e(
                "reserved_urgent_workers",
                "must leave at least one worker for non-urgent work",
            ));
        }
        for (f, d) in [
            ("max_duration", self.max_duration),
            ("lease", self.lease),
            ("max_wait", self.max_wait),
            ("retry_after", self.retry_after),
            ("query_timeout", self.query_timeout),
            ("triage.call_timeout", self.triage.call_timeout),
            ("grouping.window", self.grouping.window),
        ] {
            if d.0.is_zero() {
                errs.push(e(f, "must be positive"));
            }
        }
        if self.max_generated_tokens == 0 || self.max_model_tokens == 0 {
            errs.push(e("max_generated_tokens", "token budgets must be positive"));
        }
        if self.triage.max_rounds == 0 {
            errs.push(e("triage.max_rounds", "must be positive"));
        }
        if self.max_query_concurrency == 0 {
            errs.push(e("max_query_concurrency", "must be positive"));
        }
        if !(0.0..=1.0).contains(&self.dismissal.sample_rate) {
            errs.push(e("dismissal.sample_rate", "must be within [0, 1]"));
        }
        if self.packet.max_packet_bytes < 2048 {
            errs.push(e("packet.max_packet_bytes", "must be at least 2048"));
        }
        if self.queue.urgent == 0 || self.queue.interactive == 0 || self.queue.background == 0 {
            errs.push(e("queue", "every queue needs a positive capacity"));
        }
        self.benign_disposition.validate(&mut errs);
        self.priority_lowering.validate(&mut errs);
        self.swarm.validate(&mut errs);
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    pub fn max_duration(&self) -> chrono::Duration {
        chrono::Duration::from_std(self.max_duration.0).unwrap_or(chrono::Duration::MAX)
    }
}

/// How the gate picks among the stages after the current one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageSelection {
    #[default]
    Ordered,
    CapabilityRanked,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageConfig {
    pub id: StageId,
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityName>,
    /// Model capabilities the stage's routes must have; default generation + structured output.
    #[serde(default)]
    pub requires: Vec<Capability>,
    #[serde(default = "d_stage_output")]
    pub max_output_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<u32>,
}

fn d_stage_output() -> u32 {
    2048
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandatoryTrigger {
    MandatoryRule,
    CriticalRule,
    HighSeverityRule,
}

impl MandatoryTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MandatoryRule => "mandatory_rule",
            Self::CriticalRule => "critical_rule",
            Self::HighSeverityRule => "high_severity_rule",
        }
    }

    pub fn applies(self, mandatory: bool, severity: Severity) -> bool {
        match self {
            Self::MandatoryRule => mandatory,
            Self::CriticalRule => severity == Severity::Critical,
            Self::HighSeverityRule => severity >= Severity::High,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    #[serde(default)]
    pub hosted: bool,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub packs: Vec<PackId>,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_above_usd: Option<f64>,
    #[serde(default = "d_approval_wait")]
    pub max_wait: ConfigDuration,
}

fn d_approval_wait() -> ConfigDuration {
    ConfigDuration::secs(24 * 3600)
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            hosted: false,
            data_classes: Vec::new(),
            packs: Vec::new(),
            destinations: Vec::new(),
            cost_above_usd: None,
            max_wait: d_approval_wait(),
        }
    }
}

impl ApprovalConfig {
    pub fn data_class_labels(&self) -> Vec<Classification> {
        self.data_classes
            .iter()
            .map(|s| Classification::from_label(s))
            .collect()
    }
}

/// Rate limits, cooldowns and concurrency of escalations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationRateLimits {
    #[serde(default = "d_rate_window")]
    pub window: ConfigDuration,
    #[serde(default = "d_rate_all")]
    pub max_escalations: u32,
    #[serde(default = "d_rate_hosted")]
    pub max_hosted_escalations: u32,
    #[serde(default = "d_cooldown")]
    pub group_cooldown: ConfigDuration,
    #[serde(default = "d_group_burst")]
    pub group_burst: u32,
}

fn d_rate_window() -> ConfigDuration {
    ConfigDuration::secs(3600)
}
fn d_rate_all() -> u32 {
    30
}
fn d_rate_hosted() -> u32 {
    10
}
fn d_cooldown() -> ConfigDuration {
    ConfigDuration::secs(900)
}
fn d_group_burst() -> u32 {
    2
}

impl Default for EscalationRateLimits {
    fn default() -> Self {
        Self {
            window: d_rate_window(),
            max_escalations: d_rate_all(),
            max_hosted_escalations: d_rate_hosted(),
            group_cooldown: d_cooldown(),
            group_burst: d_group_burst(),
        }
    }
}

/// When the tenant-day hosted budget is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetWindowAction {
    Wait,
    #[default]
    Deny,
}

/// The `inference.escalation` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "d_initial_role")]
    pub initial_role: String,
    #[serde(default)]
    pub selection: StageSelection,
    #[serde(default)]
    pub stages: Vec<StageConfig>,
    #[serde(default = "yes")]
    pub accept_model_requests: bool,
    #[serde(default)]
    pub mandatory_triggers: Vec<MandatoryTrigger>,
    #[serde(default = "d_max_escalations")]
    pub max_escalations_per_investigation: u32,
    #[serde(default)]
    pub max_hosted_cost_usd_per_investigation: f64,
    #[serde(default)]
    pub max_hosted_cost_usd_per_tenant_day: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_private_cost_usd_per_investigation: Option<f64>,
    #[serde(default)]
    pub hosted_auto_escalation: bool,
    #[serde(default)]
    pub approval: ApprovalConfig,
    #[serde(default)]
    pub rate_limits: EscalationRateLimits,
    #[serde(default)]
    pub on_budget_window: BudgetWindowAction,
    #[serde(default)]
    pub mode: CascadeMode,
}

/// See [`EscalationConfig::mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeMode {
    #[default]
    Adaptive,
    SmallOnly,
    AlwaysStrong,
}

impl CascadeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::SmallOnly => "small_only",
            Self::AlwaysStrong => "always_strong",
        }
    }
}

fn d_initial_role() -> String {
    "classifier".into()
}
fn d_max_escalations() -> u32 {
    2
}

impl Default for EscalationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            initial_role: d_initial_role(),
            selection: StageSelection::Ordered,
            stages: Vec::new(),
            accept_model_requests: true,
            mandatory_triggers: Vec::new(),
            max_escalations_per_investigation: d_max_escalations(),
            max_hosted_cost_usd_per_investigation: 0.0,
            max_hosted_cost_usd_per_tenant_day: 0.0,
            max_private_cost_usd_per_investigation: None,
            hosted_auto_escalation: false,
            approval: ApprovalConfig::default(),
            rate_limits: EscalationRateLimits::default(),
            on_budget_window: BudgetWindowAction::Deny,
            mode: CascadeMode::Adaptive,
        }
    }
}

/// Prefix of the gateway roles synthesised for escalation stages.
pub const STAGE_ROLE_PREFIX: &str = "sfd-esc-";

pub fn stage_role(stage: &StageId, hosted: bool) -> String {
    if hosted {
        format!("{STAGE_ROLE_PREFIX}{stage}")
    } else {
        format!("{STAGE_ROLE_PREFIX}{stage}-np")
    }
}

fn usd_ok(v: f64) -> bool {
    v.is_finite() && (0.0..=1_000_000.0).contains(&v)
}

impl EscalationConfig {
    /// Parses the `escalation` value carried (unparsed) by the inference configuration.
    pub fn from_inference(cfg: &InferenceConfig) -> Result<Self, ConfigError> {
        match &cfg.escalation {
            None => Ok(Self::default()),
            Some(v) => Self::from_value(v.clone()),
        }
    }

    pub fn from_value(v: Value) -> Result<Self, ConfigError> {
        serde_path_to_error::deserialize::<_, Self>(v).map_err(|e| {
            let path = e.path().to_string();
            ConfigError::new("inference.escalation", path, e.into_inner().to_string())
        })
    }

    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let v: Value = yaml_serde::from_str(text)
            .map_err(|e| ConfigError::new("inference.escalation", "", e.to_string()))?;
        Self::from_value(v)
    }

    pub fn is_evaluation_mode(&self) -> bool {
        self.mode != CascadeMode::Adaptive
    }

    pub fn per_investigation_hosted_limit(&self) -> UsdMicros {
        usd_to_micros(self.max_hosted_cost_usd_per_investigation)
    }

    pub fn tenant_day_hosted_limit(&self) -> UsdMicros {
        usd_to_micros(self.max_hosted_cost_usd_per_tenant_day)
    }

    pub fn hosted_budgets_positive(&self) -> bool {
        self.max_hosted_cost_usd_per_investigation > 0.0
            && self.max_hosted_cost_usd_per_tenant_day > 0.0
    }

    pub fn stage_index(&self, id: &StageId) -> Option<usize> {
        self.stages.iter().position(|s| &s.id == id)
    }

    /// Static checks against the inference configuration the stages refer to.
    pub fn validate(&self, inference: &InferenceConfig) -> Result<(), Vec<ConfigError>> {
        let mut errs = Vec::new();
        let sec = "inference.escalation";
        if sfd_inference::config::check_role_name(&self.initial_role).is_err() {
            errs.push(ConfigError::new(
                sec,
                "initial_role",
                "not a valid role name",
            ));
        }
        if self
            .initial_role
            .starts_with(crate::investigator::RESERVED_ROLE_PREFIX)
        {
            errs.push(ConfigError::new(
                sec,
                "initial_role",
                "roles starting with `sfd-` are reserved for the escalation stages",
            ));
        }
        if self.enabled && !inference.roles.contains_key(&self.initial_role) {
            errs.push(ConfigError::new(
                sec,
                "initial_role",
                format!("role {:?} is not configured", self.initial_role),
            ));
        }
        let mut seen = BTreeSet::new();
        for (i, s) in self.stages.iter().enumerate() {
            let f = format!("stages[{i}]");
            if !seen.insert(s.id.clone()) {
                errs.push(ConfigError::new(sec, &f, "stage id listed twice"));
            }
            if s.id.as_str().len() > 48 {
                errs.push(ConfigError::new(
                    sec,
                    &f,
                    "a stage id is at most 48 characters",
                ));
            }
            if s.routes.is_empty() {
                errs.push(ConfigError::new(
                    sec,
                    &f,
                    "a stage needs at least one route",
                ));
            }
            if s.max_output_tokens == 0 {
                errs.push(ConfigError::new(
                    sec,
                    &f,
                    "max_output_tokens must be positive",
                ));
            }
            for (j, r) in s.routes.iter().enumerate() {
                if !inference.providers.contains_key(&r.provider) {
                    errs.push(ConfigError::new(
                        sec,
                        format!("{f}.routes[{j}]"),
                        format!("unknown provider {:?}", r.provider),
                    ));
                }
            }
        }
        for (f, v) in [
            (
                "max_hosted_cost_usd_per_investigation",
                self.max_hosted_cost_usd_per_investigation,
            ),
            (
                "max_hosted_cost_usd_per_tenant_day",
                self.max_hosted_cost_usd_per_tenant_day,
            ),
        ] {
            if !usd_ok(v) {
                errs.push(ConfigError::new(
                    sec,
                    f,
                    "must be a finite, non-negative USD amount",
                ));
            }
        }
        if let Some(c) = self.approval.cost_above_usd
            && !usd_ok(c)
        {
            errs.push(ConfigError::new(
                sec,
                "approval.cost_above_usd",
                "invalid amount",
            ));
        }
        for d in &self.approval.destinations {
            let zone = matches!(
                d.as_str(),
                "local" | "private-datacentre" | "external-hosted"
            );
            if !zone && !inference.providers.contains_key(d) {
                errs.push(ConfigError::new(
                    sec,
                    "approval.destinations",
                    format!("{d:?} is neither a trust zone nor a provider"),
                ));
            }
        }
        for c in &self.approval.data_classes {
            if Classification::from_label(c).is_unknown() {
                errs.push(ConfigError::new(
                    sec,
                    "approval.data_classes",
                    format!("{c:?} is not a classification"),
                ));
            }
        }
        let rl = &self.rate_limits;
        if rl.window.0.is_zero() || self.approval.max_wait.0.is_zero() {
            errs.push(ConfigError::new(
                sec,
                "rate_limits.window",
                "durations must be positive",
            ));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    pub fn prepare_inference(&self, cfg: &mut InferenceConfig) -> Result<(), Vec<ConfigError>> {
        self.validate(cfg)?;
        let mut errs = Vec::new();
        for s in &self.stages {
            let zone_of = |r: &RouteConfig| cfg.providers.get(&r.provider).map(|p| p.trust_zone);
            let requires = if s.requires.is_empty() {
                vec![Capability::Generation, Capability::StructuredOutput]
            } else {
                s.requires.clone()
            };
            let role = |routes: Vec<RouteConfig>| RoleConfig {
                primary: routes[0].clone(),
                requires: requires.clone(),
                fallback: routes[1..].to_vec(),
                retries_per_route: 0,
                max_output_tokens: Some(s.max_output_tokens),
                timeout: s.timeout,
            };
            let non_hosted: Vec<RouteConfig> = s
                .routes
                .iter()
                .filter(|r| zone_of(r) != Some(TrustZoneConfig::ExternalHosted))
                .cloned()
                .collect();
            let mut roles = vec![(stage_role(&s.id, true), role(s.routes.clone()))];
            if !non_hosted.is_empty() && non_hosted.len() != s.routes.len() {
                roles.push((stage_role(&s.id, false), role(non_hosted)));
            }
            for (name, r) in roles {
                match cfg.roles.get(&name) {
                    Some(existing) if existing != &r => errs.push(ConfigError::new(
                        "inference.roles",
                        &name,
                        "this role name is reserved for an escalation stage",
                    )),
                    _ => {
                        cfg.roles.insert(name, r);
                    }
                }
            }
        }
        if !self.enabled {
            return if errs.is_empty() { Ok(()) } else { Err(errs) };
        }
        let day = self.max_hosted_cost_usd_per_tenant_day;
        cfg.budgets.max_hosted_cost_usd_per_tenant_day = Some(
            cfg.budgets
                .max_hosted_cost_usd_per_tenant_day
                .map_or(day, |b| b.min(day)),
        );
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// The result of [`EscalationConfig::validate_with_gateway`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StageValidation {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl EscalationConfig {
    pub async fn validate_with_gateway(
        &self,
        gateway: &sfd_inference::InferenceGateway,
        inference: &InferenceConfig,
    ) -> StageValidation {
        let mut out = StageValidation::default();
        if let Err(errs) = self.validate(inference) {
            out.errors
                .extend(errs.iter().map(|e| format!("{}: {}", e.path(), e.message)));
            return out;
        }
        let mut cfg = inference.clone();
        if let Err(errs) = self.prepare_inference(&mut cfg) {
            out.errors
                .extend(errs.iter().map(|e| format!("{}: {}", e.path(), e.message)));
            return out;
        }
        let report = gateway.validate_config(&cfg).await;
        out.errors.extend(
            report
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.path, e.message)),
        );
        for s in &self.stages {
            let role = stage_role(&s.id, true);
            for cov in report.coverage.iter().filter(|c| c.role == role) {
                for (class, routes) in &cov.eligible {
                    if routes.is_empty() {
                        out.warnings.push(format!(
                            "stage {} has no route eligible for {class} data{}",
                            s.id,
                            cov.pack
                                .as_ref()
                                .map_or_else(String::new, |p| format!(" (pack {p})"))
                        ));
                    }
                }
            }
        }
        out
    }
}

/// Converts a configuration duration to chrono, saturating.
pub fn chrono_of(d: ConfigDuration) -> chrono::Duration {
    chrono::Duration::from_std(d.0).unwrap_or(chrono::Duration::MAX)
}

/// Converts a std duration to chrono, saturating.
pub fn chrono_std(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}
