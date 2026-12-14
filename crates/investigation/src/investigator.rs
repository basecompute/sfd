//! Investigator definitions (spec 10 `investigators/`, `prompts/`; spec 12 `investigate`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_connectors::{ConfigDuration, ConfigError};
use sfd_contracts::{CapabilityName, Classification, FindingType, PackId, Severity};
use std::collections::BTreeMap;

use crate::config::{InvestigationsConfig, PacketLimits};

/// Longest instruction text accepted.
pub const MAX_INSTRUCTION_CHARS: usize = 8000;

/// Placeholders a parameter template may use (whole value only).
pub const PLACEHOLDERS: &[&str] = &[
    "{entity_id}",
    "{entity_type}",
    "{pack_id}",
    "{finding_type}",
];

pub const RESERVED_ROLE_PREFIX: &str = "sfd-";

/// Investigator ids in this namespace are the deployment's own; packs may not use them.
pub const RESERVED_INVESTIGATOR_PREFIX: &str = "sfd-";

pub const DEFAULT_INVESTIGATOR_ID: &str = "sfd-default-investigator";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigatorDefinition {
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_role: Option<String>,
    #[serde(default = "d_deep")]
    pub deep_capability: CapabilityName,
    #[serde(default)]
    pub evidence: EvidenceSpec,
    pub instructions: InstructionSpec,
    #[serde(default)]
    pub packet: PacketSpec,
    #[serde(default)]
    pub limits: InvestigatorLimits,
    #[serde(default)]
    pub recommend: Recommendations,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swarm_roles: Vec<SwarmRoleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRoleSpec {
    pub id: String,
    pub instruction: String,
    pub signals: Vec<String>,
    #[serde(default)]
    pub entity_types: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityName>,
}

fn d_deep() -> CapabilityName {
    CapabilityName::new("deep_investigation").expect("valid capability name")
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSpec {
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityName>,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Inline text (instead of `prompt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default = "d_internal")]
    pub classification: String,
}

fn d_internal() -> String {
    "internal".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketSpec {
    #[serde(default = "yes")]
    pub include_entity_baselines: bool,
    #[serde(default = "yes")]
    pub include_related_observations: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_entity_observations: Option<EntityObservationSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_evidence_items: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_excerpt_chars: Option<usize>,
}

fn yes() -> bool {
    true
}

impl Default for PacketSpec {
    fn default() -> Self {
        Self {
            include_entity_baselines: true,
            include_related_observations: true,
            include_entity_observations: None,
            max_evidence_items: None,
            max_packet_bytes: None,
            max_excerpt_chars: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigatorLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_generated_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_query_lookback: Option<ConfigDuration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_result_bytes: Option<u64>,
}

/// See [`PacketSpec::include_entity_observations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityObservationSpec {
    pub signals: Vec<sfd_contracts::SignalType>,
    pub within: ConfigDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<usize>,
}

impl EntityObservationSpec {
    pub fn max_items(&self) -> usize {
        self.max.unwrap_or(8).min(16)
    }
}

/// A host-evaluated condition under which the pack recommends deeper analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EscalationPredicate {
    RelatedSignalWithin {
        signals: Vec<sfd_contracts::SignalType>,
        within: ConfigDuration,
    },
}

impl EscalationPredicate {
    pub fn signals(&self) -> &[sfd_contracts::SignalType] {
        match self {
            Self::RelatedSignalWithin { signals, .. } => signals,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recommendations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_at_severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escalate_when: Vec<EscalationPredicate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissal_sample_rate: Option<f64>,
}

fn err(id: &str, field: &str, m: impl Into<String>) -> ConfigError {
    ConfigError::new(format!("investigators[{id}]"), field, m)
}

fn check_slug(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Instruction text: plain text, bounded, no control characters besides newline and tab.
pub fn check_instruction_text(t: &str) -> Result<(), String> {
    if t.trim().is_empty() {
        return Err("instruction text is empty".into());
    }
    if t.chars().count() > MAX_INSTRUCTION_CHARS {
        return Err(format!(
            "instruction text is longer than {MAX_INSTRUCTION_CHARS} characters"
        ));
    }
    if t.chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t' && c != '\r')
    {
        return Err("instruction text contains control characters".into());
    }
    Ok(())
}

fn check_template(v: &Value, depth: usize) -> Result<(), String> {
    if depth > 4 {
        return Err("parameter templates nest at most 4 levels".into());
    }
    match v {
        Value::String(s) => {
            if s.contains('{') || s.contains('}') {
                if PLACEHOLDERS.contains(&s.as_str()) {
                    Ok(())
                } else {
                    Err(format!(
                        "{s:?}: a placeholder must be the whole value and one of {PLACEHOLDERS:?}"
                    ))
                }
            } else {
                Ok(())
            }
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_template(x, depth + 1)),
        Value::Object(m) => m.values().try_for_each(|x| check_template(x, depth + 1)),
        _ => Ok(()),
    }
}

impl InvestigatorDefinition {
    /// Parses a definition.
    pub fn from_yaml(
        text: &str,
        prompts: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, Vec<ConfigError>> {
        let v: Value = yaml_serde::from_str(text)
            .map_err(|e| vec![ConfigError::new("investigators", "", e.to_string())])?;
        let mut def: Self = serde_path_to_error::deserialize(v).map_err(|e| {
            let path = e.path().to_string();
            vec![ConfigError::new(
                "investigators",
                path,
                e.into_inner().to_string(),
            )]
        })?;
        if let Some(file) = def.instructions.prompt.clone() {
            let ok_name = !file.is_empty()
                && !file.contains("..")
                && !file.starts_with('/')
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
            if !ok_name {
                return Err(vec![err(
                    &def.id,
                    "instructions.prompt",
                    "not a plain relative file name",
                )]);
            }
            match prompts(&file) {
                Some(t) => {
                    if def.instructions.text.is_some() {
                        return Err(vec![err(
                            &def.id,
                            "instructions",
                            "give either prompt or text, not both",
                        )]);
                    }
                    def.instructions.text = Some(t);
                }
                None => {
                    return Err(vec![err(
                        &def.id,
                        "instructions.prompt",
                        format!("prompts/{file} not found"),
                    )]);
                }
            }
        }
        // Investigator ids starting with `sfd-` are the deployment's own (the built-in
        // investigator, which is never loaded from YAML): no pack may use one.
        if def.id.starts_with(RESERVED_INVESTIGATOR_PREFIX) {
            return Err(vec![err(
                &def.id,
                "id",
                format!(
                    "investigator ids starting with {RESERVED_INVESTIGATOR_PREFIX:?} are reserved for the deployment's built-in investigator; rename the investigator (and its file)"
                ),
            )]);
        }
        def.validate()?;
        Ok(def)
    }

    /// The instruction text (after `from_yaml` resolved any prompt file).
    pub fn instruction_text(&self) -> &str {
        self.instructions.text.as_deref().unwrap_or("")
    }

    pub fn instruction_classification(&self) -> Classification {
        Classification::from_label(&self.instructions.classification)
    }

    pub fn validate(&self) -> Result<(), Vec<ConfigError>> {
        let mut errs = Vec::new();
        let id = self.id.as_str();
        if !check_slug(id) {
            errs.push(err(id, "id", "1-64 characters of [a-z0-9_-]"));
        }

        if self.version.trim().is_empty() || self.version.len() > 64 {
            errs.push(err(id, "version", "1-64 characters"));
        }
        if let Some(r) = &self.model_role
            && sfd_inference::config::check_role_name(r).is_err()
        {
            errs.push(err(id, "model_role", "not a valid role name"));
        }
        match &self.instructions.text {
            None => errs.push(err(id, "instructions", "give a prompt file or text")),
            Some(t) => {
                if let Err(m) = check_instruction_text(t) {
                    errs.push(err(id, "instructions", m));
                }
            }
        }
        if !matches!(
            self.instructions.classification.as_str(),
            "public" | "internal"
        ) {
            errs.push(err(
                id,
                "instructions.classification",
                "instructions are static text: public or internal only",
            ));
        }
        for s in &self.evidence.scopes {
            if !check_slug(s) {
                errs.push(err(
                    id,
                    "evidence.scopes",
                    format!("{s:?} is not a scope name"),
                ));
            }
        }
        for (cap, t) in &self.evidence.params {
            if CapabilityName::new(cap.clone()).is_err() {
                errs.push(err(
                    id,
                    "evidence.params",
                    format!("{cap:?} is not a capability"),
                ));
            }
            if !self.evidence.capabilities.iter().any(|c| c.as_str() == cap) {
                errs.push(err(
                    id,
                    "evidence.params",
                    format!("{cap:?} is not listed in evidence.capabilities"),
                ));
            }
            if !t.is_object() {
                errs.push(err(
                    id,
                    "evidence.params",
                    "a parameter template is a JSON object",
                ));
            } else if let Err(m) = check_template(t, 0) {
                errs.push(err(id, "evidence.params", m));
            }
        }
        let week = std::time::Duration::from_secs(7 * 24 * 3600);
        let check_signals = |field: &str,
                             signals: &[sfd_contracts::SignalType],
                             within: ConfigDuration,
                             errs: &mut Vec<ConfigError>| {
            if signals.is_empty() || signals.len() > 8 {
                errs.push(err(id, field, "list 1 to 8 signal types"));
            }
            if within.0.is_zero() || within.0 > week {
                errs.push(err(id, field, "`within` must be positive and at most 7d"));
            }
        };
        if let Some(e) = &self.packet.include_entity_observations {
            check_signals(
                "packet.include_entity_observations",
                &e.signals,
                e.within,
                &mut errs,
            );
            if e.max.is_some_and(|m| m == 0 || m > 16) {
                errs.push(err(
                    id,
                    "packet.include_entity_observations.max",
                    "must be 1 to 16",
                ));
            }
        }
        if self.recommend.escalate_when.len() > 4 {
            errs.push(err(id, "recommend.escalate_when", "at most 4 predicates"));
        }
        for p in &self.recommend.escalate_when {
            match p {
                EscalationPredicate::RelatedSignalWithin { signals, within } => check_signals(
                    "recommend.escalate_when.related_signal_within",
                    signals,
                    *within,
                    &mut errs,
                ),
            }
        }
        if let Some(r) = self.recommend.dismissal_sample_rate
            && !(0.0..=1.0).contains(&r)
        {
            errs.push(err(
                id,
                "recommend.dismissal_sample_rate",
                "must be within [0, 1]",
            ));
        }
        if self.swarm_roles.len() > crate::swarm::MAX_PACK_ROLES {
            errs.push(err(id, "swarm_roles", "at most 4 roles"));
        }
        for (i, r) in self.swarm_roles.iter().enumerate() {
            if !check_slug(&r.id)
                || crate::swarm::BUILTIN_ROLES.contains(&r.id.as_str())
                || r.id == crate::swarm::LEAD
                || self.swarm_roles[..i].iter().any(|x| x.id == r.id)
            {
                errs.push(err(
                    id,
                    "swarm_roles.id",
                    "a unique slug that is not a built-in role name",
                ));
            }
            if let Err(m) = check_instruction_text(&r.instruction) {
                errs.push(err(id, "swarm_roles.instruction", m));
            }
            if r.signals.is_empty()
                || r.signals.len() > 8
                || r.signals.iter().any(|x| {
                    sfd_contracts::SignalType::new(x.trim_end_matches('.').to_owned()).is_err()
                        && !check_slug(x.trim_end_matches('.'))
                })
            {
                errs.push(err(
                    id,
                    "swarm_roles.signals",
                    "list 1 to 8 signal-type prefixes",
                ));
            }
            if r.entity_types.len() > 8 || r.entity_types.iter().any(|t| !check_slug(t)) {
                errs.push(err(id, "swarm_roles.entity_types", "at most 8 type names"));
            }
            if r.capabilities
                .iter()
                .any(|c| !self.evidence.capabilities.contains(c))
            {
                errs.push(err(
                    id,
                    "swarm_roles.capabilities",
                    "every capability must be listed in evidence.capabilities",
                ));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    pub fn builtin() -> Self {
        Self {
            id: DEFAULT_INVESTIGATOR_ID.into(),
            version: "1.0.0".into(),
            description: Some("Built-in triage over SFD's own state.".into()),
            model_role: None,
            deep_capability: d_deep(),
            evidence: EvidenceSpec {
                scopes: vec![crate::query::BUILTIN_SCOPE.into()],
                capabilities: crate::query::builtin_capability_names(),
                params: BTreeMap::new(),
                max_rows: Some(50),
            },
            instructions: InstructionSpec {
                prompt: None,
                text: Some(DEFAULT_INSTRUCTIONS.into()),
                classification: "public".into(),
            },
            packet: PacketSpec::default(),
            limits: InvestigatorLimits::default(),
            recommend: Recommendations::default(),
            swarm_roles: Vec::new(),
        }
    }
}

/// The built-in investigator's instructions.
pub const DEFAULT_INSTRUCTIONS: &str = "You triage one candidate incident produced by deterministic \
and statistical detectors. Decide whether the evidence supports a finding, whether more evidence \
from the offered query capabilities would help, whether deeper reasoning is needed, or whether \
the incident is not material. Prefer abstaining over guessing. Never infer malicious intent from \
an anomaly alone. Missing telemetry is not evidence that something did not happen.";

/// A monitor's `investigate` block, as the packs loader hands it over.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigateRef {
    pub workflow: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_role: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PackGrant {
    pub pack: Option<PackId>,
    pub inference_roles: Vec<String>,
    pub evidence_scopes: Vec<String>,
    pub investigators: BTreeMap<String, InvestigatorDefinition>,
    pub by_finding_type: BTreeMap<FindingType, InvestigateRef>,
    pub default_investigator: Option<String>,
}

/// An investigator resolved against the manifest grant and the administrator's limits.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResolvedInvestigator {
    pub id: String,
    pub version: String,
    pub pack: Option<PackId>,
    pub role: String,
    pub deep_capability: CapabilityName,
    pub scopes: Vec<String>,
    pub capabilities: Vec<CapabilityName>,
    pub params: BTreeMap<String, Value>,
    pub max_rows: u32,
    pub instructions: String,
    pub instruction_classification: Classification,
    pub packet: EffectivePacket,
    pub limits: EffectiveLimits,
    pub escalate_at_severity: Option<Severity>,
    pub builtin: bool,
    pub escalate_when: Vec<EscalationPredicate>,
    pub dismissal_sample_rate: f64,
    pub swarm_roles: Vec<crate::swarm::RoleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectivePacket {
    pub include_entity_baselines: bool,
    pub include_related_observations: bool,
    pub limits: PacketLimits,
    pub entity_observations: Option<EntityObservationSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EffectiveLimits {
    pub max_model_tokens: u64,
    pub max_generated_tokens: u64,
    pub max_tool_calls: u32,
    pub max_duration_seconds: u64,
    pub max_query_lookback_seconds: u64,
    pub max_result_bytes: u64,
    pub max_query_concurrency: u32,
    pub declared_max_duration_seconds: Option<u64>,
}

fn min_opt<T: Ord + Copy>(admin: T, def: Option<T>) -> T {
    def.map_or(admin, |d| d.min(admin))
}

impl ResolvedInvestigator {
    /// Resolves `def` for `grant` under the administrator's configuration.
    pub fn resolve(
        def: &InvestigatorDefinition,
        grant: Option<&PackGrant>,
        admin: &InvestigationsConfig,
        initial_role: &str,
        role_override: Option<&str>,
    ) -> Result<Self, ConfigError> {
        Self::resolve_as(def, grant, admin, initial_role, role_override, false)
    }

    /// The deployment's built-in investigator, resolved under the deployment's own rules.
    pub fn resolve_builtin(
        admin: &InvestigationsConfig,
        initial_role: &str,
        grant: Option<&PackGrant>,
    ) -> Result<Self, ConfigError> {
        Self::resolve_as(
            &InvestigatorDefinition::builtin(),
            grant,
            admin,
            initial_role,
            None,
            true,
        )
    }

    pub(crate) fn resolve_as(
        def: &InvestigatorDefinition,
        grant: Option<&PackGrant>,
        admin: &InvestigationsConfig,
        initial_role: &str,
        role_override: Option<&str>,
        builtin: bool,
    ) -> Result<Self, ConfigError> {
        let pack = grant.and_then(|g| g.pack.clone());
        if !builtin && def.id.starts_with(RESERVED_INVESTIGATOR_PREFIX) {
            return Err(err(
                &def.id,
                "id",
                format!(
                    "investigator ids starting with {RESERVED_INVESTIGATOR_PREFIX:?} are reserved for the deployment's built-in investigator"
                ),
            ));
        }
        let role = role_override
            .map(str::to_owned)
            .or_else(|| def.model_role.clone())
            .unwrap_or_else(|| initial_role.to_owned());
        let deployment_own = builtin;
        let mut scopes: Vec<String> = def.evidence.scopes.clone();
        if !deployment_own {
            let Some(g) = grant else {
                return Err(err(
                    &def.id,
                    "pack",
                    "a pack investigator is resolved only with its pack's manifest grant",
                ));
            };
            // Reserved namespace (the escalation stages' synthesised roles): never a pack's.
            if role.starts_with(RESERVED_ROLE_PREFIX) {
                return Err(err(
                    &def.id,
                    "model_role",
                    format!(
                        "role {role:?} is reserved: roles starting with {RESERVED_ROLE_PREFIX:?} belong to the deployment's escalation stages"
                    ),
                ));
            }
            let pack_key = pack
                .as_ref()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default();
            let deployment_grants = role == initial_role
                || admin
                    .pack_roles
                    .get(&pack_key)
                    .or_else(|| admin.pack_roles.get("*"))
                    .is_some_and(|rs| rs.iter().any(|r| r == &role));
            if !deployment_grants {
                return Err(err(
                    &def.id,
                    "model_role",
                    format!(
                        "role {role:?} is not granted to pack {pack_key:?} by the deployment: add it to `investigations.pack_roles`"
                    ),
                ));
            }
            if !g.inference_roles.iter().any(|r| r == &role) {
                return Err(err(
                    &def.id,
                    "model_role",
                    format!("the pack manifest does not grant `inference: {role}`"),
                ));
            }
            for s in &scopes {
                let granted = admin
                    .pack_scopes
                    .get(&pack_key)
                    .or_else(|| admin.pack_scopes.get("*"))
                    .is_some_and(|ss| ss.iter().any(|x| x == s));
                if !granted {
                    return Err(err(
                        &def.id,
                        "evidence.scopes",
                        format!(
                            "pack {pack_key:?} uses scope {s:?}, which the deployment has not granted: add `investigations.pack_scopes: {{{pack_key}: [{s}]}}` (together with the pack's other scopes)"
                        ),
                    ));
                }
            }
            for s in &scopes {
                if !g.evidence_scopes.contains(s) {
                    return Err(err(
                        &def.id,
                        "evidence.scopes",
                        format!(
                            "scope {s:?} is not granted: the pack manifest needs `evidence.query: {s}`"
                        ),
                    ));
                }
            }
        }
        let _ = admin.query.builtin;
        scopes.sort();
        scopes.dedup();
        // Host-read observations (packet context and escalation predicates): SFD's own state, so
        // the `sfd` scope must be granted, and only the investigator's own pack's signals.
        let mut read_signals: Vec<(&str, &sfd_contracts::SignalType)> = Vec::new();
        if let Some(e) = &def.packet.include_entity_observations {
            read_signals.extend(
                e.signals
                    .iter()
                    .map(|x| ("packet.include_entity_observations", x)),
            );
        }
        for p in &def.recommend.escalate_when {
            read_signals.extend(p.signals().iter().map(|x| ("recommend.escalate_when", x)));
        }
        if let Some((field, _)) = read_signals.first()
            && !scopes.iter().any(|s| s == crate::query::BUILTIN_SCOPE)
        {
            return Err(err(
                &def.id,
                field,
                format!(
                    "reading observations needs the `{}` scope: the pack manifest needs `evidence.query: {}` and the investigator must list it",
                    crate::query::BUILTIN_SCOPE,
                    crate::query::BUILTIN_SCOPE
                ),
            ));
        }
        for (field, sig) in &read_signals {
            let own = pack
                .as_ref()
                .is_some_and(|p| sig.as_str().starts_with(&format!("{}.", p.as_str())));
            if !own && !deployment_own {
                return Err(err(
                    &def.id,
                    field,
                    format!(
                        "signal {:?} is not this pack's: an investigator reads only its own pack's signals",
                        sig.as_str()
                    ),
                ));
            }
        }
        let p = &def.packet;
        let a = admin.packet;
        let packet = EffectivePacket {
            include_entity_baselines: p.include_entity_baselines,
            include_related_observations: p.include_related_observations,
            entity_observations: p.include_entity_observations.clone(),
            limits: PacketLimits {
                max_packet_bytes: min_opt(a.max_packet_bytes, p.max_packet_bytes).max(2048),
                max_evidence_items: min_opt(a.max_evidence_items, p.max_evidence_items),
                max_observations: a.max_observations,
                max_excerpt_chars: min_opt(a.max_excerpt_chars, p.max_excerpt_chars),
                max_value_chars: a.max_value_chars,
            },
        };
        let l = &def.limits;
        let limits = EffectiveLimits {
            max_model_tokens: min_opt(admin.max_model_tokens, l.max_model_tokens),
            max_generated_tokens: min_opt(admin.max_generated_tokens, l.max_generated_tokens),
            max_tool_calls: min_opt(admin.max_tool_calls, l.max_tool_calls),
            max_duration_seconds: {
                let pack = min_opt(admin.max_duration, l.max_duration).0;
                let floor = admin
                    .duration_floor
                    .map_or(std::time::Duration::ZERO, |f| f.0.min(admin.max_duration.0));
                pack.max(floor).as_secs().max(1)
            },
            max_query_lookback_seconds: min_opt(admin.max_query_lookback, l.max_query_lookback)
                .0
                .as_secs(),
            max_result_bytes: min_opt(admin.max_result_bytes, l.max_result_bytes),
            max_query_concurrency: admin.max_query_concurrency,
            declared_max_duration_seconds: l.max_duration.map(|d| d.0.as_secs()),
        };
        let swarm_roles: Vec<crate::swarm::RoleSpec> = def
            .swarm_roles
            .iter()
            .filter(|r| {
                pack.as_ref().is_some_and(|p| {
                    r.signals
                        .iter()
                        .all(|s| s.starts_with(&format!("{}.", p.as_str())))
                })
            })
            .map(|r| crate::swarm::RoleSpec {
                id: r.id.clone(),
                pack: pack.clone(),
                instruction: r.instruction.clone(),
                instruction_classification: def.instruction_classification(),
                signals: r.signals.clone(),
                entity_types: r.entity_types.clone(),
                capabilities: r.capabilities.iter().map(|c| c.to_string()).collect(),
            })
            .collect();
        Ok(Self {
            id: def.id.clone(),
            version: def.version.clone(),
            pack,
            role,
            deep_capability: def.deep_capability.clone(),
            scopes,
            capabilities: def.evidence.capabilities.clone(),
            params: def.evidence.params.clone(),
            max_rows: def.evidence.max_rows.unwrap_or(200).clamp(1, 10_000),
            instructions: def.instruction_text().to_owned(),
            instruction_classification: def.instruction_classification(),
            packet,
            limits,
            escalate_at_severity: def.recommend.escalate_at_severity,
            builtin,
            escalate_when: def.recommend.escalate_when.clone(),
            dismissal_sample_rate: def
                .recommend
                .dismissal_sample_rate
                .map_or(admin.dismissal.sample_rate, |r| {
                    r.max(admin.dismissal.sample_rate)
                }),
            swarm_roles,
        })
    }
}

impl ResolvedInvestigator {
    pub fn check_capabilities(
        &self,
        catalogue: &[sfd_plugins::query::QueryCapability],
    ) -> Result<(), ConfigError> {
        for c in &self.capabilities {
            match catalogue.iter().find(|q| &q.name == c) {
                None => {
                    return Err(err(
                        &self.id,
                        "evidence.capabilities",
                        format!("capability {c} is offered by no registered query provider"),
                    ));
                }
                Some(q) if !self.scopes.contains(&q.scope) => {
                    return Err(err(
                        &self.id,
                        "evidence.capabilities",
                        format!(
                            "capability {c} belongs to scope {:?}, which this investigator does not list (or its pack does not grant)",
                            q.scope
                        ),
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }
}

/// The installed packs' grants and investigators.
#[derive(Debug, Clone, Default)]
pub struct Investigators {
    packs: BTreeMap<String, PackGrant>,
}

/// Which investigator a finding gets.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection<'a> {
    pub definition: std::borrow::Cow<'a, InvestigatorDefinition>,
    pub grant: Option<&'a PackGrant>,
    pub role_override: Option<&'a str>,
    builtin: bool,
}

impl Selection<'_> {
    /// Whether this is the deployment's built-in investigator (by construction).
    pub fn is_builtin(&self) -> bool {
        self.builtin
    }

    pub fn resolve(
        &self,
        admin: &InvestigationsConfig,
        initial_role: &str,
    ) -> Result<ResolvedInvestigator, ConfigError> {
        ResolvedInvestigator::resolve_as(
            &self.definition,
            self.grant,
            admin,
            initial_role,
            self.role_override,
            self.builtin,
        )
    }
}

impl Investigators {
    pub fn new(grants: Vec<PackGrant>) -> Self {
        Self {
            packs: grants
                .into_iter()
                .filter_map(|g| g.pack.clone().map(|p| (p.to_string(), g)))
                .collect(),
        }
    }

    /// Every pack grant, in pack order.
    pub fn grants(&self) -> impl Iterator<Item = &PackGrant> {
        self.packs.values()
    }

    pub fn grant(&self, pack: &PackId) -> Option<&PackGrant> {
        self.packs.get(pack.as_str())
    }

    pub fn select(
        &self,
        pack: &PackId,
        finding_type: &FindingType,
        builtin: bool,
    ) -> Option<Selection<'_>> {
        let grant = self.packs.get(pack.as_str());
        if let Some(g) = grant {
            if let Some(r) = g.by_finding_type.get(finding_type)
                && let Some(d) = g.investigators.get(&r.workflow)
            {
                return Some(Selection {
                    definition: std::borrow::Cow::Borrowed(d),
                    grant,
                    role_override: r.model_role.as_deref(),
                    builtin: false,
                });
            }
            let default = g
                .default_investigator
                .as_ref()
                .or_else(|| g.investigators.keys().next());
            if let Some(d) = default.and_then(|id| g.investigators.get(id)) {
                return Some(Selection {
                    definition: std::borrow::Cow::Borrowed(d),
                    grant,
                    role_override: None,
                    builtin: false,
                });
            }
        }
        builtin.then(|| Selection {
            definition: std::borrow::Cow::Owned(InvestigatorDefinition::builtin()),
            grant,
            role_override: None,
            builtin: true,
        })
    }

    pub fn builtin(&self, pack: Option<&PackId>, enabled: bool) -> Option<Selection<'_>> {
        enabled.then(|| Selection {
            definition: std::borrow::Cow::Owned(InvestigatorDefinition::builtin()),
            grant: pack.and_then(|p| self.packs.get(p.as_str())),
            role_override: None,
            builtin: true,
        })
    }

    /// Looks a pack's investigator up by pack and id.
    pub fn by_id(&self, pack: Option<&PackId>, id: &str) -> Option<Selection<'_>> {
        let g = self.packs.get(pack?.as_str())?;
        let d = g.investigators.get(id)?;
        let role_override = g
            .by_finding_type
            .values()
            .find(|r| r.workflow == id)
            .and_then(|r| r.model_role.as_deref());
        Some(Selection {
            definition: std::borrow::Cow::Borrowed(d),
            grant: Some(g),
            role_override,
            builtin: false,
        })
    }
}
