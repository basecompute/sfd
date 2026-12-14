//! Declarative finding policy: which observations become findings, and what those findings say
//!.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::finding::RecurrencePolicy;
use sfd_contracts::{
    ConfidenceLevel, DetectorId, FindingType, Observation, PackId, Severity, SignalType,
};

use crate::template::Template;

const MAX_RULE_ID: usize = 64;
/// Most recommended actions per rule, and longest action text.
pub const MAX_RECOMMENDED_ACTIONS: usize = 10;
pub const MAX_ACTION_CHARS: usize = 500;

pub const MAX_DURATION_SECONDS: u64 = RecurrencePolicy::MAX_REOPEN_WINDOW_SECONDS;

fn check_recurrence(r: &RecurrencePolicy) -> Result<(), String> {
    r.validate().map_err(|e| e.to_string())
}

/// An error loading or validating a policy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("policy could not be parsed: {0}")]
    Parse(String),
    #[error("policy {pack}: rule {rule:?}: {reason}")]
    Invalid {
        pack: String,
        rule: String,
        reason: String,
    },
}

/// One pack's finding policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingPolicy {
    pub pack_id: PackId,
    #[serde(default)]
    pub recurrence: RecurrencePolicy,
    #[serde(default = "default_uncorroborated")]
    pub max_uncorroborated_confidence: ConfidenceLevel,
    #[serde(default = "default_join_confidence")]
    pub min_corroborating_join_confidence: f64,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub default: DefaultAction,
}

fn default_uncorroborated() -> ConfidenceLevel {
    ConfidenceLevel::Low
}

fn default_join_confidence() -> f64 {
    0.5
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAction {
    #[default]
    RecordOnly,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default, rename = "match")]
    pub matcher: Matcher,
    #[serde(default)]
    pub record_only: bool,
    #[serde(default)]
    pub finding: Option<FindingSpec>,
}

/// Conditions on an observation.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    #[serde(default)]
    pub signal_types: Vec<SignalType>,
    #[serde(default)]
    pub detector_ids: Vec<DetectorId>,
    #[serde(default)]
    pub packs: Vec<PackId>,
    #[serde(default)]
    pub min_score: Option<f64>,
    #[serde(default)]
    pub severity_present: Option<bool>,
    #[serde(default)]
    pub severity_at_least: Option<Severity>,
    #[serde(default)]
    pub composite: Option<bool>,
    #[serde(default)]
    pub mandatory: Option<bool>,
    #[serde(default)]
    pub condition: Option<bool>,
    #[serde(default)]
    pub attributes: Vec<AttributePredicate>,
}

/// A condition on one attribute value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributePredicate {
    pub path: String,
    #[serde(default)]
    pub equals: Option<Value>,
    #[serde(default)]
    pub one_of: Option<Vec<Value>>,
    #[serde(default)]
    pub exists: Option<bool>,
    #[serde(default)]
    pub at_least: Option<f64>,
    #[serde(default)]
    pub at_most: Option<f64>,
}

/// What finding a rule produces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSpec {
    #[serde(rename = "type")]
    pub finding_type: FindingType,
    pub title: Template,
    pub summary: Template,
    #[serde(default)]
    pub severity: SeveritySpec,
    #[serde(default = "default_confidence")]
    pub confidence: ConfidenceLevel,
    #[serde(default)]
    pub hypothesis: Option<Template>,
    /// The rule matches a known condition rather than an anomaly (spec 9.1 L0, 11.3).
    #[serde(default)]
    pub known_condition: bool,
    /// Static text; never rendered from observation content.
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub pack_id: Option<PackId>,
    #[serde(default = "default_true")]
    pub raise_severity: bool,
    #[serde(default)]
    pub follow_observation_severity: bool,
    #[serde(default)]
    pub recurrence: Option<RecurrencePolicy>,
    #[serde(default)]
    pub update_interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benign_disposition: Option<BenignEligibility>,
}

/// A rule's explicit answer to "may its findings be marked likely benign?".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenignEligibility {
    Eligible,
    Never,
}

pub const INELIGIBLE_NEVER: &str = "never_benign_rule";
pub const INELIGIBLE_KNOWN_CONDITION: &str = "signature_or_intel_match";
pub const INELIGIBLE_COMPOSITE: &str = "correlated_composite";

/// The stable reason code for a ledger key (unknown keys read as the rule opt-out).
pub fn ineligibility_code(key: &str) -> &'static str {
    match key {
        INELIGIBLE_KNOWN_CONDITION => INELIGIBLE_KNOWN_CONDITION,
        INELIGIBLE_COMPOSITE => INELIGIBLE_COMPOSITE,
        _ => INELIGIBLE_NEVER,
    }
}

fn default_confidence() -> ConfidenceLevel {
    ConfidenceLevel::Low
}

fn default_true() -> bool {
    true
}

/// How a finding's severity is chosen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SeveritySpecRepr", into = "SeveritySpecRepr")]
pub enum SeveritySpec {
    FromObservation {
        default: Severity,
        max: Option<Severity>,
    },
    Fixed(Severity),
    ScoreBands {
        bands: Vec<ScoreBand>,
        default: Severity,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeveritySpecRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_observation: Option<FromObservationRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixed: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    score_bands: Option<ScoreBandsRepr>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FromObservationRepr {
    #[serde(default = "default_severity")]
    default: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoreBandsRepr {
    bands: Vec<ScoreBand>,
    #[serde(default = "default_severity")]
    default: Severity,
}

impl TryFrom<SeveritySpecRepr> for SeveritySpec {
    type Error = String;
    fn try_from(r: SeveritySpecRepr) -> Result<Self, String> {
        match (r.from_observation, r.fixed, r.score_bands) {
            (Some(f), None, None) => Ok(Self::FromObservation {
                default: f.default,
                max: f.max,
            }),
            (None, Some(s), None) => Ok(Self::Fixed(s)),
            (None, None, Some(b)) => Ok(Self::ScoreBands {
                bands: b.bands,
                default: b.default,
            }),
            _ => Err("severity needs exactly one of from_observation, fixed, score_bands".into()),
        }
    }
}

impl From<SeveritySpec> for SeveritySpecRepr {
    fn from(s: SeveritySpec) -> Self {
        let mut r = SeveritySpecRepr {
            from_observation: None,
            fixed: None,
            score_bands: None,
        };
        match s {
            SeveritySpec::FromObservation { default, max } => {
                r.from_observation = Some(FromObservationRepr { default, max })
            }
            SeveritySpec::Fixed(x) => r.fixed = Some(x),
            SeveritySpec::ScoreBands { bands, default } => {
                r.score_bands = Some(ScoreBandsRepr { bands, default })
            }
        }
        r
    }
}

impl Default for SeveritySpec {
    fn default() -> Self {
        Self::FromObservation {
            default: Severity::Low,
            max: None,
        }
    }
}

fn default_severity() -> Severity {
    Severity::Low
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreBand {
    pub min_score: f64,
    pub severity: Severity,
}

impl SeveritySpec {
    pub fn resolve(&self, obs: &Observation) -> Severity {
        match self {
            Self::FromObservation { default, max } => {
                let s = obs.severity.unwrap_or(*default);
                max.map_or(s, |m| s.min(m))
            }
            Self::Fixed(s) => *s,
            Self::ScoreBands { bands, default } => bands
                .iter()
                .filter(|b| obs.score >= b.min_score)
                .map(|b| b.severity)
                .max()
                .unwrap_or(*default),
        }
    }
}

impl FindingPolicy {
    pub fn from_yaml(text: &str) -> Result<Self, PolicyError> {
        let p: Self = yaml_serde::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn from_json(text: &str) -> Result<Self, PolicyError> {
        let p: Self = serde_json::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        self.validate_inner(false)
    }

    fn validate_inner(&self, synthetic_check: bool) -> Result<(), PolicyError> {
        let invalid = |rule: &str, reason: String| PolicyError::Invalid {
            pack: self.pack_id.to_string(),
            rule: rule.to_owned(),
            reason,
        };
        if !synthetic_check && self.pack_id.as_str() == crate::synthetic::SYNTHETIC_PACK_ID {
            return Err(invalid(
                "",
                format!(
                    "pack id {:?} is reserved for the built-in synthetic check",
                    crate::synthetic::SYNTHETIC_PACK_ID
                ),
            ));
        }
        check_recurrence(&self.recurrence).map_err(|r| invalid("", r))?;
        if !(0.0..=1.0).contains(&self.min_corroborating_join_confidence) {
            return Err(invalid(
                "",
                "min_corroborating_join_confidence must be within [0, 1]".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for rule in &self.rules {
            let id = rule.id.as_str();
            let id_ok = !id.is_empty()
                && id.len() <= MAX_RULE_ID
                && id.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                });
            if !id_ok {
                return Err(invalid(
                    id,
                    format!("rule id must be 1-{MAX_RULE_ID} chars of [a-z0-9_-]"),
                ));
            }
            if !seen.insert(id) {
                return Err(invalid(id, "duplicate rule id".into()));
            }
            match (rule.record_only, &rule.finding) {
                (true, Some(_)) => {
                    return Err(invalid(id, "both record_only and finding given".into()));
                }
                (false, None) => {
                    return Err(invalid(
                        id,
                        "give either `finding` or `record_only: true`".into(),
                    ));
                }
                _ => {}
            }
            if let Some(s) = rule.matcher.min_score
                && !s.is_finite()
            {
                return Err(invalid(id, "min_score must be finite".into()));
            }
            for p in &rule.matcher.attributes {
                p.validate().map_err(|r| invalid(id, r))?;
            }
            if let Some(f) = &rule.finding {
                let pack = f.pack_id.as_ref().unwrap_or(&self.pack_id);
                let reserved = crate::synthetic::is_reserved(pack, &f.finding_type);
                if reserved && !synthetic_check {
                    return Err(invalid(
                        id,
                        format!(
                            "pack id {:?} and finding type {:?} are reserved for the built-in synthetic check",
                            crate::synthetic::SYNTHETIC_PACK_ID,
                            crate::synthetic::SYNTHETIC_FINDING_TYPE
                        ),
                    ));
                }
                if synthetic_check
                    && (pack.as_str() != crate::synthetic::SYNTHETIC_PACK_ID
                        || f.finding_type.as_str() != crate::synthetic::SYNTHETIC_FINDING_TYPE)
                {
                    return Err(invalid(
                        id,
                        "a synthetic-check policy produces only synthetic findings".into(),
                    ));
                }
                if let Some(r) = &f.recurrence {
                    check_recurrence(r).map_err(|e| invalid(id, e))?;
                }
                if let Some(secs) = f.update_interval_seconds
                    && !(1..=MAX_DURATION_SECONDS).contains(&secs)
                {
                    return Err(invalid(
                        id,
                        format!(
                            "update_interval_seconds must be 1-{MAX_DURATION_SECONDS} (400 days)"
                        ),
                    ));
                }
                if f.recommended_actions.len() > MAX_RECOMMENDED_ACTIONS {
                    return Err(invalid(
                        id,
                        format!("at most {MAX_RECOMMENDED_ACTIONS} recommended actions"),
                    ));
                }
                for a in &f.recommended_actions {
                    if a.trim().is_empty()
                        || a.chars().count() > MAX_ACTION_CHARS
                        || a.chars().any(char::is_control)
                    {
                        return Err(invalid(
                            id,
                            format!(
                                "recommended actions must be 1-{MAX_ACTION_CHARS} chars without control characters"
                            ),
                        ));
                    }
                }
                if let SeveritySpec::ScoreBands { bands, .. } = &f.severity
                    && bands.iter().any(|b| !b.min_score.is_finite())
                {
                    return Err(invalid(id, "score band min_score must be finite".into()));
                }
            }
        }
        Ok(())
    }
}

impl AttributePredicate {
    fn validate(&self) -> Result<(), String> {
        let ops = usize::from(self.equals.is_some())
            + usize::from(self.one_of.is_some())
            + usize::from(self.exists.is_some())
            + usize::from(self.at_least.is_some())
            + usize::from(self.at_most.is_some());
        if ops != 1 {
            return Err(format!(
                "attribute predicate on {:?} must have exactly one of equals, one_of, exists, at_least, at_most",
                self.path
            ));
        }
        if self.path.is_empty()
            || self.path.len() > 256
            || self.path.split('.').any(str::is_empty)
            || self.path.chars().any(char::is_control)
        {
            return Err(format!("invalid attribute path {:?}", self.path));
        }
        if self.at_least.is_some_and(|x| !x.is_finite())
            || self.at_most.is_some_and(|x| !x.is_finite())
        {
            return Err("numeric bounds must be finite".into());
        }
        Ok(())
    }

    fn holds(&self, obs: &Observation) -> bool {
        let mut segs = self.path.split('.');
        let first = segs.next().unwrap_or_default();
        let mut cur = obs.attributes.get(first);
        for s in segs {
            cur = cur.and_then(|v| v.get(s));
        }
        if let Some(want) = self.exists {
            return cur.is_some_and(|v| !v.is_null()) == want;
        }
        let Some(v) = cur else { return false };
        if let Some(eq) = &self.equals {
            return json_eq(v, eq);
        }
        if let Some(set) = &self.one_of {
            return set.iter().any(|w| json_eq(v, w));
        }
        let Some(x) = v.as_f64() else { return false };
        if let Some(min) = self.at_least {
            return x >= min;
        }
        if let Some(max) = self.at_most {
            return x <= max;
        }
        false
    }
}

fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(x), Some(y)) => x == y,
            _ => x == y,
        },
        _ => a == b,
    }
}

impl Matcher {
    pub fn matches(&self, obs: &Observation) -> bool {
        (self.signal_types.is_empty() || self.signal_types.contains(&obs.signal_type))
            && (self.detector_ids.is_empty() || self.detector_ids.contains(&obs.detector_id))
            && (self.packs.is_empty()
                || obs.pack_id.as_ref().is_some_and(|p| self.packs.contains(p)))
            && self.min_score.is_none_or(|m| obs.score >= m)
            && self
                .severity_present
                .is_none_or(|want| obs.severity.is_some() == want)
            && self
                .severity_at_least
                .is_none_or(|min| obs.severity.is_some_and(|s| s >= min))
            && self.composite.is_none_or(|c| obs.is_composite() == c)
            && self
                .mandatory
                .is_none_or(|m| sfd_plugins::is_mandatory(obs) == m)
            && self
                .condition
                .is_none_or(|c| sfd_plugins::is_condition(obs) == c)
            && self.attributes.iter().all(|p| p.holds(obs))
    }
}

/// The ordered set of finding policies the engine evaluates.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PolicySet {
    policies: Vec<FindingPolicy>,
    synthetic_check: bool,
}

/// A matching rule that produces a finding.
#[derive(Debug, Clone, Copy)]
pub struct MatchedRule<'a> {
    pub policy: &'a FindingPolicy,
    pub rule: &'a Rule,
    pub spec: &'a FindingSpec,
}

impl MatchedRule<'_> {
    /// `<pack_id>/<rule_id>`: identifies the rule in revision reasons and the ledger.
    pub fn key(&self) -> String {
        format!("{}/{}", self.policy.pack_id, self.rule.id)
    }

    pub fn pack_id(&self) -> &PackId {
        self.spec.pack_id.as_ref().unwrap_or(&self.policy.pack_id)
    }

    pub fn recurrence(&self) -> RecurrencePolicy {
        self.spec.recurrence.unwrap_or(self.policy.recurrence)
    }

    /// Whether the observation is corroborated for the purpose of the confidence cap.
    pub fn corroborated(&self, obs: &Observation) -> bool {
        self.spec.known_condition
            || (obs.is_composite()
                && obs
                    .join_confidence
                    .is_some_and(|c| c >= self.policy.min_corroborating_join_confidence))
    }

    pub fn benign_ineligibility(&self, obs: &Observation) -> Option<&'static str> {
        match self.spec.benign_disposition {
            Some(BenignEligibility::Never) => Some(INELIGIBLE_NEVER),
            Some(BenignEligibility::Eligible) => None,
            None if self.spec.known_condition => Some(INELIGIBLE_KNOWN_CONDITION),
            None if obs.is_composite() => Some(INELIGIBLE_COMPOSITE),
            None => None,
        }
    }

    /// The confidence level after the corroboration cap.
    pub fn confidence(&self, obs: &Observation) -> ConfidenceLevel {
        if self.corroborated(obs) {
            self.spec.confidence
        } else {
            self.spec
                .confidence
                .min(self.policy.max_uncorroborated_confidence)
        }
    }
}

/// What the policy decided for one observation.
#[derive(Debug, Clone, Copy)]
pub enum Decision<'a> {
    Finding(MatchedRule<'a>),
    RecordOnly(Option<&'a str>),
}

impl PolicySet {
    /// Validates every policy.
    pub fn new(policies: Vec<FindingPolicy>) -> Result<Self, PolicyError> {
        for p in &policies {
            p.validate()?;
        }
        Ok(Self {
            policies,
            synthetic_check: false,
        })
    }

    pub fn synthetic_check(
        _capability: crate::synthetic::SyntheticCheckCapability,
        policy: FindingPolicy,
    ) -> Result<Self, PolicyError> {
        policy.validate_inner(true)?;
        Ok(Self {
            policies: vec![policy],
            synthetic_check: true,
        })
    }

    /// Whether this set was built with the synthetic-check capability.
    pub fn is_synthetic_check(&self) -> bool {
        self.synthetic_check
    }

    pub fn policies(&self) -> &[FindingPolicy] {
        &self.policies
    }

    pub fn decide<'a>(&'a self, obs: &Observation) -> Decision<'a> {
        for policy in &self.policies {
            for rule in &policy.rules {
                if !rule.matcher.matches(obs) {
                    continue;
                }
                return match &rule.finding {
                    Some(spec) if !rule.record_only => {
                        Decision::Finding(MatchedRule { policy, rule, spec })
                    }
                    _ => Decision::RecordOnly(Some(&rule.id)),
                };
            }
        }
        Decision::RecordOnly(None)
    }
}
