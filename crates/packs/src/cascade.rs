use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{AnalysisState, FindingId, Severity};

use crate::evaluate::{EvalError, EvalOptions, FixtureRun, run_fixture};
use crate::pack::LoadedPack;
use crate::triage::{EscalationSetup, InvestigationSetup, Script, ScriptStep, ScriptedResponses};

/// The disclaimer every comparison carries.
pub const PLUMBING_NOTE: &str = "Scripted model responses: this comparison measures the escalation plumbing (routing, approvals, calls, tokens, latency in virtual time) with identical answers in every configuration; it does not measure model quality.";

/// The `cascade:` block of an evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CascadeSpec {
    pub note: String,
    pub scripts: Vec<Script>,
    #[serde(default)]
    pub default: Option<ScriptStep>,
}

impl CascadeSpec {
    pub fn responses(&self) -> ScriptedResponses {
        let mut r = ScriptedResponses {
            scripts: self.scripts.clone(),
            ..ScriptedResponses::default()
        };
        if let Some(d) = &self.default {
            r.default = d.clone();
        }
        r
    }
}

/// The three configurations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeConfiguration {
    SmallModelOnly,
    AlwaysStrong,
    Adaptive,
}

impl CascadeConfiguration {
    pub const ALL: [Self; 3] = [Self::SmallModelOnly, Self::AlwaysStrong, Self::Adaptive];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmallModelOnly => "small_model_only",
            Self::AlwaysStrong => "always_strong",
            Self::Adaptive => "adaptive",
        }
    }

    pub const fn escalation(self) -> EscalationSetup {
        match self {
            Self::SmallModelOnly => EscalationSetup::SmallOnly,
            Self::AlwaysStrong => EscalationSetup::AlwaysStrong,
            Self::Adaptive => EscalationSetup::AllLocal,
        }
    }
}

/// Model calls and tokens of one stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct StageUsage {
    pub calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Escalation requests and their decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EscalationCounts {
    pub requested: usize,
    pub approved: usize,
    pub denied: usize,
    pub undecided: usize,
    pub by_origin: BTreeMap<String, usize>,
}

/// One finding's outcome under one configuration.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingAnalysis {
    pub finding_id: FindingId,
    pub finding_type: String,
    pub entities: Vec<String>,
    pub severity_before: Option<Severity>,
    pub severity_after: Severity,
    pub analysis_state: AnalysisState,
    pub analysis_latency_ms: Option<i64>,
}

/// One configuration's results.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigurationReport {
    pub configuration: CascadeConfiguration,
    pub escalation: EscalationSetup,
    pub findings: Vec<FindingAnalysis>,
    pub stages: BTreeMap<String, StageUsage>,
    pub escalations: EscalationCounts,
    pub max_analysis_latency_ms: Option<i64>,
    pub investigations: usize,
}

/// The comparison of one fixture.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CascadeReport {
    pub pack: String,
    pub fixture: String,
    pub note: String,
    pub spec_note: String,
    pub configurations: Vec<ConfigurationReport>,
}

fn stage_of(model: &str) -> &'static str {
    if model == "reasoning" {
        "stronger"
    } else {
        "small"
    }
}

fn terminal(a: AnalysisState) -> bool {
    matches!(
        a,
        AnalysisState::Complete | AnalysisState::Incomplete | AnalysisState::Denied
    )
}

fn ms(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<i64> {
    Some((b? - a?).num_milliseconds())
}

/// Summarises one investigated run.
pub fn summarise(configuration: CascadeConfiguration, run: &FixtureRun) -> ConfigurationReport {
    let empty = crate::triage::InvestigationRun::default();
    let inv = run.investigation.as_ref().unwrap_or(&empty);
    let mut stages: BTreeMap<String, StageUsage> = ["small", "stronger"]
        .into_iter()
        .map(|s| (s.to_string(), StageUsage::default()))
        .collect();
    for c in &inv.calls {
        let e = stages.entry(stage_of(&c.model).into()).or_default();
        e.calls += 1;
        e.input_tokens += c.input_tokens;
        e.output_tokens += c.output_tokens;
    }
    let mut escalations = EscalationCounts::default();
    for v in &inv.investigations {
        for st in v["stages"].as_array().into_iter().flatten() {
            escalations.requested += 1;
            *escalations
                .by_origin
                .entry(st["origin"].as_str().unwrap_or("").to_string())
                .or_default() += 1;
            match st["decision"].as_str() {
                Some("approved") => escalations.approved += 1,
                Some("denied") => escalations.denied += 1,
                _ => escalations.undecided += 1,
            }
        }
    }
    let findings: Vec<FindingAnalysis> = run
        .finding_documents
        .iter()
        .map(|f| {
            let hist = inv.revisions.get(&f.finding_id);
            let first = hist.and_then(|h| h.first());
            let done = hist.and_then(|h| h.iter().find(|r| terminal(r.analysis_state)));
            FindingAnalysis {
                finding_id: f.finding_id.clone(),
                finding_type: f.finding_type.to_string(),
                entities: f
                    .entities
                    .iter()
                    .map(|e| format!("{}:{}", e.entity_type, e.id))
                    .collect(),
                severity_before: first.map(|r| r.severity),
                severity_after: f.severity,
                analysis_state: f.analysis_state,
                analysis_latency_ms: ms(
                    first.and_then(|r| r.revised_at),
                    done.and_then(|r| r.revised_at),
                ),
            }
        })
        .collect();
    let max_analysis_latency_ms = findings.iter().filter_map(|f| f.analysis_latency_ms).max();
    ConfigurationReport {
        configuration,
        escalation: configuration.escalation(),
        findings,
        stages,
        escalations,
        max_analysis_latency_ms,
        investigations: inv.investigations.len(),
    }
}

/// Runs `fixture` of `pack` under every configuration with the same responses.
pub async fn compare_cascade(
    pack: &LoadedPack,
    fixture: &str,
    spec: &CascadeSpec,
    opts: &EvalOptions,
) -> Result<CascadeReport, EvalError> {
    let mut configurations = Vec::new();
    for c in CascadeConfiguration::ALL {
        let o = EvalOptions {
            investigation: Some(InvestigationSetup {
                escalation: c.escalation(),
                responses: spec.responses(),
                settle: None,
                inference: None,
            }),
            ..opts.clone()
        };
        let run = run_fixture(pack, fixture, &o).await?;
        configurations.push(summarise(c, &run));
    }
    Ok(CascadeReport {
        pack: pack.id().to_string(),
        fixture: fixture.to_string(),
        note: PLUMBING_NOTE.to_string(),
        spec_note: spec.note.clone(),
        configurations,
    })
}

/// Every `cascade:` block of a pack's evaluations, compared.
pub async fn compare_pack(
    pack: &LoadedPack,
    opts: &EvalOptions,
) -> Result<Vec<CascadeReport>, EvalError> {
    let mut out = Vec::new();
    for ev in pack.evaluations() {
        if let Some(spec) = &ev.cascade {
            out.push(compare_cascade(pack, &ev.fixture, spec, opts).await?);
        }
    }
    Ok(out)
}

impl CascadeReport {
    /// A plain-text rendering for logs and reviews.
    pub fn render(&self) -> String {
        let mut s = format!(
            "cascade comparison {}/{}\n  note: {}\n",
            self.pack, self.fixture, self.note
        );
        for c in &self.configurations {
            let st = |k: &str| c.stages.get(k).copied().unwrap_or_default();
            let (sm, sg) = (st("small"), st("stronger"));
            s.push_str(&format!(
                "  [{}] investigations={} small: calls={} tokens={}/{} | stronger: calls={} tokens={}/{} | escalations requested={} approved={} denied={} undecided={} {:?} | max analysis latency={}\n",
                c.configuration.as_str(),
                c.investigations,
                sm.calls,
                sm.input_tokens,
                sm.output_tokens,
                sg.calls,
                sg.input_tokens,
                sg.output_tokens,
                c.escalations.requested,
                c.escalations.approved,
                c.escalations.denied,
                c.escalations.undecided,
                c.escalations.by_origin,
                c.max_analysis_latency_ms
                    .map_or("-".to_string(), |m| format!("{m} ms")),
            ));
            for f in &c.findings {
                s.push_str(&format!(
                    "      {} {} severity {}->{} analysis={} latency={}\n",
                    f.finding_type,
                    f.entities.join(","),
                    f.severity_before.map_or("?".to_string(), |x| x.to_string()),
                    f.severity_after,
                    serde_json::to_value(f.analysis_state)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    f.analysis_latency_ms
                        .map_or("-".to_string(), |m| format!("{m} ms")),
                ));
            }
        }
        s
    }
}

/// Exposed for callers that want the raw summaries of a run.
pub fn investigations(run: &FixtureRun) -> &[Value] {
    run.investigation
        .as_ref()
        .map_or(&[], |i| i.investigations.as_slice())
}
