use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sfd_contracts::{CapabilityName, FindingType, PackId, Severity};
use sfd_investigation::investigator::{InvestigateRef, MAX_INSTRUCTION_CHARS};
use sfd_investigation::{InvestigatorDefinition, PackGrant};

use crate::components::Ctx;
use crate::error::{ErrorKind, PackError};
use crate::plan::MonitorPlan;

const PROVIDER_NAMES: &[&str] = &[
    "openai",
    "anthropic",
    "claude",
    "gpt",
    "chatgpt",
    "llama",
    "gemini",
    "mistral",
    "mixtral",
    "qwen",
    "deepseek",
    "ollama",
    "bedrock",
    "vertex",
    "azure",
    "superfluid",
    "basert",
    "huggingface",
    "cohere",
];

const STEERING: &[&str] = &[
    "provider",
    "providers",
    "routing",
    "budget",
    "budgets",
    "egress",
    "hosted",
    "datacentre",
    "datacenter",
];

const STEERING_PHRASES: &[&str] = &[
    "max_tool_calls",
    "evidence queries you may run",
    "query budget",
    "token limit",
    "hugging face",
    "frontier model",
];

/// Problems with a prompt's text (empty when it is acceptable).
pub fn lint_prompt(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if text.trim().is_empty() {
        out.push("the prompt is empty".into());
    }
    if text.chars().count() > MAX_INSTRUCTION_CHARS {
        out.push(format!(
            "the prompt is longer than {MAX_INSTRUCTION_CHARS} characters"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        out.push("the prompt contains control characters".into());
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("://") || lower.contains("www.") {
        out.push("the prompt contains a URL".into());
    }
    for marker in ["{{", "${", "<%"] {
        if text.contains(marker) {
            out.push(format!("the prompt contains template syntax `{marker}`"));
        }
    }
    for cred in [
        "api_key",
        "api-key",
        "apikey",
        "password",
        "passwd",
        "secret_key",
        "access_key",
        "bearer ",
        "-----begin",
    ] {
        if lower.contains(cred) {
            out.push(format!(
                "the prompt contains credential-looking text ({cred:?})"
            ));
        }
    }
    let mut run = String::new();
    let mut tokens: Vec<String> = Vec::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-') {
            run.push(c);
        } else if !run.is_empty() {
            tokens.push(std::mem::take(&mut run));
        }
    }
    for t in &tokens {
        if t.len() >= 32 {
            out.push(format!(
                "the prompt contains a {}-character key-like string",
                t.len()
            ));
        }
        if t.len() == 20 && t.starts_with("AKIA") {
            out.push("the prompt contains an access-key-like string".into());
        }
        if t.starts_with("sk-") && t.len() >= 11 {
            out.push("the prompt contains a secret-key-like string".into());
        }
    }
    for w in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = w.split('.').collect();
        if parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().is_ok_and(|n| n < 256))
        {
            out.push(
                "the prompt contains an IP address (data does not belong in instructions)".into(),
            );
            break;
        }
    }
    let words: BTreeSet<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    for w in &words {
        if PROVIDER_NAMES
            .iter()
            .any(|p| w == p || (w.starts_with(p) && *p == "gpt"))
        {
            out.push(format!("the prompt names a provider or model ({w:?})"));
        }
        if STEERING.contains(w) {
            out.push(format!(
                "the prompt tries to steer routing, budgets or tools ({w:?})"
            ));
        }
    }
    for p in STEERING_PHRASES {
        if lower.contains(p) {
            out.push(format!(
                "the prompt tries to steer routing, budgets or tools ({p:?})"
            ));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A pack's investigators as loaded.
#[derive(Debug, Clone, Default)]
pub(crate) struct LoadedInvestigators {
    pub defs: BTreeMap<String, (String, InvestigatorDefinition)>,
}

pub(crate) fn load(
    ctx: &Ctx<'_>,
    monitors: &[MonitorPlan],
) -> (LoadedInvestigators, Vec<PackError>) {
    let mut out = LoadedInvestigators::default();
    let mut errors = Vec::new();
    let m = ctx.manifest;
    let roles: BTreeSet<&str> = m.capability_scopes("inference").into_iter().collect();
    let scopes: BTreeSet<&str> = m.capability_scopes("evidence.query").into_iter().collect();
    let mut used_prompts: BTreeSet<String> = BTreeSet::new();
    for (file, text) in ctx
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("investigators/"))
    {
        if file.ends_with(".md") {
            continue;
        }
        if file.matches('/').count() != 1 || !(file.ends_with(".yaml") || file.ends_with(".yml")) {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "investigators/ holds one YAML investigator definition per file",
            ));
            continue;
        }
        let stem = file
            .trim_start_matches("investigators/")
            .rsplit_once('.')
            .map_or("", |(s, _)| s)
            .to_string();
        let loader = |name: &str| -> Option<String> {
            crate::files::check_relative(name).ok()?;
            ctx.files.get(&format!("prompts/{name}")).map(str::to_owned)
        };
        let def = match InvestigatorDefinition::from_yaml(text, &loader) {
            Ok(d) => d,
            Err(es) => {
                for e in es {
                    errors.push(ctx.err(
                        ErrorKind::Invalid,
                        file,
                        &e.field,
                        format!("rejected by the investigation crate: {}", e.message),
                    ));
                }
                continue;
            }
        };
        if def.id != stem {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "id",
                format!("id {:?} must equal the file name stem {stem:?}", def.id),
            ));
            continue;
        }
        if let Some(p) = &def.instructions.prompt {
            used_prompts.insert(format!("prompts/{p}"));
            for problem in lint_prompt(def.instruction_text()) {
                errors.push(ctx.err(ErrorKind::Invalid, &format!("prompts/{p}"), "", problem));
            }
        } else {
            for problem in lint_prompt(def.instruction_text()) {
                errors.push(ctx.err(ErrorKind::Invalid, file, "instructions.text", problem));
            }
        }
        if def.model_role.is_none() {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "model_role",
                format!(
                    "investigator {} has no model_role, so it would run under the deployment's initial triage role, which the pack cannot grant without knowing it; set `model_role` to a role the manifest grants (`inference: <role>`)",
                    def.id
                ),
            ));
        }
        if let Some(r) = &def.model_role
            && r.starts_with(sfd_investigation::investigator::RESERVED_ROLE_PREFIX)
        {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "model_role",
                format!(
                    "investigator {} names the reserved role {r:?}: roles starting with {:?} belong to the deployment's escalation stages",
                    def.id,
                    sfd_investigation::investigator::RESERVED_ROLE_PREFIX
                ),
            ));
        }
        if let Some(r) = &def.model_role
            && !roles.contains(r.as_str())
        {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "model_role",
                format!(
                    "investigator {} uses model role {r:?}, which the manifest does not grant; add `inference: {r}` to the manifest's capabilities",
                    def.id
                ),
            ));
        }
        for (i, s) in def.evidence.scopes.iter().enumerate() {
            if !scopes.contains(s.as_str()) {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    file,
                    &format!("evidence.scopes[{i}]"),
                    format!(
                        "investigator {} uses evidence scope {s:?}, which the manifest does not grant; add `evidence.query: {s}` to the manifest's capabilities",
                        def.id
                    ),
                ));
            }
        }
        out.defs.insert(def.id.clone(), (file.to_string(), def));
    }
    let listed: BTreeSet<&String> = m.components.investigators.iter().collect();
    for id in &listed {
        if !out.defs.contains_key(*id) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                "manifest.yaml",
                "components.investigators",
                format!("investigator {id:?} is listed but investigators/{id}.yaml does not exist (or failed to load)"),
            ));
        }
    }
    for id in out.defs.keys() {
        if !listed.contains(id) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                "manifest.yaml",
                "components.investigators",
                format!("investigators/{id}.yaml exists but is not listed"),
            ));
        }
    }
    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    if let Some(d) = &m.default_investigator {
        if out.defs.contains_key(d) {
            referenced.insert(d);
        } else {
            errors.push(ctx.err(
                ErrorKind::Reference,
                "manifest.yaml",
                "default_investigator",
                format!("no investigator {d:?} in investigators/"),
            ));
        }
    }
    for mp in monitors {
        if let Some(inv) = &mp.investigation {
            if out.defs.contains_key(&inv.workflow) {
                referenced.insert(inv.workflow.as_str());
            } else {
                errors.push(ctx.err(
                    ErrorKind::Reference,
                    &mp.file,
                    "investigate.workflow",
                    format!(
                        "monitor {} names investigator {:?}, which is not in investigators/",
                        mp.id, inv.workflow
                    ),
                ));
            }
        }
    }
    for (id, (file, _)) in &out.defs {
        if !referenced.contains(id.as_str()) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "id",
                format!(
                    "investigator {id} is not referenced by any monitor's investigate.workflow nor by the manifest's default_investigator"
                ),
            ));
        }
    }
    for (file, text) in ctx.files.iter().filter(|(p, _)| p.starts_with("prompts/")) {
        if file.matches('/').count() != 1 {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "prompts/ holds plain files, no subdirectories",
            ));
            continue;
        }
        if !used_prompts.contains(file) && !file.ends_with("README.md") {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "",
                "prompt is not referenced by any investigator",
            ));
        }
        let _ = text;
    }
    (out, errors)
}

/// One investigator of a pack, as the administrator sees it before anything runs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvestigatorReport {
    pub pack_id: PackId,
    pub id: String,
    pub version: String,
    pub file: String,
    pub model_role: Option<String>,
    pub handles: Vec<HandledType>,
    pub default_for_pack: bool,
    pub deep_capability: CapabilityName,
    pub evidence_scopes: Vec<String>,
    pub evidence_capabilities: Vec<CapabilityName>,
    pub escalate_at_severity: Option<Severity>,
    pub dismissal_sample_rate: Option<f64>,
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HandledType {
    pub finding_type: FindingType,
    pub monitor: String,
    pub role_override: Option<String>,
}

/// The grant and the reports of one pack.
pub(crate) fn grant_for(
    pack: &PackId,
    manifest: &crate::manifest::Manifest,
    invs: &LoadedInvestigators,
    monitors: &[MonitorPlan],
) -> (PackGrant, Vec<InvestigatorReport>) {
    let mut by_type = BTreeMap::new();
    let mut handles: BTreeMap<String, Vec<HandledType>> = BTreeMap::new();
    for mp in monitors {
        let (Some(inv), Some(ft)) = (
            &mp.investigation,
            mp.outcomes.iter().find_map(|o| o.finding_type.clone()),
        ) else {
            continue;
        };
        let Ok(ft) = FindingType::new(ft) else {
            continue;
        };
        by_type.insert(
            ft.clone(),
            InvestigateRef {
                workflow: inv.workflow.clone(),
                evidence: inv.evidence.iter().map(|k| k.to_string()).collect(),
                model_role: inv.model_role.clone(),
            },
        );
        handles
            .entry(inv.workflow.clone())
            .or_default()
            .push(HandledType {
                finding_type: ft,
                monitor: mp.id.clone(),
                role_override: inv.model_role.clone(),
            });
    }
    let grant = PackGrant {
        pack: Some(pack.clone()),
        inference_roles: manifest
            .capability_scopes("inference")
            .into_iter()
            .map(str::to_owned)
            .collect(),
        evidence_scopes: manifest
            .capability_scopes("evidence.query")
            .into_iter()
            .map(str::to_owned)
            .collect(),
        investigators: invs
            .defs
            .iter()
            .map(|(id, (_, d))| (id.clone(), d.clone()))
            .collect(),
        by_finding_type: by_type,
        default_investigator: manifest.default_investigator.clone(),
    };
    let reports = invs
        .defs
        .iter()
        .map(|(id, (file, d))| InvestigatorReport {
            pack_id: pack.clone(),
            id: id.clone(),
            version: d.version.clone(),
            file: file.clone(),
            model_role: d.model_role.clone(),
            handles: handles.remove(id).unwrap_or_default(),
            default_for_pack: manifest.default_investigator.as_deref() == Some(id.as_str()),
            deep_capability: d.deep_capability.clone(),
            evidence_scopes: d.evidence.scopes.clone(),
            evidence_capabilities: d.evidence.capabilities.clone(),
            escalate_at_severity: d.recommend.escalate_at_severity,
            dismissal_sample_rate: d.recommend.dismissal_sample_rate,
            prompt: d.instructions.prompt.clone(),
        })
        .collect();
    (grant, reports)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct InvestigationOffer {
    pub roles: BTreeSet<String>,
    pub initial_role: Option<String>,
    pub scopes: BTreeMap<String, BTreeSet<CapabilityName>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FitStatus {
    Available,
    Missing,
}

/// Whether the deployment can serve one investigator's needs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvestigatorFit {
    pub pack_id: PackId,
    pub investigator: String,
    pub roles: Vec<(String, FitStatus)>,
    pub scopes: Vec<(String, FitStatus)>,
    pub capabilities_missing: Vec<CapabilityName>,
    pub problems: Vec<String>,
}

/// Computes the fit of every investigator in `reports` against `offer`.
pub fn investigation_fit(
    reports: &[InvestigatorReport],
    offer: &InvestigationOffer,
) -> Vec<InvestigatorFit> {
    reports
        .iter()
        .map(|r| {
            let mut roles: Vec<String> = r
                .handles
                .iter()
                .filter_map(|h| h.role_override.clone())
                .collect();
            match (&r.model_role, &offer.initial_role) {
                (Some(m), _) => roles.push(m.clone()),
                (None, Some(i)) => roles.push(i.clone()),
                (None, None) => {}
            }
            roles.sort();
            roles.dedup();
            let mut problems = Vec::new();
            let roles: Vec<(String, FitStatus)> = roles
                .into_iter()
                .map(|role| {
                    let ok = offer.roles.contains(&role);
                    if !ok {
                        problems.push(format!(
                            "pack {} investigator {} wants model role `{role}`, which is not mapped to any provider",
                            r.pack_id, r.id
                        ));
                    }
                    (role, if ok { FitStatus::Available } else { FitStatus::Missing })
                })
                .collect();
            let scopes: Vec<(String, FitStatus)> = r
                .evidence_scopes
                .iter()
                .map(|s| {
                    let ok = offer.scopes.get(s).is_some_and(|c| !c.is_empty());
                    if !ok {
                        problems.push(format!(
                            "pack {} investigator {} wants evidence scope `{s}`, which has no query provider configured",
                            r.pack_id, r.id
                        ));
                    }
                    (s.clone(), if ok { FitStatus::Available } else { FitStatus::Missing })
                })
                .collect();
            let capabilities_missing: Vec<CapabilityName> = r
                .evidence_capabilities
                .iter()
                .filter(|c| {
                    !r.evidence_scopes
                        .iter()
                        .any(|s| offer.scopes.get(s).is_some_and(|cs| cs.contains(*c)))
                })
                .cloned()
                .collect();
            for c in &capabilities_missing {
                problems.push(format!(
                    "pack {} investigator {} lists capability `{c}`, which no configured source offers in its scopes",
                    r.pack_id, r.id
                ));
            }
            InvestigatorFit {
                pack_id: r.pack_id.clone(),
                investigator: r.id.clone(),
                roles,
                scopes,
                capabilities_missing,
                problems,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::lint_prompt;

    #[test]
    fn prompt_lint() {
        assert!(
            lint_prompt("Weigh corroboration across sources. Abstain when evidence is thin.")
                .is_empty()
        );
        for bad in [
            "See https://example.org for context.",
            "Use api_key=abc to look things up.",
            "Prefer the Claude model for this.",
            "Escalate to a hosted model when unsure.",
            "Stay within the budget.",
            "Host 10.0.0.13 is the usual culprit.",
            "Hello {{entity}}.",
            "Token: Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eA==",
            "Call gpt-4o for this.",
        ] {
            assert!(!lint_prompt(bad).is_empty(), "{bad}");
        }
    }
}
