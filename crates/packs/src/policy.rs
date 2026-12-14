use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sfd_contracts::{DetectorId, PackId, SignalType};
use sfd_findings::policy::{FindingPolicy, Rule};
use sfd_findings::routing::{RoutingPolicy, SinkRoute, StrictSinkRoute};

use crate::components::Ctx;
use crate::error::{ErrorKind, PackError};
use crate::yaml::{parse_typed, parse_value};

/// The raw policy files of a pack.
#[derive(Debug, Default)]
pub(crate) struct PolicyFiles {
    pub finding: Vec<(String, FindingPolicy)>,
    pub routing: Vec<(String, Vec<SinkRoute>)>,
    pub stems: BTreeSet<String>,
}

pub(crate) fn load(ctx: &Ctx<'_>) -> (PolicyFiles, Vec<PackError>) {
    let mut out = PolicyFiles::default();
    let mut errors = Vec::new();
    for (file, text) in ctx.files.iter().filter(|(p, _)| p.starts_with("policies/")) {
        if file.matches('/').count() != 1 {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "policies/ holds one policy per file, no subdirectories",
            ));
            continue;
        }
        if file.ends_with(".md") {
            continue;
        }
        if !(file.ends_with(".yaml") || file.ends_with(".yml") || file.ends_with(".json")) {
            errors.push(ctx.err(ErrorKind::Path, file, "", "policies are YAML or JSON"));
            continue;
        }
        let stem = file
            .trim_start_matches("policies/")
            .rsplit_once('.')
            .map_or(file, |(s, _)| s)
            .to_string();
        out.stems.insert(stem);
        let v = match parse_value(file, text) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e.for_pack(ctx.pack.as_str()));
                continue;
            }
        };
        match v {
            Value::Object(_) => match parse_typed::<FindingPolicy>(file, text) {
                Ok(p) => match p.validate() {
                    Ok(()) => out.finding.push((file.to_string(), p)),
                    Err(e) => errors.push(ctx.err(ErrorKind::Invalid, file, "", e.to_string())),
                },
                Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
            },
            Value::Array(_) => match parse_typed::<Vec<StrictSinkRoute>>(file, text) {
                Ok(strict) => {
                    let routes: Vec<SinkRoute> = strict.into_iter().map(SinkRoute::from).collect();
                    match RoutingPolicy::new(routes.clone()) {
                        Ok(_) => out.routing.push((file.to_string(), routes)),
                        Err(e) => errors.push(ctx.err(ErrorKind::Invalid, file, "", e.to_string())),
                    }
                }
                Err(e) => errors.push(e.for_pack(ctx.pack.as_str())),
            },
            _ => errors.push(ctx.err(
                ErrorKind::Schema,
                file,
                "",
                "a policy file is a finding policy (a map) or a routing policy (a list of routes)",
            )),
        }
    }
    (out, errors)
}

/// Namespaces and merges a pack's finding policies with the monitor rules.
pub(crate) fn merge_finding_policies(
    ctx: &Ctx<'_>,
    files: &[(String, FindingPolicy)],
    monitor_rules: Vec<Rule>,
    local_ids: &BTreeMap<String, DetectorId>,
    produced: &BTreeSet<SignalType>,
) -> (FindingPolicy, Vec<PackError>) {
    let pack: &PackId = ctx.pack;
    let mut errors = Vec::new();
    let mut merged = FindingPolicy {
        pack_id: pack.clone(),
        recurrence: Default::default(),
        max_uncorroborated_confidence: sfd_contracts::ConfidenceLevel::Low,
        min_corroborating_join_confidence: 0.5,
        rules: Vec::new(),
        default: Default::default(),
    };
    let own_ids: BTreeSet<&DetectorId> = local_ids.values().collect();
    let mut first: Option<&str> = None;
    let mut rule_ids: BTreeMap<String, String> = BTreeMap::new();
    for (file, p) in files {
        if &p.pack_id != pack {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "pack_id",
                format!(
                    "pack_id must be this pack's id {pack:?}, not {:?}",
                    p.pack_id.as_str()
                ),
            ));
            continue;
        }
        match first {
            None => {
                first = Some(file);
                merged.recurrence = p.recurrence;
                merged.max_uncorroborated_confidence = p.max_uncorroborated_confidence;
                merged.min_corroborating_join_confidence = p.min_corroborating_join_confidence;
                merged.default = p.default;
            }
            Some(f0) => {
                if p.recurrence != merged.recurrence
                    || p.max_uncorroborated_confidence != merged.max_uncorroborated_confidence
                    || p.min_corroborating_join_confidence
                        != merged.min_corroborating_join_confidence
                    || p.default != merged.default
                {
                    errors.push(ctx.err(
                        ErrorKind::Conflict,
                        file,
                        "",
                        format!("policy-level settings differ from {f0}; a pack has one set of policy settings"),
                    ));
                }
            }
        }
        for (i, r) in p.rules.iter().enumerate() {
            let at = format!("rules[{i}]");
            let mut r = r.clone();
            if let Some(prev) = rule_ids.insert(r.id.clone(), file.clone()) {
                errors.push(ctx.err(
                    ErrorKind::Conflict,
                    file,
                    &format!("{at}.id"),
                    format!("rule id {:?} is also defined in {prev}", r.id),
                ));
                continue;
            }
            if r.matcher.packs.iter().any(|p| p != pack) {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("{at}.match.packs"),
                    "a pack's rules can only match the pack's own observations",
                ));
                continue;
            }
            r.matcher.packs = vec![pack.clone()];
            let mut ids = Vec::new();
            for (j, d) in r.matcher.detector_ids.iter().enumerate() {
                if let Some(g) = local_ids.get(d.as_str()) {
                    ids.push(g.clone());
                } else if own_ids.contains(d) {
                    ids.push(d.clone());
                } else {
                    errors.push(ctx.err(
                        ErrorKind::Reference,
                        file,
                        &format!("{at}.match.detector_ids[{j}]"),
                        format!("{d} is not a component of this pack"),
                    ));
                }
            }
            r.matcher.detector_ids = ids;
            for (j, s) in r.matcher.signal_types.iter().enumerate() {
                if !produced.contains(s) {
                    errors.push(ctx.err(
                        ErrorKind::Reference,
                        file,
                        &format!("{at}.match.signal_types[{j}]"),
                        format!("signal {s} is not produced by this pack"),
                    ));
                }
            }
            if let Some(f) = &r.finding
                && f.pack_id.as_ref().is_some_and(|p| p != pack)
            {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("{at}.finding.pack_id"),
                    "a pack's findings carry the pack's own id",
                ));
            }
            merged.rules.push(r);
        }
    }
    for r in monitor_rules {
        if let Some(prev) = rule_ids.insert(r.id.clone(), "a monitor".into()) {
            errors.push(
                PackError::new(
                    ErrorKind::Conflict,
                    format!(
                        "generated monitor rule id {:?} collides with a rule in {prev}",
                        r.id
                    ),
                )
                .for_pack(pack.as_str()),
            );
            continue;
        }
        merged.rules.push(r);
    }
    if let Err(e) = merged.validate() {
        errors.push(PackError::new(ErrorKind::Invalid, e.to_string()).for_pack(pack.as_str()));
    }
    (merged, errors)
}

pub(crate) fn pack_routes(
    ctx: &Ctx<'_>,
    files: &[(String, Vec<SinkRoute>)],
    monitor_routes: Vec<SinkRoute>,
) -> (Vec<SinkRoute>, Vec<PackError>) {
    let pack = ctx.pack;
    let mut errors = Vec::new();
    let mut out = Vec::new();
    let all = files
        .iter()
        .flat_map(|(f, rs)| rs.iter().map(move |r| (Some(f.as_str()), r.clone())))
        .chain(monitor_routes.into_iter().map(|r| (None, r)));
    for (file, mut r) in all {
        if r.packs.iter().any(|p| p != pack) {
            errors.push(
                PackError::new(
                    ErrorKind::Invalid,
                    format!(
                        "route to {} names another pack; a pack routes only its own findings",
                        r.sink
                    ),
                )
                .in_file(file.unwrap_or("monitors"))
                .for_pack(pack.as_str()),
            );
            continue;
        }
        r.packs = vec![pack.clone()];
        if !out.contains(&r) {
            out.push(r);
        }
    }
    (out, errors)
}
