//! Widening, decided semantically in one place.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::Value;
use sfd_api::analysis::EgressWidening;
use sfd_contracts::{PackId, TenantId};
use sfd_inference::InferenceConfig;
use sfd_inference::policy::EffectivePolicy;
use sfd_investigation::{EscalationConfig, InvestigationsConfig};

fn item(kind: &str, id: impl Into<String>, description: impl Into<String>) -> EgressWidening {
    EgressWidening {
        kind: kind.to_owned(),
        id: id.into(),
        description: description.into(),
    }
}

/// Every widening from document `current` to document `proposed`.
pub fn widening(current: &Value, proposed: &Value) -> Vec<EgressWidening> {
    let mut out = Vec::new();
    egress(current, proposed, &mut out);
    inference(current, proposed, &mut out);
    workers(current, proposed, &mut out);
    worker_detectors(current, proposed, &mut out);
    sources(current, proposed, &mut out);
    outputs(current, proposed, &mut out);
    packs(current, proposed, &mut out);
    investigations(current, proposed, &mut out);
    knowledge(current, proposed, &mut out);
    audience(current, proposed, &mut out);
    host(current, proposed, &mut out);
    secrets(current, proposed, &mut out);
    pipeline(current, proposed, &mut out);
    audit(current, proposed, &mut out);
    inference_roles(current, proposed, &mut out);
    for path in schema::unclassified_changes(current, proposed) {
        out.push(item(
            "setting_unclassified",
            path.clone(),
            format!(
                "{path} changed; this setting is not classified as widening or not, so it is \
                 treated as widening (fail closed)"
            ),
        ));
    }
    out
}

fn pipeline(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let skew = |d: &Value| {
        at(d, "/pipeline/max_future_skew")
            .and_then(|v| serde_json::from_value::<crate::config::DurationSetting>(v.clone()).ok())
            .map_or(std::time::Duration::from_secs(300), |d| d.get())
    };
    let (o, n) = (skew(current), skew(proposed));
    if n > o {
        out.push(item(
            "future_skew_raised",
            "pipeline.max_future_skew",
            format!(
                "Events dated up to {}s ahead of the clock are accepted (was {}s).",
                n.as_secs(),
                o.as_secs()
            ),
        ));
    }
}

fn audit(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let key = |d: &Value| {
        (
            text(d, "/state/audit/key_ref").map(str::to_owned),
            text(d, "/state/audit/key_id").map(str::to_owned),
        )
    };
    let (ok, nk) = (key(current), key(proposed));
    if ok.0.is_some() && ok != nk {
        out.push(item(
            "audit_protection_changed",
            "state.audit.key_ref",
            if nk.0.is_none() {
                "The audit key is removed: audit chains and backups are no longer keyed (a \
                 backup without a MAC is then accepted)."
                    .to_owned()
            } else {
                "Another audit key signs audit chains and backups.".to_owned()
            },
        ));
    }
    let previous = |d: &Value| -> BTreeSet<String> {
        at(d, "/state/audit/previous_keys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(Value::to_string)
            .collect()
    };
    if !previous(proposed).is_subset(&previous(current)) {
        out.push(item(
            "audit_protection_changed",
            "state.audit.previous_keys",
            "Another previous audit key is accepted when verifying chains and backups.",
        ));
    }
    let anchors = |d: &Value| text(d, "/state/audit/anchors/path").map(str::to_owned);
    if anchors(current).is_some() && anchors(current) != anchors(proposed) {
        out.push(item(
            "audit_protection_changed",
            "state.audit.anchors.path",
            "Audit anchors are exported elsewhere (or no longer): an earlier anchor file no \
             longer guards the chains.",
        ));
    }
}

fn inference_roles(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let routes = |d: &Value| -> BTreeMap<String, BTreeSet<String>> {
        at(d, "/inference/roles")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(role, r)| {
                let mut ps: BTreeSet<String> = BTreeSet::new();
                if let Some(p) = text(r, "/primary/provider") {
                    ps.insert(p.to_owned());
                }
                for f in r
                    .get("fallback")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(p) = text(f, "/provider") {
                        ps.insert(p.to_owned());
                    }
                }
                (role.clone(), ps)
            })
            .collect()
    };
    let old = routes(current);
    for (role, ps) in routes(proposed) {
        let was = old.get(&role).cloned().unwrap_or_default();
        let added: Vec<String> = ps.difference(&was).cloned().collect();
        if !added.is_empty() {
            out.push(item(
                "inference_role_rerouted",
                format!("inference.roles.{role}"),
                format!(
                    "Role {role} may now be served by {} (its data goes there, within the \
                     policies).",
                    added.join(", ")
                ),
            ));
        }
    }
}

fn at<'a>(d: &'a Value, ptr: &str) -> Option<&'a Value> {
    d.pointer(ptr).filter(|v| !v.is_null())
}

fn text<'a>(d: &'a Value, ptr: &str) -> Option<&'a str> {
    at(d, ptr).and_then(Value::as_str)
}

fn flag(d: &Value, ptr: &str, default: bool) -> bool {
    at(d, ptr).and_then(Value::as_bool).unwrap_or(default)
}

fn turned_on(c: &Value, p: &Value, ptr: &str, default: bool) -> bool {
    !flag(c, ptr, default) && flag(p, ptr, default)
}

fn strs(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| match x {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn list_widened(old: &BTreeSet<String>, new: &BTreeSet<String>) -> bool {
    !old.is_empty() && (new.is_empty() || !new.is_subset(old))
}

fn by_id<'a>(d: &'a Value, key: &str, id_key: &str) -> BTreeMap<String, &'a Value> {
    d.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| Some((e.get(id_key)?.as_str()?.to_owned(), e)))
        .collect()
}

fn label_rank(c: &str) -> u8 {
    match c {
        "public" => 0,
        "internal" => 1,
        "confidential" => 2,
        "restricted" => 3,
        _ => 4,
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

fn role_rank(r: &str) -> u8 {
    match r {
        "administrator" => 2,
        "operator" => 1,
        _ => 0,
    }
}

fn list_names(names: impl IntoIterator<Item = String>) -> String {
    let v: Vec<String> = names.into_iter().collect();
    if v.len() > 6 {
        format!("{} and {} more", v[..6].join(", "), v.len() - 6)
    } else {
        v.join(", ")
    }
}

fn network_mode(doc: &Value) -> &str {
    text(doc, "/runtime/network_mode").unwrap_or("local-only")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Host(String),
    Cidr(IpAddr, u8),
}

impl Target {
    fn within(&self, other: &Target) -> bool {
        match (self, other) {
            (Target::Host(a), Target::Host(b)) => a == b,
            (Target::Host(a), Target::Cidr(..)) => a
                .parse::<IpAddr>()
                .is_ok_and(|ip| other.contains(ip, if ip.is_ipv4() { 32 } else { 128 })),
            (Target::Cidr(ip, len), Target::Cidr(..)) => other.contains(*ip, *len),
            (Target::Cidr(..), Target::Host(_)) => false,
        }
    }

    fn contains(&self, ip: IpAddr, len: u8) -> bool {
        let Target::Cidr(base, blen) = self else {
            return false;
        };
        if len < *blen {
            return false;
        }
        match (base, ip) {
            (IpAddr::V4(b), IpAddr::V4(a)) => {
                let mask = if *blen == 0 {
                    0
                } else {
                    u32::MAX << (32 - blen)
                };
                u32::from(*b) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(b), IpAddr::V6(a)) => {
                let mask = if *blen == 0 {
                    0
                } else {
                    u128::MAX << (128 - blen)
                };
                u128::from(*b) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    fn describe(&self) -> String {
        match self {
            Target::Host(h) => h.clone(),
            Target::Cidr(ip, len) => format!("{ip}/{len}"),
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    target: Target,
    class: String,
    transports: BTreeSet<String>,
    ports: BTreeSet<u16>,
    plaintext: bool,
}

fn rules(doc: &Value) -> Vec<Rule> {
    doc.pointer("/egress/allow")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(rule).collect())
        .unwrap_or_default()
}

fn rule(v: &Value) -> Option<Rule> {
    let target = if let Some(h) = v.get("host").and_then(Value::as_str) {
        Target::Host(h.trim_end_matches('.').to_ascii_lowercase())
    } else {
        let c = v.get("cidr").and_then(Value::as_str)?;
        let (ip, len) = c.split_once('/')?;
        Target::Cidr(ip.parse().ok()?, len.parse().ok()?)
    };
    let mut transports = strs(v.get("transports"));
    if transports.is_empty() {
        transports.insert("http".into());
    }
    let mut ports: BTreeSet<u16> = v
        .get("ports")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_u64)
                .filter_map(|p| u16::try_from(p).ok())
                .collect()
        })
        .unwrap_or_default();
    if ports.is_empty() {
        ports.extend([80, 443]);
    }
    Some(Rule {
        target,
        class: v
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_owned(),
        transports,
        ports,
        plaintext: v
            .get("allow_plaintext")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn egress(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    if network_mode(current) != "external" && network_mode(proposed) == "external" {
        out.push(item(
            "network_mode_external",
            "runtime.network_mode",
            "Network mode becomes external: public destinations can be allowlisted and reached.",
        ));
    }
    let old = rules(current);
    for (i, r) in rules(proposed).iter().enumerate() {
        let mut missing = Vec::new();
        for t in &r.transports {
            for p in &r.ports {
                let covered = old.iter().any(|o| {
                    o.class == r.class
                        && o.transports.contains(t)
                        && o.ports.contains(p)
                        && (!r.plaintext || o.plaintext)
                        && r.target.within(&o.target)
                });
                if !covered {
                    missing.push(format!(
                        "{t}{} port {p}",
                        if r.plaintext { " (plaintext)" } else { "" }
                    ));
                }
            }
        }
        if !missing.is_empty() {
            out.push(item(
                "egress_allowed",
                format!("egress.allow[{i}]"),
                format!(
                    "New egress allowed to {} ({} addresses): {}.",
                    r.target.describe(),
                    r.class,
                    missing.join(", ")
                ),
            ));
        }
    }
}

fn inference_config(doc: &Value) -> InferenceConfig {
    at(doc, "/inference")
        .and_then(|v| InferenceConfig::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn escalation_config(inf: &InferenceConfig) -> EscalationConfig {
    inf.escalation
        .clone()
        .and_then(|v| EscalationConfig::from_value(v).ok())
        .unwrap_or_default()
}

fn policy_scopes(docs: [(&Value, &InferenceConfig); 2]) -> (Vec<TenantId>, Vec<Option<PackId>>) {
    let mut tenants: BTreeSet<String> = BTreeSet::new();
    let mut packs: BTreeSet<String> = BTreeSet::new();
    for (doc, inf) in docs {
        for (id, p) in &inf.policies {
            tenants.insert(id.clone());
            packs.insert(id.clone());
            tenants.extend(p.tenants.iter().map(|t| t.to_string()));
            packs.extend(p.packs.iter().map(|t| t.to_string()));
        }
        if let Some(t) = text(doc, "/runtime/tenant") {
            tenants.insert(t.to_owned());
        }
        for e in at(doc, "/packs/enabled")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(id) = e.get("id").and_then(Value::as_str) {
                packs.insert(id.to_owned());
            }
        }
    }
    let other = |taken: &BTreeSet<String>, base: &str| {
        (0..)
            .map(|i| format!("{base}-{i}"))
            .find(|s| !taken.contains(s))
            .unwrap_or_default()
    };
    let t_other = other(&tenants, "zz-sfd-other-tenant");
    let p_other = other(&packs, "zz-sfd-other-pack");
    tenants.insert(t_other);
    packs.insert(p_other);
    let tenants = tenants
        .into_iter()
        .filter_map(|t| TenantId::new(t).ok())
        .collect();
    let packs = std::iter::once(None)
        .chain(
            packs
                .into_iter()
                .filter_map(|p| PackId::new(p).ok())
                .map(Some),
        )
        .collect();
    (tenants, packs)
}

fn scope_name(t: &TenantId, p: Option<&PackId>) -> String {
    let t = if t.as_str().starts_with("zz-sfd-other-tenant") {
        "any other tenant".to_owned()
    } else {
        format!("tenant {t}")
    };
    match p {
        None => format!("{t}, no pack"),
        Some(p) if p.as_str().starts_with("zz-sfd-other-pack") => format!("{t}, any other pack"),
        Some(p) => format!("{t}, pack {p}"),
    }
}

fn policy_relaxations(
    o: &EffectivePolicy,
    n: &EffectivePolicy,
) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    if n.allow_external && !o.allow_external {
        out.push((
            "policy_allows_external",
            String::new(),
            "external providers become allowed".to_owned(),
        ));
    }
    match (&o.allowed_providers, &n.allowed_providers) {
        (Some(_), None) => out.push((
            "policy_allows_more_providers",
            String::new(),
            "every provider becomes allowed".to_owned(),
        )),
        (Some(os), Some(ns)) if !ns.is_subset(os) => out.push((
            "policy_allows_more_providers",
            String::new(),
            format!(
                "providers become allowed: {}",
                list_names(ns.difference(os).cloned())
            ),
        )),
        _ => {}
    }
    for (zone, oc, nc) in [
        ("local", o.ceilings.local, n.ceilings.local),
        (
            "private-datacentre",
            o.ceilings.private_datacentre,
            n.ceilings.private_datacentre,
        ),
        (
            "external-hosted",
            o.ceilings.external_hosted,
            n.ceilings.external_hosted,
        ),
    ] {
        if nc > oc {
            out.push((
                "classification_ceiling_raised",
                format!(".{zone}"),
                format!("{nc:?} data may reach the {zone} zone (was {oc:?})"),
            ));
        }
    }
    if n.unknown < o.unknown {
        out.push((
            "unknown_handling_relaxed",
            String::new(),
            format!(
                "unclassified data is handled as {:?} (was {:?})",
                n.unknown, o.unknown
            ),
        ));
    }
    let added: Vec<String> = n
        .projections
        .iter()
        .filter(|p| !o.projections.contains(*p))
        .map(|p| p.id.clone())
        .collect();
    if !added.is_empty() {
        out.push((
            "projection_added",
            String::new(),
            format!(
                "projections apply that did not: {} (data may leave at a lower classification)",
                list_names(added)
            ),
        ));
    }
    out
}

fn inference(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let (old, new) = (inference_config(current), inference_config(proposed));
    for (id, p) in &new.providers {
        if !p.enabled {
            continue;
        }
        let zone = p.trust_zone();
        match old.providers.get(id).filter(|o| o.enabled) {
            None => out.push(item(
                "provider_enabled",
                id.clone(),
                format!("Inference provider {id} ({zone:?}) becomes usable."),
            )),
            Some(o) => {
                if zone > o.trust_zone() {
                    out.push(item(
                        "provider_zone_widened",
                        id.clone(),
                        format!(
                            "Inference provider {id} moves from the {:?} to the {zone:?} trust \
                             zone.",
                            o.trust_zone()
                        ),
                    ));
                }
                if o.endpoint != p.endpoint || o.ca_file != p.ca_file {
                    out.push(item(
                        "provider_endpoint_changed",
                        id.clone(),
                        format!(
                            "Inference provider {id} sends to a different endpoint (or trusts \
                             another CA)."
                        ),
                    ));
                }
            }
        }
    }
    let (tenants, packs) = policy_scopes([(current, &old), (proposed, &new)]);
    let mut found: BTreeMap<(&'static str, String), (String, Vec<String>)> = BTreeMap::new();
    let mut compare = |ot: &TenantId, nt: &TenantId, p: Option<&PackId>| {
        let o = EffectivePolicy::compose(&old.policies, ot, p);
        let n = EffectivePolicy::compose(&new.policies, nt, p);
        for (kind, suffix, what) in policy_relaxations(&o, &n) {
            let e = found
                .entry((kind, suffix))
                .or_insert_with(|| (what, Vec::new()));
            let scope = if ot == nt {
                scope_name(nt, p)
            } else {
                format!("{} (runtime.tenant changed from {ot})", scope_name(nt, p))
            };
            e.1.push(scope);
        }
    };
    for t in &tenants {
        for p in &packs {
            compare(t, t, p.as_ref());
        }
    }
    let tenant_of = |d: &Value| text(d, "/runtime/tenant").and_then(|t| TenantId::new(t).ok());
    if let (Some(ot), Some(nt)) = (tenant_of(current), tenant_of(proposed))
        && ot != nt
    {
        for p in &packs {
            compare(&ot, &nt, p.as_ref());
        }
    }
    for ((kind, suffix), (what, scopes)) in found {
        out.push(item(
            kind,
            format!("inference.policies{suffix}"),
            format!(
                "Effective inference policy: {what}; for {}.",
                list_names(scopes)
            ),
        ));
    }
    let freed: Vec<String> = old
        .gate_only_roles
        .difference(&new.gate_only_roles)
        .cloned()
        .collect();
    if !freed.is_empty() {
        out.push(item(
            "gate_only_role_removed",
            "inference.gate_only_roles",
            format!(
                "Roles callable without an escalation grant: {}.",
                list_names(freed)
            ),
        ));
    }
    escalation(&escalation_config(&old), &escalation_config(&new), out);
}

fn escalation(o: &EscalationConfig, n: &EscalationConfig, out: &mut Vec<EgressWidening>) {
    if n.enabled && !o.enabled {
        out.push(item(
            "escalation_enabled",
            "inference.escalation.enabled",
            "Investigations may escalate to deeper (possibly hosted) stages.",
        ));
    }
    if n.hosted_auto_escalation && !o.hosted_auto_escalation {
        out.push(item(
            "hosted_auto_escalation_enabled",
            "inference.escalation",
            "Escalation may dispatch to hosted stages automatically.",
        ));
    }
    if n.accept_model_requests && !o.accept_model_requests {
        out.push(item(
            "escalation_model_requests",
            "inference.escalation.accept_model_requests",
            "A model may request escalation to a deeper stage.",
        ));
    }
    if n.mode != o.mode && n.is_evaluation_mode() {
        out.push(item(
            "escalation_mode",
            "inference.escalation.mode",
            format!(
                "Escalation runs in evaluation mode {:?} (escalates regardless of confidence).",
                n.mode
            ),
        ));
    }
    let stages: Vec<String> = n
        .stages
        .iter()
        .filter(|s| !o.stages.contains(*s))
        .map(|s| s.id.to_string())
        .collect();
    if !stages.is_empty() {
        out.push(item(
            "escalation_stage_added",
            "inference.escalation.stages",
            format!(
                "Escalation stages added or changed: {}.",
                list_names(stages)
            ),
        ));
    }
    let triggers: Vec<String> = n
        .mandatory_triggers
        .iter()
        .filter(|t| !o.mandatory_triggers.contains(*t))
        .map(|t| format!("{t:?}"))
        .collect();
    if !triggers.is_empty() {
        out.push(item(
            "escalation_trigger_added",
            "inference.escalation.mandatory_triggers",
            format!(
                "Mandatory escalation triggers added: {}.",
                triggers.join(", ")
            ),
        ));
    }
    let (oa, na) = (&o.approval, &n.approval);
    if !oa.hosted && na.hosted {
        out.push(item(
            "hosted_by_approval",
            "inference.escalation.approval.hosted",
            "Hosted-only escalation stages may now dispatch to a hosted provider once approved \
             (they were skipped).",
        ));
    }
    let removed = |a: Vec<String>, b: Vec<String>| -> Vec<String> {
        let b: BTreeSet<String> = b.into_iter().collect();
        a.into_iter().filter(|x| !b.contains(x)).collect()
    };
    for (k, a, b) in [
        (
            "packs",
            oa.packs.iter().map(|p| p.to_string()).collect(),
            na.packs.iter().map(|p| p.to_string()).collect(),
        ),
        (
            "data_classes",
            oa.data_classes.clone(),
            na.data_classes.clone(),
        ),
        (
            "destinations",
            oa.destinations.clone(),
            na.destinations.clone(),
        ),
    ] {
        let r = removed(a, b);
        if !r.is_empty() {
            out.push(item(
                "approval_removed",
                format!("inference.escalation.approval.{k}"),
                format!(
                    "Escalations no longer need approval for: {}.",
                    list_names(r)
                ),
            ));
        }
    }
    if let Some(a) = oa.cost_above_usd
        && na.cost_above_usd.is_none_or(|b| b > a)
    {
        out.push(item(
            "approval_removed",
            "inference.escalation.approval.cost_above_usd",
            format!(
                "Escalations costing more than {a} USD no longer all need approval (now {}).",
                na.cost_above_usd
                    .map_or("no cost threshold".to_owned(), |b| format!("above {b} USD"))
            ),
        ));
    }
}

fn workers(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let old = by_id(current, "workers", "detector_id");
    for (id, w) in by_id(proposed, "workers", "detector_id") {
        let changed: Vec<String> = match old.get(&id) {
            None => vec!["new".to_owned()],
            Some(o) => {
                let keys: BTreeSet<&String> = w
                    .as_object()
                    .into_iter()
                    .flat_map(|m| m.keys())
                    .chain(o.as_object().into_iter().flat_map(|m| m.keys()))
                    .collect();
                keys.into_iter()
                    .filter(|k| at(w, &format!("/{k}")) != at(o, &format!("/{k}")))
                    .cloned()
                    .collect()
            }
        };
        if !changed.is_empty() {
            out.push(item(
                "worker_command",
                id.clone(),
                format!(
                    "Worker {id} runs a new or changed command ({}; changed: {}) as the daemon's \
                     user: this is code execution.",
                    w.get("command").and_then(Value::as_str).unwrap_or("?"),
                    changed.join(", ")
                ),
            ));
        }
    }
}

fn worker_detectors(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let old = by_id(current, "worker_detectors", "detector_id");
    for (id, d) in by_id(proposed, "worker_detectors", "detector_id") {
        let mut why = Vec::new();
        match old.get(&id) {
            None => why.push("new".to_owned()),
            Some(o) => {
                for k in ["sources", "event_kinds"] {
                    if list_widened(&strs(o.get(k)), &strs(d.get(k))) {
                        why.push(format!("{k} widened"));
                    }
                }
                if at(o, "/findings_pack_id") != at(d, "/findings_pack_id") {
                    why.push("findings_pack_id changed".to_owned());
                }
                let old_rules: Vec<&Value> = o
                    .get("rules")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().collect())
                    .unwrap_or_default();
                let new_rules: Vec<String> = d
                    .get("rules")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|r| !old_rules.contains(r))
                    .map(|r| {
                        r.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("?")
                            .to_owned()
                    })
                    .collect();
                if !new_rules.is_empty() {
                    why.push(format!("rules added or changed: {}", new_rules.join(", ")));
                }
            }
        }
        if !why.is_empty() {
            out.push(item(
                "worker_detector_widened",
                id.clone(),
                format!(
                    "Worker detector {id} sees more or produces other findings ({}).",
                    why.join("; ")
                ),
            ));
        }
    }
}

fn label_settings(v: &Value, ptr: &str, out: &mut BTreeMap<String, (Option<String>, String)>) {
    match v {
        Value::Object(m) => {
            if let Some(c) = m.get("classification").filter(|c| c.is_object()) {
                out.insert(
                    ptr.to_owned(),
                    (
                        c.get("field").and_then(Value::as_str).map(str::to_owned),
                        c.get("unrecognised")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned(),
                    ),
                );
            }
            if m.contains_key("classification_attribute") || m.contains_key("unrecognised_label") {
                out.insert(
                    ptr.to_owned(),
                    (
                        m.get("classification_attribute")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        m.get("unrecognised_label")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned(),
                    ),
                );
            }
            for (k, x) in m {
                if k != "capture" {
                    label_settings(x, &format!("{ptr}/{k}"), out);
                }
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                label_settings(x, &format!("{ptr}/{i}"), out);
            }
        }
        _ => {}
    }
}

pub(crate) fn mapping_defaults(
    v: &Value,
    ptr: &str,
    out: &mut BTreeMap<String, (Option<String>, Option<String>)>,
) {
    match v {
        Value::Object(m) => {
            let preset = m.get("preset").map(|p| match p {
                Value::String(x) => x.clone(),
                other => other.to_string(),
            });
            let default = m
                .get("classification")
                .and_then(|c| c.get("default"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if preset.is_some() || default.is_some() {
                out.insert(ptr.to_owned(), (preset, default));
            }
            for (k, x) in m {
                if k != "capture" {
                    mapping_defaults(x, &format!("{ptr}/{k}"), out);
                }
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                mapping_defaults(x, &format!("{ptr}/{i}"), out);
            }
        }
        _ => {}
    }
}

fn baseline_source() -> Value {
    serde_json::json!({"default_classification": "unknown", "live_view": true})
}

fn sources(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let base = baseline_source();
    let old = by_id(current, "sources", "id");
    for (id, s) in by_id(proposed, "sources", "id") {
        if !flag(s, "/enabled", true) {
            continue;
        }
        let o = old
            .get(&id)
            .copied()
            .filter(|o| flag(o, "/enabled", true))
            .unwrap_or(&base);
        let mut push = |kind: &str, what: String| {
            out.push(item(
                kind,
                format!("sources[{id}]"),
                format!("Source {id}: {what}."),
            ));
        };
        let label = |d: &Value| {
            text(d, "/default_classification")
                .or_else(|| text(d, "/classification"))
                .unwrap_or("unknown")
                .to_owned()
        };
        let (ol, nl) = (label(o), label(s));
        if label_rank(&nl) < label_rank(&ol) {
            push(
                "source_classification_lowered",
                format!(
                    "its telemetry is labelled {nl} (was {ol}): it may reach destinations and \
                     viewers whose ceiling is {nl}"
                ),
            );
        }
        let (mut ols, mut nls) = (BTreeMap::new(), BTreeMap::new());
        label_settings(o, "", &mut ols);
        label_settings(s, "", &mut nls);
        for (ptr, (field, unrec)) in &nls {
            let (of, ou) = ols
                .get(ptr)
                .cloned()
                .unwrap_or((None, "unknown".to_owned()));
            if of.is_some() && of != *field {
                push(
                    "record_label_ignored",
                    format!(
                        "the mapping at {ptr} no longer reads record labels from {} (labels only \
                         raise: records labelled above the default lose their label)",
                        of.unwrap_or_default()
                    ),
                );
            }
            if ou != "default" && unrec == "default" {
                push(
                    "unrecognised_label_relaxed",
                    format!(
                        "the mapping at {ptr} ignores unrecognised record labels (was: unknown, \
                         handled as restricted)"
                    ),
                );
            }
        }
        let (mut odef, mut ndef) = (BTreeMap::new(), BTreeMap::new());
        mapping_defaults(o, "", &mut odef);
        mapping_defaults(s, "", &mut ndef);
        for ptr in odef.keys().chain(ndef.keys()).collect::<BTreeSet<_>>() {
            let (was, now) = (odef.get(ptr), ndef.get(ptr));
            if was != now {
                let show = |v: Option<&(Option<String>, Option<String>)>| {
                    v.map_or_else(
                        || "none".to_owned(),
                        |(p, d)| {
                            format!(
                                "preset {}, default {}",
                                p.as_deref().unwrap_or("none"),
                                d.as_deref().unwrap_or("none")
                            )
                        },
                    )
                };
                push(
                    "record_label_mapping_changed",
                    format!(
                        "the mapping at {ptr} labels records differently ({}; was {}): its \
                         default classification or preset labels may be lower",
                        show(now),
                        show(was)
                    ),
                );
            }
        }
        if text(s, "/type") == Some("prometheus") {
            let dest = |d: &Value| {
                ["/endpoint", "/ca_file", "/tls/ca_file", "/tls/server_name"]
                    .map(|p| at(d, p).cloned())
            };
            if dest(o) != dest(s) {
                push(
                    "query_source_destination_changed",
                    format!(
                        "investigation queries go to {} (another endpoint, CA file or server \
                         name)",
                        text(s, "/endpoint").unwrap_or("?")
                    ),
                );
            }
        }
        for (ptr, (field, _)) in &ols {
            if field.is_some() && !nls.contains_key(ptr) {
                push(
                    "record_label_ignored",
                    format!("the mapping at {ptr} that read record labels is gone"),
                );
            }
        }
        if let Some(c) = at(s, "/capture") {
            let oc = at(o, "/capture");
            if oc.is_none() || at(c, "/path") != oc.and_then(|x| at(x, "/path")) {
                push(
                    "capture_enabled",
                    format!(
                        "raw messages are captured to {}",
                        text(c, "/path").unwrap_or("?")
                    ),
                );
            }
            let cap_label = |cap: Option<&Value>, src: &str| {
                cap.and_then(|x| text(x, "/classification"))
                    .unwrap_or(src)
                    .to_owned()
            };
            let (ocl, ncl) = (cap_label(oc, &ol), cap_label(Some(c), &nl));
            if oc.is_some() && label_rank(&ncl) < label_rank(&ocl) {
                push(
                    "capture_classification_lowered",
                    format!("its capture is handled as {ncl} (was {ocl})"),
                );
            }
        }
        if turned_on(o, s, "/accept_external_status", false) {
            push(
                "external_status_accepted",
                "an echo through it may acknowledge or resolve findings".to_owned(),
            );
        }
        if turned_on(o, s, "/trusted_for_context", false) {
            push(
                "context_source_trusted",
                "its ops.change events create change records that can mark findings likely \
                 benign and keep them away from outputs"
                    .to_owned(),
            );
        }
        if text(s, "/authentication") == Some("none") && text(o, "/authentication") != Some("none")
        {
            push(
                "unauthenticated_ingest",
                "push requests need no service token (any local process can inject events)"
                    .to_owned(),
            );
        }
        let mut who = Vec::new();
        if list_widened(&strs(o.get("allow_peers")), &strs(s.get("allow_peers"))) {
            who.push("allow_peers added or removed");
        }
        if turned_on(o, s, "/insecure_accept_any_peer", false) {
            who.push("insecure_accept_any_peer");
        }
        if flag(o, "/tls/require_client_cert", false) && !flag(s, "/tls/require_client_cert", false)
        {
            who.push("TLS client certificates no longer required");
        }
        if at(o, "/tls/client_ca_file").is_some()
            && at(o, "/tls/client_ca_file") != at(s, "/tls/client_ca_file")
        {
            who.push("another TLS client CA");
        }
        if !who.is_empty() {
            push(
                "ingest_audience_widened",
                format!("more senders may push events ({})", who.join(", ")),
            );
        }
        if turned_on(o, s, "/live_view", true) {
            push(
                "live_view_source_included",
                "it is shown in the live event view again".to_owned(),
            );
        }
    }
}

fn output_destination(def: &Value) -> Option<String> {
    sfd_connectors::output::destination_of(def)
}

fn output_target(d: &Value) -> (Option<String>, Option<String>, Vec<Option<Value>>) {
    let kind = text(d, "/type").unwrap_or_default();
    let fields = sfd_connectors::output::destination_fields(kind);
    let values = if fields.is_empty() {
        let mut whole = d.clone();
        if let Some(m) = whole.as_object_mut() {
            for k in [
                "id",
                "enabled",
                "redaction",
                "min_severity",
                "packs",
                "types",
                "events",
                "deliver_preliminary",
                "deliver_likely_benign",
            ] {
                m.remove(k);
            }
        }
        vec![Some(whole)]
    } else {
        fields.iter().map(|f| at(d, f).cloned()).collect()
    };
    (Some(kind.to_owned()), output_destination(d), values)
}

fn redaction(def: &Value) -> (String, String) {
    let kind = text(def, "/type").unwrap_or_default();
    let default = sfd_connectors::output::default_redaction(kind);
    let name = |v: Option<Value>, fallback: &str| {
        v.as_ref()
            .and_then(Value::as_str)
            .map_or_else(|| fallback.to_owned(), str::to_owned)
    };
    let default_max = name(
        default
            .as_ref()
            .and_then(|r| serde_json::to_value(r.max_classification).ok()),
        "public",
    );
    let default_on = name(
        default
            .as_ref()
            .and_then(|r| serde_json::to_value(r.on_exceed).ok()),
        "omit",
    );
    let max = text(def, "/redaction/max_classification").map_or(default_max, str::to_owned);
    let on = match text(def, "/redaction/on_exceed").unwrap_or(&default_on) {
        "omit_excerpts" => "omit",
        "replace_with_marker" => "mark",
        x => x,
    }
    .to_owned();
    (max, on)
}

fn outputs(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let old = by_id(current, "outputs", "id");
    for (id, n) in by_id(proposed, "outputs", "id") {
        if !flag(n, "/enabled", true) {
            continue;
        }
        let kind = text(n, "/type").unwrap_or("?");
        let dest = output_destination(n).unwrap_or_else(|| "(see its configuration)".into());
        let Some(o) = old.get(&id).copied().filter(|o| flag(o, "/enabled", true)) else {
            out.push(item(
                "output_added",
                format!("outputs[{id}]"),
                format!("Findings are delivered to a new {kind} output {id} ({dest})."),
            ));
            continue;
        };
        if output_target(o) != output_target(n) {
            out.push(item(
                "output_destination_changed",
                format!("outputs[{id}]"),
                format!(
                    "Output {id} delivers to another destination ({kind}, {dest}; or another \
                     {} setting).",
                    sfd_connectors::output::destination_fields(kind)
                        .iter()
                        .map(|f| f.trim_start_matches('/'))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        let ((omax, oon), (nmax, non)) = (redaction(o), redaction(n));
        if label_rank(&nmax) > label_rank(&omax) {
            out.push(item(
                "output_ceiling_raised",
                format!("outputs[{id}]"),
                format!("Output {id} receives {nmax} content in full (was {omax})."),
            ));
        }
        if oon == "block" && non != "block" {
            out.push(item(
                "output_redaction_relaxed",
                format!("outputs[{id}]"),
                format!(
                    "Output {id} receives findings above its ceiling (on_exceed: {non}, was block)."
                ),
            ));
        }
        let mut why = Vec::new();
        let sev = |d: &Value| severity_rank(text(d, "/min_severity").unwrap_or("info"));
        if sev(n) < sev(o) {
            why.push("min_severity lowered".to_owned());
        }
        for k in ["packs", "types"] {
            if list_widened(&strs(o.get(k)), &strs(n.get(k))) {
                why.push(format!("{k} widened"));
            }
        }
        let all: BTreeSet<String> = ["finding.created", "finding.updated", "finding.resolved"]
            .map(str::to_owned)
            .into();
        let events = |d: &Value| match d.get("events").filter(|v| !v.is_null()) {
            None => all.clone(),
            v => strs(v),
        };
        if !events(n).is_subset(&events(o)) {
            why.push("events added".to_owned());
        }
        if turned_on(o, n, "/deliver_preliminary", true) {
            why.push("deliver_preliminary turned on".to_owned());
        }
        if turned_on(o, n, "/deliver_likely_benign", false) {
            why.push("deliver_likely_benign turned on".to_owned());
        }
        if !why.is_empty() {
            out.push(item(
                "output_routing_broadened",
                format!("outputs[{id}]"),
                format!("Output {id} receives more findings: {}.", why.join(", ")),
            ));
        }
    }
}

fn packs(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let mode = |d: &Value| text(d, "/packs/recommended_routes/mode").unwrap_or("ignore") == "allow";
    let mut why = Vec::new();
    if mode(proposed) && !mode(current) {
        why.push("recommendations are applied".to_owned());
    }
    if mode(proposed) && mode(current) {
        let sinks = |d: &Value| at(d, "/packs/recommended_routes/sinks").map(|v| strs(Some(v)));
        match (sinks(current), sinks(proposed)) {
            (Some(_), None) => why.push("for every sink".to_owned()),
            (Some(o), Some(n)) if !n.is_subset(&o) => why.push(format!(
                "for sinks {}",
                list_names(n.difference(&o).cloned())
            )),
            _ => {}
        }
        let floor = |d: &Value| {
            severity_rank(text(d, "/packs/recommended_routes/min_severity_floor").unwrap_or("info"))
        };
        if floor(proposed) < floor(current) {
            why.push("min_severity_floor lowered".to_owned());
        }
    }
    if !why.is_empty() {
        out.push(item(
            "pack_routes_allowed",
            "packs.recommended_routes",
            format!(
                "Pack route recommendations reach outputs: {}.",
                why.join(", ")
            ),
        ));
    }
    let reads = |d: &Value| -> BTreeMap<String, BTreeSet<String>> {
        at(d, "/packs/cross_pack_reads")
            .and_then(Value::as_object)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), strs(Some(v)))).collect())
            .unwrap_or_default()
    };
    let old = reads(current);
    for (reader, sigs) in reads(proposed) {
        let had = old.get(&reader).cloned().unwrap_or_default();
        let added: Vec<String> = sigs.difference(&had).cloned().collect();
        if !added.is_empty() {
            out.push(item(
                "cross_pack_reads_added",
                format!("packs.cross_pack_reads.{reader}"),
                format!(
                    "Pack {reader} may read other packs' signals: {}.",
                    list_names(added)
                ),
            ));
        }
    }
    let dir = |d: &Value| at(d, "/packs").map(|p| at(p, "/directory").cloned());
    if let Some(n) = dir(proposed)
        && dir(current) != Some(n.clone())
    {
        out.push(item(
            "packs_directory_changed",
            "packs.directory",
            format!(
                "Packs (detection content, investigators, route recommendations) are loaded \
                 from {}.",
                n.as_ref().and_then(Value::as_str).unwrap_or("packs")
            ),
        ));
    }
}

fn investigations_config(doc: &Value) -> InvestigationsConfig {
    at(doc, "/investigations")
        .and_then(|v| InvestigationsConfig::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn grants_widened(
    o: &BTreeMap<String, Vec<String>>,
    n: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let other = "zz-sfd-other-pack".to_owned();
    let mut packs: BTreeSet<&String> = o.keys().chain(n.keys()).collect();
    packs.insert(&other);
    let eff = |m: &BTreeMap<String, Vec<String>>, p: &String| -> BTreeSet<String> {
        m.get(p)
            .or_else(|| m.get("*"))
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for p in packs {
        let added: Vec<String> = eff(n, p).difference(&eff(o, p)).cloned().collect();
        if !added.is_empty() {
            let who = if *p == other {
                "any other pack".to_owned()
            } else {
                format!("pack {p}")
            };
            out.push(format!("{who}: {}", added.join(", ")));
        }
    }
    out
}

fn investigations(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let (o, n) = (
        investigations_config(current),
        investigations_config(proposed),
    );
    if n.builtin_full_visibility && !o.builtin_full_visibility {
        out.push(item(
            "investigation_visibility_widened",
            "investigations.builtin_full_visibility",
            "The deployment-level investigator sees every pack's observations.",
        ));
    }
    for (k, om, nm) in [
        ("pack_roles", &o.pack_roles, &n.pack_roles),
        ("pack_scopes", &o.pack_scopes, &n.pack_scopes),
    ] {
        let w = grants_widened(om, nm);
        if !w.is_empty() {
            out.push(item(
                "investigation_grant_added",
                format!("investigations.{k}"),
                format!("Investigation grants added ({k}): {}.", list_names(w)),
            ));
        }
    }
    let caps = |q: &sfd_investigation::config::QueryAccess| {
        q.allowed_capabilities.as_ref().map(|v| {
            v.iter()
                .map(|c| c.to_string())
                .collect::<BTreeSet<String>>()
        })
    };
    let mut why = Vec::new();
    match (caps(&o.query), caps(&n.query)) {
        (Some(_), None) => why.push("every query capability allowed".to_owned()),
        (Some(a), Some(b)) if !b.is_subset(&a) => why.push(format!(
            "query capabilities added: {}",
            list_names(b.difference(&a).cloned())
        )),
        _ => {}
    }
    if n.query.builtin && !o.query.builtin {
        why.push("the built-in query provider over SFD's state is enabled".to_owned());
    }
    if !why.is_empty() {
        out.push(item(
            "investigation_query_widened",
            "investigations.query",
            format!("Investigations may query more: {}.", why.join("; ")),
        ));
    }
    if n.default_investigator.enabled && !o.default_investigator.enabled {
        out.push(item(
            "investigation_default_investigator",
            "investigations.default_investigator.enabled",
            "Findings of packs without an investigator are triaged by the built-in one (their \
             data reaches models).",
        ));
    }
    let (os, ns) = (&o.swarm, &n.swarm);
    if ns.enabled {
        let was = |t: &String| os.enabled && os.eligible.finding_types.contains(t);
        let added: Vec<&String> = ns
            .eligible
            .finding_types
            .iter()
            .filter(|t| !was(t))
            .collect();
        let lowered = match (
            os.eligible.min_severity.filter(|_| os.enabled),
            ns.eligible.min_severity,
        ) {
            (None, Some(_)) => true,
            (Some(a), Some(b)) => b < a,
            _ => false,
        };
        if !added.is_empty() || lowered {
            out.push(item(
                "swarm_eligible_widened",
                "investigations.swarm.eligible",
                format!(
                    "More findings are sent to the escalation gate whatever triage decides{}{}.",
                    if added.is_empty() {
                        String::new()
                    } else {
                        format!(
                            ": types {}",
                            added
                                .iter()
                                .map(|t| t.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    },
                    match ns.eligible.min_severity.filter(|_| lowered) {
                        Some(s) => format!("; severity {} and above", s.as_str()),
                        None => String::new(),
                    }
                ),
            ));
        }
    }
    let (ob, nb) = (&o.benign_disposition, &n.benign_disposition);
    if nb.enabled && !ob.enabled {
        out.push(item(
            "benign_disposition_enabled",
            "investigations.benign_disposition.enabled",
            "Findings a model stage recommends as likely benign, and the host's rules accept, \
             are marked and by default no longer delivered to outputs.",
        ));
    }
    if nb.enabled {
        let mut why = Vec::new();
        if nb.min_occurrences < ob.min_occurrences {
            why.push(format!(
                "min_occurrences {} (was {})",
                nb.min_occurrences, ob.min_occurrences
            ));
        }
        if nb.min_distinct_days < ob.min_distinct_days {
            why.push(format!(
                "min_distinct_days {} (was {})",
                nb.min_distinct_days, ob.min_distinct_days
            ));
        }
        if nb.time_of_day_tolerance.0 > ob.time_of_day_tolerance.0 {
            why.push("time_of_day_tolerance raised".to_owned());
        }
        if nb.magnitude_factor > ob.magnitude_factor {
            why.push(format!(
                "magnitude_factor {} (was {})",
                nb.magnitude_factor, ob.magnitude_factor
            ));
        }
        if nb.lookback.0 > ob.lookback.0 {
            why.push("lookback raised (older history counts)".to_owned());
        }
        if nb.change_records && !ob.change_records {
            why.push("change records accepted as a basis".to_owned());
        }
        if nb.max_change_window.0 > ob.max_change_window.0 {
            why.push("max_change_window raised".to_owned());
        }
        if !why.is_empty() {
            out.push(item(
                "benign_disposition_loosened",
                "investigations.benign_disposition",
                format!(
                    "More findings can be marked likely benign and kept from outputs: {}.",
                    why.join("; ")
                ),
            ));
        }
    }
}

fn knowledge(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    use sfd_knowledge::KnowledgeConfig;
    let parse = |d: &Value| -> KnowledgeConfig {
        at(d, "/knowledge")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    };
    let (o, n) = (parse(current), parse(proposed));
    let old_egress = o.egress();
    for e in n.egress() {
        let id = format!("knowledge.sources[{}]", e.source);
        let live = e.what == "live_lookup";
        let kind = if live {
            "knowledge_live_lookup"
        } else {
            "knowledge_download"
        };
        let (Some(ns), old) = (
            n.source(&e.source),
            old_egress
                .iter()
                .find(|x| x.source == e.source && x.what == e.what),
        ) else {
            continue;
        };
        let os = o.source(&e.source).filter(|_| old.is_some());
        let what = if live {
            format!(
                "Knowledge source {} sends to {}: {}.",
                e.source, e.origin, e.sends
            )
        } else {
            format!(
                "Knowledge source {} downloads its dataset from {} ({}).",
                e.source, e.origin, e.sends
            )
        };
        let (Some(old), Some(os)) = (old, os) else {
            out.push(item(kind, id, what));
            continue;
        };
        if old.url != e.url {
            out.push(item(
                kind,
                id.clone(),
                format!("Destination changed. {what}"),
            ));
        }
        if live {
            let more: Vec<&str> = ns
                .indicator_kinds()
                .difference(&os.indicator_kinds())
                .map(|k| k.as_str())
                .collect();
            if !more.is_empty() || ns.kind.is_internal() != os.kind.is_internal() {
                out.push(item(
                    kind,
                    id.clone(),
                    format!("More is sent than before ({}). {what}", more.join(", ")),
                ));
            }
            if ns.max_classification > os.max_classification {
                out.push(item(
                    "knowledge_ceiling_raised",
                    format!("{id}.max_classification"),
                    format!(
                        "Indicators from data up to `{}` (was `{}`) are sent to {}.",
                        sfd_contracts::Classification::from(ns.max_classification).as_str(),
                        sfd_contracts::Classification::from(os.max_classification).as_str(),
                        e.origin
                    ),
                ));
            }
        }
        if ns.ca_file != os.ca_file {
            out.push(item(
                "knowledge_ca_file",
                format!("{id}.ca_file"),
                format!("Knowledge source {} trusts another CA bundle.", e.source),
            ));
        }
    }
    for ns in n.enabled_sources() {
        let os = o.source(&ns.id).filter(|s| s.is_enabled());
        let id = format!("knowledge.sources[{}]", ns.id);
        if let Some(p) = &ns.path
            && os.and_then(|s| s.path.as_ref()) != Some(p)
        {
            out.push(item(
                "knowledge_path",
                format!("{id}.path"),
                format!(
                    "The daemon reads {} as the dataset of knowledge source {}.",
                    p.display(),
                    ns.id
                ),
            ));
        }
        if let Some(os) = os
            && ns.record_classification().effective() < os.record_classification().effective()
        {
            out.push(item(
                "knowledge_label_lowered",
                format!("{id}.classification"),
                format!(
                    "Records of knowledge source {} are labelled `{}` (was `{}`).",
                    ns.id,
                    ns.record_classification().as_str(),
                    os.record_classification().as_str()
                ),
            ));
        }
    }
    let removed = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter().filter(|x| !b.contains(x)).cloned().collect()
    };
    let gone: Vec<String> = removed(&o.never_send.domain_suffixes, &n.never_send.domain_suffixes)
        .into_iter()
        .chain(removed(&o.never_send.cidrs, &n.never_send.cidrs))
        .collect();
    if !gone.is_empty() && !n.egress().is_empty() {
        out.push(item(
            "knowledge_never_send_removed",
            "knowledge.never_send",
            format!(
                "Indicators under {} may now be sent to external knowledge providers.",
                gone.join(", ")
            ),
        ));
    }
}

fn is_loopback_listen(s: Option<&str>) -> bool {
    s.and_then(|a| a.parse::<std::net::SocketAddr>().ok())
        .is_none_or(|a| a.ip().is_loopback())
}

fn audience(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    if turned_on(current, proposed, "/live_view/enabled", true) {
        out.push(item(
            "live_view_enabled",
            "live_view.enabled",
            "The live event view is enabled.",
        ));
    }
    let lv = |d: &Value| {
        label_rank(text(d, "/live_view/max_content_classification").unwrap_or("confidential"))
    };
    if lv(proposed) > lv(current) {
        out.push(item(
            "live_view_ceiling_raised",
            "live_view.max_content_classification",
            format!(
                "The live view shows the content of {} events.",
                text(proposed, "/live_view/max_content_classification").unwrap_or("?")
            ),
        ));
    }
    for (ptr, default, what) in [
        (
            "/web/tail/role",
            "operator",
            "the live event tail (raw events)",
        ),
        (
            "/web/approval_role",
            "administrator",
            "escalation approval (hosted inference)",
        ),
    ] {
        let r = |d: &Value| role_rank(text(d, ptr).unwrap_or(default));
        if r(proposed) < r(current) {
            out.push(item(
                "role_lowered",
                ptr.trim_start_matches('/').replace('/', "."),
                format!(
                    "A lower role ({}) may use {what}.",
                    text(proposed, ptr).unwrap_or("?")
                ),
            ));
        }
    }
    if is_loopback_listen(text(current, "/web/listen"))
        && !is_loopback_listen(text(proposed, "/web/listen"))
    {
        out.push(item(
            "api_exposed",
            "web.listen",
            "The API and dashboard listen beyond loopback.",
        ));
    }
    let added = |ptr: &str| -> Vec<String> {
        let (o, n) = (
            at(current, ptr)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            at(proposed, ptr)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        n.iter()
            .filter(|x| !o.contains(x))
            .map(|x| match x {
                Value::String(s) => s.clone(),
                v => v
                    .get("url_template")
                    .and_then(Value::as_str)
                    .map_or_else(|| v.to_string(), str::to_owned),
            })
            .collect()
    };
    let hosts = added("/web/allowed_hosts");
    if !hosts.is_empty() {
        out.push(item(
            "api_hosts_added",
            "web.allowed_hosts",
            format!("The API answers to more host names: {}.", list_names(hosts)),
        ));
    }
    let links = added("/web/links");
    if !links.is_empty() {
        out.push(item(
            "external_link_added",
            "web.links",
            format!(
                "Dashboard links send entity ids and times to: {}.",
                list_names(links)
            ),
        ));
    }
}

fn host(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    if turned_on(
        current,
        proposed,
        "/runtime/allow_unauthenticated_syslog",
        false,
    ) {
        out.push(item(
            "unauthenticated_ingest",
            "runtime.allow_unauthenticated_syslog",
            "Syslog listeners beyond loopback accept unauthenticated senders.",
        ));
    }
    for (key, kind, what) in [
        (
            "capture_directories",
            "capture_directory_added",
            "raw captures may be written under",
        ),
        (
            "source_directories",
            "source_directory_added",
            "file sources may read under",
        ),
    ] {
        let ptr = format!("/runtime/{key}");
        let added: Vec<String> = strs(at(proposed, &ptr))
            .difference(&strs(at(current, &ptr)))
            .cloned()
            .collect();
        if !added.is_empty() {
            out.push(item(
                kind,
                format!("runtime.{key}"),
                format!("{} {}.", capitalise(what), list_names(added)),
            ));
        }
    }
    if turned_on(
        current,
        proposed,
        "/state/allow_insecure_data_directory",
        false,
    ) {
        out.push(item(
            "data_directory_exposed",
            "state.allow_insecure_data_directory",
            "The data directory may be readable by other local users.",
        ));
    }
    if let Some(d) = at(proposed, "/state/backup/directory")
        && at(current, "/state/backup/directory") != Some(d)
    {
        out.push(item(
            "backup_destination",
            "state.backup.directory",
            format!(
                "Whole-database backups are written to {}.",
                d.as_str().unwrap_or("?")
            ),
        ));
    }
    let dest = |d: &Value| {
        (
            text(d, "/stream/provider")
                .unwrap_or("in-process")
                .to_owned(),
            text(d, "/stream/endpoint").map(str::to_owned),
            flag(d, "/stream/managed", false),
        )
    };
    let (od, nd) = (dest(current), dest(proposed));
    if nd != od && nd.0 != "in-process" {
        out.push(item(
            "stream_destination_changed",
            "stream",
            format!(
                "Every event is published to {} ({}).",
                nd.1.as_deref().unwrap_or("the default endpoint"),
                nd.0
            ),
        ));
    }
    let tls_o = at(current, "/stream/tls");
    let tls_n = at(proposed, "/stream/tls");
    let relaxed = match (tls_o, tls_n) {
        (Some(_), None) => true,
        (Some(o), Some(n)) => {
            !strs(n.get("ca_files")).is_subset(&strs(o.get("ca_files")))
                || at(n, "/server_name") != at(o, "/server_name")
        }
        _ => false,
    };
    if relaxed {
        out.push(item(
            "stream_tls_relaxed",
            "stream.tls",
            "The event stream connection is no longer TLS-verified as before (TLS removed, CA \
             files added or another server name).",
        ));
    }
    for (ptr, kind, what) in [
        (
            "/stream/server/binary",
            "stream_server_binary",
            "the managed nats-server runs another binary as the daemon's user",
        ),
        (
            "/stream/server/store_dir",
            "stream_store_moved",
            "the managed nats-server stores every event in another directory",
        ),
    ] {
        if let Some(n) = at(proposed, ptr)
            && at(current, ptr) != Some(n)
        {
            out.push(item(
                kind,
                ptr.trim_start_matches('/').replace('/', "."),
                format!("{} ({}).", capitalise(what), n.as_str().unwrap_or("?")),
            ));
        }
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

fn secrets(current: &Value, proposed: &Value, out: &mut Vec<EgressWidening>) {
    let grants = |d: &Value| -> BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> {
        let mut m: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        for g in at(d, "/secrets/grants")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(s) = g.get("secret").and_then(Value::as_str) else {
                continue;
            };
            let e = m.entry(s.to_owned()).or_default();
            e.0.extend(strs(g.get("consumers")));
            e.1.extend(strs(g.get("destinations")));
        }
        m
    };
    let old = grants(current);
    for (s, (c, d)) in grants(proposed) {
        let (oc, od) = old.get(&s).cloned().unwrap_or_default();
        let added: Vec<String> = c
            .difference(&oc)
            .map(|x| format!("consumer {x}"))
            .chain(d.difference(&od).map(|x| format!("destination {x}")))
            .collect();
        if !added.is_empty() {
            out.push(item(
                "secret_grant_added",
                format!("secrets.grants[{s}]"),
                format!("Secret {s} is served to more: {}.", list_names(added)),
            ));
        }
    }
    let env_added: Vec<String> = strs(at(proposed, "/secrets/env_allow"))
        .difference(&strs(at(current, "/secrets/env_allow")))
        .cloned()
        .collect();
    let prefix_changed = at(proposed, "/secrets/env_prefix") != at(current, "/secrets/env_prefix");
    if !env_added.is_empty() || prefix_changed {
        out.push(item(
            "secret_source_changed",
            "secrets.env_allow",
            "Secrets resolve from more (or other) environment variables.",
        ));
    }
    if at(proposed, "/secrets/directory").is_some()
        && at(proposed, "/secrets/directory") != at(current, "/secrets/directory")
    {
        out.push(item(
            "secret_source_changed",
            "secrets.directory",
            "Secrets resolve from another directory.",
        ));
    }
}

#[path = "widening_schema.rs"]
mod schema;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn kinds(a: &Value, b: &Value) -> Vec<String> {
        widening(a, b).into_iter().map(|w| w.kind).collect()
    }

    fn eg(rules: Value) -> Value {
        json!({"egress": {"allow": rules}})
    }

    #[test]
    fn egress_tuples_not_rules() {
        let a = eg(json!([
            {"host": "h.test", "ports": [443], "class": "public"},
            {"host": "h.test", "ports": [9093], "class": "public", "transports": ["kafka"]}
        ]));
        let b = eg(
            json!([{"host": "h.test", "ports": [443, 9093], "class": "public",
            "transports": ["http", "kafka"]}]),
        );
        assert_eq!(kinds(&a, &b), ["egress_allowed"]);
        let a2 = eg(json!([
            {"cidr": "10.0.0.0/8", "ports": [9093], "class": "private", "transports": ["kafka"]},
            {"cidr": "10.1.0.0/16", "ports": [443], "class": "private"}
        ]));
        let b2 = eg(
            json!([{"cidr": "10.0.0.0/8", "ports": [443, 9093], "class": "private",
            "transports": ["http", "kafka"]}]),
        );
        assert_eq!(kinds(&a2, &b2), ["egress_allowed"]);
        let a3 = eg(json!([
            {"host": "h.test", "ports": [8080], "class": "private", "allow_plaintext": true},
            {"host": "h.test", "ports": [443], "class": "private"}
        ]));
        let b3 = eg(json!([
            {"host": "h.test", "ports": [8080], "class": "private"},
            {"host": "h.test", "ports": [443], "class": "private", "allow_plaintext": true}
        ]));
        assert_eq!(kinds(&a3, &b3), ["egress_allowed"]);
        assert!(
            kinds(
                &a,
                &eg(json!([{"host": "h.test", "ports": [443], "class": "public"}]))
            )
            .is_empty()
        );
        let c = eg(json!([{"cidr": "10.0.0.0/8", "ports": [443], "class": "private"}]));
        assert!(
            kinds(
                &c,
                &eg(json!([{"host": "10.2.3.4", "ports": [443], "class": "private"}]))
            )
            .is_empty()
        );
        assert!(
            kinds(
                &c,
                &eg(json!([{"cidr": "10.2.0.0/16", "ports": [443], "class": "private"}]))
            )
            .is_empty()
        );
        assert_eq!(
            kinds(
                &json!({}),
                &json!({"runtime": {"network_mode": "external"}})
            ),
            ["network_mode_external"]
        );
    }

    #[test]
    fn inference_relaxations() {
        let base = json!({"inference": {
            "providers": {"local": {"type": "superfluid", "trust_zone": "local",
                "endpoint": "http://127.0.0.1:8453", "enabled": true}},
            "policies": {"default": {"allowed_providers": ["local"],
                "max_classification": {"external-hosted": "internal"},
                "unknown_classification": "deny-external"}},
            "escalation": {"approval": {"hosted": true, "packs": ["p"]}}
        }});
        let mut v = base.clone();
        v["inference"]["policies"]["default"]["max_classification"]["external-hosted"] =
            json!("restricted");
        assert_eq!(kinds(&base, &v), ["classification_ceiling_raised"]);
        let mut v = base.clone();
        v["inference"]["policies"]["default"]["unknown_classification"] =
            json!("treat-as-restricted");
        assert_eq!(kinds(&base, &v), ["unknown_handling_relaxed"]);
        let mut v = base.clone();
        v["inference"]["policies"]["default"]["projections"] = json!([{"id": "p1", "sources": ["evidence"], "keep_fields": ["a"], "result_class": "public"}]);
        assert_eq!(kinds(&base, &v), ["projection_added"]);
        let mut v = base.clone();
        v["inference"]["escalation"]["approval"] = json!({"hosted": false, "packs": []});
        // Packs no longer needing approval widens; `hosted: false` NARROWS (hosted-only stages are
        // then skipped instead of waiting for approval).
        assert_eq!(kinds(&base, &v), ["approval_removed"]);
        assert_eq!(kinds(&v, &base), ["hosted_by_approval"]);
        let mut v = base.clone();
        v["inference"]["providers"]["hosted"] = json!({"type": "openai-compatible",
            "trust_zone": "external-hosted", "endpoint": "https://x", "enabled": true});
        v["inference"]["policies"]["default"]["allowed_providers"] = json!(["local", "hosted"]);
        assert_eq!(
            kinds(&base, &v),
            ["provider_enabled", "policy_allows_more_providers"]
        );
        let mut v = base.clone();
        v["inference"]["providers"]["local"]["trust_zone"] = json!("external-hosted");
        assert_eq!(kinds(&base, &v), ["provider_zone_widened"]);
        let mut off = base.clone();
        off["inference"]["providers"]["local"]
            .as_object_mut()
            .unwrap()
            .remove("enabled");
        assert_eq!(kinds(&off, &base), ["provider_enabled"]);
        assert!(kinds(&base, &base).is_empty());
    }

    #[test]
    fn worker_command_is_widening() {
        let a = json!({"workers": [{"detector_id": "dns", "command": "/usr/bin/python3"}]});
        let b = json!({"workers": [{"detector_id": "dns", "command": "/tmp/x"}]});
        assert_eq!(kinds(&a, &b), ["worker_command"]);
        assert!(kinds(&a, &a).is_empty());
    }
}
