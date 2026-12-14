//! `GET /v1/egress` and `PUT /v1/egress`: the egress policy (network mode and allowlist), changed
//! through the same validate-then-apply configuration path as every other write.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::analysis::EgressWidening;
use crate::auth::Principal;
use crate::control::{
    ApplyOutcome, BlockedDestination, ConfigDiffEntry, EgressPolicyView, EgressProposal,
    ValidationReport,
};
use crate::error::{ApiError, ApiResult, ErrorCode, FieldError};
use crate::handlers::config::{author, begin_pending, check_no_plaintext, recover};
use crate::handlers::{ApiJson, bound_text, control};
use crate::middleware::{RequestCtx, json_response};
use crate::redact::redact;
use crate::state::AppState;
use crate::write::IdempotencyCtx;

/// Most allow rules in one policy.
pub const MAX_RULES: usize = 1000;

/// `PUT /v1/egress`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressPutRequest {
    /// The configuration revision you read (`GET /v1/egress` `revision`).
    pub base_revision: Option<u64>,
    /// `local-only` or `external`.
    pub network_mode: String,
    /// The whole allowlist (items of the `allow_rule` schema). At most 1000 rules.
    #[schema(value_type = Vec<Object>)]
    pub allow: Vec<Value>,
    #[serde(default)]
    pub comment: Option<String>,
    /// Validate only.
    #[serde(default)]
    pub dry_run: bool,
    /// Required (true) to apply a change with `egress_widening` items.
    #[serde(default)]
    pub confirm_egress_widening: bool,
}

/// Result of an egress dry run or write.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EgressWriteResult {
    pub dry_run: bool,
    /// The runtime's validation (issues, coverage impact, restart flag).
    pub report: ValidationReport,
    /// The change to the egress policy by JSON pointer (`/network_mode`, `/allow/2/ports/1`),
    /// before and after.
    pub changes: Vec<ConfigDiffEntry>,
    /// Everything that widens egress; applying needs `confirm_egress_widening: true` when
    /// this is not empty. Kinds: `network_mode_external`, `rule_added`, `transport_added`,
    /// `port_added`, `cidr_widened`, `class_changed`, `plaintext_enabled`.
    pub egress_widening: Vec<EgressWidening>,
    /// Configured destinations (sources, outputs, inference providers) the new policy would no
    /// longer allow: they will fail once applied.
    pub no_longer_allowed: Vec<BlockedDestination>,
    pub applied: Option<ApplyOutcome>,
}

#[derive(Debug, Clone)]
struct Rule {
    index: usize,
    host: Option<String>,
    cidr: Option<(IpAddr, u8)>,
    raw_cidr: Option<String>,
    ports: Vec<u16>,
    class: String,
    plaintext: bool,
    transports: Vec<String>,
}

impl Rule {
    fn parse(index: usize, v: &Value) -> Self {
        let host = v
            .get("host")
            .and_then(Value::as_str)
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
        let raw_cidr = v.get("cidr").and_then(Value::as_str).map(str::to_owned);
        let mut ports: Vec<u16> = v
            .get("ports")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|p| u16::try_from(p).ok())
                    .collect()
            })
            .unwrap_or_default();
        let mut transports: Vec<String> = v
            .get("transports")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if transports.is_empty() {
            transports.push("http".into());
        }
        if ports.is_empty() {
            ports = vec![80, 443];
        }
        Self {
            index,
            host,
            cidr: raw_cidr.as_deref().and_then(parse_cidr),
            raw_cidr,
            ports,
            class: v
                .get("class")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            plaintext: v
                .get("allow_plaintext")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            transports,
        }
    }

    fn name(&self) -> String {
        self.host
            .clone()
            .or_else(|| self.raw_cidr.clone())
            .unwrap_or_else(|| format!("rule {}", self.index))
    }

    fn covers(&self, other: &Rule) -> bool {
        if let (Some(a), Some(b)) = (&self.host, &other.host) {
            return a == b;
        }
        let other_range = other.cidr.or_else(|| {
            other
                .host
                .as_deref()
                .and_then(|h| h.parse::<IpAddr>().ok())
                .map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 }))
        });
        match (self.cidr, other_range) {
            (Some(a), Some(b)) => contains(a, b),
            _ => false,
        }
    }

    fn related(&self, other: &Rule) -> bool {
        match (&self.host, &other.host, self.cidr, other.cidr) {
            (Some(a), Some(b), _, _) => a == b,
            (_, _, Some(a), Some(b)) => contains(a, b) || contains(b, a),
            _ => false,
        }
    }
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) => (ip.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?),
        None => {
            let ip = s.parse::<IpAddr>().ok()?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

fn contains(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    let ((x, wa), (y, wb)) = (bits(a.0), bits(b.0));
    if wa != wb || a.1 > b.1 {
        return false;
    }
    let shift = u32::from(wa - a.1);
    if shift >= 128 {
        return true;
    }
    (x >> shift) == (y >> shift)
}

fn item(kind: &str, id: String, description: String) -> EgressWidening {
    EgressWidening {
        kind: kind.into(),
        id,
        description,
    }
}

/// Everything in `proposed` that allows more than `current` (both `{network_mode, allow}`).
pub fn widening(current: &EgressPolicyView, proposed: &EgressProposal) -> Vec<EgressWidening> {
    let mut out = Vec::new();
    if proposed.network_mode == "external" && current.network_mode != "external" {
        out.push(item(
            "network_mode_external",
            "network_mode".into(),
            "Allowlisted public destinations become reachable (network_mode: external).".into(),
        ));
    }
    let before: Vec<Rule> = current
        .allow
        .iter()
        .enumerate()
        .map(|(i, v)| Rule::parse(i, v))
        .collect();
    for (i, v) in proposed.allow.iter().enumerate() {
        let r = Rule::parse(i, v);
        let name = r.name();
        let covering: Vec<&Rule> = before.iter().filter(|b| b.covers(&r)).collect();
        if !before.iter().any(|b| b.related(&r)) {
            push(
                &mut out,
                "rule_added",
                &name,
                format!("New destination allowed: {name}."),
            );
            continue;
        }
        for t in &r.transports {
            for p in &r.ports {
                let ok = covering.iter().any(|b| {
                    b.transports.contains(t)
                        && b.ports.contains(p)
                        && b.class == r.class
                        && (!r.plaintext || b.plaintext)
                });
                if ok {
                    continue;
                }
                let with_t: Vec<&&Rule> = covering
                    .iter()
                    .filter(|b| b.transports.contains(t))
                    .collect();
                let with_tp: Vec<&&Rule> = with_t
                    .iter()
                    .copied()
                    .filter(|b| b.ports.contains(p))
                    .collect();
                let (kind, text) = if covering.is_empty() {
                    (
                        "cidr_widened",
                        format!("The address range {name} is wider than before."),
                    )
                } else if with_t.is_empty() {
                    (
                        "transport_added",
                        format!("Transport {t} allowed to {name}."),
                    )
                } else if with_tp.is_empty() {
                    ("port_added", format!("Port {p} allowed to {name} for {t}."))
                } else if !with_tp.iter().any(|b| b.class == r.class) {
                    (
                        "class_changed",
                        format!("{name} is approved as {} now.", r.class),
                    )
                } else {
                    (
                        "plaintext_enabled",
                        format!("Unencrypted {t} connections allowed to {name} on port {p}."),
                    )
                };
                push(&mut out, kind, &name, text);
            }
        }
    }
    out
}

fn push(out: &mut Vec<EgressWidening>, kind: &str, id: &str, description: String) {
    if !out
        .iter()
        .any(|w| w.kind == kind && w.id == id && w.description == description)
    {
        out.push(item(kind, id.to_owned(), description));
    }
}

fn as_json(network_mode: &str, allow: &[Value]) -> Value {
    json!({"network_mode": network_mode, "allow": allow})
}

pub async fn get(State(state): State<AppState>) -> ApiResult<Response> {
    let mut p = control(&state, state.control.egress_policy()).await?;
    p.allow = p.allow.iter().map(redact).collect();
    Ok(json_response(StatusCode::OK, &p))
}

pub async fn put(
    State(state): State<AppState>,
    Extension(principal): Extension<Arc<Principal>>,
    ctx: Option<Extension<RequestCtx>>,
    idem: Option<Extension<IdempotencyCtx>>,
    ApiJson(req): ApiJson<EgressPutRequest>,
) -> ApiResult<Response> {
    if !matches!(req.network_mode.as_str(), "local-only" | "external") {
        return Err(ApiError::invalid_field(
            "network_mode",
            "network_mode is local-only or external",
        ));
    }
    if req.allow.len() > MAX_RULES {
        return Err(ApiError::invalid_field(
            "allow",
            format!("at most {MAX_RULES} rules"),
        ));
    }
    if let Some(i) = req.allow.iter().position(|r| !r.is_object()) {
        return Err(ApiError::invalid_field(
            format!("allow[{i}]"),
            "a rule is an object",
        ));
    }
    check_no_plaintext("allow", &json!({"allow": req.allow}))?;
    let ctx = ctx.map(|c| c.0);
    let idem = idem.map(|c| c.0);
    let author = author(&principal, req.comment, ctx.as_ref())?;
    let current = control(&state, state.control.egress_policy()).await?;
    let proposal = EgressProposal {
        base_revision: req.base_revision,
        network_mode: req.network_mode,
        allow: req.allow,
    };
    let before = crate::widening::base_document(&state, proposal.base_revision).await?;
    let mut after = before.clone();
    if !after.is_object() {
        after = json!({});
    }
    if !after.get("runtime").is_some_and(Value::is_object) {
        after["runtime"] = json!({});
    }
    after["runtime"]["network_mode"] = json!(proposal.network_mode);
    after["egress"] = json!({"allow": proposal.allow});
    let widening = crate::widening::analyse(&state, &before, &after).await?;
    let changes = crate::redact::diff(
        &redact(&as_json(&current.network_mode, &current.allow)),
        &redact(&as_json(&proposal.network_mode, &proposal.allow)),
        500,
    );
    let validation = control(&state, state.control.validate_egress(&proposal)).await?;
    let no_longer_allowed: Vec<BlockedDestination> = validation
        .no_longer_allowed
        .into_iter()
        .take(500)
        .map(|b| BlockedDestination {
            component: bound_text(&b.component),
            id: bound_text(&b.id),
            destination: bound_text(&b.destination),
            transport: bound_text(&b.transport),
            reason: bound_text(&b.reason),
        })
        .collect();
    let mut report = validation.report;
    crate::redact::redact_report(&mut report);
    if req.dry_run {
        return Ok(json_response(
            StatusCode::OK,
            &EgressWriteResult {
                dry_run: true,
                report,
                changes,
                egress_widening: widening,
                no_longer_allowed,
                applied: None,
            },
        ));
    }
    if !report.valid {
        let mut e = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::ValidationFailed,
            "the egress policy is invalid",
        );
        e.fields = report
            .issues
            .iter()
            .filter(|i| i.level == crate::control::IssueLevel::Error)
            .take(50)
            .map(|i| FieldError {
                path: bound_text(&i.path),
                message: bound_text(&i.message),
            })
            .collect();
        return Err(e);
    }
    crate::widening::require(&widening, req.confirm_egress_widening)?;
    begin_pending(&state, idem.as_ref(), proposal.base_revision).await?;
    let (applied, recovered) =
        match control(&state, state.control.apply_egress(&proposal, &author)).await {
            Ok(o) => (o, false),
            Err(e) => {
                match recover(
                    &state,
                    &principal,
                    idem.as_ref(),
                    proposal.base_revision,
                    &e,
                )
                .await?
                {
                    Some(o) => (o, true),
                    None => return Err(e),
                }
            }
        };
    if !recovered {
        crate::widening::audit(
            &state,
            &principal.actor(),
            "egress",
            Some(applied.revision),
            ctx.as_ref().map(|c| c.request_id.clone()),
            &widening,
        )
        .await;
    }
    Ok(json_response(
        StatusCode::OK,
        &EgressWriteResult {
            dry_run: false,
            report: applied.report.clone(),
            changes,
            egress_widening: widening,
            no_longer_allowed,
            applied: Some(applied),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(mode: &str, allow: Value) -> EgressPolicyView {
        EgressPolicyView {
            revision: Some(1),
            network_mode: mode.into(),
            allow: allow.as_array().unwrap().clone(),
        }
    }

    fn prop(mode: &str, allow: Value) -> EgressProposal {
        EgressProposal {
            base_revision: Some(1),
            network_mode: mode.into(),
            allow: allow.as_array().unwrap().clone(),
        }
    }

    fn kinds(cur: &EgressPolicyView, p: &EgressProposal) -> Vec<String> {
        widening(cur, p).into_iter().map(|w| w.kind).collect()
    }

    #[test]
    fn every_widening_class_is_detected_and_narrowing_is_not() {
        let cur = pol(
            "local-only",
            json!([{"host": "hooks.internal", "class": "private", "ports": [443]},
                   {"cidr": "10.20.0.0/16", "class": "private", "ports": [9093], "transports": ["kafka"]}]),
        );
        let same = prop("local-only", Value::Array(cur.allow.clone()));
        assert!(kinds(&cur, &same).is_empty());
        let k = |mode: &str, allow: Value| kinds(&cur, &prop(mode, allow));
        assert_eq!(
            k("external", Value::Array(cur.allow.clone())),
            ["network_mode_external"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"host": "new.internal", "class": "private"}])
            ),
            ["rule_added"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"host": "HOOKS.internal.", "class": "private", "ports": [443, 8443]}])
            ),
            ["port_added"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"host": "hooks.internal", "class": "private", "ports": [443], "transports": ["http", "nats"]}])
            ),
            ["transport_added"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"cidr": "10.0.0.0/8", "class": "private", "ports": [9093], "transports": ["kafka"]}])
            ),
            ["cidr_widened"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"host": "hooks.internal", "class": "public", "ports": [443]}])
            ),
            ["class_changed"]
        );
        assert_eq!(
            k(
                "local-only",
                json!([{"host": "hooks.internal", "class": "private", "ports": [443], "allow_plaintext": true}])
            ),
            ["plaintext_enabled"]
        );
        let wide = pol(
            "external",
            json!([{"host": "hooks.internal", "class": "private", "ports": [443, 8443]},
                   {"cidr": "10.0.0.0/8", "class": "private", "ports": [9093], "transports": ["kafka"]}]),
        );
        let narrow = prop(
            "local-only",
            json!([{"host": "hooks.internal", "class": "private", "ports": [443]},
                   {"cidr": "10.20.0.0/16", "class": "private", "ports": [9093], "transports": ["kafka"]}]),
        );
        assert!(kinds(&wide, &narrow).is_empty());
        assert!(kinds(&wide, &prop("external", json!([]))).is_empty());
    }

    #[test]
    fn combinations_of_rules_are_widening() {
        let cur = pol(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [443]},
                   {"host": "h.test", "class": "private", "ports": [9093], "transports": ["kafka"]}]),
        );
        let merged = prop(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [443, 9093], "transports": ["http", "kafka"]}]),
        );
        let w = widening(&cur, &merged);
        assert!(
            w.iter().any(|w| w.kind == "port_added"
                && w.description.contains("9093")
                && w.description.contains("http")),
            "A: {w:?}"
        );
        let cur = pol(
            "local-only",
            json!([{"cidr": "10.0.0.0/8", "class": "private", "ports": [9093], "transports": ["kafka"]},
                   {"cidr": "10.20.0.0/16", "class": "private", "ports": [443]}]),
        );
        let merged = prop(
            "local-only",
            json!([{"cidr": "10.0.0.0/8", "class": "private", "ports": [443, 9093], "transports": ["http", "kafka"]}]),
        );
        let w = widening(&cur, &merged);
        assert!(!w.is_empty(), "B: {w:?}");
        assert!(w.iter().any(|w| w.description.contains("443")), "B: {w:?}");
        let cur = pol(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [8080], "allow_plaintext": true},
                   {"host": "h.test", "class": "private", "ports": [443]}]),
        );
        let moved = prop(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [8080]},
                   {"host": "h.test", "class": "private", "ports": [443], "allow_plaintext": true}]),
        );
        let w = widening(&cur, &moved);
        assert_eq!(w.len(), 1, "C: {w:?}");
        assert_eq!(w[0].kind, "plaintext_enabled");
        assert!(w[0].description.contains("443"));
        let cur = pol(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [443]},
                   {"host": "h.test", "class": "private", "ports": [8443]}]),
        );
        let p = prop(
            "local-only",
            json!([{"host": "h.test", "class": "private", "ports": [443], "allow_plaintext": true},
                   {"host": "h.test", "class": "private", "ports": [8443]}]),
        );
        assert_eq!(kinds(&cur, &p), ["plaintext_enabled"]);
    }

    #[test]
    fn cidr_containment() {
        let c = |s| parse_cidr(s).unwrap();
        assert!(contains(c("10.0.0.0/8"), c("10.20.0.0/16")));
        assert!(!contains(c("10.20.0.0/16"), c("10.0.0.0/8")));
        assert!(contains(c("0.0.0.0/0"), c("192.168.1.1")));
        assert!(!contains(c("10.0.0.0/8"), c("fd00::/8")));
        assert!(contains(c("fd00::/8"), c("fd12::1")));
    }
}
