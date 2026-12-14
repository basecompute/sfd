//! The escalation gate.

use chrono::{DateTime, Utc};
use sfd_connectors::NetworkMode;
use sfd_contracts::escalation::{
    BudgetReservation, DataPolicyOutcome, DataPolicyResult, EscalationDecisionKind,
    EscalationOriginKind, SelectedRoute,
};
use sfd_contracts::investigation::InvestigationBudget;
use sfd_contracts::{
    CapabilityName, Classification, PackId, ProviderId, ReasonCode, StageId, TenantId, TrustZone,
    UsdMicros, WaitingReason,
};
use sfd_inference::GenerateRequest;
use sfd_inference::budget::{Price, TokenEstimator};
use sfd_inference::config::InferenceConfig;
use sfd_inference::gateway::ProviderView;
use sfd_inference::policy::{EffectivePolicy, GateDestination, preview_generate};
use sfd_inference::provider::RouteTarget;

use crate::config::{BudgetWindowAction, EscalationConfig, StageSelection, chrono_of};

pub fn code(s: &str) -> ReasonCode {
    ReasonCode::new(s.to_owned()).expect("static reason codes are valid")
}

/// How a non-approval should mark the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialClass {
    Policy,
    Unavailable,
    Budget,
}

/// The gate's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub kind: EscalationDecisionKind,
    pub reasons: Vec<ReasonCode>,
    pub stage: Option<(usize, StageId)>,
    pub route: Option<SelectedRoute>,
    pub hosted_allowed: bool,
    pub reservation: Option<BudgetReservation>,
    pub data_policy: DataPolicyResult,
    pub wait: Option<(WaitingReason, DateTime<Utc>)>,
    pub denial: Option<DenialClass>,
}

impl Verdict {
    fn deny(reasons: Vec<ReasonCode>, class: DenialClass, c: Classification) -> Self {
        Self {
            kind: EscalationDecisionKind::Denied,
            reasons,
            stage: None,
            route: None,
            hosted_allowed: false,
            reservation: None,
            data_policy: DataPolicyResult {
                outcome: DataPolicyOutcome::Blocked,
                classification: c,
                redaction_profile: None,
            },
            wait: None,
            denial: Some(class),
        }
    }
}

/// Counters the gate reads (fetched by the caller in the decision's transaction).
#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub escalations_in_window: u64,
    pub hosted_in_window: u64,
    pub group_in_cooldown: u64,
    pub window_end: Option<DateTime<Utc>>,
    pub cooldown_end: Option<DateTime<Utc>>,
    pub tenant_day_hosted: UsdMicros,
    pub investigation_spend: UsdMicros,
}

/// Everything the gate decides from.
pub struct GateInput<'a> {
    pub tenant: &'a TenantId,
    pub origin: EscalationOriginKind,
    pub forced: bool,
    pub capability: &'a CapabilityName,
    pub current_stage: Option<usize>,
    pub escalations_used: u32,
    pub pack: Option<&'a PackId>,
    pub budget: &'a InvestigationBudget,
    pub preview: &'a GenerateRequest,
    pub classification: Classification,
    pub esc: &'a EscalationConfig,
    pub inference: &'a InferenceConfig,
    pub network: NetworkMode,
    pub providers: &'a [ProviderView],
    pub counters: Counters,
    pub now: DateTime<Utc>,
    pub approved_recheck: Option<(usize, bool)>,
}

#[derive(Debug, Clone)]
struct RouteCheck {
    target: RouteTarget,
    eligible: bool,
    reason: Option<&'static str>,
    data_policy: Option<DataPolicyResult>,
    price: Option<Price>,
}

fn check_route(input: &GateInput<'_>, provider: &str, model: &str) -> RouteCheck {
    let view = input.providers.iter().find(|p| p.id == provider);
    let zone = view
        .map(|v| v.trust_zone)
        .unwrap_or(TrustZone::ExternalHosted);
    let target = RouteTarget {
        provider: ProviderId::new(provider.to_owned())
            .unwrap_or_else(|_| ProviderId::new("unknown").expect("valid")),
        model: model.to_owned(),
        trust_zone: zone,
    };
    let price = input
        .inference
        .providers
        .get(provider)
        .and_then(|p| p.pricing.get(model))
        .map(Price::from_config);
    let mut rc = RouteCheck {
        target: target.clone(),
        eligible: false,
        reason: None,
        data_policy: None,
        price,
    };
    let Some(v) = view else {
        rc.reason = Some("route_unavailable");
        return rc;
    };
    if !v.enabled || v.revoked {
        rc.reason = Some(if v.revoked {
            "provider_revoked"
        } else {
            "provider_disabled"
        });
        return rc;
    }
    let policy = EffectivePolicy::compose(&input.inference.policies, input.tenant, input.pack);
    let dest = GateDestination {
        target,
        enabled: v.enabled,
        revoked: v.revoked,
    };
    let decision = preview_generate(&policy, input.network, &dest, input.preview);
    rc.data_policy = Some(decision.data_policy_result());
    if !decision.is_allowed() {
        rc.reason = Some("data_policy_blocked");
        return rc;
    }
    if zone == TrustZone::ExternalHosted {
        if !input.esc.hosted_budgets_positive() {
            rc.reason = Some("hosted_budget_zero");
            return rc;
        }
        if price.is_none() {
            rc.reason = Some("hosted_model_unpriced");
            return rc;
        }
    }
    rc.eligible = true;
    rc
}

fn next_utc_day(now: DateTime<Utc>) -> DateTime<Utc> {
    let d = now.date_naive().succ_opt().unwrap_or(now.date_naive());
    d.and_hms_opt(0, 0, 0)
        .map(|n| n.and_utc())
        .unwrap_or(now + chrono::Duration::days(1))
}

/// Applies the decision procedure (module docs).
pub fn decide(input: &GateInput<'_>) -> Verdict {
    let esc = input.esc;
    let c = input.classification;
    let operator = input.origin == EscalationOriginKind::Operator;
    if !esc.enabled {
        return Verdict::deny(vec![code("escalation_disabled")], DenialClass::Policy, c);
    }
    if esc.mode == crate::config::CascadeMode::SmallOnly {
        // Evaluation setting: recorded, never dispatched.
        return Verdict::deny(
            vec![code("evaluation_small_only")],
            DenialClass::Unavailable,
            c,
        );
    }
    let recheck = input.approved_recheck;
    if recheck.is_none() {
        if input.origin == EscalationOriginKind::Model
            && !esc.accept_model_requests
            && !input.forced
        {
            return Verdict::deny(
                vec![code("model_requests_not_accepted")],
                DenialClass::Policy,
                c,
            );
        }
        if input.escalations_used >= esc.max_escalations_per_investigation {
            return Verdict::deny(vec![code("stage_limit")], DenialClass::Unavailable, c);
        }
    }
    let mut candidates: Vec<usize> = match recheck {
        Some((i, _)) => vec![i],
        None => (0..esc.stages.len())
            .filter(|i| input.current_stage.is_none_or(|cur| *i > cur))
            .filter(|i| {
                let s = &esc.stages[*i];
                s.capabilities.is_empty() || s.capabilities.contains(input.capability)
            })
            .collect(),
    };
    if esc.selection == StageSelection::CapabilityRanked {
        candidates.sort_by_key(|i| (esc.stages[*i].rank.unwrap_or(u32::MAX), *i));
    }
    if candidates.is_empty() {
        return Verdict::deny(vec![code("no_stronger_stage")], DenialClass::Unavailable, c);
    }

    let mut reasons: Vec<&'static str> = Vec::new();
    let mut chosen: Option<(usize, Vec<RouteCheck>, bool, bool)> = None;
    for i in candidates {
        let stage = &esc.stages[i];
        let checks: Vec<RouteCheck> = stage
            .routes
            .iter()
            .map(|r| check_route(input, &r.provider, &r.model))
            .collect();
        for rc in &checks {
            if let Some(r) = rc.reason {
                reasons.push(r);
            }
        }
        let eligible: Vec<RouteCheck> = checks.into_iter().filter(|r| r.eligible).collect();
        if eligible.is_empty() {
            continue;
        }
        let has_private = eligible
            .iter()
            .any(|r| r.target.trust_zone != TrustZone::ExternalHosted);
        let has_hosted = eligible
            .iter()
            .any(|r| r.target.trust_zone == TrustZone::ExternalHosted);
        let approved_hosted = matches!(recheck, Some((_, true)));
        let hosted_auto = esc.hosted_auto_escalation || approved_hosted;
        if has_private {
            chosen = Some((i, eligible, has_hosted && hosted_auto, false));
            break;
        }
        if hosted_auto {
            chosen = Some((i, eligible, true, false));
            break;
        }
        if esc.approval.hosted {
            chosen = Some((i, eligible, true, true));
            break;
        }
        reasons.push("hosted_auto_escalation_disabled");
    }
    let Some((si, eligible, hosted_allowed, mut needs_approval)) = chosen else {
        reasons.sort();
        reasons.dedup();
        let class = if reasons.iter().any(|r| {
            matches!(
                *r,
                "data_policy_blocked" | "hosted_auto_escalation_disabled" | "hosted_budget_zero"
            )
        }) {
            DenialClass::Policy
        } else {
            DenialClass::Unavailable
        };
        let mut codes: Vec<ReasonCode> = reasons.iter().map(|r| code(r)).collect();
        if codes.is_empty() {
            codes.push(code("no_eligible_route"));
        }
        return Verdict::deny(codes, class, c);
    };
    let stage = &esc.stages[si];
    let primary = eligible
        .iter()
        .find(|r| hosted_allowed || r.target.trust_zone != TrustZone::ExternalHosted)
        .unwrap_or(&eligible[0])
        .clone();
    let estimator = TokenEstimator::new(input.inference.estimator);
    let est_in = estimator.budget_prompt_tokens(input.preview.payload_bytes(), 2);
    let max_out = u64::from(stage.max_output_tokens);
    let cost = primary
        .price
        .map_or(UsdMicros::ZERO, |p| p.cost(est_in, max_out));
    let worst_hosted = eligible
        .iter()
        .filter(|r| hosted_allowed && r.target.trust_zone == TrustZone::ExternalHosted)
        .filter_map(|r| r.price.map(|p| p.cost(est_in, max_out)))
        .max()
        .unwrap_or(UsdMicros::ZERO);
    let reservation = BudgetReservation {
        max_input_tokens: est_in,
        max_output_tokens: max_out,
        estimated_cost: cost.max(worst_hosted),
    };
    let route = SelectedRoute {
        provider_id: primary.target.provider.clone(),
        model: primary.target.model.clone(),
        trust_zone: primary.target.trust_zone,
        stage: Some(stage.id.clone()),
    };
    let data_policy = primary.data_policy.clone().unwrap_or(DataPolicyResult {
        outcome: DataPolicyOutcome::Allowed,
        classification: c,
        redaction_profile: None,
    });
    let mut v = Verdict {
        kind: EscalationDecisionKind::Approved,
        reasons: Vec::new(),
        stage: Some((si, stage.id.clone())),
        route: Some(route),
        hosted_allowed,
        reservation: Some(reservation),
        data_policy,
        wait: None,
        denial: None,
    };

    if recheck.is_none() {
        let a = &esc.approval;
        let mut why: Vec<&'static str> = Vec::new();
        if needs_approval {
            why.push("hosted_requires_approval");
        }
        if input.pack.is_some_and(|p| a.packs.contains(p)) {
            why.push("pack_requires_approval");
        }
        let dest_match = |r: &RouteCheck| {
            let zone = match r.target.trust_zone {
                TrustZone::Local => "local",
                TrustZone::PrivateDatacentre => "private-datacentre",
                TrustZone::ExternalHosted => "external-hosted",
            };
            a.destinations
                .iter()
                .any(|d| d == zone || d == r.target.provider.as_str())
        };
        if eligible
            .iter()
            .filter(|r| hosted_allowed || r.target.trust_zone != TrustZone::ExternalHosted)
            .any(dest_match)
        {
            why.push("destination_requires_approval");
        }
        let leaves_local = stage
            .routes
            .iter()
            .map(|r| check_route(input, &r.provider, &r.model).target.trust_zone)
            .filter(|z| hosted_allowed || *z != TrustZone::ExternalHosted)
            .any(|z| z != TrustZone::Local);
        if leaves_local
            && a.data_class_labels()
                .iter()
                .any(|l| c.effective() >= l.effective())
        {
            why.push("data_class_requires_approval");
        }
        if let Some(limit) = a.cost_above_usd
            && reservation.estimated_cost > sfd_inference::budget::usd_to_micros(limit)
        {
            why.push("cost_requires_approval");
        }
        if !why.is_empty() {
            needs_approval = true;
        }
        if needs_approval {
            v.kind = EscalationDecisionKind::ApprovalRequired;
            v.reasons = why.into_iter().map(code).collect();
            return v;
        }
        if !operator {
            let rl = &esc.rate_limits;
            let mut rate: Vec<&'static str> = Vec::new();
            if input.counters.escalations_in_window >= u64::from(rl.max_escalations) {
                rate.push("escalation_rate_limit");
            }
            if hosted_allowed
                && input.counters.hosted_in_window >= u64::from(rl.max_hosted_escalations)
            {
                rate.push("hosted_escalation_rate_limit");
            }
            if input.counters.group_in_cooldown >= u64::from(rl.group_burst) {
                rate.push("group_cooldown");
            }
            if !rate.is_empty() {
                let wake = if rate == ["group_cooldown"] {
                    input.counters.cooldown_end
                } else {
                    input.counters.window_end
                }
                .unwrap_or(input.now + chrono_of(rl.window));
                v.kind = EscalationDecisionKind::Queued;
                v.reasons = rate.into_iter().map(code).collect();
                v.wait = Some((WaitingReason::RateLimited, wake));
                return v;
            }
        }
    }
    let b = input.budget;
    if b.used.model_tokens >= b.limits.max_model_tokens {
        let mut d = Verdict::deny(vec![code("budget_exhausted")], DenialClass::Budget, c);
        d.stage = v.stage;
        return d;
    }
    if hosted_allowed && worst_hosted > UsdMicros::ZERO {
        let per_inv = esc.per_investigation_hosted_limit();
        if input
            .counters
            .investigation_spend
            .saturating_add(worst_hosted)
            > per_inv
        {
            let mut d = Verdict::deny(
                vec![code("investigation_hosted_budget")],
                DenialClass::Budget,
                c,
            );
            d.stage = v.stage;
            return d;
        }
        let day = esc.tenant_day_hosted_limit();
        if input
            .counters
            .tenant_day_hosted
            .saturating_add(worst_hosted)
            > day
        {
            match esc.on_budget_window {
                BudgetWindowAction::Wait => {
                    v.kind = EscalationDecisionKind::Queued;
                    v.reasons = vec![code("tenant_hosted_budget")];
                    v.wait = Some((WaitingReason::BudgetWindow, next_utc_day(input.now)));
                    return v;
                }
                BudgetWindowAction::Deny => {
                    let mut d =
                        Verdict::deny(vec![code("tenant_hosted_budget")], DenialClass::Budget, c);
                    d.stage = v.stage;
                    return d;
                }
            }
        }
    }
    v.reasons = vec![code(match input.origin {
        EscalationOriginKind::Model => "model_request_approved",
        EscalationOriginKind::Operator => "operator_request_approved",
        EscalationOriginKind::HostPolicy => "host_policy_escalation_approved",
        EscalationOriginKind::Detector | EscalationOriginKind::MonitorRule => {
            "forced_escalation_approved"
        }
    })];
    v
}

/// Mints the gateway's escalation grants.
pub(crate) struct GrantMinter {
    issuer: sfd_inference::grant::GrantIssuer,
}

impl GrantMinter {
    pub(crate) fn new(issuer: sfd_inference::grant::GrantIssuer) -> Self {
        Self { issuer }
    }

    /// A grant for exactly this approved stage call, valid until `until` (injected clock).
    pub(crate) fn mint(
        &self,
        a: &ApprovedStage,
        tenant: &TenantId,
        investigation: &sfd_contracts::InvestigationId,
        until: DateTime<Utc>,
    ) -> sfd_inference::grant::EscalationGrant {
        self.issuer
            .issue(tenant, investigation, &a.stage, &a.role, until)
    }
}

#[derive(Debug)]
pub(crate) struct ApprovedStage {
    stage: sfd_contracts::StageId,
    role: String,
}

pub(crate) fn approved_stage(
    grant: Option<&crate::model::StageGrant>,
    active_escalation: Option<&sfd_contracts::EscalationId>,
    current_stage: Option<&sfd_contracts::StageId>,
    role: &str,
    expected_role: impl Fn(bool) -> String,
) -> Option<ApprovedStage> {
    let g = grant?;
    (active_escalation == Some(&g.escalation_id)
        && current_stage == Some(&g.stage)
        && role == expected_role(g.hosted_allowed))
    .then(|| ApprovedStage {
        stage: g.stage.clone(),
        role: role.to_owned(),
    })
}

#[cfg(test)]
mod grant_tests {
    use super::*;
    use crate::model::StageGrant;
    use sfd_contracts::{EscalationId, StageId};

    #[test]
    fn only_the_active_approved_stage_and_its_role_get_a_grant() {
        let e = EscalationId::new("esc_a").unwrap();
        let other = EscalationId::new("esc_b").unwrap();
        let s = StageId::new("deep").unwrap();
        let g = StageGrant {
            escalation_id: e.clone(),
            stage: s.clone(),
            hosted_allowed: false,
            approved_classification: sfd_contracts::Classification::Internal,
        };
        let role = |h: bool| crate::config::stage_role(&s, h);
        let ok = role(false);
        assert!(approved_stage(Some(&g), Some(&e), Some(&s), &ok, role).is_some());
        assert!(approved_stage(None, Some(&e), Some(&s), &ok, role).is_none());
        assert!(approved_stage(Some(&g), None, None, "investigator", role).is_none());
        assert!(approved_stage(Some(&g), Some(&e), Some(&s), "investigator", role).is_none());
        assert!(approved_stage(Some(&g), Some(&other), Some(&s), &ok, role).is_none());
        let s2 = StageId::new("frontier").unwrap();
        assert!(approved_stage(Some(&g), Some(&e), Some(&s2), &ok, role).is_none());
        assert!(approved_stage(Some(&g), Some(&e), Some(&s), &role(true), role).is_none());
    }
}
