//! Route areas of the intelligence plane: investigations and escalations (capability
//! `investigations`, `escalations`) and inference (capability `inference`).

use axum::http::Method;

use crate::access::{self, Access};
use crate::dto_analysis;
use crate::handlers as h;
use crate::routes::{CONFIG_BODY_LIMIT, Idempotency, RouteDef};

const NOT_AVAILABLE: &str = "Not available in this deployment (`not_supported`; see capabilities)";

/// Investigations and escalations.
pub fn investigation_routes() -> Vec<RouteDef> {
    use Method as M;
    let read = Access::viewer(access::FINDINGS_READ);
    vec![
        RouteDef::new(M::GET, "/v1/investigations", "listInvestigations", read, h::investigations::list)
            .tag("investigations")
            .summary("Investigations, newest first, with filters")
            .paged::<dto_analysis::InvestigationListParams>()
            .ok::<dto_analysis::InvestigationPage>("Investigations")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::GET, "/v1/investigations/{id}", "getInvestigation", read, h::investigations::get)
            .tag("investigations")
            .summary("Status, scope, budget and usage, step timeline, stage history and outcome")
            .describe("Steps carry tool calls, model identity, usage, policy decisions and \
                evidence references; never prompts, completions, reasoning or packet contents. \
                Model-written text (assessment rationales, model escalation summaries) carries \
                its classification and is withheld above the caller's clearance (`*_withheld`).")
            .param("id", "Investigation id")
            .ok::<crate::schema_analysis::InvestigationDetail>("The investigation")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::POST, "/v1/investigations", "startInvestigation", Access::operator(), h::investigations::start)
            .tag("investigations")
            .summary("Start a bounded investigation of a finding, or of entities over a time range")
            .describe("A retry with the same `Idempotency-Key` returns the investigation the \
                first attempt started (`existing`).")
            .body::<dto_analysis::StartInvestigationRequest>()
            .ok::<dto_analysis::StartInvestigationResult>("Started, existing or refused")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::POST, "/v1/investigations/{id}/cancel", "cancelInvestigation", Access::operator(), h::investigations::cancel)
            .tag("investigations")
            .summary("Request cancellation of an investigation")
            .param("id", "Investigation id")
            .ok::<dto_analysis::CancelInvestigationResult>("Outcome")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::GET, "/v1/investigations/{id}/escalations", "listInvestigationEscalations", read, h::investigations::stages)
            .tag("escalations")
            .summary("Stage history: why escalation was requested, route, decision, reasons, status, latency, tokens, cost")
            .param("id", "Investigation id")
            .ok::<dto_analysis::StageList>("Stages, oldest first")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::POST, "/v1/investigations/{id}/escalations", "requestEscalation", Access::operator(), h::investigations::request_escalation)
            .tag("escalations")
            .summary("Request deeper analysis (through the same policy gate)")
            .describe("The response states the gate's decision when it is already known \
                (`approved`, `denied` with reasons, `queued`, `approval_required`); otherwise \
                `recorded` or `started`, and the decision appears in the stage history and on \
                the live stream.")
            .param("id", "Investigation id")
            .ok::<dto_analysis::EscalationRequestResult>("The gate's answer")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::POST, "/v1/escalations/{id}/decision", "decideEscalation", Access::Approver, h::investigations::decide)
            .tag("escalations")
            .summary("Approve or reject an escalation awaiting approval (exactly once)")
            .describe("Administrators by default (`web.approval_role: operator` also admits \
                operators). 409 `escalation_not_pending` with `current_decision` when it is no \
                longer awaiting approval. An approval never bypasses the dispatch-time recheck \
                of policy, egress, revocations and budgets.")
            .param("id", "Escalation id")
            .body::<dto_analysis::DecisionRequest>()
            .ok::<dto_analysis::DecisionResult>("Decided")
            .error(409, "No longer awaiting approval (`escalation_not_pending`)")
            .error(501, NOT_AVAILABLE),
        RouteDef::new(M::GET, "/v1/escalations", "listPendingEscalations", Access::Principal { role: sfd_state::Role::Operator, scopes: access::OPERATE }, h::investigations::approvals)
            .tag("escalations")
            .summary("The approvals queue (`state=pending`), oldest first")
            .paged::<dto_analysis::ApprovalListParams>()
            .ok::<dto_analysis::ApprovalPage>("Escalations awaiting approval")
            .error(501, NOT_AVAILABLE),
    ]
}

const WIDEN: &str = "A change that widens egress (an enabled external-hosted provider, a \
    policy allowing external inference or a hosted provider, automatic hosted escalation) is \
    listed in `egress_widening` and needs `confirm_egress_widening: true` (409 \
    `egress_confirmation_required` otherwise). `dry_run: true` validates only.";

/// Inference.
pub fn inference_routes() -> Vec<RouteDef> {
    use Method as M;
    let read = Access::admin_read();
    let operator_read = Access::Principal {
        role: sfd_state::Role::Operator,
        scopes: access::OPERATE,
    };
    vec![
        RouteDef::new(
            M::GET,
            "/v1/inference/providers",
            "listInferenceProviders",
            read,
            h::inference::list_providers,
        )
        .tag("inference")
        .summary("Providers with trust zone, health and capabilities (credential references only)")
        .ok::<dto_analysis::ProviderList>("Providers")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/providers/{id}",
            "getInferenceProvider",
            read,
            h::inference::get_provider,
        )
        .tag("inference")
        .summary("One provider")
        .param("id", "Provider id")
        .ok::<crate::schema_analysis::ProviderView>("The provider")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::POST,
            "/v1/inference/providers",
            "registerInferenceProvider",
            Access::admin(),
            h::inference::create_provider,
        )
        .tag("inference")
        .summary("Register a provider")
        .describe(WIDEN)
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto_analysis::ProviderCreateRequest>()
        .ok::<dto_analysis::InferenceWriteResult>("Validated (dry run) or applied")
        .error(
            409,
            "Stale `base_revision`, existing id or unconfirmed egress widening",
        )
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::PATCH,
            "/v1/inference/providers/{id}",
            "updateInferenceProvider",
            Access::admin(),
            h::inference::patch_provider,
        )
        .tag("inference")
        .summary("Change a provider (enable, endpoint, trust zone, credential reference, ...)")
        .describe(WIDEN)
        .param("id", "Provider id")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto_analysis::ProviderPatchRequest>()
        .ok::<dto_analysis::InferenceWriteResult>("Validated (dry run) or applied")
        .error(409, "Stale `base_revision` or unconfirmed egress widening")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::POST,
            "/v1/inference/providers/{id}/test",
            "testInferenceProvider",
            Access::admin(),
            h::inference::test_provider,
        )
        .tag("inference")
        .summary("Test connectivity and capabilities with synthetic input only")
        .describe(
            "Tests the saved provider, or a proposed `definition`. A proposed definition is \
                tested with the stored credential only when the saved configuration binds it \
                to the same endpoint; otherwise without it (`credential.use: withheld` with \
                the reason). `confirm_send_credential: true` sends it to the proposed endpoint \
                if that passes the full egress check (audited with the destination origin). \
                The test obeys the policy gate: a disabled or policy-excluded provider gets \
                health and discovery but no generation, with the reason.",
        )
        .param("id", "Provider id")
        .idempotency(Idempotency::None)
        .body::<dto_analysis::ProviderTestRequest>()
        .ok::<dto_analysis::ProviderTestResult>("Test result")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/roles",
            "listInferenceRoles",
            read,
            h::inference::list_roles,
        )
        .tag("inference")
        .summary("Role-to-model mappings with route status and coverage by classification")
        .ok::<dto_analysis::RoleList>("Roles")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::PUT,
            "/v1/inference/roles/{id}",
            "putInferenceRole",
            Access::admin(),
            h::inference::put_role,
        )
        .tag("inference")
        .summary("Replace a role mapping")
        .describe(
            "Role names starting with `sfd-esc-` are reserved for the roles SFD synthesises for \
                escalation stages and are refused. Changes that widen egress need \
                `confirm_egress_widening: true`.",
        )
        .param("id", "Role")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto_analysis::InferencePutRequest>()
        .ok::<dto_analysis::InferenceWriteResult>("Validated (dry run) or applied")
        .error(409, "Stale `base_revision` or unconfirmed egress widening")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/policies",
            "listInferencePolicies",
            read,
            h::inference::list_policies,
        )
        .tag("inference")
        .summary("Egress policies")
        .ok::<dto_analysis::NamedDefinitionList>("Policies")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::PUT,
            "/v1/inference/policies/{id}",
            "putInferencePolicy",
            Access::admin(),
            h::inference::put_policy,
        )
        .tag("inference")
        .summary("Replace an egress policy (administrator only)")
        .describe(WIDEN)
        .param("id", "Policy")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto_analysis::InferencePutRequest>()
        .ok::<dto_analysis::InferenceWriteResult>("Validated (dry run) or applied")
        .error(409, "Stale `base_revision` or unconfirmed egress widening")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/escalation-policies",
            "listEscalationPolicies",
            read,
            h::inference::list_escalation_policies,
        )
        .tag("inference")
        .summary("Escalation policies (stages, triggers, approval rules, budgets, rate limits)")
        .ok::<dto_analysis::NamedDefinitionList>("Escalation policies")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::PUT,
            "/v1/inference/escalation-policies/{id}",
            "putEscalationPolicy",
            Access::admin(),
            h::inference::put_escalation_policy,
        )
        .tag("inference")
        .summary("Replace an escalation policy (the runtime has one: `default`)")
        .describe(WIDEN)
        .param("id", "Escalation policy")
        .limit(CONFIG_BODY_LIMIT)
        .body::<dto_analysis::InferencePutRequest>()
        .ok::<dto_analysis::InferenceWriteResult>("Validated (dry run) or applied")
        .error(409, "Stale `base_revision` or unconfirmed egress widening")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::POST,
            "/v1/inference/validate",
            "validateInferenceChange",
            Access::admin(),
            h::inference::validate,
        )
        .tag("inference")
        .summary("Validate an inference change without applying it")
        .describe(WIDEN)
        .idempotency(Idempotency::None)
        .limit(CONFIG_BODY_LIMIT)
        .body::<crate::analysis::InferenceProposal>()
        .ok::<dto_analysis::InferenceWriteResult>("Validation report")
        .error(409, "Stale `base_revision`")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/config",
            "getInferenceConfig",
            read,
            h::inference::config,
        )
        .tag("inference")
        .summary("The active inference configuration revision and effective limits")
        .ok::<crate::analysis::InferenceConfigState>("Active configuration")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/usage",
            "getInferenceUsage",
            operator_read,
            h::inference::usage,
        )
        .tag("inference")
        .summary(
            "Usage by provider, role or model over time buckets, and hosted budget utilisation",
        )
        .query::<dto_analysis::UsageParams>()
        .ok::<dto_analysis::InferenceUsageResponse>("Aggregated usage")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::GET,
            "/v1/inference/health",
            "getInferenceHealth",
            operator_read,
            h::inference::health,
        )
        .tag("inference")
        .summary("Provider health and scheduler queue (aggregate)")
        .ok::<dto_analysis::InferenceHealthResponse>("Health")
        .error(501, NOT_AVAILABLE),
    ]
}

/// Knowledge sources, environment facts and case memory.
pub fn knowledge_routes() -> Vec<RouteDef> {
    use crate::dto_knowledge as dto;
    use Method as M;
    let read = Access::viewer(access::FINDINGS_READ);
    vec![
        RouteDef::new(
            M::GET,
            "/v1/knowledge/sources",
            "listKnowledgeSources",
            read,
            h::knowledge::sources,
        )
        .tag("knowledge")
        .summary("Knowledge sources: mode, classification ceiling, records, load time, last error")
        .describe(
            "Every configured source with its `mode` and `max_classification`, and any \
                dataset left in the store by a source that is no longer configured.",
        )
        .ok::<dto::KnowledgeSourceList>("Sources"),
        RouteDef::new(
            M::POST,
            "/v1/knowledge/sources/{id}/refresh",
            "refreshKnowledgeSource",
            Access::operator(),
            h::knowledge::refresh_source,
        )
        .tag("knowledge")
        .summary("Refresh one source's dataset now")
        .describe(
            "Loads the source's configured file or downloads its configured URL through the \
                source's own egress rules, exactly as the scheduled refresh does. Audited with \
                the caller as the actor.",
        )
        .param("id", "Source id")
        .ok::<crate::analysis::KnowledgeRefresh>("What the refresh did")
        .error(501, NOT_AVAILABLE),
        RouteDef::new(
            M::POST,
            "/v1/knowledge/facts",
            "createEnvironmentFact",
            Access::operator(),
            h::knowledge::create_fact,
        )
        .tag("knowledge")
        .summary("Add an environment fact (stored as confirmed)")
        .describe(
            "Audited with the caller as the author. A fact above the caller's clearance \
                cannot be written.",
        )
        .body::<dto::FactCreateRequest>()
        .created::<dto::EnvironmentFact>("The fact"),
        RouteDef::new(
            M::DELETE,
            "/v1/knowledge/facts/{id}",
            "removeEnvironmentFact",
            Access::operator(),
            h::knowledge::remove_fact,
        )
        .tag("knowledge")
        .summary("Remove an environment fact")
        .describe(
            "Audited with the caller as the actor. 404 also for a fact above the \
                caller's clearance.",
        )
        .param("id", "Fact id")
        .no_content("Removed"),
        RouteDef::new(
            M::GET,
            "/v1/incidents",
            "listIncidents",
            read,
            h::knowledge::incidents,
        )
        .tag("incidents")
        .summary("Incidents, most recent activity first")
        .describe(
            "An incident groups open findings that share an entity or an indicator within \
                the linking window (`incidents.window`), across packs. Its classification is \
                the highest of its members; incidents above the caller's clearance are not \
                listed. Linking never changes a finding.",
        )
        .page_only()
        .ok::<dto::IncidentPage>("Incidents"),
        RouteDef::new(
            M::GET,
            "/v1/incidents/{id}",
            "getIncident",
            read,
            h::knowledge::incident,
        )
        .tag("incidents")
        .summary("One incident with its member findings and why each was linked")
        .describe("404 also for an incident above the caller's clearance.")
        .param("id", "Incident id")
        .ok::<dto::IncidentDetail>("The incident"),
        RouteDef::new(
            M::GET,
            "/v1/knowledge/facts",
            "listEnvironmentFacts",
            read,
            h::knowledge::facts,
        )
        .tag("knowledge")
        .summary(
            "Environment facts, newest first: confirmed, proposed by a model stage, or rejected",
        )
        .describe(
            "A `proposed` fact is a model stage's proposal with its provenance \
                (investigation, stage, model). It is shown to no model and satisfies no rule \
                until an operator confirms it. Facts above the caller's clearance are not listed.",
        )
        .paged::<dto::FactListParams>()
        .ok::<dto::EnvironmentFactPage>("Facts"),
        RouteDef::new(
            M::POST,
            "/v1/knowledge/facts/{id}/confirm",
            "confirmEnvironmentFact",
            Access::operator(),
            h::knowledge::confirm_fact,
        )
        .tag("knowledge")
        .summary("Confirm a proposed fact: it becomes an environment fact")
        .describe(
            "Audited with the caller as the actor. 404 also for a fact above the \
                caller's clearance.",
        )
        .param("id", "Fact id")
        .body::<dto::FactConfirmRequest>()
        .ok::<dto::EnvironmentFact>("The confirmed fact")
        .error(409, "The fact is not `proposed` any more (`conflict`)"),
        RouteDef::new(
            M::POST,
            "/v1/knowledge/facts/{id}/reject",
            "rejectEnvironmentFact",
            Access::operator(),
            h::knowledge::reject_fact,
        )
        .tag("knowledge")
        .summary("Reject a proposed fact")
        .param("id", "Fact id")
        .ok::<dto::EnvironmentFact>("The rejected fact")
        .error(409, "The fact is not `proposed` any more (`conflict`)"),
        RouteDef::new(M::GET, "/v1/cases", "listCases", read, h::knowledge::cases)
            .tag("knowledge")
            .summary("Case memory, most recently updated first")
            .describe(
                "A case's weight is the operator's `verdict`. `model_conclusion` is a \
                model conclusion, unreviewed. Cases above the caller's clearance are not listed.",
            )
            .page_only()
            .ok::<dto::CasePage>("Cases"),
        RouteDef::new(
            M::GET,
            "/v1/cases/{id}",
            "getCase",
            read,
            h::knowledge::case,
        )
        .tag("knowledge")
        .summary("One case, by case id or finding id")
        .param("id", "Case id or finding id")
        .ok::<dto::Case>("The case"),
    ]
}
