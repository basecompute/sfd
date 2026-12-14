//! What the caller may do, for the dashboard to show or hide actions.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Serialize;
use utoipa::ToSchema;

use crate::access::{Access, Caller, Configured};
use crate::dto::Features;

/// Each permission: its field name and the operations it stands for.
pub const PERMISSIONS: &[(&str, &[&str])] = &[
    ("open_event_tail", &["tailEvents"]),
    ("approve_escalations", &["decideEscalation"]),
    (
        "triage_findings",
        &["updateFinding", "createFindingFeedback"],
    ),
    (
        "administer_configuration",
        &[
            "validateConfig",
            "rollbackConfig",
            "createSource",
            "updateSource",
            "createOutput",
            "updateOutput",
            "updatePack",
            "createMonitor",
            "updateMonitor",
            "putEgressPolicy",
        ],
    ),
    (
        "start_investigations",
        &["startInvestigation", "cancelInvestigation"],
    ),
    ("read_sources", &["listSources", "getSource"]),
    ("read_outputs", &["listOutputs", "getOutput"]),
    ("read_packs", &["listPacks", "getPack"]),
    (
        "read_inference_configuration",
        &["getInferenceConfig", "listInferenceProviders"],
    ),
    ("manage_users", &["listUsers", "createUser", "updateUser"]),
    (
        "manage_tokens",
        &["listTokens", "createToken", "revokeToken"],
    ),
    ("read_audit", &["listAudit"]),
    ("list_approval_queue", &["listPendingEscalations"]),
    ("retry_deliveries", &["retryDelivery"]),
    ("request_deeper_analysis", &["requestEscalation"]),
    ("run_synthetic_check", &["runSyntheticCheck"]),
    (
        "administer_inference",
        &[
            "registerInferenceProvider",
            "updateInferenceProvider",
            "testInferenceProvider",
            "putInferenceRole",
            "putInferencePolicy",
            "putEscalationPolicy",
            "validateInferenceChange",
        ],
    ),
    (
        "manage_monitors",
        &["createMonitor", "updateMonitor", "validateMonitor"],
    ),
    (
        "write_knowledge",
        &[
            "refreshKnowledgeSource",
            "createEnvironmentFact",
            "removeEnvironmentFact",
            "confirmEnvironmentFact",
            "rejectEnvironmentFact",
        ],
    ),
];

/// What this caller may do (see each field for the operations behind it). `true` only when
/// the caller may call every operation of the permission and the feature is available here;
/// computed from the same access table the server enforces.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct Permissions {
    /// Open the live event view (`tailEvents`).
    pub open_event_tail: bool,
    /// Approve or reject escalations (`decideEscalation`).
    pub approve_escalations: bool,
    /// Triage findings: status, assignment, notes and feedback (`updateFinding`,
    /// `createFindingFeedback`).
    pub triage_findings: bool,
    /// Change configuration: sources, outputs, packs, monitors, the egress policy
    /// (`putEgressPolicy`), validation and rollback.
    pub administer_configuration: bool,
    /// Start and cancel investigations (`startInvestigation`, `cancelInvestigation`).
    pub start_investigations: bool,
    /// Read sources (`listSources`, `getSource`).
    pub read_sources: bool,
    /// Read outputs (`listOutputs`, `getOutput`).
    pub read_outputs: bool,
    /// Read packs (`listPacks`, `getPack`).
    pub read_packs: bool,
    /// Read the inference configuration (`getInferenceConfig`, `listInferenceProviders`).
    pub read_inference_configuration: bool,
    /// List, create and change users (`listUsers`, `createUser`, `updateUser`).
    pub manage_users: bool,
    /// List, create and revoke service tokens.
    pub manage_tokens: bool,
    /// Read the audit log (`listAudit`).
    pub read_audit: bool,
    /// See the escalation approvals queue (`listPendingEscalations`).
    pub list_approval_queue: bool,
    /// Retry a failed delivery (`retryDelivery`).
    pub retry_deliveries: bool,
    /// Ask for deeper analysis of an investigation (`requestEscalation`).
    pub request_deeper_analysis: bool,
    /// Run the end-to-end synthetic check (`runSyntheticCheck`).
    pub run_synthetic_check: bool,
    /// Change the inference configuration: providers, roles, policies, escalation policies,
    /// provider tests and validation (`registerInferenceProvider`, `updateInferenceProvider`,
    /// `testInferenceProvider`, `putInferenceRole`, `putInferencePolicy`,
    /// `putEscalationPolicy`, `validateInferenceChange`).
    pub administer_inference: bool,
    /// Create, change and validate monitors (`createMonitor`, `updateMonitor`,
    /// `validateMonitor`).
    pub manage_monitors: bool,
    /// Change knowledge: refresh a source, add or remove an environment fact, confirm or
    /// reject a proposed fact (`refreshKnowledgeSource`, `createEnvironmentFact`,
    /// `removeEnvironmentFact`, `confirmEnvironmentFact`, `rejectEnvironmentFact`).
    pub write_knowledge: bool,
}

fn access_of(operation_id: &str) -> Access {
    static TABLE: OnceLock<HashMap<&'static str, Access>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        crate::routes::route_table()
            .into_iter()
            .map(|r| (r.operation_id, r.access))
            .collect()
    });
    *table
        .get(operation_id)
        .unwrap_or_else(|| panic!("permission names unknown operation {operation_id}"))
}

/// Whether `caller` may call `operation_id` (the middleware's decision).
pub fn may(caller: Caller<'_>, configured: Configured, operation_id: &str) -> bool {
    access_of(operation_id).allows(caller, configured)
}

fn available(name: &str, f: &Features) -> bool {
    match name {
        "open_event_tail" => f.event_tail,
        "approve_escalations" => f.escalations,
        "triage_findings" => f.findings,
        "administer_configuration" => f.configuration,
        "start_investigations" => f.investigations,
        "read_sources" => f.sources,
        "read_outputs" => f.outputs,
        "read_packs" => f.packs,
        "read_inference_configuration" => f.inference,
        "manage_users" => f.users,
        "manage_tokens" => f.tokens,
        "read_audit" => f.audit,
        "list_approval_queue" => f.escalations,
        "retry_deliveries" => f.deliveries,
        "request_deeper_analysis" => f.investigations,
        "run_synthetic_check" => true,
        "administer_inference" => f.inference,
        "manage_monitors" => f.monitors,
        "write_knowledge" => f.knowledge,
        other => panic!("unknown permission {other}"),
    }
}

/// The caller's permissions under `configured`, given the deployment's `features`.
pub fn compute(caller: Caller<'_>, configured: Configured, features: &Features) -> Permissions {
    let get = |name: &str| -> bool {
        let (_, ops) = PERMISSIONS
            .iter()
            .find(|(n, _)| *n == name)
            .expect("permission listed");
        available(name, features) && ops.iter().all(|op| may(caller, configured, op))
    };
    Permissions {
        open_event_tail: get("open_event_tail"),
        approve_escalations: get("approve_escalations"),
        triage_findings: get("triage_findings"),
        administer_configuration: get("administer_configuration"),
        start_investigations: get("start_investigations"),
        read_sources: get("read_sources"),
        read_outputs: get("read_outputs"),
        read_packs: get("read_packs"),
        read_inference_configuration: get("read_inference_configuration"),
        manage_users: get("manage_users"),
        manage_tokens: get("manage_tokens"),
        read_audit: get("read_audit"),
        list_approval_queue: get("list_approval_queue"),
        retry_deliveries: get("retry_deliveries"),
        request_deeper_analysis: get("request_deeper_analysis"),
        run_synthetic_check: get("run_synthetic_check"),
        administer_inference: get("administer_inference"),
        manage_monitors: get("manage_monitors"),
        write_knowledge: get("write_knowledge"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_permission_is_a_field_and_names_real_operations() {
        let v = serde_json::to_value(Permissions::default()).unwrap();
        let fields: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(fields.len(), PERMISSIONS.len());
        for (name, ops) in PERMISSIONS {
            assert!(v.get(*name).is_some(), "{name}");
            for op in *ops {
                let _ = access_of(op);
            }
        }
    }
}
