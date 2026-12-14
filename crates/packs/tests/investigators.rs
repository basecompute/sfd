//! Investigators: loading, grants, the administrator fit, prompt lint, and whether the
//! investigation orchestrator really enforces role and scope grants.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sfd_contracts::{CapabilityName, PackId};
use sfd_investigation::config::InvestigationsConfig;
use sfd_investigation::investigator::ResolvedInvestigator;
use sfd_investigation::query::{QueryRegistry, StateQueryProvider};
use sfd_packs::investigators::{FitStatus, InvestigationOffer};
use sfd_packs::triage::{
    EscalationSetup, InvestigationSetup, Script, ScriptStep, ScriptedResponses,
};
use sfd_packs::{DeploymentPolicy, ErrorKind, EvalOptions, PackErrors, PackSet, run_fixture};
use support::*;

const INVESTIGATOR: &str = "id: inv
version: 1.0.0
model_role: investigator
evidence:
  scopes: [sfd]
  capabilities: [entity_history]
instructions:
  prompt: triage.txt
";
const PROMPT: &str =
    "Weigh corroboration across independent signals. Abstain when the evidence is thin.\n";

fn files(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut f: BTreeMap<String, String> = monitor_pack_files(&[]).into_iter().collect();
    f.insert(
        "manifest.yaml".into(),
        manifest("test-pack", "").replace(
            "investigators: [compute-performance-investigation]",
            "investigators: [inv]",
        ),
    );
    f.remove("investigators/compute-performance-investigation.yaml");
    f.insert(
        "monitors/inference-throughput-degradation.yaml".into(),
        SPEC_MONITOR.replace(
            "workflow: compute-performance-investigation",
            "workflow: inv",
        ),
    );
    f.insert("investigators/inv.yaml".into(), INVESTIGATOR.into());
    f.insert("prompts/triage.txt".into(), PROMPT.into());
    for (k, v) in extra {
        if v.is_empty() {
            f.remove(*k);
        } else {
            f.insert(k.to_string(), v.to_string());
        }
    }
    f.into_iter().collect()
}

fn err(extra: &[(&str, &str)]) -> PackErrors {
    mem_pack(files(extra)).expect_err("expected rejection")
}

#[test]
fn an_investigator_named_by_a_monitor_loads_and_becomes_active() {
    let p = mem_pack(files(&[])).unwrap();
    let m = &p.plan().monitors[0];
    let inv = m.investigation.as_ref().unwrap();
    assert_eq!(inv.status, "active");
    assert_eq!(inv.workflow, "inv");
    let g = p.investigation_grant();
    assert_eq!(g.inference_roles, ["investigator"]);
    assert_eq!(g.evidence_scopes, ["sfd"]);
    assert!(g.investigators.contains_key("inv"));
    let r = g
        .by_finding_type
        .get(
            &"test-pack.inference-throughput-degradation"
                .parse()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(r.workflow, "inv");
    assert_eq!(r.model_role.as_deref(), Some("investigator"));
    let rep = &p.plan().investigators[0];
    assert_eq!(rep.handles.len(), 1);
    assert_eq!(rep.prompt.as_deref(), Some("triage.txt"));
    let caps = &p.manifest().capabilities;
    for name in ["inference", "evidence.query"] {
        let c = caps.iter().find(|c| c.capability.name == name).unwrap();
        assert_eq!(
            c.status,
            sfd_packs::manifest::CapabilityStatus::Enforced,
            "{name}"
        );
    }
}

#[test]
fn a_role_or_scope_the_manifest_does_not_grant_is_a_load_error_naming_both() {
    let e = err(&[(
        "investigators/inv.yaml",
        &INVESTIGATOR.replace("model_role: investigator", "model_role: planner"),
    )]);
    let x = e
        .iter()
        .find(|x| x.path.as_deref() == Some("model_role"))
        .expect("{e}");
    assert_eq!(x.kind, ErrorKind::Reference);
    assert!(
        x.message.contains("inv") && x.message.contains("planner"),
        "{x}"
    );
    let e = err(&[(
        "investigators/inv.yaml",
        &INVESTIGATOR.replace("scopes: [sfd]", "scopes: [sfd, metrics]"),
    )]);
    let x = e
        .iter()
        .find(|x| x.path.as_deref() == Some("evidence.scopes[1]"))
        .expect("{e}");
    assert!(
        x.message.contains("metrics") && x.message.contains("evidence.query: metrics"),
        "{x}"
    );
}

#[test]
fn every_investigator_is_referenced_and_every_reference_resolves() {
    let e = err(&[(
        "monitors/inference-throughput-degradation.yaml",
        SPEC_MONITOR,
    )]);
    assert!(
        e.iter()
            .any(|x| x.path.as_deref() == Some("investigate.workflow")
                && x.message.contains("compute-performance-investigation")),
        "{e}"
    );
    assert!(
        e.iter()
            .any(|x| x.file.as_deref() == Some("investigators/inv.yaml")
                && x.message.contains("not referenced")),
        "{e}"
    );
    let e = err(&[("investigators/inv.yaml", "")]);
    assert!(
        e.iter().any(|x| x.message.contains("does not exist")),
        "{e}"
    );
    let e = err(&[(
        "investigators/other.yaml",
        &INVESTIGATOR.replace("id: inv", "id: other"),
    )]);
    assert!(e.iter().any(|x| x.message.contains("not listed")), "{e}");
    let e = err(&[("prompts/spare.txt", PROMPT)]);
    assert!(
        e.iter()
            .any(|x| x.file.as_deref() == Some("prompts/spare.txt")),
        "{e}"
    );
    let e = err(&[("prompts/run.sh", "echo")]);
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.file.as_deref() == Some("prompts/run.sh")),
        "{e}"
    );
}

#[test]
fn prompts_are_linted() {
    for (bad, why) in [
        ("Check https://intranet.example for context.\n", "URL"),
        ("Prefer the Llama model when unsure.\n", "provider or model"),
        ("Escalate to the hosted route.\n", "steer"),
        ("Host 10.0.0.13 is usually fine.\n", "IP address"),
        ("password: hunter2\n", "credential"),
        ("Hello {{entity}}\n", "template"),
    ] {
        let e = err(&[("prompts/triage.txt", bad)]);
        let x = e
            .iter()
            .find(|x| x.file.as_deref() == Some("prompts/triage.txt"))
            .unwrap_or_else(|| panic!("{bad}: {e}"));
        assert!(x.message.contains(why), "{bad}: {x}");
    }
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        for (path, text) in p.files().iter().filter(|(p, _)| p.starts_with("prompts/")) {
            assert!(
                sfd_packs::investigators::lint_prompt(text).is_empty(),
                "{path}"
            );
        }
    }
}

#[test]
fn the_compiled_set_exposes_grants_and_the_administrator_fit() {
    let mut set = PackSet::new();
    for p in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        set.insert(must_load(p)).unwrap();
    }
    let enabled: BTreeSet<PackId> = set.ids().into_iter().collect();
    let kinds = set
        .iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect();
    let mut d =
        DeploymentPolicy::permissive(["webhook".parse().unwrap(), "slack".parse().unwrap()]);
    d.routes
        .push(sfd_findings::SinkRoute::all("webhook".parse().unwrap()));
    let c = set.compile(&enabled, &d, &kinds).unwrap();
    assert_eq!(c.investigator_grants.len(), 3);
    let invs = c.investigators();
    let sel = invs
        .select(
            &"compute-infrastructure".parse().unwrap(),
            &"compute.inference_throughput_degradation".parse().unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(sel.definition.id, "compute-performance-investigation");
    let sel = invs
        .select(
            &"network-security".parse().unwrap(),
            &"security.suspected_beaconing".parse().unwrap(),
            false,
        )
        .unwrap();
    assert_eq!(
        sel.definition.id, "network-incident-investigator",
        "the pack default"
    );

    let sfd: BTreeSet<CapabilityName> = sfd_investigation::query::builtin_capability_names()
        .into_iter()
        .collect();
    let offer = InvestigationOffer {
        roles: ["investigator".to_string()].into_iter().collect(),
        initial_role: Some("classifier".into()),
        scopes: [("sfd".to_string(), sfd)].into_iter().collect(),
    };
    let fit = c.investigation_fit(&offer);
    assert_eq!(fit.len(), 3);
    let compute = fit
        .iter()
        .find(|f| f.pack_id.as_str() == "compute-infrastructure")
        .unwrap();
    assert!(
        compute
            .scopes
            .contains(&("metrics".into(), FitStatus::Missing))
    );
    assert_eq!(compute.capabilities_missing.len(), 2);
    assert!(
        compute
            .problems
            .iter()
            .any(|p| p.contains("evidence scope `metrics`")),
        "{:?}",
        compute.problems
    );
    let net = fit
        .iter()
        .find(|f| f.pack_id.as_str() == "network-security")
        .unwrap();
    assert!(net.problems.is_empty(), "{:?}", net.problems);
    let none = c.investigation_fit(&InvestigationOffer::default());
    assert!(
        none.iter()
            .all(|f| f.roles.iter().any(|(_, s)| *s == FitStatus::Missing))
    );
}

#[tokio::test]
async fn the_orchestrator_enforces_role_and_scope_grants() {
    let compute = must_load("compute-infrastructure");
    let mut grant = compute.investigation_grant().clone();
    grant.evidence_scopes.retain(|s| s != "metrics");
    let def = grant.investigators["compute-performance-investigation"].clone();
    let full_grant = compute.investigation_grant();
    let e = ResolvedInvestigator::resolve(
        &def,
        Some(full_grant),
        &InvestigationsConfig::default(),
        "classifier",
        None,
    )
    .unwrap_err()
    .to_string();
    assert!(
        e.contains("investigations.pack_scopes") && e.contains("metrics"),
        "{e}"
    );
    let mut admin = InvestigationsConfig::default();
    admin.pack_scopes.insert(
        "compute-infrastructure".into(),
        vec!["sfd".into(), "metrics".into()],
    );
    let e =
        ResolvedInvestigator::resolve(&def, Some(&grant), &admin, "classifier", None).unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("compute-performance-investigation")
            && text.contains("evidence.query: metrics"),
        "{text}"
    );
    let mut no_sfd = compute.investigation_grant().clone();
    no_sfd.evidence_scopes.retain(|s| s != "sfd");
    let e = ResolvedInvestigator::resolve(&def, Some(&no_sfd), &admin, "classifier", None)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("compute-performance-investigation") && e.contains("evidence.query: sfd"),
        "{e}"
    );
    let clock = sfd_contracts::ManualClock::new(
        chrono::DateTime::from_timestamp(1_796_083_200, 0).unwrap(),
    );
    let shared: sfd_contracts::SharedClock = Arc::new(clock);
    let store = sfd_state::Store::open_temporary(shared.clone())
        .await
        .unwrap();
    let tenant = sfd_contracts::TenantId::new("fixture").unwrap();
    let registry = QueryRegistry::with_builtin(
        StateQueryProvider::new(store, tenant, shared),
        vec![Arc::new(MetricsStub)],
    );
    let full = compute.investigation_grant();
    let r = ResolvedInvestigator::resolve(&def, Some(full), &admin, "classifier", None).unwrap();
    assert_eq!(r.scopes, ["metrics", "sfd"]);
    let allowed: Vec<String> = registry
        .allowed(&r, &admin.query)
        .await
        .iter()
        .map(|o| o.capability.name.to_string())
        .collect();
    assert!(allowed.contains(&"metric_range".to_string()), "{allowed:?}");
    assert!(
        allowed.contains(&"entity_history".to_string()),
        "{allowed:?}"
    );
    let mut sfd_only = def.clone();
    sfd_only.evidence.scopes = vec!["sfd".into()];
    let r =
        ResolvedInvestigator::resolve(&sfd_only, Some(full), &admin, "classifier", None).unwrap();
    let allowed = registry.allowed(&r, &admin.query).await;
    assert!(
        !allowed
            .iter()
            .any(|o| o.capability.name.as_str().starts_with("metric_")),
        "a scope the definition does not list is never offered"
    );

    let mut no_roles = full.clone();
    no_roles.inference_roles.clear();
    let e = ResolvedInvestigator::resolve(&def, Some(&no_roles), &admin, "classifier", None)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("compute-performance-investigation") && e.contains("inference: investigator"),
        "{e}"
    );
    let mut own = def.clone();
    own.model_role = None;
    let e = ResolvedInvestigator::resolve(&own, Some(&no_roles), &admin, "classifier", None)
        .unwrap_err()
        .to_string();
    assert!(e.contains("inference: classifier"), "{e}");
    let no_role = INVESTIGATOR.replace("model_role: investigator\n", "");
    let errs = err(&[("investigators/inv.yaml", no_role.as_str())]);
    assert!(
        errs.0
            .iter()
            .any(|e| e.message.contains("has no model_role")),
        "{errs:?}"
    );
}

/// A query source serving scope `metrics` (never queried here).
struct MetricsStub;

#[async_trait::async_trait]
impl sfd_plugins::query::QueryProvider for MetricsStub {
    fn id(&self) -> &sfd_contracts::SourceId {
        static ID: std::sync::OnceLock<sfd_contracts::SourceId> = std::sync::OnceLock::new();
        ID.get_or_init(|| sfd_contracts::SourceId::new("metrics-stub").unwrap())
    }
    async fn capabilities(&self) -> Vec<sfd_plugins::query::QueryCapability> {
        ["metric_range", "metric_latest"]
            .iter()
            .map(|n| sfd_plugins::query::QueryCapability {
                name: CapabilityName::new(*n).unwrap(),
                scope: "metrics".into(),
                description: "stub".into(),
                params_schema: serde_json::json!({"type": "object"}),
                max_lookback_seconds: 3600,
                max_rows: 10,
                classification: sfd_contracts::Classification::Internal,
            })
            .collect()
    }
    async fn query(
        &self,
        _: &sfd_plugins::query::QueryRequest,
    ) -> Result<sfd_plugins::query::QueryResult, sfd_plugins::query::QueryError> {
        Err(sfd_plugins::query::QueryError::Rejected("stub".into()))
    }
}

async fn hosted(
    pack: &sfd_packs::LoadedPack,
    fixture: &str,
    finding_type: &str,
    steps: Vec<ScriptStep>,
) -> sfd_packs::FixtureRun {
    let mut responses = ScriptedResponses::default();
    responses.scripts.push(Script {
        finding_type: finding_type.into(),
        entity: None,
        model: None,
        steps,
        repeat_last: false,
    });
    let opts = EvalOptions {
        investigation: Some(InvestigationSetup {
            escalation: EscalationSetup::AllLocal,
            responses,
            settle: None,
            inference: None,
        }),
        ..EvalOptions::default()
    };
    run_fixture(pack, fixture, &opts).await.unwrap()
}

fn investigation_of<'a>(
    run: &'a sfd_packs::FixtureRun,
    finding_type: &str,
) -> &'a serde_json::Value {
    let f = run
        .finding_documents
        .iter()
        .find(|f| f.finding_type.as_str() == finding_type)
        .unwrap();
    run.investigation
        .as_ref()
        .unwrap()
        .investigations
        .iter()
        .find(|v| v["finding_id"] == serde_json::json!(f.finding_id))
        .unwrap()
}

#[tokio::test]
async fn a_model_cannot_reach_a_scope_its_pack_was_not_granted() {
    let ai = must_load("ai-operations");
    let run = hosted(
        &ai,
        "tool-call-loop",
        "ai.tool_failure_burst",
        vec![
            ScriptStep::Decision(serde_json::json!({
                "decision": "gather_evidence", "uncertainty": "medium",
                "reason_summary": "Need the node metrics.",
                "evidence_requests": [{"capability": "metric_range", "reason": "check load"}]
            })),
            ScriptStep::Decision(serde_json::json!({
                "decision": "dismiss", "uncertainty": "low", "reason_summary": "Transient."
            })),
        ],
    )
    .await;
    let inv = run.investigation.as_ref().unwrap();
    let first = &inv.request_texts[0];
    assert!(
        !first.contains("metric_range"),
        "the ungranted capability was offered"
    );
    let v = investigation_of(&run, "ai.tool_failure_burst");
    let q: Vec<&serde_json::Value> = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["kind"] == "evidence_query")
        .collect();
    assert_eq!(q.len(), 1, "{v:#}");
    assert_eq!(q[0]["outcome"], "denied", "{v:#}");
}

#[tokio::test]
async fn a_granted_scope_is_offered_with_the_prometheus_capabilities() {
    // compute-infrastructure grants `metrics`: the Prometheus built-ins are offered to its
    // investigator (scripts never run them, so nothing touches the network).
    let compute = must_load("compute-infrastructure");
    let probe = run_fixture(&compute, "throughput-degradation", &EvalOptions::default())
        .await
        .unwrap();
    let ft = probe.finding_documents[0].finding_type.to_string();
    let run = hosted(
        &compute,
        "throughput-degradation",
        &ft,
        vec![ScriptStep::Decision(serde_json::json!({
            "decision": "dismiss", "uncertainty": "low", "reason_summary": "Transient."
        }))],
    )
    .await;
    let first = &run.investigation.as_ref().unwrap().request_texts[0];
    assert!(first.contains("metric_range") && first.contains("metric_latest"));
    assert!(first.contains("entity_history"));
    assert!(first.contains("Whether the throughput drop is explained by demand"));
}

#[tokio::test]
async fn every_investigation_of_the_mandatory_dns_finding_has_a_reason() {
    let net = must_load("network-security");
    let ev = net
        .evaluations()
        .iter()
        .find(|e| e.fixture == "dns-tunnel" && e.investigation.is_some())
        .unwrap();
    let inv = ev.investigation.as_ref().unwrap();
    let case = &inv.cases[0];
    let opts = EvalOptions {
        investigation: Some(case.setup(inv.escalation)),
        ..EvalOptions::default()
    };
    let run = run_fixture(&net, "dns-tunnel", &opts).await.unwrap();
    let i = run.investigation.as_ref().unwrap();
    for v in i.trace["investigations"].as_array().unwrap() {
        println!(
            "INVESTIGATION {} trigger {} priority {} mandatory {} created {} outcome {}",
            v["investigation_id"],
            v["trigger"],
            v["priority"],
            v["mandatory"],
            v["created_at"],
            v["outcome"]
        );
        for s in v["steps"].as_array().unwrap() {
            println!(
                "  step {} {} {} at {} : {}",
                s["seq"], s["kind"], s["outcome"], s["started_at"], s["detail"]
            );
        }
    }
    for (fid, f) in i.trace["findings"].as_object().unwrap() {
        for r in f["revisions"].as_array().unwrap() {
            println!(
                "REVISION {fid} {} at {} : {}",
                r["revision"], r["revised_at"], r["change"]
            );
        }
    }
    let r = sfd_packs::triage::check_case(case, &run);
    for a in &r.investigations {
        println!("WHY {}: {}", a.investigation_id, a.reason);
    }
    assert!(r.passed, "{:#?}", r.failures);
    assert!(!r.investigations.is_empty());
    assert!(r.investigations[0].reason.starts_with("finding created"));
    for a in &r.investigations[1..] {
        assert!(
            a.mandatory && a.reason.contains("by a mandatory observation"),
            "{a:?}"
        );
    }
}

#[tokio::test]
async fn a_fixture_run_can_keep_its_store_and_host_a_caller_built_gateway() {
    use sfd_inference::Capability;
    use sfd_inference::mock::{MockProvider, MockReply};
    use sfd_packs::triage::{HostedInference, InferenceOverride};

    let ai = must_load("ai-operations");
    let mock = Arc::new(
        MockProvider::new(sfd_contracts::ProviderId::new("local").unwrap()).with_model(
            "small",
            [
                Capability::Generation,
                Capability::StructuredOutput,
                Capability::ToolCalling,
            ],
            Some(200_000),
        ),
    );
    for _ in 0..64 {
        mock.push_reply(MockReply::json(serde_json::json!({
            "decision": "abstain", "uncertainty": "unknown", "reason_summary": "caller-built"
        })));
    }
    let m = mock.clone();
    let factory: sfd_packs::triage::InferenceFactory = Arc::new(move |ctx| {
        let m = m.clone();
        Box::pin(async move {
            let mut inference = sfd_inference::config::InferenceConfig::from_yaml(
                "providers:\n  local: {type: superfluid, endpoint: 'http://local.test:8453', trust_zone: local, enabled: true}\nroles:\n  classifier: {primary: {provider: local, model: small}, requires: [generation, structured-output]}\n  investigator: {primary: {provider: local, model: small}, requires: [generation, structured-output]}\npolicies:\n  default: {allowed_providers: [local], allow_external: false}\nbudgets: {}\n",
            )
            .map_err(|e| e.to_string())?;
            inference.escalation = Some(serde_json::json!({"enabled": false}));
            let escalation =
                sfd_investigation::config::EscalationConfig::from_inference(&inference)
                    .map_err(|e| e.to_string())?;
            escalation
                .prepare_inference(&mut inference)
                .map_err(|es| format!("{es:?}"))?;
            let egress = sfd_packs::triage::test_egress_guard()?;
            let (gateway, _) = sfd_inference::gateway::InferenceGateway::builder(
                sfd_inference::gateway::GatewayDeps {
                    tenant: ctx.tenant.clone(),
                    store: ctx.store.clone(),
                    clock: ctx.clock.clone(),
                    egress,
                    secrets: Arc::new(sfd_connectors::InMemorySecretResolver::new()),
                    monotonic: Arc::new(sfd_inference::budget::TokioMonotonic::new()),
                },
            )
            .provider_override("local", m as Arc<dyn sfd_inference::InferenceProvider>)
            .build(
                inference.clone(),
                sfd_contracts::ConfigRevision::new("caller").unwrap(),
            )
            .await
            .map_err(|e| e.to_string())?;
            gateway.recover().await.map_err(|e| e.to_string())?;
            Ok(HostedInference {
                gateway,
                inference,
                escalation,
                network: sfd_connectors::NetworkMode::LocalOnly,
                query_providers: Some(Vec::new()),
                investigations: None,
            })
        })
    });
    let opts = EvalOptions {
        investigation: Some(InvestigationSetup {
            escalation: EscalationSetup::Disabled,
            responses: ScriptedResponses::default(),
            settle: None,
            inference: Some(InferenceOverride::new("caller-mock", factory)),
        }),
        ..EvalOptions::default()
    };
    let (run, sandbox) = sfd_packs::run_fixture_kept(&ai, "tool-call-loop", &opts)
        .await
        .unwrap();
    let inv = run.investigation.as_ref().unwrap();
    assert!(inv.calls.is_empty());
    assert!(mock.received_count() > 0);
    assert!(!inv.investigations.is_empty());
    {
        let mut c = sandbox.store().read().await.unwrap();
        for f in &run.finding_documents {
            let stored = sfd_state::Findings::get(&mut c, sandbox.tenant(), &f.finding_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.finding_id, f.finding_id);
        }
        let obs = sfd_state::Observations::list(
            &mut c,
            sandbox.tenant(),
            chrono::DateTime::from_timestamp(0, 0).unwrap(),
            sandbox.clock().now() + chrono::Duration::days(1),
            None,
            10,
        )
        .await
        .unwrap();
        assert!(!obs.items.is_empty());
    }
    sandbox.close().await.unwrap();
}

#[test]
fn an_investigator_reads_only_signals_its_pack_produces_and_needs_the_sfd_scope() {
    let with = |signal: &str, scopes: &str| {
        INVESTIGATOR.replace("  scopes: [sfd]\n", &format!("  scopes: {scopes}\n"))
            + &format!(
                "packet:\n  include_entity_observations:\n    signals: [{signal}]\n    within: 30m\nrecommend:\n  escalate_when:\n    - related_signal_within:\n        signals: [{signal}]\n        within: 30m\n"
            )
    };
    let ok = with("test-pack.inference-throughput-degradation", "[sfd]");
    mem_pack(files(&[("investigators/inv.yaml", ok.as_str())])).unwrap();
    // A signal of this pack's namespace that nothing produces: refused (it could never match).
    let typo = with("test-pack.inference-throughput-degradaton", "[sfd]");
    let errs = err(&[("investigators/inv.yaml", typo.as_str())]);
    assert!(
        errs.0
            .iter()
            .any(|e| e.message.contains("no component of this pack produces")),
        "{errs:?}"
    );
    let no_sfd = with("test-pack.inference-throughput-degradation", "[]")
        .replace("  capabilities: [entity_history]\n", "  capabilities: []\n");
    let errs = err(&[("investigators/inv.yaml", no_sfd.as_str())]);
    assert!(
        errs.0
            .iter()
            .any(|e| e.message.contains("evidence scope `sfd`")),
        "{errs:?}"
    );
}

#[test]
fn a_pack_cannot_name_a_reserved_role() {
    let manifest_role = err(&[(
        "manifest.yaml",
        &manifest("test-pack", "")
            .replace(
                "investigators: [compute-performance-investigation]",
                "investigators: [inv]",
            )
            .replace("inference: investigator", "inference: sfd-esc-frontier"),
    )]);
    assert!(
        manifest_role
            .0
            .iter()
            .any(|e| e.message.contains("is reserved")),
        "{manifest_role:?}"
    );
    let inv_role = err(&[(
        "investigators/inv.yaml",
        &INVESTIGATOR.replace("model_role: investigator", "model_role: sfd-esc-frontier"),
    )]);
    assert!(
        inv_role
            .0
            .iter()
            .any(|e| e.message.contains("reserved role")),
        "{inv_role:?}"
    );
    let monitor_role = err(&[(
        "monitors/inference-throughput-degradation.yaml",
        &SPEC_MONITOR
            .replace(
                "workflow: compute-performance-investigation",
                "workflow: inv",
            )
            .replace("model_role: investigator", "model_role: sfd-esc-frontier"),
    )]);
    assert!(
        monitor_role
            .0
            .iter()
            .any(|e| e.message.contains("is reserved")),
        "{monitor_role:?}"
    );
}

#[test]
fn a_pack_cannot_ship_an_investigator_in_the_reserved_namespace() {
    let e = err(&[
        ("investigators/inv.yaml", ""),
        (
            "investigators/sfd-evil.yaml",
            &INVESTIGATOR.replace("id: inv", "id: sfd-evil"),
        ),
        (
            "manifest.yaml",
            &manifest("test-pack", "").replace(
                "investigators: [compute-performance-investigation]",
                "investigators: [sfd-evil]",
            ),
        ),
        (
            "monitors/inference-throughput-degradation.yaml",
            &SPEC_MONITOR.replace(
                "workflow: compute-performance-investigation",
                "workflow: sfd-evil",
            ),
        ),
    ]);
    let hit =
        e.0.iter()
            .find(|x| x.file.as_deref() == Some("investigators/sfd-evil.yaml"))
            .unwrap_or_else(|| panic!("{e:?}"));
    assert_eq!(hit.pack.as_deref(), Some("test-pack"), "{hit:?}");
    assert!(hit.message.contains("reserved"), "{hit:?}");
}
