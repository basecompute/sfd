//! Manifest and monitor parsing: precise errors for each failure class.

mod support;

use sfd_packs::{ErrorKind, PackError, PackErrors};
use support::*;

fn errs(extra: &[(&str, &str)]) -> PackErrors {
    match mem_pack(monitor_pack_files(extra)) {
        Ok(_) => panic!("expected the pack to be rejected"),
        Err(e) => e,
    }
}

fn find<'a>(e: &'a PackErrors, kind: ErrorKind, file: &str) -> &'a PackError {
    e.iter()
        .find(|x| x.kind == kind && x.file.as_deref() == Some(file))
        .unwrap_or_else(|| panic!("no {kind:?} error in {file}: {e}"))
}

fn with_manifest(f: impl Fn(String) -> String) -> Vec<(String, String)> {
    let m = f(manifest("test-pack", ""));
    let mut files = monitor_pack_files(&[]);
    files.retain(|(k, _)| k != "manifest.yaml");
    files.push(("manifest.yaml".into(), m));
    files
}

fn manifest_err(f: impl Fn(String) -> String) -> PackErrors {
    match mem_pack(with_manifest(f)) {
        Ok(_) => panic!("expected rejection"),
        Err(e) => e,
    }
}

#[test]
fn the_baseline_test_pack_loads() {
    let p = mem_pack(monitor_pack_files(&[])).unwrap();
    assert_eq!(p.id().as_str(), "test-pack");
}

#[test]
fn manifest_unknown_key_is_a_schema_error_with_line() {
    let e = manifest_err(|m| m + "colour: blue\n");
    let x = find(&e, ErrorKind::Schema, "manifest.yaml");
    assert!(x.message.contains("unknown field `colour`"), "{x}");
    assert!(x.line.is_some(), "{x}");
    assert_eq!(x.pack.as_deref(), Some("test-pack"));
}

#[test]
fn manifest_syntax_error_has_line_and_column() {
    let e = manifest_err(|m| m + "bad: [unclosed\n");
    let x = find(&e, ErrorKind::Syntax, "manifest.yaml");
    assert!(x.line.is_some() && x.column.is_some(), "{x}");
}

#[test]
fn manifest_version_must_be_semver() {
    let e = manifest_err(|m| m.replace("version: 1.0.0", "version: '1.0'"));
    let x = find(&e, ErrorKind::Invalid, "manifest.yaml");
    assert_eq!(x.path.as_deref(), Some("version"));
}

#[test]
fn incompatible_runtime_contract_is_rejected_clearly() {
    let e = manifest_err(|m| m.replace("'1.x'", "'2.x'"));
    let x = find(&e, ErrorKind::Incompatible, "manifest.yaml");
    assert_eq!(x.path.as_deref(), Some("runtime_contract"));
    assert!(x.message.contains("this build provides 1.0.0"), "{x}");
    let e = manifest_err(|m| m.replace("'1.x'", "'one'"));
    assert_eq!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .path
            .as_deref(),
        Some("runtime_contract")
    );
}

#[test]
fn capabilities_are_checked_against_the_known_set() {
    let e = manifest_err(|m| m.replace("[finding.emit,", "[network.raw_socket, finding.emit,"));
    let x = find(&e, ErrorKind::Invalid, "manifest.yaml");
    assert_eq!(x.path.as_deref(), Some("capabilities[0]"));
    assert!(x.message.contains("unknown capability"), "{x}");
    let e = manifest_err(|m| {
        m.replace(
            "[finding.emit,",
            "[{state.read_write: other-pack}, finding.emit,",
        )
    });
    assert!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .message
            .contains("own state namespace")
    );
    let e = manifest_err(|m| m.replace("[finding.emit,", "[finding.emit, finding.emit,"));
    assert!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .message
            .contains("twice")
    );
}

#[test]
fn capability_reports_say_how_each_grant_is_enforced() {
    let p = mem_pack(monitor_pack_files(&[])).unwrap();
    let inf = p
        .manifest()
        .capabilities
        .iter()
        .find(|c| c.capability.name == "inference")
        .unwrap();
    assert_eq!(inf.status, sfd_packs::manifest::CapabilityStatus::Enforced);
    assert!(
        inf.note
            .contains("the deployment's initial triage role included"),
        "{}",
        inf.note
    );
    let emit = p
        .plan()
        .capabilities
        .iter()
        .find(|c| c.capability.name == "finding.emit")
        .unwrap();
    assert_eq!(emit.status, sfd_packs::manifest::CapabilityStatus::Enforced);
}

#[test]
fn display_metadata_is_plain_bounded_data() {
    let e = manifest_err(|m| m + "display: {label: \"<script>alert(1)</script>\"}\n");
    let x = find(&e, ErrorKind::Invalid, "manifest.yaml");
    assert_eq!(x.path.as_deref(), Some("display.label"));
    let e =
        manifest_err(|m| m + "display: {label: Ok, charts: [{type: webgl_shader, title: x}]}\n");
    assert!(
        find(&e, ErrorKind::Schema, "manifest.yaml")
            .message
            .contains("unknown variant")
    );
    let long = "x".repeat(200);
    let e = manifest_err(|m| m + &format!("display: {{label: {long}}}\n"));
    assert!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .message
            .contains("longer than")
    );
    let e = manifest_err(|m| m + "display: {label: Ok, entity_types: {robot: Robot}}\n");
    assert_eq!(
        find(&e, ErrorKind::Reference, "manifest.yaml")
            .path
            .as_deref(),
        Some("display.entity_types.robot")
    );
}

#[test]
fn attack_mappings_are_validated_documentation() {
    let e = manifest_err(|m| {
        m + "attack: [{technique: TX99, components: [inference-throughput-degradation]}]\n"
    });
    assert_eq!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .path
            .as_deref(),
        Some("attack[0].technique")
    );
    let e = manifest_err(|m| m + "attack: [{technique: T1499, components: [nope]}]\n");
    assert_eq!(
        find(&e, ErrorKind::Reference, "manifest.yaml")
            .path
            .as_deref(),
        Some("attack[0].components[0]")
    );
}

#[test]
fn ids_reserve_the_double_hyphen() {
    let e = manifest_err(|m| m.replace("id: test-pack", "id: test--pack"));
    assert!(
        find(&e, ErrorKind::Invalid, "manifest.yaml")
            .message
            .contains("--")
    );
}

#[test]
fn components_must_match_files() {
    let e = manifest_err(|m| {
        m.replace(
            "monitors: [inference-throughput-degradation]",
            "monitors: []",
        )
    });
    let x = find(&e, ErrorKind::Reference, "manifest.yaml");
    assert_eq!(x.path.as_deref(), Some("components.monitors"));
    assert!(x.message.contains("not listed"), "{x}");
}

#[test]
fn readme_is_required() {
    let mut files = monitor_pack_files(&[]);
    files.retain(|(k, _)| k != "README.md");
    let e = mem_pack(files).unwrap_err();
    find(&e, ErrorKind::Path, "README.md");
}

const M: &str = "monitors/inference-throughput-degradation.yaml";

fn monitor_err(text: &str) -> PackErrors {
    errs(&[(M, text)])
}

#[test]
fn monitor_unknown_top_level_key() {
    let e = monitor_err(&format!("{SPEC_MONITOR}schedule: hourly\n"));
    let x = find(&e, ErrorKind::Schema, M);
    assert!(x.message.contains("unknown field `schedule`"), "{x}");
    assert!(x.line.is_some());
}

#[test]
fn monitor_unknown_detector() {
    let e = monitor_err(
        &SPEC_MONITOR.replace("detector: baseline-deviation", "detector: crystal-ball"),
    );
    assert_eq!(
        find(&e, ErrorKind::Reference, M).path.as_deref(),
        Some("trigger.detector")
    );
    let e =
        monitor_err(&SPEC_MONITOR.replace("detector: request-load-stable", "detector: load-ok"));
    assert_eq!(
        find(&e, ErrorKind::Reference, M).path.as_deref(),
        Some("conditions[0].detector")
    );
}

#[test]
fn monitor_bad_detector_parameter_names_the_field() {
    let e = monitor_err(&SPEC_MONITOR.replace("relative_drop: 0.30", "relative_drop: -1"));
    let x = find(&e, ErrorKind::Invalid, M);
    assert_eq!(x.path.as_deref(), Some("trigger.relative_drop"), "{x}");
    let e = monitor_err(
        &SPEC_MONITOR.replace("sustained_for: 10m", "sustained_for: 10m\n  colour: red"),
    );
    assert_eq!(
        find(&e, ErrorKind::Invalid, M).path.as_deref(),
        Some("trigger.colour")
    );
    let e = monitor_err(&SPEC_MONITOR.replace("window: 15m", "window: fifteen"));
    assert_eq!(
        find(&e, ErrorKind::Invalid, M).path.as_deref(),
        Some("trigger.window")
    );
}

#[test]
fn monitor_trigger_cannot_be_a_condition_and_conditions_must_be() {
    let e = monitor_err(&SPEC_MONITOR.replace(
        "detector: baseline-deviation",
        "detector: stability\n  tolerance: 0.1",
    ));
    assert!(
        find(&e, ErrorKind::Invalid, M)
            .message
            .contains("condition type")
    );
    let e = monitor_err(&SPEC_MONITOR.replace(
        "detector: request-load-stable\n    tolerance: 0.10",
        "detector: threshold\n    above: 5",
    ));
    assert_eq!(
        find(&e, ErrorKind::Invalid, M).path.as_deref(),
        Some("conditions[0].detector")
    );
}

#[test]
fn monitor_condition_must_share_the_trigger_window() {
    let e =
        monitor_err(&SPEC_MONITOR.replace("tolerance: 0.10", "tolerance: 0.10\n    window: 5m"));
    let x = find(&e, ErrorKind::Invalid, M);
    assert_eq!(x.path.as_deref(), Some("conditions[0].window"));
    let ok = SPEC_MONITOR.replace("tolerance: 0.10", "tolerance: 0.10\n    window: 15m");
    mem_pack(monitor_pack_files(&[(M, &ok)])).unwrap();
}

#[test]
fn monitor_requires_must_match_what_it_consumes() {
    let e = monitor_err(&SPEC_MONITOR.replace("  - inference.request_rate\n", ""));
    let x = find(&e, ErrorKind::Invalid, M);
    assert_eq!(x.path.as_deref(), Some("requires"));
    assert!(x.message.contains("inference.request_rate"), "{x}");
}

#[test]
fn monitor_model_role_needs_the_capability() {
    let e = monitor_err(&SPEC_MONITOR.replace("model_role: investigator", "model_role: planner"));
    assert_eq!(
        find(&e, ErrorKind::Reference, M).path.as_deref(),
        Some("investigate.model_role")
    );
}

#[test]
fn monitor_scope_entity_type_must_be_declared() {
    let e = monitor_err(&SPEC_MONITOR.replace("entity_type: inference_node", "entity_type: robot"));
    assert_eq!(
        find(&e, ErrorKind::Reference, M).path.as_deref(),
        Some("scope.entity_type")
    );
}

#[test]
fn monitor_id_must_match_file_and_severity_vocabulary_is_fixed() {
    let e = monitor_err(&SPEC_MONITOR.replace("id: inference-throughput-degradation", "id: other"));
    assert_eq!(find(&e, ErrorKind::Invalid, M).path.as_deref(), Some("id"));
    let e = monitor_err(&SPEC_MONITOR.replace("severity: medium", "severity: warning"));
    assert_eq!(
        find(&e, ErrorKind::Schema, M).path.as_deref(),
        Some("route.severity")
    );
}

#[test]
fn policy_files_use_the_findings_formats_with_namespacing() {
    let extra = |m: String| {
        m.replace(
            "monitors: [inference-throughput-degradation]",
            "monitors: [inference-throughput-degradation]\n  policies: [p]",
        )
    };
    let mut files = with_manifest(extra);
    files.push((
        "policies/p.yaml".into(),
        "pack_id: other-pack\nrules: []\n".into(),
    ));
    let e = mem_pack(files.clone()).unwrap_err();
    assert_eq!(
        find(&e, ErrorKind::Invalid, "policies/p.yaml")
            .path
            .as_deref(),
        Some("pack_id")
    );
    files.pop();
    files.push((
        "policies/p.yaml".into(),
        "pack_id: test-pack\nrules:\n  - id: steal\n    match: {packs: [network-security]}\n    record_only: true\n".into(),
    ));
    let e = mem_pack(files.clone()).unwrap_err();
    assert_eq!(
        find(&e, ErrorKind::Invalid, "policies/p.yaml")
            .path
            .as_deref(),
        Some("rules[0].match.packs")
    );
    files.pop();
    files.push((
        "policies/p.yaml".into(),
        "pack_id: test-pack\nrules:\n  - id: r\n    match: {signal_types: [anomaly.threshold]}\n    record_only: true\n".into(),
    ));
    let e = mem_pack(files.clone()).unwrap_err();
    assert_eq!(
        find(&e, ErrorKind::Reference, "policies/p.yaml")
            .path
            .as_deref(),
        Some("rules[0].match.signal_types[0]")
    );
    files.pop();
    files.push((
        "policies/p.yaml".into(),
        "- {sink: webhook, endpoint: 'http://x'}\n".into(),
    ));
    let e = mem_pack(files).unwrap_err();
    assert_eq!(
        find(&e, ErrorKind::Schema, "policies/p.yaml")
            .path
            .as_deref(),
        Some("[0].endpoint")
    );
}

fn with_rules(rules_yaml: &str, policy: Option<&str>) -> Vec<(String, String)> {
    let extra = |m: String| {
        let mut m = m.replace(
            "monitors: [inference-throughput-degradation]",
            "monitors: [inference-throughput-degradation]\n  detectors: [r]",
        );
        if policy.is_some() {
            m = m.replace("  detectors: [r]", "  detectors: [r]\n  policies: [p]");
        }
        m
    };
    let mut files = with_manifest(extra);
    files.push((
        "detectors/r.yaml".into(),
        format!("kind: cel-rules\nid: r\nversion: 1\nrules:\n{rules_yaml}"),
    ));
    if let Some(p) = policy {
        files.push(("policies/p.yaml".into(), p.to_string()));
    }
    files
}

#[test]
fn cel_rules_are_passed_through_with_the_rules_crates_key_format() {
    let p = mem_pack(with_rules(
        "  - {id: hot, version: 1, kinds: [inference.throughput], condition: 'true', severity: low, signal: test-pack.hot}\n",
        None,
    ))
    .unwrap();
    let spec = p.plan().plugin("test-pack--r").unwrap();
    assert_eq!(spec.effective_config["id"], "test-pack--r");
    assert!(
        spec.effective_config["rules"][0]
            .get("dedupe_key")
            .is_none()
    );
}

const HOT_MANDATORY: &str = "  - {id: hot, version: 1, kinds: [inference.throughput], condition: 'true', severity: high, mandatory: true, signal: test-pack.hot}\n";

#[test]
fn a_mandatory_rule_that_would_only_be_recorded_is_a_load_error() {
    let e = mem_pack(with_rules(HOT_MANDATORY, None)).unwrap_err();
    let x = find(&e, ErrorKind::Invalid, "detectors/r.yaml");
    assert!(x.message.contains("mandatory rule hot"), "{x}");
    assert!(x.message.contains("no policy rule matches it"), "{x}");
    let e = mem_pack(with_rules(
        HOT_MANDATORY,
        Some("pack_id: test-pack\nrules:\n  - {id: quiet, match: {signal_types: [test-pack.hot]}, record_only: true}\n"),
    ))
    .unwrap_err();
    assert!(
        find(&e, ErrorKind::Invalid, "detectors/r.yaml")
            .message
            .contains("policy rule quiet records it only")
    );
    let p = mem_pack(with_rules(
        HOT_MANDATORY,
        Some("pack_id: test-pack\nrules:\n  - id: mandatory\n    match: {mandatory: true}\n    finding: {type: test-pack.hot, title: Hot, summary: Hot, severity: {from_observation: {default: high}}}\n"),
    ))
    .unwrap();
    let mut set = sfd_packs::PackSet::new();
    set.insert(p).unwrap();
    let enabled = set.ids().into_iter().collect();
    let c = set
        .compile(
            &enabled,
            &sfd_packs::DeploymentPolicy::permissive([]),
            &Default::default(),
        )
        .unwrap();
    assert_eq!(c.mandatory_rules.len(), 1);
    assert!(c.mandatory_rules[0].becomes_finding);
    assert_eq!(
        c.mandatory_rules[0].decided_by.as_deref(),
        Some("test-pack/mandatory")
    );
    let mut d = sfd_packs::DeploymentPolicy::permissive([]);
    d.finding_policies = vec![
        serde_json::from_value(serde_json::json!({
            "pack_id": "admin",
            "rules": [{"id": "mute", "match": {"mandatory": true}, "record_only": true}]
        }))
        .unwrap(),
    ];
    let c = set.compile(&enabled, &d, &Default::default()).unwrap();
    assert!(!c.mandatory_rules[0].becomes_finding);
    assert_eq!(c.mandatory_rules[0].decided_by.as_deref(), Some("mute"));
}

#[test]
fn pack_ids_cannot_carry_the_key_separators() {
    for (bad, why) in [
        ("a--b", "must not contain `--`"),
        ("a|b", "may contain only"),
        ("a-", "must start and end with a letter or digit"),
    ] {
        let e = parsing_err_for_id(bad);
        assert!(e.contains(why), "{bad}: {e}");
    }
}

fn parsing_err_for_id(id: &str) -> String {
    let files: Vec<(String, String)> = monitor_pack_files(&[])
        .into_iter()
        .map(|(k, v)| {
            if k == "manifest.yaml" {
                (k, v.replacen("id: test-pack", &format!("id: \"{id}\""), 1))
            } else {
                (k, v)
            }
        })
        .collect();
    mem_pack(files).unwrap_err().to_string()
}
