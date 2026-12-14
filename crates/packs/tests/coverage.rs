//! Install-time coverage: full, degraded and missing inputs.

mod support;

use std::collections::BTreeSet;

use sfd_contracts::EventKind;
use sfd_packs::CoverageStatus;
use support::*;

fn kinds(k: &[&str]) -> BTreeSet<EventKind> {
    k.iter().map(|s| EventKind::new(*s).unwrap()).collect()
}

#[test]
fn compute_pack_full_coverage() {
    let p = must_load("compute-infrastructure");
    let r = p.coverage(&kinds(&[
        "inference.throughput",
        "inference.request_rate",
        "system.gpu",
    ]));
    let c = r.pack("compute-infrastructure").unwrap();
    assert_eq!(c.status, CoverageStatus::Full, "{c:#?}");
    for comp in &c.components {
        assert_eq!(comp.status, CoverageStatus::Full, "{comp:#?}");
    }
}

#[test]
fn missing_optional_input_degrades_the_monitor() {
    let p = must_load("compute-infrastructure");
    let r = p.coverage(&kinds(&["inference.throughput", "system.gpu"]));
    let c = r.pack("compute-infrastructure").unwrap();
    assert_eq!(c.status, CoverageStatus::Degraded);
    assert_eq!(
        c.missing_optional_kinds,
        kinds(&["inference.request_rate"])
            .into_iter()
            .collect::<Vec<_>>()
    );
    let m = c.component("inference-throughput-degradation").unwrap();
    assert_eq!(m.status, CoverageStatus::Degraded);
    assert!(
        m.missing_optional[0].contains("condition_unverified"),
        "{:?}",
        m.missing_optional
    );
    assert_eq!(
        c.component("host-degradation").unwrap().status,
        CoverageStatus::Full
    );
    assert_eq!(
        c.component("thermal-rules").unwrap().status,
        CoverageStatus::Full
    );
}

#[test]
fn missing_required_input_is_reported_as_not_providing_coverage() {
    let p = must_load("compute-infrastructure");
    let r = p.coverage(&kinds(&["inference.throughput", "inference.request_rate"]));
    let c = r.pack("compute-infrastructure").unwrap();
    assert_eq!(c.status, CoverageStatus::CannotRun);
    assert_eq!(
        c.missing_required_kinds,
        kinds(&["system.gpu"]).into_iter().collect::<Vec<_>>()
    );
    assert_eq!(
        c.component("thermal-rules").unwrap().status,
        CoverageStatus::CannotRun
    );
    let h = c.component("host-degradation").unwrap();
    assert_eq!(h.status, CoverageStatus::CannotRun, "{h:#?}");
    assert_eq!(
        c.component("inference-throughput-degradation")
            .unwrap()
            .status,
        CoverageStatus::Full
    );

    // No trigger input: the monitor cannot run, and neither can what depends on it.
    let r = p.coverage(&kinds(&["system.gpu"]));
    let c = r.pack("compute-infrastructure").unwrap();
    assert_eq!(
        c.component("inference-throughput-degradation")
            .unwrap()
            .status,
        CoverageStatus::CannotRun
    );
}

#[test]
fn network_pack_attack_coverage_follows_inputs() {
    let p = must_load("network-security");
    let r = p.coverage(&kinds(&["network.flow"]));
    let c = r.pack("network-security").unwrap();
    assert_eq!(c.status, CoverageStatus::CannotRun);
    assert_eq!(
        c.component("dns-rules").unwrap().status,
        CoverageStatus::CannotRun
    );
    assert_eq!(
        c.component("dns-sigma").unwrap().status,
        CoverageStatus::CannotRun
    );
    assert_eq!(
        c.component("exfil-corroboration").unwrap().status,
        CoverageStatus::Full
    );
    let dns = c
        .attack
        .iter()
        .find(|a| a.technique == "T1071.004")
        .unwrap();
    assert!(dns.covered_by.is_empty());
    assert_eq!(dns.not_covered_by, ["dns-rules"]);
    let exfil = c.attack.iter().find(|a| a.technique == "T1048").unwrap();
    assert_eq!(exfil.covered_by.len(), 2);

    let no_ids = p.coverage(&kinds(&["network.flow", "dns.query"]));
    let c = no_ids.pack("network-security").unwrap();
    assert_eq!(c.status, CoverageStatus::Degraded);
    assert_eq!(
        c.component("ids-rules").unwrap().status,
        CoverageStatus::CannotRun
    );
    assert_eq!(
        c.component("exfil-corroboration").unwrap().status,
        CoverageStatus::Full
    );
    let full = p.coverage(&kinds(&[
        "network.flow",
        "dns.query",
        "ids.alert",
        "ids.notice",
    ]));
    assert_eq!(
        full.pack("network-security").unwrap().status,
        CoverageStatus::Full
    );
    serde_json::to_string(&full).unwrap();
}

#[test]
fn ai_operations_coverage_is_honest() {
    let p = must_load("ai-operations");
    let r = p.coverage(&kinds(&["genai.execute_tool", "genai.chat"]));
    let c = r.pack("ai-operations").unwrap();
    assert_eq!(c.status, CoverageStatus::Degraded);
    assert_eq!(
        c.component("stalled-workflow").unwrap().status,
        CoverageStatus::CannotRun
    );
    assert_eq!(
        c.component("runaway-agent").unwrap().status,
        CoverageStatus::Degraded
    );
    let r = p.coverage(&kinds(&["genai.chat", "genai.invoke_agent"]));
    let c = r.pack("ai-operations").unwrap();
    assert_eq!(c.status, CoverageStatus::CannotRun);
    assert_eq!(
        c.component("agent-rules").unwrap().status,
        CoverageStatus::Degraded
    );
    assert_eq!(
        c.component("repeated-tool-calls").unwrap().status,
        CoverageStatus::CannotRun
    );
    let t = c.attack.iter().find(|a| a.technique == "T1059").unwrap();
    assert_eq!(t.covered_by, ["agent-rules"]);
    assert_eq!(t.not_covered_by, ["new-tool-use"]);
}
