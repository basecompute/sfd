mod support;

use std::collections::BTreeMap;

use sfd_packs::{EvalOptions, LoadedPack, run_fixture};
use support::*;

fn rule_sets() -> Vec<(&'static str, &'static str, Vec<String>)> {
    let mut out = Vec::new();
    for (pack, file) in [
        ("network-security", "detectors/dns-rules.yaml"),
        ("network-security", "detectors/dns-sigma.yaml"),
        ("compute-infrastructure", "detectors/thermal-rules.yaml"),
        ("ai-operations", "detectors/agent-rules.yaml"),
    ] {
        let text = std::fs::read_to_string(pack_dir(pack).join(file)).unwrap();
        let v: serde_json::Value = yaml_serde::from_str(&text).unwrap();
        let ids = match v["kind"].as_str() {
            Some("cel-rules") => v["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["id"].as_str().unwrap().to_string())
                .collect(),
            _ => v["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_string())
                .collect(),
        };
        out.push((pack, file, ids));
    }
    out
}

fn isolate(pack: &str, file: &str, keep: &str) -> (LoadedPack, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(pack);
    copy_tree(&pack_dir(pack), &root);
    let p = root.join(file);
    let mut v: serde_json::Value =
        yaml_serde::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    for r in v["rules"].as_array_mut().unwrap() {
        if r["id"] != keep {
            r["condition"] = serde_json::json!("false");
        }
    }
    std::fs::write(&p, serde_json::to_string(&v).unwrap()).unwrap();
    (LoadedPack::load(&root).unwrap(), dir)
}

async fn measure(pack: &LoadedPack, plugin: &str) -> (u64, u64, u64) {
    let (mut max_cost, mut evaluations, mut errors) = (0, 0, 0);
    let fixtures: Vec<String> = pack.fixtures().keys().cloned().collect();
    for fx in fixtures {
        let run = run_fixture(pack, &fx, &EvalOptions::default())
            .await
            .unwrap();
        assert!(
            run.plugin_failures.is_empty(),
            "{fx}: {:?}",
            run.plugin_failures
        );
        let d = &run.plugin_diagnostics[plugin];
        max_cost = max_cost.max(d["totals"]["max_cost"].as_u64().unwrap_or(0));
        evaluations += d["totals"]["evaluations"].as_u64().unwrap_or(0);
        errors += d["errors_by_kind"]
            .as_object()
            .map_or(0, |m| m.values().filter_map(|x| x.as_u64()).sum());
    }
    (max_cost, evaluations, errors)
}

#[tokio::test]
async fn every_rule_loads_and_stays_far_below_the_cost_budget() {
    let limits = sfd_rules::Limits::default();
    let mut report: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (pack, file, ids) in rule_sets() {
        let plugin = format!(
            "{pack}--{}",
            file.trim_start_matches("detectors/")
                .trim_end_matches(".yaml")
        );
        if file.ends_with("dns-sigma.yaml") || ids.len() == 1 {
            let p = must_load(pack);
            let (cost, evals, errs) = measure(&p, &plugin).await;
            assert_eq!(errs, 0, "{plugin}");
            report.insert(format!("{plugin} / {}", ids.join(",")), (cost, evals));
            continue;
        }
        for keep in &ids {
            let (p, _dir) = isolate(pack, file, keep);
            let (cost, evals, errs) = measure(&p, &plugin).await;
            assert_eq!(errs, 0, "{plugin}/{keep}");
            report.insert(format!("{plugin} / {keep}"), (cost, evals));
        }
    }
    println!(
        "rule cost budget (Limits::default().max_cost) = {}, max_amplification = {}",
        limits.max_cost, limits.max_amplification
    );
    for (rule, (cost, evals)) in &report {
        println!("[rule-cost] {rule}: max cost {cost} units over {evals} evaluations");
        assert!(*evals > 0, "{rule} was never evaluated");
        assert!(
            *cost * 1000 < limits.max_cost,
            "{rule}: {cost} units is not far below the budget"
        );
    }
}
