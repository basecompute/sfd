//! Shared test helpers.

#![allow(dead_code)]

pub mod generator;

use std::path::PathBuf;

pub fn packs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

pub fn pack_dir(id: &str) -> PathBuf {
    packs_dir().join(id)
}

use sfd_packs::{LoadLimits, LoadedPack, PackErrors, PackFiles};

pub const SPEC_MONITOR: &str = "id: inference-throughput-degradation
version: 1
scope:
  entity_type: inference_node
requires:
  - inference.throughput
  - inference.request_rate
trigger:
  detector: baseline-deviation
  signal: inference.throughput
  window: 15m
  relative_drop: 0.30
  sustained_for: 10m
conditions:
  - detector: request-load-stable
    tolerance: 0.10
investigate:
  workflow: compute-performance-investigation
  evidence: [system.metrics, process.events, inference.metrics]
  model_role: investigator
route:
  severity: medium
  sinks: [slack, webhook]
";

pub const SPEC_INVESTIGATOR: &str = "id: compute-performance-investigation
version: 1.0.0
model_role: investigator
evidence:
  scopes: [sfd]
  capabilities: [entity_history]
instructions:
  prompt: triage.txt
";

pub const SPEC_PROMPT: &str =
    "Weigh corroboration across independent signals. Abstain when the evidence is thin.\n";

pub const PRESET: &str = "kind: preset
id: request-load-stable
type: stability
config:
  signal: inference.request_rate
  reference: baseline
";

pub fn manifest(id: &str, extra_components: &str) -> String {
    format!(
        "id: {id}
version: 1.0.0
runtime_contract: '1.x'
description: A test pack.
requires: {{event_kinds: [inference.throughput]}}
optional: {{event_kinds: [inference.request_rate]}}
capabilities: [finding.emit, {{inference: investigator}}, {{evidence.query: sfd}}]
components:
  detector_presets: [request-load-stable]
  monitors: [inference-throughput-degradation]
  investigators: [compute-performance-investigation]
{extra_components}entities: [{{type: inference_node}}]
"
    )
}

pub fn monitor_pack_files(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut files: std::collections::BTreeMap<String, String> = [
        ("manifest.yaml".to_string(), manifest("test-pack", "")),
        ("README.md".to_string(), "Test pack.\n".to_string()),
        (
            "detectors/request-load-stable.yaml".to_string(),
            PRESET.to_string(),
        ),
        (
            "monitors/inference-throughput-degradation.yaml".to_string(),
            SPEC_MONITOR.to_string(),
        ),
        (
            "investigators/compute-performance-investigation.yaml".to_string(),
            SPEC_INVESTIGATOR.to_string(),
        ),
        ("prompts/triage.txt".to_string(), SPEC_PROMPT.to_string()),
    ]
    .into_iter()
    .collect();
    for (k, v) in extra {
        files.insert(k.to_string(), v.to_string());
    }
    files.into_iter().collect()
}

pub fn mem_pack(files: Vec<(String, String)>) -> Result<LoadedPack, PackErrors> {
    let f = PackFiles::from_memory("mem/test-pack", files, &LoadLimits::default())?;
    LoadedPack::from_files(f)
}

pub fn must_load(id: &str) -> LoadedPack {
    match LoadedPack::load(pack_dir(id)) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    }
}

pub fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let t = to.join(e.file_name());
        if p.is_dir() {
            copy_tree(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}
