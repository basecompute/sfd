//! Compatibility with manifests, reports and archives written before the format changes of report
//! version 2.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sfd_core::EntityActivity;
use sfd_replay::{ReplayManifest, ReplayOptions, ReplayReport, run_replay_with};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/compat")
        .join(name)
}

const PINNED: [(&str, &str); 4] = [
    (
        "raw-minimal.json",
        "63b8e17f5e4ecdf30e06e18aacbfe0154ec78108854d61cd1d2f66f42699cd6f",
    ),
    (
        "raw-full.json",
        "63c33a78606e0983e0f8e1ccde38f30b7ae64af57ee3923d0683fa288b7327c5",
    ),
    (
        "recorded.json",
        "31bf07fd8d0ac128919d286871bebc954bea06bcb494dbc3992c416deba729a7",
    ),
    (
        "recorded-v1-archive.json",
        "8948eef7937d6b6aff7cc01c016d644e8f48a83bb6556889886acffea9d6f6d0",
    ),
];

#[test]
fn manifests_written_before_keep_their_hashes() {
    for (file, hash) in PINNED {
        let m = ReplayManifest::load(data(file)).unwrap();
        assert_eq!(m.hash(), hash, "{file}");
        let again = ReplayManifest::from_json(&serde_json::to_vec(&m).unwrap()).unwrap();
        assert_eq!(again.hash(), hash, "{file} round trip");
    }
}

fn assert_same_as_v1(v2: &ReplayReport, pinned_v1: &str) {
    let mut new: Value = serde_json::from_str(&v2.deterministic_json()).unwrap();
    let mut old: Value = serde_json::from_slice(&std::fs::read(data(pinned_v1)).unwrap()).unwrap();
    assert_eq!(old["report_version"], 1);
    assert_eq!(new["report_version"], 2);
    for v in [&mut new, &mut old] {
        v.as_object_mut().unwrap().remove("report_version");
    }
    let old_fields: Vec<String> = old["pipeline_metrics"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let metrics = new["pipeline_metrics"].as_object_mut().unwrap();
    for added in [
        "fetch_failures",
        "consecutive_fetch_failures",
        "sink_out_of_order",
    ] {
        assert!(metrics.contains_key(added), "{added}");
    }
    metrics.retain(|k, _| old_fields.contains(k));
    for v in [&mut new, &mut old] {
        v.as_object_mut().unwrap().remove("watermark_digest");
    }
    assert_eq!(new, old);
}

#[tokio::test]
async fn a_manifest_written_before_produces_the_same_report() {
    let dir = tempfile::tempdir().unwrap();
    support::fixture().write(&dir.path().join("fixture.jsonl"));
    std::fs::copy(data("raw-minimal.json"), dir.path().join("m.json")).unwrap();
    let m = ReplayManifest::load(dir.path().join("m.json")).unwrap();
    let report = run_replay_with(
        &m,
        vec![Arc::new(EntityActivity::new())],
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    assert_same_as_v1(&report, "report-raw-minimal-v1.json");
    assert_same_as_pinned(&report, "report-raw-minimal-v2.json");
}

#[tokio::test]
async fn an_archive_written_before_still_replays() {
    let m = ReplayManifest::load(data("recorded-v1-archive.json")).unwrap();
    let report = run_replay_with(
        &m,
        vec![Arc::new(EntityActivity::new())],
        ReplayOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.counts.idle_checks_replayed, 2);
    assert_same_as_v1(&report, "report-recorded-v1.json");
    assert_same_as_pinned(&report, "report-recorded-v2.json");
}

fn assert_same_as_pinned(report: &ReplayReport, pinned: &str) {
    let now = report.deterministic_json();
    if std::env::var_os("SFD_PIN_REPORTS").is_some() {
        std::fs::write(data(pinned), &now).unwrap();
    }
    let want = std::fs::read_to_string(data(pinned)).unwrap();
    assert_eq!(now, want, "{pinned}");
}

#[test]
fn version_1_reports_are_readable() {
    for f in ["report-raw-minimal-v1.json", "report-recorded-v1.json"] {
        let r: ReplayReport = serde_json::from_slice(&std::fs::read(data(f)).unwrap()).unwrap();
        assert_eq!(r.report_version, 1);
        assert_eq!(r.pipeline_metrics.fetch_failures, 0);
        assert!(r.evaluation.is_none());
        assert_eq!(r.nondeterministic.wall_clock_ms, 0);
    }
}
