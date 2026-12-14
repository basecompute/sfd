//! Feeding pack fixtures through a daemon's real JSONL sources.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sfd_contracts::{Classification, ManualClock};
use sfd_daemon::HealthSnapshot;
use sfd_ingest::{Normaliser, RecordContext};
use sfd_packs::{LoadedPack, PackSet};

use super::{append, tenant, wait_for};

pub fn packs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs")
}

pub fn load_packs() -> PackSet {
    let load = PackSet::load_dir(packs_dir()).expect("packs directory");
    assert!(
        load.failures.is_empty(),
        "packs failed to load: {:?}",
        load.failures
            .iter()
            .map(|(d, e)| format!("{d}: {e}"))
            .collect::<Vec<_>>()
    );
    load.set
}

pub struct Input {
    pub source_id: String,
    pub path: PathBuf,
    pub lines: Vec<(DateTime<Utc>, String)>,
    pub source_yaml: String,
}

fn classification_name(c: Classification) -> String {
    match serde_json::to_value(c) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "unknown".into(),
    }
}

pub fn inputs_for(
    pack: &LoadedPack,
    fixture: &str,
    dir: &Path,
    idle_override: Option<&str>,
) -> Vec<Input> {
    let fx = pack.fixtures().get(fixture).expect("fixture");
    let lateness = &fx.lateness.default;
    let mut out = Vec::new();
    for inp in &fx.inputs {
        let source_id = inp.source_id.clone().expect("raw fixture");
        let mapping = inp.mapping.clone().expect("raw fixture");
        let normaliser = Normaliser::new(tenant(), source_id.clone(), mapping.clone()).unwrap();
        let mut lines = Vec::new();
        for line in inp.content.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let e = normaliser
                .normalise(
                    &v,
                    &RecordContext {
                        ingest_time: Utc::now(),
                        default_classification: inp.default_classification,
                        offset: None,
                    },
                )
                .unwrap_or_else(|e| panic!("{fixture}: {e}"));
            lines.push((e.event_time, line.to_owned()));
        }
        lines.sort_by_key(|(t, _)| *t);
        let path = dir.join(format!("{source_id}.jsonl"));
        std::fs::write(&path, "").unwrap();
        let mapping_json = serde_json::to_string(&mapping).unwrap();
        let idle = idle_override.map(str::to_owned).unwrap_or_else(|| {
            lateness
                .idle_timeout
                .map_or("none".to_owned(), |d| format!("{}ms", d.as_millis()))
        });
        let source_yaml = format!(
            r#"
  - id: {source_id}
    type: jsonl
    path: {path}
    mode: follow
    poll_interval_ms: 10
    default_classification: {class}
    lateness: {{allowed_lateness: {allowed}ms, idle_timeout: {idle}}}
    format: {{"json": {mapping_json}}}
"#,
            path = path.display(),
            class = classification_name(inp.default_classification),
            allowed = lateness.allowed_lateness.as_millis(),
        );
        out.push(Input {
            source_id: source_id.to_string(),
            path,
            lines,
            source_yaml,
        });
    }
    out
}

pub fn sources_yaml(inputs: &[Input]) -> String {
    inputs.iter().map(|i| i.source_yaml.clone()).collect()
}

pub fn first_time(inputs: &[Input]) -> DateTime<Utc> {
    inputs
        .iter()
        .filter_map(|i| i.lines.first().map(|l| l.0))
        .min()
        .unwrap()
}

pub fn last_time(inputs: &[Input]) -> DateTime<Utc> {
    inputs
        .iter()
        .filter_map(|i| i.lines.last().map(|l| l.0))
        .max()
        .unwrap()
}

pub async fn feed_in_event_time(
    inputs: &[Input],
    clock: &ManualClock,
    health: impl Fn() -> HealthSnapshot,
) {
    let first = first_time(inputs);
    let last = last_time(inputs);
    let step = chrono::Duration::minutes(1);
    let delay = chrono::Duration::seconds(1);
    let mut t = first - step;
    let mut cursor = vec![0usize; inputs.len()];
    let mut appended = 0u64;
    while t <= last {
        let end = t + step;
        clock.advance_to(end + delay);
        let mut any = false;
        for (k, inp) in inputs.iter().enumerate() {
            let mut chunk = String::new();
            while cursor[k] < inp.lines.len() && inp.lines[cursor[k]].0 < end {
                chunk.push_str(&inp.lines[cursor[k]].1);
                chunk.push('\n');
                cursor[k] += 1;
                appended += 1;
            }
            if !chunk.is_empty() {
                append(&inp.path, &chunk);
                any = true;
            }
        }
        if any {
            wait_for(
                Duration::from_secs(60),
                "the step to be processed",
                || async {
                    let h = health();
                    let received: u64 = h.sources.iter().map(|s| s.metrics.records_received).sum();
                    let rejected: u64 = h.sources.iter().map(|s| s.metrics.records_rejected).sum();
                    assert_eq!(rejected, 0, "fixture records rejected");
                    let m = &h.pipeline.metrics;
                    (received == appended
                        && m.sink_accepted + m.sink_duplicates >= received
                        && m.events_processed + m.duplicates_skipped >= m.sink_accepted)
                        .then_some(())
                },
            )
            .await;
        }
        t = end;
    }
    for minutes in [5, 10, 16, 20, 30, 45, 60] {
        clock.advance_to(last + chrono::Duration::minutes(minutes));
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
}
