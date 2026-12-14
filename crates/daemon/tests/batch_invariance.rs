//! Finding documents must not depend on how the pipeline batches events (spec 17.1: live and
//! replay, and any batch boundaries, give the same results).

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_state::{FindingFilter, FindingSort, Findings, Store};

async fn findings_with_batch(max_batch: usize) -> BTreeMap<String, serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    let set = fixtures::load_packs();
    let inputs = fixtures::inputs_for(
        set.get("compute-infrastructure").unwrap(),
        "thermal-throttle",
        &inputs_dir,
        None,
    );
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
pipeline: {{max_batch: {max_batch}}}
sources:{}
packs:
  directory: {}
  enabled: [{{id: compute-infrastructure}}]
"#,
            fixtures::sources_yaml(&inputs),
            fixtures::packs_dir().display()
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let mclock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
    let clock: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(
        &loaded,
        DaemonOptions {
            clock,
            stream_override: None,
            demo: false,
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            demo_note: None,
            free_space_probe: None,
        },
    )
    .await
    .unwrap();
    fixtures::feed_in_event_time(&inputs, &mclock, || daemon.health()).await;
    daemon.stop().await.unwrap();
    let store = Store::open(&loaded.config.state.path, common::clock())
        .await
        .unwrap();
    let mut conn = store.read().await.unwrap();
    let items = Findings::list(
        &mut conn,
        &tenant(),
        &FindingFilter::default(),
        FindingSort::CreatedDesc,
        None,
        1000,
    )
    .await
    .unwrap()
    .items;
    drop(conn);
    store.close().await;
    items
        .into_iter()
        .map(|f| {
            let mut v = serde_json::to_value(&f).unwrap();
            for k in ["created_at", "updated_at", "closed_at"] {
                v.as_object_mut().unwrap().remove(k);
            }
            (f.finding_id.to_string(), v)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn findings_do_not_depend_on_batch_boundaries() {
    let big = findings_with_batch(256).await;
    let one = findings_with_batch(1).await;
    assert_eq!(
        big.keys().collect::<Vec<_>>(),
        one.keys().collect::<Vec<_>>()
    );
    for (id, doc) in &big {
        let facts = |d: &serde_json::Value| {
            d["facts"]
                .as_array()
                .map(|a| a.iter().map(|f| f["claim"].to_string()).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        assert_eq!(
            doc,
            &one[id],
            "finding {id} differs between max_batch 256 and 1:\n  256: {:#?}\n    1: {:#?}",
            facts(doc),
            facts(&one[id])
        );
    }
}
