mod common;

use std::time::Duration;

use common::*;
use sfd_detection::testing::{
    Crash, Feed, MemoryState, RunOutput, Split, assert_split_invariant, run, run_into,
};
use sfd_plugins::Detector;
use sfd_worker::{WorkerDetector, WorkerSupervisor};

fn assert_same(a: &RunOutput, b: &RunOutput, what: &str) {
    assert_eq!(
        a.drafts.len(),
        b.drafts.len(),
        "draft count differs: {what}"
    );
    for (i, (x, y)) in a.drafts.iter().zip(&b.drafts).enumerate() {
        assert_eq!(x, y, "draft {i} differs: {what}");
    }
    assert!(a.state == b.state, "state bytes differ: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_detector_is_split_invariant() {
    let Some(py) = python("real_detector_is_split_invariant") else {
        return;
    };
    let feed = dns_feed();
    let sup = WorkerSupervisor::start(dns_config(&py)).await.unwrap();
    let det = WorkerDetector::new(sup.clone());
    let d = det.descriptor();
    assert_eq!(d.id.as_str(), "dns-tunnel-entropy");
    assert!(d.version.starts_with("2+cfg."), "{}", d.version);

    let out =
        assert_split_invariant(&det, &feed, &[Split::Whole, Split::Each, Split::Chunks(7)]).await;

    let keys: Vec<&str> = out.drafts.iter().map(|d| d.dedupe_key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "dns-tunnel-entropy:h2:evil-example.net",
            "dns-tunnel-entropy:h7:tunnel.example"
        ],
    );
    let h2 = &out.drafts[0];
    assert_eq!(
        h2.signal_type.as_str(),
        "dns.tunnel.high_entropy_subdomains"
    );
    assert_eq!(
        h2.classification,
        sfd_contracts::Classification::Confidential
    );
    assert_eq!(h2.evidence.len(), 6);
    assert_eq!(h2.attributes["incomplete"], serde_json::json!(false));
    assert_eq!(
        out.drafts[1].attributes["incomplete"],
        serde_json::json!(true)
    );
    assert!(out.state.snapshot().contains_key("m"));
    println!(
        "dns worker: {} drafts, {} state keys, {} state bytes",
        out.drafts.len(),
        out.state.len(),
        out.state.total_bytes()
    );

    let mut small = dns_config(&py);
    small.limits.max_events_per_request = 5;
    let sup2 = WorkerSupervisor::start(small).await.unwrap();
    let det2 = WorkerDetector::new(sup2.clone());
    let split_requests = run(&det2, &feed, &Split::Whole).await.unwrap();
    assert_same(&out, &split_requests, "requests of 5 events");
    sup.shutdown().await;
    sup2.shutdown().await;
}

async fn run_with_worker_crash(
    det: &WorkerDetector,
    sup: &WorkerSupervisor,
    feed: &Feed,
    crash: &Crash,
) -> RunOutput {
    let batches = split_batches(feed, &crash.split);
    let mut state = MemoryState::new();
    let mut drafts = Vec::new();
    let mut offset = 0;
    for (i, batch) in batches.iter().enumerate() {
        let one = Feed {
            items: batch.clone(),
        };
        if i == crash.crash_at {
            let committed = state.clone();
            let _lost = run_into(det, &one, &Split::Whole, &mut state)
                .await
                .unwrap();
            state = committed;
            let before = sup.pid().unwrap();
            sup.kill();
            assert!(wait_gone(before as i32, Duration::from_secs(10)).await);
            sup.ready(Duration::from_secs(30)).await.unwrap();
            assert_ne!(sup.pid().unwrap(), before);
            let rest = Feed {
                items: feed.items[offset..].to_vec(),
            };
            drafts.extend(
                run_into(det, &rest, &crash.redeliver, &mut state)
                    .await
                    .unwrap(),
            );
            return RunOutput { drafts, state };
        }
        drafts.extend(
            run_into(det, &one, &Split::Whole, &mut state)
                .await
                .unwrap(),
        );
        offset += batch.len();
    }
    RunOutput { drafts, state }
}

fn split_batches(feed: &Feed, split: &Split) -> Vec<Vec<sfd_detection::testing::FeedItem>> {
    let items = &feed.items;
    let n = items.len();
    let mut bounds: Vec<usize> = match split {
        Split::Whole => vec![],
        Split::Each => (1..n).collect(),
        Split::Chunks(k) => (1..n).filter(|i| i % k == 0).collect(),
        Split::At(v) => v.clone(),
    };
    bounds.extend((1..n).filter(|i| items[*i].event.is_none()));
    bounds.extend((1..n).filter(|i| items[*i - 1].event.is_none()));
    bounds.sort_unstable();
    bounds.dedup();
    let mut out = Vec::new();
    let mut start = 0;
    for b in bounds {
        if b > start {
            out.push(items[start..b].to_vec());
            start = b;
        }
    }
    out.push(items[start..].to_vec());
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_detector_survives_crash_and_redelivery() {
    let Some(py) = python("real_detector_survives_crash_and_redelivery") else {
        return;
    };
    let feed = dns_feed();
    let sup = WorkerSupervisor::start(dns_config(&py)).await.unwrap();
    let det = WorkerDetector::new(sup.clone());
    let clean = run(&det, &feed, &Split::Whole).await.unwrap();
    assert_eq!(clean.drafts.len(), 2);
    let n = split_batches(&feed, &Split::Chunks(64)).len();
    let crashes = [
        (Split::Chunks(64), 0, Split::Whole),
        (Split::Chunks(64), n / 3, Split::Chunks(7)),
        (Split::Chunks(64), n / 2, Split::Each),
        (Split::Chunks(64), n - 1, Split::Whole),
        (Split::Chunks(7), 40, Split::Chunks(7)),
    ];
    for (split, at, redeliver) in crashes {
        let crash = Crash {
            split,
            crash_at: at,
            redeliver,
        };
        let out = run_with_worker_crash(&det, &sup, &feed, &crash).await;
        assert_same(&clean, &out, &format!("{crash:?}"));
    }
    assert!(sup.health().restarts >= 5, "{:?}", sup.health());
    sup.shutdown().await;
}
