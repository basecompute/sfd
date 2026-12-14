//! W3: a hostile `DetectResponse` cannot make the host allocate far more than its size.

mod common;

use std::time::{Duration, Instant};

use common::*;
use sfd_detection::testing::{Feed, MemoryState, Split, event, run_into, t};
use sfd_plugins::PluginError;
use sfd_worker::{WorkerDetector, WorkerSupervisor};

fn peak_rss() -> u64 {
    let usage = nix::sys::resource::getrusage(nix::sys::resource::UsageWho::RUSAGE_SELF).unwrap();
    let raw = usage.max_rss() as u64;
    if cfg!(target_os = "macos") {
        raw
    } else {
        raw * 1024
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amplifying_response_is_refused_before_decoding() {
    let Some(py) = python("amplifying_response_is_refused_before_decoding") else {
        return;
    };
    let sup = WorkerSupervisor::start(rogue_config(&py, "amplify", &[]))
        .await
        .unwrap();
    let det = WorkerDetector::new(sup.clone());
    let mut c = sfd_detection::testing::Classifier::new(Duration::from_secs(0), None);
    let feed: Feed = c.feed([event("r1", "src", "dns.query", t(0))
        .entity("host", "h")
        .build()]);
    let before = peak_rss();
    let began = Instant::now();
    let mut state = MemoryState::new();
    let err: PluginError = run_into(&det, &feed, &Split::Whole, &mut state)
        .await
        .unwrap_err();
    let grew = peak_rss().saturating_sub(before);
    println!(
        "amplify: {err} after {:?}; peak RSS grew by {} MiB",
        began.elapsed(),
        grew / (1024 * 1024)
    );
    assert!(err.to_string().contains("drafts"), "{err}");
    assert!(grew < 64 * 1024 * 1024, "peak RSS grew by {grew} bytes");
    assert!(state.is_empty());
    sup.shutdown().await;
}
