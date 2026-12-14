//! Fault isolation: every worker failure is a `PluginError` for that batch (state untouched), the
//! host carries on, and the next call after a restart succeeds.

mod common;

use std::time::{Duration, Instant};

use common::*;
use sfd_detection::testing::{Feed, MemoryState, Split, event, run_into, t};
use sfd_plugins::{Detector, PluginError};
use sfd_worker::{FailureCause, WorkerDetector, WorkerError, WorkerStatus, WorkerSupervisor};

fn small_feed(n: usize) -> Feed {
    let mut c = sfd_detection::testing::Classifier::new(Duration::from_secs(0), None);
    c.feed((0..n).map(|i| {
        event(format!("r{i}"), "src", "dns.query", t(i as i64))
            .entity("host", "h1")
            .attr("query", "www.example.com")
            .build()
    }))
}

async fn call(det: &WorkerDetector, state: &mut MemoryState) -> Result<usize, PluginError> {
    run_into(det, &small_feed(3), &Split::Whole, state)
        .await
        .map(|d| d.len())
}

async fn start(cfg: sfd_worker::WorkerConfig) -> (WorkerSupervisor, WorkerDetector) {
    let sup = WorkerSupervisor::start(cfg).await.unwrap();
    let det = WorkerDetector::new(sup.clone());
    (sup, det)
}

fn count(state: &MemoryState) -> Option<String> {
    state
        .snapshot()
        .get("r/count")
        .map(|v| String::from_utf8(v.clone()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_killed_mid_call_fails_the_batch_only() {
    let Some(py) = python("worker_killed_mid_call_fails_the_batch_only") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("slow");
    let (sup, det) = start(rogue_config(
        &py,
        "slow",
        &["--marker", marker.to_str().unwrap()],
    ))
    .await;
    let pid = sup.pid().unwrap();
    let mut state = MemoryState::new();
    let killer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        std::process::Command::new("/bin/kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .unwrap();
    });
    let err = call(&det, &mut state).await.unwrap_err();
    killer.await.unwrap();
    println!("killed mid-call: {err}");
    assert_eq!(FailureCause::of(&err), Some(FailureCause::Crashed), "{err}");
    assert!(matches!(err, PluginError::Failed(_)), "{err:?}");
    assert!(state.is_empty(), "no state written by a failed batch");
    sup.ready(Duration::from_secs(30)).await.unwrap();
    assert_ne!(sup.pid(), Some(pid));
    assert_eq!(call(&det, &mut state).await.unwrap(), 0);
    assert_eq!(count(&state).as_deref(), Some("3"));
    assert_eq!(sup.health().restarts, 1);
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_that_dies_in_detect_fails_the_batch_only() {
    let Some(py) = python("worker_that_dies_in_detect_fails_the_batch_only") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("die");
    let (sup, det) = start(rogue_config(
        &py,
        "die",
        &["--marker", marker.to_str().unwrap()],
    ))
    .await;
    let mut state = MemoryState::new();
    let err = call(&det, &mut state).await.unwrap_err();
    println!("died in detect: {err}");
    assert_eq!(FailureCause::of(&err), Some(FailureCause::Crashed), "{err}");
    assert!(state.is_empty());
    sup.ready(Duration::from_secs(30)).await.unwrap();
    call(&det, &mut state).await.unwrap();
    assert_eq!(count(&state).as_deref(), Some("3"));
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_worker_hits_the_deadline_and_is_restarted() {
    let Some(py) = python("hung_worker_hits_the_deadline_and_is_restarted") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("hang");
    let mut cfg = rogue_config(&py, "hang", &["--marker", marker.to_str().unwrap()]);
    cfg.limits.call_timeout_ms = 1_500;
    let (sup, det) = start(cfg).await;
    let first = sup.pid().unwrap();
    let mut state = MemoryState::new();
    let began = Instant::now();
    let err = call(&det, &mut state).await.unwrap_err();
    let took = began.elapsed();
    println!("hung worker: {err} after {took:?}");
    assert_eq!(FailureCause::of(&err), Some(FailureCause::Timeout), "{err}");
    assert!(err.to_string().contains("deadline of 1500 ms"), "{err}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(state.is_empty());
    assert!(
        wait_gone(first as i32, Duration::from_secs(10)).await,
        "hung worker killed"
    );
    sup.ready(Duration::from_secs(30)).await.unwrap();
    call(&det, &mut state).await.unwrap();
    assert_eq!(count(&state).as_deref(), Some("3"));
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_responses_are_rejected() {
    let Some(py) = python("invalid_responses_are_rejected") else {
        return;
    };
    let cases = [
        ("undeclared", "not declared by the detector"),
        ("bad_json", "attributes_json: not JSON"),
        ("mandatory", "reserved for built-in rules"),
        ("scope", "outside the declared scope"),
        ("oversize", "max_response_bytes 1048576"),
        ("malformed", "invalid worker response"),
    ];
    for (mode, needle) in cases {
        let mut cfg = rogue_config(&py, mode, &[]);
        cfg.limits.max_response_bytes = 1024 * 1024;
        let (sup, det) = start(cfg).await;
        let mut state = MemoryState::new();
        let err = call(&det, &mut state).await.unwrap_err();
        println!("{mode}: {err}");
        assert_eq!(
            FailureCause::of(&err),
            Some(FailureCause::Protocol),
            "{mode}: {err}"
        );
        assert_eq!(
            sup.health().last_failure_cause,
            Some(FailureCause::Protocol)
        );
        assert!(err.to_string().contains(needle), "{mode}: {err}");
        if matches!(mode, "undeclared" | "bad_json" | "mandatory" | "scope") {
            assert!(
                matches!(err, PluginError::InvalidOutput(_)),
                "{mode}: {err:?}"
            );
        }
        assert!(state.is_empty(), "{mode}: state written");
        assert!(matches!(sup.status(), WorkerStatus::Ready { .. }), "{mode}");
        let h = sup.health();
        assert_eq!((h.calls, h.failed_calls), (1, 1), "{mode}");
        sup.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_version_mismatch_is_refused_clearly() {
    let Some(py) = python("handshake_version_mismatch_is_refused_clearly") else {
        return;
    };
    let err = WorkerSupervisor::start(rogue_config(&py, "version", &[]))
        .await
        .unwrap_err();
    println!("{err}");
    assert!(matches!(
        err,
        WorkerError::ProtocolMismatch {
            worker_major: 99,
            ..
        }
    ));
    assert!(
        err.to_string().contains(
            "protocol version mismatch: the host speaks sfd.worker.v1 (1.0), the worker speaks 99.4"
        ),
        "{err}"
    );
    let err = WorkerSupervisor::start(rogue_config(&py, "refuse", &[]))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("the worker refused: bad config"),
        "{err}"
    );

    let mut cfg = rogue_config(&py, "normal", &[]);
    cfg.detector_id = sfd_contracts::DetectorId::new("expected-id").unwrap();
    let err = WorkerSupervisor::start(cfg).await.unwrap_err();
    assert!(
        err.to_string().contains("bound it to \"expected-id\""),
        "{err}"
    );

    let mut cfg = rogue_config(&py, "normal", &[]);
    cfg.args = vec![
        "-c".into(),
        "import sys; print('boom', file=sys.stderr); sys.exit(4)".into(),
    ];
    let err = WorkerSupervisor::start(cfg).await.unwrap_err();
    assert!(err.to_string().contains("exited during start-up"), "{err}");
    assert!(err.to_string().contains("boom"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_flood_cannot_block_the_host() {
    let Some(py) = python("output_flood_cannot_block_the_host") else {
        return;
    };
    let (sup, det) = start(rogue_config(&py, "flood", &[])).await;
    let mut state = MemoryState::new();
    let began = Instant::now();
    for _ in 0..30 {
        let t0 = Instant::now();
        call(&det, &mut state).await.unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let h = sup.health();
    println!(
        "flood: 30 calls in {:?}; worker wrote {} lines, {} not logged; tail kept {}",
        began.elapsed(),
        h.output_lines,
        h.output_lines_not_logged,
        sup.output_tail(1000).len()
    );
    assert!(h.output_lines > 10_000, "{h:?}");
    assert!(h.output_lines_not_logged > 0);
    assert!(sup.output_tail(1000).len() <= 50);
    assert_eq!(count(&state).as_deref(), Some("90"));
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_rpc_and_detector_diagnostics() {
    let Some(py) = python("health_rpc_and_detector_diagnostics") else {
        return;
    };
    let (sup, det) = start(rogue_config(&py, "normal", &[])).await;
    let h = sup.check_health().await.unwrap();
    assert!(h.serving);
    let diag = det.diagnostics().unwrap();
    assert_eq!(diag["status"]["state"], "ready");
    assert_eq!(diag["plugin_id"], "rogue");
    assert_eq!(det.descriptor().version, "1");
    sup.shutdown().await;
    let mut state = MemoryState::new();
    let err = call(&det, &mut state).await.unwrap_err();
    assert!(err.to_string().contains("stopped"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_call_kills_the_worker() {
    let Some(py) = python("cancelled_call_kills_the_worker") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("slow");
    let (sup, det) = start(rogue_config(
        &py,
        "slow",
        &["--marker", marker.to_str().unwrap()],
    ))
    .await;
    let pid = sup.pid().unwrap();
    let mut state = MemoryState::new();
    let abandoned = tokio::time::timeout(Duration::from_millis(500), call(&det, &mut state)).await;
    assert!(abandoned.is_err());
    assert!(state.is_empty());
    assert!(
        wait_gone(pid as i32, Duration::from_secs(10)).await,
        "abandoned worker still running"
    );
    sup.ready(Duration::from_secs(30)).await.unwrap();
    call(&det, &mut state).await.unwrap();
    assert_eq!(count(&state).as_deref(), Some("3"));
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_fields_are_bounded() {
    let Some(py) = python("handshake_fields_are_bounded") else {
        return;
    };
    let err = WorkerSupervisor::start(rogue_config(&py, "big_handshake", &[]))
        .await
        .unwrap_err();
    println!("big_handshake: {err}");
    assert!(matches!(err, WorkerError::Handshake(_)), "{err:?}");
    assert!(err.to_string().len() < 2_000);
    let err = WorkerSupervisor::start(rogue_config(&py, "ctrl_handshake", &[]))
        .await
        .unwrap_err();
    println!("ctrl_handshake: {err}");
    assert!(
        err.to_string()
            .contains("plugin_id must be at most 128 bytes without control"),
        "{err}"
    );
    let err = WorkerSupervisor::start(rogue_config(&py, "long_refusal", &[]))
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("the worker refused: no\u{fffd}[2J"), "{text}");
    assert!(
        !text.contains('\u{1b}') && text.len() < 1_000,
        "{} bytes",
        text.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_deadline_bounds_the_call() {
    let Some(py) = python("host_deadline_bounds_the_call") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("slow");
    let (sup, det) = start(rogue_config(
        &py,
        "slow",
        &["--marker", marker.to_str().unwrap()],
    ))
    .await;
    let feed = small_feed(3);
    let events: Vec<_> = feed.events().cloned().collect();
    let tenant = sfd_detection::testing::tenant();
    let clock = sfd_contracts::ManualClock::new(t(0));
    let input = sfd_plugins::DetectorInput {
        tenant: &tenant,
        events: &events,
        gaps: &[],
        clock: &clock,
    };
    let mut state = MemoryState::new();
    let passed = tokio::time::Instant::now();
    let err = det
        .evaluate_until(&input, &mut state, Some(passed))
        .await
        .unwrap_err();
    assert!(matches!(err, WorkerError::DeadlinePassed), "{err:?}");
    assert_eq!(err.cause(), FailureCause::Timeout);
    assert!(!marker.exists(), "the worker was called");

    let began = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    let err = det
        .evaluate_until(&input, &mut state, Some(deadline))
        .await
        .unwrap_err();
    let took = began.elapsed();
    println!("host deadline: {err} after {took:?}");
    assert_eq!(err.cause(), FailureCause::Timeout);
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    sup.ready(Duration::from_secs(30)).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let n = sfd_worker::with_call_deadline(deadline, det.evaluate(&input, &mut state))
        .await
        .unwrap()
        .len();
    assert_eq!(n, 0);
    assert_eq!(
        sup.health().failures_by_cause.get(&FailureCause::Timeout),
        Some(&2)
    );
    sup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_call_never_leaks_into_the_next() {
    let Some(py) = python("abandoned_call_never_leaks_into_the_next") else {
        return;
    };
    let dir = scratch();
    let marker = dir.path().join("slow");
    let (sup, det) = start(rogue_config(
        &py,
        "slow",
        &["--marker", marker.to_str().unwrap()],
    ))
    .await;
    let old = sup.pid().unwrap();
    let mut state = MemoryState::new();
    let abandoned = tokio::time::timeout(Duration::from_millis(300), call(&det, &mut state)).await;
    assert!(abandoned.is_err(), "the call should still be running");
    assert!(
        !matches!(sup.status(), WorkerStatus::Ready { pid, .. } if pid == old),
        "{:?}",
        sup.status()
    );
    assert!(state.is_empty(), "an abandoned call wrote state");
    let n = call(&det, &mut state).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        count(&state).as_deref(),
        Some("3"),
        "late or stale answer used"
    );
    assert_ne!(sup.pid(), Some(old));
    assert!(wait_gone(old as i32, Duration::from_secs(5)).await);
    // And the late answer never arrives anywhere: one more call is still consistent.
    tokio::time::sleep(Duration::from_millis(3_200)).await;
    call(&det, &mut state).await.unwrap();
    assert_eq!(count(&state).as_deref(), Some("6"));
    let h = sup.health();
    assert_eq!(h.restarts, 1, "{h:?}");
    sup.shutdown().await;
}
