//! Priority scheduling: background cannot starve urgent work; queues are bounded.

mod common;

use common::*;
use sfd_connectors::{ConfigDuration, NetworkMode};
use sfd_contracts::Classification;
use sfd_inference::config::{QueueConfig, SchedulingConfig};
use sfd_inference::gateway::CallOptions;
use sfd_inference::mock::MockStep;
use sfd_inference::scheduler::{AcquireError, QueueRejection, Scheduler};
use sfd_inference::{GenerateRequest, InferenceFailure, Priority};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

fn cfg(max: usize, reserved: usize, bg_cap: usize) -> SchedulingConfig {
    let q = |capacity| QueueConfig {
        capacity,
        max_wait: ConfigDuration::secs(5),
    };
    SchedulingConfig {
        max_in_flight: max,
        reserved_urgent: reserved,
        urgent: q(8),
        interactive: q(8),
        background: q(bg_cap),
    }
}

#[tokio::test(start_paused = true)]
async fn background_cannot_starve_urgent() {
    let s = Scheduler::new(cfg(2, 1, 64));
    let never = CancellationToken::new();
    let bg1 = s.acquire(Priority::Background, &never).await.unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for i in 0..10 {
        let s = s.clone();
        let order = order.clone();
        waiters.push(tokio::spawn(async move {
            let p = s
                .acquire(Priority::Background, &CancellationToken::new())
                .await;
            order.lock().unwrap().push(format!("bg{i}"));
            p
        }));
    }
    tokio::task::yield_now().await;
    assert_eq!(s.snapshot().queued[2], 10);
    let urgent = s.acquire(Priority::Urgent, &never).await.unwrap();
    assert_eq!(s.snapshot().in_flight, 2);
    let inter = tokio::spawn({
        let s = s.clone();
        let order = order.clone();
        async move {
            let p = s
                .acquire(Priority::Interactive, &CancellationToken::new())
                .await;
            order.lock().unwrap().push("interactive".to_string());
            p
        }
    });
    tokio::task::yield_now().await;
    drop(bg1);
    let p = inter.await.unwrap().unwrap();
    assert_eq!(
        order.lock().unwrap().first().map(String::as_str),
        Some("interactive")
    );
    let u2 = tokio::spawn({
        let s = s.clone();
        let order = order.clone();
        async move {
            let p = s.acquire(Priority::Urgent, &CancellationToken::new()).await;
            order.lock().unwrap().push("urgent2".to_string());
            p
        }
    });
    tokio::task::yield_now().await;
    drop(urgent);
    let u2p = u2.await.unwrap().unwrap();
    assert_eq!(order.lock().unwrap()[1], "urgent2");
    drop(u2p);
    drop(p);
    for w in waiters {
        drop(w.await.unwrap().unwrap());
    }
    assert_eq!(s.snapshot().in_flight, 0);
}

#[tokio::test(start_paused = true)]
async fn queues_are_bounded_in_size_and_wait() {
    let s = Scheduler::new(cfg(1, 0, 2));
    let never = CancellationToken::new();
    let held = s.acquire(Priority::Background, &never).await.unwrap();
    let a = tokio::spawn({
        let s = s.clone();
        async move {
            s.acquire(Priority::Background, &CancellationToken::new())
                .await
                .map(|_| ())
        }
    });
    let cancel = CancellationToken::new();
    let b = tokio::spawn({
        let s = s.clone();
        let c = cancel.clone();
        async move { s.acquire(Priority::Background, &c).await.map(|_| ()) }
    });
    tokio::task::yield_now().await;
    let full = s.acquire(Priority::Background, &never).await.unwrap_err();
    assert_eq!(
        full,
        AcquireError::Rejected(QueueRejection::QueueFull {
            priority: Priority::Background,
            capacity: 2
        })
    );
    cancel.cancel();
    assert_eq!(b.await.unwrap(), Err(AcquireError::Cancelled));
    assert_eq!(s.snapshot().queued[2], 1);
    let r = a.await.unwrap();
    assert!(matches!(
        r,
        Err(AcquireError::Rejected(QueueRejection::WaitExceeded { .. }))
    ));
    assert_eq!(s.snapshot().queued[2], 0);
    drop(held);
    assert_eq!(s.snapshot().in_flight, 0);
}

#[tokio::test]
async fn gateway_reports_queue_rejection() {
    let env = Env::new(NetworkMode::LocalOnly).await;
    let l = mock("local", &[("small", &[GEN])]);
    let yaml = "providers:\n  local:\n    type: superfluid\n    endpoint: http://local.test:8453\n    trust_zone: local\n    enabled: true\nscheduling:\n  max_in_flight: 1\n  reserved_urgent: 0\n  background: {capacity: 1, max_wait: 60s}\nroles:\n  r:\n    primary: {provider: local, model: small}\n";
    let gw = env.gateway(yaml, vec![("local", l.clone() as _)]).await;
    let req = || GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]);
    let opts = || CallOptions::new(tenant(), "r", Priority::Background);
    l.push(MockStep::Hang);
    let first = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts(), req()).await }
    });
    while l.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    let second = tokio::spawn({
        let gw = gw.clone();
        async move { gw.generate(opts(), req()).await }
    });
    while gw.scheduler_snapshot().queued[2] == 0 {
        tokio::task::yield_now().await;
    }
    let err = gw.generate(opts(), req()).await.unwrap_err();
    assert!(matches!(
        err,
        InferenceFailure::QueueRejected(QueueRejection::QueueFull { .. })
    ));
    l.release();
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
}
