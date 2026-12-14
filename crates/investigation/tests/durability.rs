//! Crash and restart: a worker "crashes" at each step kind (it returns without committing and keeps
//! its lease), the lease runs out, another worker resumes.

mod common;

use common::*;
use sfd_contracts::investigation::StepOutcome;
use sfd_contracts::{AnalysisState, InvestigationStatus, Severity};
use sfd_investigation::engine::points;
use sfd_investigation::error::InvestigationError;
use sfd_state::{Escalations, Findings, Investigations};
use tokio_util::sync::CancellationToken;

async fn crash_and_resume(env: &Env) -> bool {
    let token = CancellationToken::new();
    let mut crashed = false;
    loop {
        match env.orch.run_once("w-crash", &token).await {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(InvestigationError::InjectedCrash(_)) => {
                crashed = true;
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    env.clock.advance_by(chrono::Duration::seconds(61));
    env.drain().await;
    crashed
}

async fn steps_ok(
    env: &Env,
    f: &sfd_contracts::FindingId,
) -> Vec<sfd_contracts::investigation::StepRecord> {
    let v = env
        .orch
        .get(&env.investigation_of(f).await)
        .await
        .unwrap()
        .unwrap();
    let s = v.investigation.step_records.clone();
    assert!(
        s.windows(2).all(|w| w[1].seq == w[0].seq + 1),
        "no lost or duplicated step seq"
    );
    assert!(
        s.iter().all(|x| x.outcome != StepOutcome::InProgress),
        "no dangling step"
    );
    s
}

async fn one_finding(env: &Env, f: &sfd_contracts::FindingId) {
    let mut c = env.store.read().await.unwrap();
    let page = Findings::list(
        &mut c,
        &tenant(),
        &sfd_state::FindingFilter::default(),
        sfd_state::FindingSort::UpdatedDesc,
        None,
        100,
    )
    .await
    .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(&page.items[0].finding_id, f);
}

#[tokio::test]
async fn crash_before_each_commit_resumes_without_duplicate_dispatch() {
    for point in [
        points::ADMIT,
        points::CALL_INTENT,
        points::ACT,
        points::GATE,
        points::FINISH,
    ] {
        let env = Env::new(Setup::default()).await;
        let f = env
            .observe(&obs(1, "host_042", Severity::Medium, false), "upload")
            .await;
        env.local.push_reply(reply(escalate(&["e1"])));
        env.local.push_reply(reply(emit("high", &["e1"])));
        env.orch.hooks().arm(point);
        assert!(crash_and_resume(&env).await, "{point} fired");
        assert_eq!(
            env.local.received_count(),
            2,
            "{point}: a crash before a commit never repeats a dispatch"
        );
        assert_eq!(analysis(&env, &f).await, AnalysisState::Complete, "{point}");
        let s = steps_ok(&env, &f).await;
        assert!(!s.is_empty());
        one_finding(&env, &f).await;
        let id = env.investigation_of(&f).await;
        let mut c = env.store.read().await.unwrap();
        let e = Escalations::list_for_investigation(&mut c, &tenant(), &id)
            .await
            .unwrap();
        assert_eq!(e.len(), 1, "{point}");
        assert_eq!(
            e[0].request.escalation_id,
            sfd_investigation::store::escalation_id(&id, 0)
        );
    }
}

#[tokio::test]
async fn crash_after_dispatch_redispatches_once_with_the_same_key() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(2, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()));
    env.orch.hooks().arm(points::CALL_RESULT);
    assert!(crash_and_resume(&env).await);
    assert_eq!(
        env.local.received_count(),
        2,
        "at most one extra dispatch per crash"
    );
    let s = steps_ok(&env, &f).await;
    assert_eq!(
        s.iter()
            .filter(|x| x.outcome == StepOutcome::Ambiguous)
            .count(),
        1
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let m = env
        .orch
        .metrics(
            sfd_contracts::common::TimeRange::new(t0(), t0() + chrono::Duration::days(1)).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m.ambiguous_dispatches, 1);
}

#[tokio::test]
async fn a_second_crash_in_the_call_window_does_not_dispatch_a_third_time() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(3, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()));
    env.orch.hooks().arm(points::CALL_RESULT);
    env.orch.hooks().arm(points::CALL_RESULT);
    let token = CancellationToken::new();
    for _ in 0..2 {
        assert!(matches!(
            env.orch.run_once("w", &token).await,
            Err(InvestigationError::InjectedCrash(_))
        ));
        env.clock.advance_by(chrono::Duration::seconds(61));
    }
    env.drain().await;
    assert_eq!(env.local.received_count(), 2);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}

#[tokio::test]
async fn crash_in_gather_reruns_read_only_queries_without_double_charging() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    env.flows.push_rows(
        vec![serde_json::json!({"dst": "203.0.113.9", "bytes": 1})],
        false,
        &env.clock,
    );
    env.flows.push_rows(
        vec![serde_json::json!({"dst": "203.0.113.9", "bytes": 1})],
        false,
        &env.clock,
    );
    env.local.push_reply(reply(gather("flow_summary")));
    env.local.push_reply(reply(emit("high", &["e1", "e2"])));
    env.orch.hooks().arm(points::GATHER);
    assert!(crash_and_resume(&env).await);
    assert_eq!(
        env.flows.received().len(),
        2,
        "the query re-ran (read-only)"
    );
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.budget.used.tool_calls, 1, "charged once");
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    assert_eq!(env.local.received_count(), 2);
}

#[tokio::test]
async fn lease_expiry_reclaim_and_repeated_loss_fail_safely() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    let token = CancellationToken::new();
    for _ in 0..4 {
        env.orch.hooks().arm(points::ADMIT);
        let _ = env.orch.run_once("w", &token).await;
        env.clock.advance_by(chrono::Duration::seconds(61));
    }
    env.drain().await;
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Failed);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}

#[tokio::test]
async fn cancel_queued_and_waiting_work() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(6, "host_042", Severity::Medium, false), "upload")
        .await;
    let id = env.investigation_of(&f).await;
    env.orch.cancel(&id, "user:carol").await.unwrap();
    env.drain().await;
    assert_eq!(env.local.received_count(), 0);
    let v = env.orch.get(&id).await.unwrap().unwrap();
    assert_eq!(v.investigation.status, InvestigationStatus::Cancelled);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}

#[tokio::test]
async fn restart_recovery_with_a_hosted_reservation_held() {
    let setup = Setup {
        hosted_enabled: true,
        allow_external: true,
        escalation: serde_json::json!({
            "enabled": true,
            "initial_role": "classifier",
            "stages": [{"id": "frontier", "routes": [{"provider": "hosted", "model": "frontier"}]}],
            "max_hosted_cost_usd_per_investigation": 1.0,
            "max_hosted_cost_usd_per_tenant_day": 10.0,
            "hosted_auto_escalation": true
        }),
        ..Setup::default()
    };
    let env = Env::new(setup.clone()).await;
    let f = env
        .observe(&obs(7, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.hosted.push_reply(reply(emit("high", &["e1"])));
    env.orch.hooks().arm_nth(points::CALL_RESULT, 2);
    let token = CancellationToken::new();
    loop {
        match env.orch.run_once("w", &token).await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("expected the crash"),
            Err(InvestigationError::InjectedCrash(_)) => break,
            Err(e) => panic!("{e}"),
        }
    }
    let hosted_calls = env.hosted.received_count();
    assert_eq!(hosted_calls, 1);
    let store = env.store.clone();
    let clock = env.clock.clone();
    drop(env);
    clock.advance_by(chrono::Duration::seconds(61));
    let env2 = Env::with_store(setup, Some((store, clock))).await;
    env2.hosted.push_reply(reply(emit("high", &["e1"])));
    env2.drain().await;
    assert_eq!(
        env2.hosted.received_count(),
        1,
        "one re-dispatch after the restart"
    );
    assert_eq!(analysis(&env2, &f).await, AnalysisState::Complete);
    let mut c = env2.store.read().await.unwrap();
    let id = env2.investigation_of(&f).await;
    let s = Investigations::get(&mut c, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        s.investigation
            .step_records
            .iter()
            .any(|x| x.outcome == StepOutcome::Ambiguous)
    );
}

async fn pending_key(env: &Env, f: &sfd_contracts::FindingId) -> Option<String> {
    let id = env.investigation_of(f).await;
    let mut c = env.store.read().await.unwrap();
    let s = Investigations::get(&mut c, &tenant(), &id)
        .await
        .unwrap()
        .unwrap();
    s.working_state.as_ref()?["pending_call"]["idempotency_key"]
        .as_str()
        .map(str::to_owned)
}

#[tokio::test]
async fn a_crash_redispatch_reuses_the_key_and_distinct_calls_never_share_one() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()));
    env.orch.hooks().arm(points::CALL_RESULT);
    env.orch.hooks().arm(points::CALL_RESULT);
    let token = CancellationToken::new();
    let mut keys = Vec::new();
    for _ in 0..2 {
        assert!(matches!(
            env.orch.run_once("w", &token).await,
            Err(InvestigationError::InjectedCrash(_))
        ));
        keys.push(pending_key(&env, &f).await.expect("call intent stored"));
        env.clock.advance_by(chrono::Duration::seconds(61));
    }
    assert_eq!(
        keys[0], keys[1],
        "unchanged packet: the re-dispatch reuses the key"
    );
    assert!(keys[0].contains(":call1:"));

    // The same investigation in a fresh store (deterministic ids) gets a different key: stores
    // sharing a server never collide.
    let env2 = Env::new(Setup::default()).await;
    let f2 = env2
        .observe(&obs(4, "host_042", Severity::Medium, false), "upload")
        .await;
    assert_eq!(
        env.investigation_of(&f).await,
        env2.investigation_of(&f2).await
    );
    env2.local.push_reply(reply(dismiss()));
    env2.orch.hooks().arm(points::CALL_RESULT);
    assert!(matches!(
        env2.orch.run_once("w", &token).await,
        Err(InvestigationError::InjectedCrash(_))
    ));
    assert_ne!(pending_key(&env2, &f2).await.unwrap(), keys[0]);
}

#[tokio::test]
async fn a_provider_replay_of_the_redispatched_call_is_recorded_as_such() {
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(5, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()).replayed());
    env.orch.hooks().arm(points::CALL_RESULT);
    assert!(crash_and_resume(&env).await);
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let s = steps_ok(&env, &f).await;
    assert!(
        s.iter().any(|x| x
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("replayed by the provider"))),
        "{s:?}"
    );
}

#[tokio::test]
async fn a_call_left_unknown_by_a_crash_is_closed_ambiguous_when_the_resume_ends_the_investigation()
{
    let env = Env::new(Setup::default()).await;
    let f = env
        .observe(&obs(6, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(dismiss()));
    env.orch.hooks().arm(points::CALL_RESULT);
    let token = CancellationToken::new();
    assert!(matches!(
        env.orch.run_once("w", &token).await,
        Err(InvestigationError::InjectedCrash(_))
    ));
    env.clock.advance_by(chrono::Duration::seconds(600));
    env.drain().await;
    assert_eq!(env.local.received_count(), 1, "not dispatched again");
    let s = steps_ok(&env, &f).await;
    assert!(
        s.iter().all(|x| x.outcome != StepOutcome::InProgress),
        "{s:?}"
    );
    assert!(s.iter().any(|x| x.outcome == StepOutcome::Ambiguous));
}
