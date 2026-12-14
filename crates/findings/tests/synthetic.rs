mod common;

use std::sync::Arc;

use common::*;
use sfd_contracts::finding::RevisionActor;
use sfd_contracts::{FindingId, FindingStatus, Observation, SignalType};
use sfd_findings::{
    DeliveryWorker, FindingEngine, FindingOps, FindingPolicy, Outcome, PolicySet,
    SYNTHETIC_DEADLINE, SyntheticCheckCapability, WorkerConfig, is_synthetic,
};
use sfd_plugins::Sink;
use sfd_state::{Findings, Store};

const BUILT_IN: &str = r#"
pack_id: sfd-test
rules:
  - id: synthetic-check
    match: {signal_types: [sfd.synthetic_test]}
    finding:
      type: sfd.synthetic_test
      title: "[SYNTHETIC TEST] setup check"
      summary: "A synthetic event reached the outputs."
      severity: {fixed: info}
"#;

fn built_in_policy() -> FindingPolicy {
    yaml_serde::from_str(BUILT_IN).unwrap()
}

fn synthetic_engine(sinks: &[&str]) -> FindingEngine {
    let set = PolicySet::synthetic_check(
        SyntheticCheckCapability::built_in_setup_check(),
        built_in_policy(),
    )
    .unwrap();
    FindingEngine::new(set, routing(sinks))
}

fn synthetic_obs(n: u64, run: &str) -> Observation {
    let mut o = obs(n, &format!("sfd:synthetic-check:{run}"), 0);
    o.signal_type = SignalType::new("sfd.synthetic_test").unwrap();
    o
}

fn cfg() -> WorkerConfig {
    let mut c = WorkerConfig::new("w1", "deploy-1");
    c.idle_poll = std::time::Duration::from_millis(1);
    c
}

#[test]
fn packs_and_ordinary_policies_cannot_name_the_synthetic_pack_or_type() {
    for bad in [
        BUILT_IN.to_string(),
        BUILT_IN.replace("pack_id: sfd-test", "pack_id: network-security"),
        POLICY.replace(
            "type: security.suspected_data_exfiltration",
            "type: security.suspected_data_exfiltration\n      pack_id: sfd-test",
        ),
    ] {
        assert!(FindingPolicy::from_yaml(&bad).is_err(), "{bad}");
    }
    let ordinary = FindingPolicy::from_yaml(POLICY).unwrap();
    assert!(PolicySet::new(vec![built_in_policy()]).is_err());
    assert!(PolicySet::new(vec![ordinary.clone(), built_in_policy()]).is_err());
    assert!(!PolicySet::new(vec![ordinary]).unwrap().is_synthetic_check());
    let ordinary = FindingPolicy::from_yaml(POLICY).unwrap();
    assert!(
        PolicySet::synthetic_check(SyntheticCheckCapability::built_in_setup_check(), ordinary)
            .is_err()
    );
}

#[tokio::test]
async fn synthetic_and_ordinary_engines_never_touch_each_others_findings() {
    let (store, clock) = store().await;
    let syn = synthetic_engine(&["webhook"]);
    let ord = engine(&["webhook"]);
    let sid = match &run(&syn, &store, &clock, &[synthetic_obs(1, "run1")]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let mut conn = store.read().await.unwrap();
    let f = Findings::get(&mut conn, &tenant(), &sid)
        .await
        .unwrap()
        .unwrap();
    assert!(is_synthetic(&f));
    drop(conn);
    let mut hostile = obs(2, "sfd:synthetic-check:run1", 1);
    hostile.entities.push(host("host_999"));
    assert!(matches!(
        run(&ord, &store, &clock, &[hostile]).await[0],
        Outcome::Created(_)
    ));
    let oid = match &run(&ord, &store, &clock, &[obs(3, "k1", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    // The synthetic rule with the ordinary finding's raw key: never that finding (another pack); a
    // synthetic finding of its own.
    let mut s = synthetic_obs(4, "x");
    s.dedupe_key = sfd_contracts::DedupeKey::new("k1").unwrap();
    assert!(matches!(
        run(&syn, &store, &clock, &[s]).await[0],
        Outcome::Created(_)
    ));
    let mut conn = store.read().await.unwrap();
    assert_eq!(
        Findings::get(&mut conn, &tenant(), &sid)
            .await
            .unwrap()
            .unwrap()
            .revision,
        1
    );
    assert_eq!(
        Findings::get(&mut conn, &tenant(), &oid)
            .await
            .unwrap()
            .unwrap()
            .revision,
        1
    );
}

#[tokio::test]
async fn deliveries_of_synthetic_findings_are_marked_as_tests_and_ordinary_ones_are_not() {
    let (store, clock) = store().await;
    run(
        &synthetic_engine(&["webhook"]),
        &store,
        &clock,
        &[synthetic_obs(1, "run1")],
    )
    .await;
    run(&engine(&["webhook"]), &store, &clock, &[obs(2, "k1", 0)]).await;
    let s = FakeSink::new("webhook");
    let w = DeliveryWorker::new(
        store.clone(),
        tenant(),
        vec![s.clone() as Arc<dyn Sink>],
        cfg(),
        TestTimer::new(),
    )
    .unwrap();
    w.run_once().await.unwrap();
    let calls = s.calls();
    assert_eq!(calls.len(), 2);
    for c in calls {
        assert_eq!(
            c.synthetic_test,
            is_synthetic(&c.finding),
            "{}",
            c.finding.title
        );
    }
}

async fn status(store: &Store, id: &FindingId) -> FindingStatus {
    let mut conn = store.read().await.unwrap();
    Findings::get(&mut conn, &tenant(), id)
        .await
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test]
async fn synthetic_findings_resolve_once_settled_or_at_the_deadline_across_a_restart() {
    let (store, clock) = store().await;
    let syn = synthetic_engine(&["webhook"]);
    let settled_id = match &run(&syn, &store, &clock, &[synthetic_obs(1, "run1")]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let syn_broken = synthetic_engine(&["broken"]);
    let stuck_id = match &run(&syn_broken, &store, &clock, &[synthetic_obs(2, "run2")]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let ordinary = match &run(&engine(&["webhook"]), &store, &clock, &[obs(3, "k1", 0)]).await[0] {
        Outcome::Created(id) => id.clone(),
        other => panic!("{other:?}"),
    };
    let ops = FindingOps::new(store.clone(), syn.routing().clone());
    assert!(
        ops.resolve_due_synthetic(&tenant(), SYNTHETIC_DEADLINE, 100)
            .await
            .unwrap()
            .is_empty()
    );
    let ok = FakeSink::new("webhook");
    let broken = FakeSink::scripted("broken", vec![], Step::Retry(None));
    let w = DeliveryWorker::new(
        store.clone(),
        tenant(),
        vec![ok as Arc<dyn Sink>, broken as Arc<dyn Sink>],
        cfg(),
        TestTimer::new(),
    )
    .unwrap();
    w.run_once().await.unwrap();

    let path = store.path().to_path_buf();
    store.close().await;
    let shared: sfd_contracts::SharedClock = Arc::new(clock.clone());
    let reopened = Store::open(&path, shared).await.unwrap();
    let ops = FindingOps::new(reopened.clone(), syn.routing().clone());
    let mut resolved = ops
        .resolve_due_synthetic(&tenant(), SYNTHETIC_DEADLINE, 100)
        .await
        .unwrap();
    assert_eq!(resolved, vec![settled_id.clone()]);
    assert_eq!(
        status(&reopened, &settled_id).await,
        FindingStatus::Resolved
    );
    assert_eq!(status(&reopened, &stuck_id).await, FindingStatus::Open);
    {
        let mut conn = reopened.read().await.unwrap();
        let h = Findings::history_attributed(&mut conn, &tenant(), &settled_id)
            .await
            .unwrap();
        assert_eq!(
            h.last().unwrap().actor,
            Some(RevisionActor::Engine {
                component: Some("synthetic-check".into())
            })
        );
    }
    // At the deadline the stuck one resolves too; the ordinary finding is never touched.
    clock.advance_by(chrono::Duration::minutes(61));
    resolved = ops
        .resolve_due_synthetic(&tenant(), SYNTHETIC_DEADLINE, 100)
        .await
        .unwrap();
    assert_eq!(resolved, vec![stuck_id.clone()]);
    assert_eq!(status(&reopened, &stuck_id).await, FindingStatus::Resolved);
    assert_eq!(status(&reopened, &ordinary).await, FindingStatus::Open);
    assert!(
        ops.resolve_due_synthetic(&tenant(), SYNTHETIC_DEADLINE, 100)
            .await
            .unwrap()
            .is_empty()
    );

    // A resolved synthetic finding never recurs.
    let mut again = synthetic_obs(5, "run1");
    again.window.start += chrono::Duration::hours(2);
    again.window.end += chrono::Duration::hours(2);
    assert_eq!(
        run(&syn, &reopened, &clock, &[again]).await[0],
        Outcome::RecordOnly
    );
    assert_eq!(
        status(&reopened, &settled_id).await,
        FindingStatus::Resolved
    );
}
