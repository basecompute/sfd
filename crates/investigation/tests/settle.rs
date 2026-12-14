//! The settle rule before the first triage call, and the evaluation cascade modes.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{AnalysisState, Observation, Severity};
use sfd_investigation::config::SettleMode;
use sfd_state::EvidenceStore;
use tokio_util::sync::CancellationToken;

fn burst() -> Vec<Observation> {
    [0, 1, 2, 5]
        .into_iter()
        .map(|i: u64| {
            let mut o = obs(100 + i, "host_042", Severity::Medium, false);
            o.dedupe_key = sfd_contracts::DedupeKey::new("ns:burst").unwrap();
            o.window = TimeRange::new(
                t0() + chrono::Duration::minutes(i as i64),
                t0() + chrono::Duration::minutes(i as i64 + 1),
            )
            .unwrap();
            o.observed_value = Some(json!(10_000_000 + i * 1_000_000));
            o
        })
        .collect()
}

async fn feed(env: &Env, batch: &[Observation]) {
    let mut tx = env.store.begin_write().await.unwrap();
    for o in batch {
        for ev in &o.evidence_refs {
            EvidenceStore::insert(&mut tx, &tenant(), &evidence(ev, o, "upload"))
                .await
                .unwrap();
        }
        sfd_state::Observations::insert(&mut tx, &tenant(), o)
            .await
            .unwrap();
    }
    env.consumer
        .process(&mut tx, &env.clock, batch, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn tick(env: &Env, watermark: chrono::DateTime<chrono::Utc>) {
    let mut tx = env.store.begin_write().await.unwrap();
    env.consumer
        .process(&mut tx, &env.clock, &[], Some(watermark))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn first_packet(settle: SettleMode, batches: &[usize]) -> String {
    let mut setup = Setup::default();
    setup.investigations.triage.settle = settle;
    let env = Env::new(setup).await;
    for _ in 0..4 {
        env.local.push_reply(reply(dismiss()));
    }
    let all = burst();
    let mut start = 0;
    let token = CancellationToken::new();
    for &n in batches {
        let arrival = all[start..start + n]
            .iter()
            .map(|o| o.window.end)
            .max()
            .unwrap();
        if arrival > sfd_contracts::Clock::now(&env.clock) {
            env.clock.advance_to(arrival);
        }
        feed(&env, &all[start..start + n]).await;
        start += n;
        while env.orch.run_once("w", &token).await.unwrap().is_some() {
            if env.local.received_count() > 0 {
                break;
            }
        }
    }
    tick(&env, t0() + chrono::Duration::minutes(11)).await;
    env.clock.advance_to(t0() + chrono::Duration::minutes(12));
    env.drain().await;
    env.local.received()[0]
        .parts
        .iter()
        .map(|p| p.text.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn settled_first_packets_do_not_depend_on_batch_boundaries() {
    let one_by_one = first_packet(SettleMode::Routine, &[1, 1, 1, 1]).await;
    let together = first_packet(SettleMode::Routine, &[4]).await;
    let mixed = first_packet(SettleMode::Routine, &[3, 1]).await;
    assert_eq!(one_by_one, together, "settled packets are byte-identical");
    assert_eq!(one_by_one, mixed);
    for i in [100, 101, 102, 105] {
        assert!(one_by_one.contains(&format!("evt_{i:08}")), "evt {i}");
    }
}

#[tokio::test]
async fn without_settling_the_first_packet_depends_on_batch_boundaries() {
    let one_by_one = first_packet(SettleMode::None, &[1, 1, 1, 1]).await;
    let together = first_packet(SettleMode::None, &[4]).await;
    assert_ne!(
        one_by_one, together,
        "settle: none triages whatever the batch boundary left in the finding; this is what the option prevents"
    );
    assert!(one_by_one.contains("evt_00000100"));
    assert!(!one_by_one.contains("evt_00000101"));
    assert!(together.contains("evt_00000102"));
}

#[tokio::test]
async fn the_maximum_settle_wait_is_honoured_without_watermark_progress() {
    let env = Env::new(Setup::default()).await;
    env.local.push_reply(reply(dismiss()));
    let all = burst();
    feed(&env, &all[..1]).await;
    feed(&env, &all[1..3]).await;
    env.drain().await;
    assert_eq!(env.local.received_count(), 0, "still settling");
    env.clock.advance_to(t0() + chrono::Duration::minutes(9));
    env.drain().await;
    assert_eq!(
        env.local.received_count(),
        0,
        "pending content, wait not yet over"
    );
    env.clock.advance_to(t0() + chrono::Duration::minutes(11));
    env.drain().await;
    assert_eq!(env.local.received_count(), 1, "triaged at the maximum wait");
    let fid = env.only_finding().await;
    assert_eq!(analysis(&env, &fid).await, AnalysisState::Complete);
    let f = env.investigation_of(&fid).await;
    let v = env.orch.get(&f).await.unwrap().unwrap();
    assert!(
        v.notes
            .iter()
            .any(|n| n.contains("settle wait reached its maximum"))
    );
    assert!(v.investigation.step_records.iter().any(|s| {
        s.detail
            .as_deref()
            .is_some_and(|d| d.contains("finding revision"))
    }));
}

#[tokio::test]
async fn urgent_and_mandatory_findings_are_triaged_at_once() {
    let env = Env::new(Setup::default()).await;
    env.local.push_reply(reply(dismiss()));
    env.local.push_reply(reply(dismiss()));
    let mut o = burst().remove(0);
    o.attributes.insert("mandatory".into(), json!(true));
    feed(&env, &[o]).await;
    env.drain().await;
    assert!(
        env.local.received_count() >= 1,
        "no settle wait for mandatory work"
    );

    let env = Env::new(Setup::default()).await;
    env.local.push_reply(reply(dismiss()));
    let mut o = burst().remove(0);
    o.severity = Some(Severity::Critical);
    feed(&env, &[o]).await;
    env.drain().await;
    assert_eq!(
        env.local.received_count(),
        1,
        "no settle wait for urgent work"
    );

    let mut setup = Setup::default();
    setup.investigations.triage.settle = SettleMode::All;
    let env = Env::new(setup).await;
    env.local.push_reply(reply(dismiss()));
    let mut o = burst().remove(0);
    o.severity = Some(Severity::Critical);
    feed(&env, &[o]).await;
    env.drain().await;
    assert_eq!(
        env.local.received_count(),
        0,
        "settle: all holds urgent work"
    );
    env.clock.advance_to(t0() + chrono::Duration::minutes(6));
    env.drain().await;
    assert_eq!(env.local.received_count(), 1);
}

#[tokio::test]
async fn evaluation_modes() {
    let mut esc = local_escalation();
    esc["mode"] = json!("always_strong");
    let env = Env::new(Setup {
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(200, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(emit("high", &["e1"])));
    env.drain().await;
    assert_eq!(env.local.received_count(), 1);
    assert_eq!(env.local.received()[0].target.model, "reasoning");
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.stages[0].origin, "host_policy");
    assert_eq!(
        v.stages[0].request_reason_codes[0].as_str(),
        "evaluation_always_strong"
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Complete);
    let m = env
        .orch
        .metrics(TimeRange::new(t0(), t0() + chrono::Duration::days(1)).unwrap())
        .await
        .unwrap();
    assert!(m.evaluation_mode);
    assert_eq!(m.escalation_mode, "always_strong");
    assert!(env.orch.config().escalation.is_evaluation_mode());

    let mut esc = local_escalation();
    esc["mode"] = json!("small_only");
    let env = Env::new(Setup {
        escalation: esc,
        ..Setup::default()
    })
    .await;
    let f = env
        .observe(&obs(201, "host_042", Severity::Medium, false), "upload")
        .await;
    env.local.push_reply(reply(escalate(&["e1"])));
    env.drain().await;
    assert_eq!(env.local.received_count(), 1);
    let v = env
        .orch
        .get(&env.investigation_of(&f).await)
        .await
        .unwrap()
        .unwrap();
    assert!(
        v.stages[0]
            .decision_reason_codes
            .iter()
            .any(|r| r.as_str() == "evaluation_small_only")
    );
    assert_eq!(analysis(&env, &f).await, AnalysisState::Incomplete);
}
