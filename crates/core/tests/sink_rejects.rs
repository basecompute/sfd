mod common;

use common::*;
use serde_json::json;
use sfd_core::source::EventSink;

#[tokio::test]
async fn an_oversize_record_is_rejected_alone_and_the_position_advances() {
    let h = Harness::with_config(|c| {
        c.events_stream.limits.max_message_bytes = Some(4096);
    })
    .await;
    let sink = h.sink().await;
    let mut big = event("okta", 1, 1, 0, "a.b", &[("user", "u")]);
    big.attributes
        .insert("blob".into(), json!("\u{1}".repeat(2000)));
    let evs = vec![
        event("okta", 0, 0, 0, "a.b", &[("user", "u")]),
        big.clone(),
        event("okta", 2, 2, 0, "a.b", &[("user", "u")]),
    ];

    let r = sink
        .accept(batch("okta", evs.clone(), Some(3)))
        .await
        .expect("an unstorable record must not fail the batch");
    assert_eq!((r.accepted, r.duplicates), (2, 0));
    let pos = sfd_core::load_resume_positions(&h.store, &tenant(), &source("okta"))
        .await
        .unwrap();
    assert_eq!(
        pos[0].value,
        3u64.to_be_bytes().to_vec(),
        "position advanced"
    );
    let m = h.metrics.snapshot();
    assert_eq!(m.sink_rejected_events, 1);
    assert_eq!(m.sink_rejected, 0, "not a batch rejection");
    let rejected = h.metrics.rejected_records();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].event_id, big.event_id);
    assert_eq!(rejected[0].source_id, source("okta"));
    assert!(
        rejected[0].reason.contains("exceeds"),
        "{}",
        rejected[0].reason
    );

    let r = sink.accept(batch("okta", evs, Some(3))).await.unwrap();
    assert_eq!((r.accepted, r.duplicates), (0, 2));

    let mut p = h.pipeline(vec![]).await;
    assert_eq!(p.run_until_idle(10).await.unwrap().processed, 2);
}

#[tokio::test]
async fn a_retryable_failure_still_fails_the_batch_and_counts_no_rejection() {
    let h = Harness::with_config(|c| {
        c.events_stream.limits.max_message_bytes = Some(4096);
    })
    .await;
    let sink = h.sink().await;
    let mut big = event("okta", 1, 1, 0, "a.b", &[]);
    big.attributes
        .insert("blob".into(), json!("x".repeat(8000)));
    let ok = event("okta", 2, 2, 0, "a.b", &[]);
    h.faults
        .fail_publish_of(&ok.event_id, PublishFault::Transport);
    let err = sink
        .accept(batch("okta", vec![big, ok], Some(2)))
        .await
        .unwrap_err();
    assert!(err.is_retryable(), "{err:?}");
    assert!(
        sfd_core::load_resume_positions(&h.store, &tenant(), &source("okta"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        h.metrics.snapshot().sink_rejected_events,
        0,
        "counted once the batch is accepted"
    );
}
