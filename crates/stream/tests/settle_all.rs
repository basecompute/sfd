//! `Delivery::settle_all` with scripted acknowledgers: concurrency and stop-on-failure.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sfd_stream::{
    Acknowledger, Delivery, Headers, MessageId, PartitionKey, ReceivedMessage, Settlement,
    StreamAddress, StreamError, StreamKind, TenantId,
};

enum Script {
    Ok,
    OkAfter(Duration),
    Fail,
    Hang,
    Invalid,
}

struct Scripted {
    script: Script,
    settled: Arc<AtomicUsize>,
}

#[async_trait]
impl Acknowledger for Scripted {
    async fn settle(self: Box<Self>, _s: Settlement) -> Result<(), StreamError> {
        match self.script {
            Script::Ok => {}
            Script::OkAfter(d) => tokio::time::sleep(d).await,
            Script::Fail => return Err(StreamError::Transport("injected".into())),
            Script::Hang => std::future::pending::<()>().await,
            Script::Invalid => return Err(StreamError::InvalidConfig("not transport".into())),
        }
        self.settled.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn progress(&self) -> Result<(), StreamError> {
        Ok(())
    }
}

fn delivery(seq: u64, script: Script, settled: &Arc<AtomicUsize>) -> Delivery {
    Delivery::new(
        ReceivedMessage {
            address: StreamAddress::new(TenantId::new("t").unwrap(), StreamKind::events()),
            partition: PartitionKey::new("p").unwrap(),
            message_id: MessageId::new(format!("m{seq}")).unwrap(),
            headers: Headers::new(),
            payload: Default::default(),
            stream_sequence: seq,
        },
        1,
        5,
        Box::new(Scripted {
            script,
            settled: Arc::clone(settled),
        }),
    )
}

#[tokio::test]
async fn settles_concurrently() {
    let settled = Arc::new(AtomicUsize::new(0));
    let ds = (0..50)
        .map(|i| delivery(i, Script::OkAfter(Duration::from_millis(100)), &settled))
        .collect();
    let started = Instant::now();
    let r = Delivery::settle_all(ds, Settlement::Ack).await;
    assert!(r.iter().all(Result::is_ok));
    assert_eq!(settled.load(Ordering::SeqCst), 50);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn stops_waiting_at_first_transport_failure() {
    let settled = Arc::new(AtomicUsize::new(0));
    let ds = vec![
        delivery(1, Script::Ok, &settled),
        delivery(2, Script::Hang, &settled),
        delivery(3, Script::Fail, &settled),
        delivery(4, Script::Hang, &settled),
    ];
    let r = tokio::time::timeout(
        Duration::from_secs(2),
        Delivery::settle_all(ds, Settlement::Ack),
    )
    .await
    .expect("settle_all must not wait for hanging settlements after a failure");
    assert!(r[0].is_ok(), "{:?}", r[0]);
    assert!(matches!(&r[2], Err(StreamError::Transport(m)) if m == "injected"));
    for i in [1, 3] {
        match &r[i] {
            Err(StreamError::Transport(m)) => assert!(m.starts_with("not confirmed"), "{m}"),
            other => panic!("{other:?}"),
        }
    }
}

/// Non-transport errors are per-delivery outcomes and do not stop the others.
#[tokio::test]
async fn non_transport_errors_do_not_abandon_the_rest() {
    let settled = Arc::new(AtomicUsize::new(0));
    let ds = vec![
        delivery(1, Script::Invalid, &settled),
        delivery(2, Script::OkAfter(Duration::from_millis(50)), &settled),
    ];
    let r = Delivery::settle_all(ds, Settlement::Term).await;
    assert!(matches!(r[0], Err(StreamError::InvalidConfig(_))));
    assert!(r[1].is_ok());
}
