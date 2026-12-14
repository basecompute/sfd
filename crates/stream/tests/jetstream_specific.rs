//! Behaviour specific to `JetStreamStream` against a real `nats-server -js`.

mod support;

use std::time::Duration;

use sfd_stream::{
    ConnectionSettings, ConsumerConfig, ConsumerName, Credentials, EventStream, JetStreamConfig,
    JetStreamStream, MessageId, NatsPermissions, OnFull, OutboundMessage, PartitionKey,
    PublishOutcome, RetentionLimits, StreamAddress, StreamError, StreamIncarnation, StreamKind,
    StreamSpec, TenantId,
};

fn address() -> StreamAddress {
    StreamAddress::new(TenantId::new("tenant_a").unwrap(), StreamKind::events())
}

fn msg(address: &StreamAddress, id: &str) -> OutboundMessage {
    OutboundMessage::new(
        address.clone(),
        PartitionKey::new("p").unwrap(),
        MessageId::new(id).unwrap(),
        id.as_bytes().to_vec(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_on_full_resumes_after_age_expiry() {
    let Some(server) = support::NatsServer::start("wait_on_full_resumes_after_age_expiry").await
    else {
        return;
    };
    let stream = JetStreamStream::connect(
        &server.url,
        JetStreamConfig {
            on_full: OnFull::Wait {
                timeout: Duration::from_secs(5),
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let a = address();
    let mut spec = StreamSpec::new(a.clone());
    spec.limits = RetentionLimits {
        max_age: Some(Duration::from_secs(1)),
        max_bytes: None,
        max_messages: Some(1),
        max_message_bytes: None,
    };
    spec.dedupe_window = Duration::from_millis(500);
    stream.ensure_stream(&spec).await.unwrap();
    stream.publish(msg(&a, "evt_1")).await.unwrap();
    let started = std::time::Instant::now();
    let outcome = stream.publish(msg(&a, "evt_2")).await.unwrap();
    assert_eq!(outcome, PublishOutcome::Stored { sequence: 2 });
    assert!(
        started.elapsed() >= Duration::from_millis(500),
        "did not wait"
    );
    assert_eq!(stream.metrics().rejected_full, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backend_objects_are_configured_as_documented() {
    let Some(server) =
        support::NatsServer::start("backend_objects_are_configured_as_documented").await
    else {
        return;
    };
    let stream = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let a = address();
    let spec = StreamSpec::new(a.clone());
    stream.ensure_stream(&spec).await.unwrap();
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.ack_wait = Duration::from_secs(7);
    cfg.max_ack_pending = 42;
    let _consumer = stream.consumer(cfg).await.unwrap();

    use async_nats::jetstream::{consumer, stream as js_stream};
    let mut s = stream.context().get_stream(a.stream_name()).await.unwrap();
    let info = s.info().await.unwrap().clone();
    assert_eq!(info.config.name, "SFD_tenant_a_K_events");
    assert_eq!(
        info.config.subjects,
        vec!["sfd.tenant_a.events.*".to_string()]
    );
    assert_eq!(info.config.retention, js_stream::RetentionPolicy::Limits);
    assert_eq!(info.config.discard, js_stream::DiscardPolicy::New);
    assert_eq!(info.config.duplicate_window, spec.dedupe_window);
    assert_eq!(info.config.max_messages, 1_000_000);
    let c: consumer::PullConsumer = s.get_consumer("core").await.unwrap();
    let ci = c.cached_info();
    assert_eq!(ci.config.durable_name.as_deref(), Some("core"));
    assert_eq!(ci.config.ack_policy, consumer::AckPolicy::Explicit);
    assert_eq!(ci.config.ack_wait, Duration::from_secs(7));
    assert_eq!(ci.config.max_ack_pending, 42);
    assert_eq!(ci.config.max_deliver, -1);
    assert_eq!(ci.config.filter_subject, "sfd.tenant_a.events.*");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expiry_before_ack_is_reported() {
    let Some(server) = support::NatsServer::start("expiry_before_ack_is_reported").await else {
        return;
    };
    let stream = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let a = address();
    let mut spec = StreamSpec::new(a.clone());
    spec.limits.max_age = Some(Duration::from_secs(1));
    spec.dedupe_window = Duration::from_millis(500);
    stream.ensure_stream(&spec).await.unwrap();
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.max_batch = 1;
    cfg.ack_wait = Duration::from_secs(30);
    let consumer = stream.consumer(cfg).await.unwrap();
    for i in 1..=3 {
        stream.publish(msg(&a, &format!("evt_{i}"))).await.unwrap();
    }
    let d = consumer
        .fetch(Duration::from_secs(2))
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    d.ack().await.unwrap();
    let _unacked = consumer.fetch(Duration::from_secs(2)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let stats = consumer.stats().await.unwrap();
    assert_eq!(stats.stream_first_sequence, 4);
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.lag(), 0);
    assert_eq!(stats.expired_undelivered(), 1);
    assert!(
        consumer
            .fetch(Duration::from_millis(300))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_behaviour_for_work_queue_violations() {
    let Some(server) =
        support::NatsServer::start("server_behaviour_for_work_queue_violations").await
    else {
        return;
    };
    let stream = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    use async_nats::jetstream::{consumer, stream as js_stream};
    let ctx = stream.context();

    let a = address();
    stream
        .ensure_stream(&StreamSpec::new(a.clone()))
        .await
        .unwrap();
    let mut cfg = ctx
        .get_stream(a.stream_name())
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .config
        .clone();
    cfg.retention = js_stream::RetentionPolicy::WorkQueue;
    let err = ctx
        .update_stream(cfg)
        .await
        .expect_err("limits -> workqueue");
    assert!(err.to_string().contains("error code 10052"), "{err}");

    let wq = StreamAddress::new(TenantId::new("tenant_b").unwrap(), StreamKind::events());
    stream
        .ensure_stream(&StreamSpec::work_queue(wq.clone()))
        .await
        .unwrap();
    let mut cfg = ctx
        .get_stream(wq.stream_name())
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .config
        .clone();
    cfg.retention = js_stream::RetentionPolicy::Limits;
    let err = ctx
        .update_stream(cfg)
        .await
        .expect_err("workqueue -> limits");
    assert!(err.to_string().contains("error code 10052"), "{err}");

    let _core = stream
        .consumer(ConsumerConfig::new(
            wq.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    let raw = consumer::pull::Config {
        durable_name: Some("other".into()),
        ack_policy: consumer::AckPolicy::Explicit,
        filter_subject: wq.subject_filter(),
        ..Default::default()
    };
    let created: Result<consumer::PullConsumer, _> =
        ctx.create_consumer_on_stream(raw, wq.stream_name()).await;
    let Err(err) = created else {
        panic!("second consumer on a work queue was accepted");
    };
    assert!(err.to_string().contains("error code 10100"), "{err}");
}

fn wq_message(address: &StreamAddress, i: usize) -> OutboundMessage {
    msg(address, &format!("evt_{i}"))
}

async fn wait_for_reconnect(stream: &JetStreamStream, before: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while stream.connection_epoch() == before {
        assert!(
            std::time::Instant::now() < deadline,
            "client did not reconnect"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settlement_after_broker_restart_fails_fast() {
    let Some(mut server) =
        support::NatsServer::start("settlement_after_broker_restart_fails_fast").await
    else {
        return;
    };
    let config = JetStreamConfig {
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let stream = JetStreamStream::connect(&server.url, config).await.unwrap();
    let a = address();
    stream
        .ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    let results = stream
        .publish_batch((0..8).map(|i| wq_message(&a, i)).collect())
        .await;
    assert!(results.iter().all(Result::is_ok));
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.ack_wait = Duration::from_secs(1);
    let consumer = stream.consumer(cfg).await.unwrap();
    let mut fetched = Vec::new();
    while fetched.len() < 8 {
        fetched.extend(
            consumer
                .fetch(Duration::from_secs(2))
                .await
                .unwrap()
                .deliveries,
        );
    }
    let epoch = stream.connection_epoch();

    server.kill();
    server.restart().await;
    wait_for_reconnect(&stream, epoch).await;
    assert!(stream.connection_epoch() > epoch);

    let started = std::time::Instant::now();
    let second_half = fetched.split_off(4);
    for d in fetched {
        let err = d.ack().await.expect_err("stale delivery");
        assert!(matches!(err, StreamError::StaleDelivery(_)), "{err:?}");
    }
    let r = sfd_stream::Delivery::settle_all(second_half, sfd_stream::Settlement::Ack).await;
    assert!(
        r.iter()
            .all(|x| matches!(x, Err(StreamError::StaleDelivery(_)))),
        "{r:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "stale settlements took {:?}",
        started.elapsed()
    );
    assert_eq!(stream.metrics().settle_errors, 8);

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let b = consumer.fetch(Duration::from_millis(500)).await.unwrap();
        assert!(b.exhausted.is_empty());
        let r = sfd_stream::Delivery::settle_all(b.deliveries, sfd_stream::Settlement::Ack).await;
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        if stream.stream_stats(&a).await.unwrap().messages == 0 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "messages not drained");
    }
    assert_eq!(consumer.stats().await.unwrap().lag(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivery_counts_do_not_go_backwards_across_broker_restart() {
    let Some(mut server) =
        support::NatsServer::start("delivery_counts_do_not_go_backwards_across_broker_restart")
            .await
    else {
        return;
    };
    let stream = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let a = address();
    stream
        .ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    stream.publish(wq_message(&a, 1)).await.unwrap();
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.ack_wait = Duration::from_secs(1);
    cfg.max_deliver = 3;
    let consumer = stream.consumer(cfg.clone()).await.unwrap();

    let d = consumer
        .fetch(Duration::from_secs(2))
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    assert_eq!(d.delivery_count(), 1);
    d.nak(None).await.unwrap();
    let d = consumer
        .fetch(Duration::from_secs(2))
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    assert_eq!(d.delivery_count(), 2);
    let epoch = stream.connection_epoch();

    server.kill();
    server.restart().await;
    wait_for_reconnect(&stream, epoch).await;
    let _ = d.nak(None).await;

    let consumer = stream.consumer(cfg).await.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let d = loop {
        let mut b = consumer.fetch(Duration::from_millis(500)).await.unwrap();
        if let Some(d) = b.deliveries.pop() {
            break d;
        }
        assert!(std::time::Instant::now() < deadline, "not redelivered");
    };
    assert_eq!(
        d.delivery_count(),
        3,
        "count went backwards after broker restart"
    );
    assert!(d.is_last_attempt());
    d.nak(None).await.unwrap();
    let mut b = consumer.fetch(Duration::from_secs(2)).await.unwrap();
    let e = b
        .exhausted
        .pop()
        .expect("exhausted after max_deliver attempts");
    assert_eq!(e.delivery_count(), 4);
    e.term().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_on_limits_stream_redelivers_acked_above_floor() {
    let Some(server) =
        support::NatsServer::start("recovery_on_limits_stream_redelivers_acked_above_floor").await
    else {
        return;
    };
    let a = address();
    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.max_batch = 3;
    {
        let dead = JetStreamStream::connect(&server.url, JetStreamConfig::default())
            .await
            .unwrap();
        dead.ensure_stream(&StreamSpec::new(a.clone()))
            .await
            .unwrap();
        let r = dead
            .publish_batch((1..=4).map(|i| msg(&a, &format!("m{i}"))).collect())
            .await;
        assert!(r.iter().all(Result::is_ok));
        let c = dead.consumer(cfg.clone()).await.unwrap();
        let mut b = c.fetch(Duration::from_secs(2)).await.unwrap();
        assert_eq!(b.deliveries.len(), 3);
        b.deliveries.remove(1).ack().await.unwrap();
        std::mem::forget(b);
    }
    let s = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let c = s.consumer(cfg).await.unwrap();
    let rec = c.recover_in_order().await.unwrap();
    assert_eq!(rec.outstanding, 2);
    let mut got = Vec::new();
    while got.len() < 4 {
        let b = c.fetch(Duration::from_secs(2)).await.unwrap();
        assert!(!b.deliveries.is_empty());
        for d in b.deliveries {
            got.push((
                d.message().message_id.as_str().to_owned(),
                d.delivery_count(),
            ));
            d.ack().await.unwrap();
        }
    }
    let expected: Vec<(String, u32)> = vec![
        ("m1".into(), 2),
        ("m2".into(), 2),
        ("m3".into(), 2),
        ("m4".into(), 1),
    ];
    assert_eq!(got, expected);
}

async fn incarnation_of(stream: &JetStreamStream, a: &StreamAddress) -> Option<StreamIncarnation> {
    stream.stream_stats(a).await.unwrap().incarnation
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incarnation_survives_restart_and_changes_on_recreate() {
    let Some(mut server) =
        support::NatsServer::start("incarnation_survives_restart_and_changes_on_recreate").await
    else {
        return;
    };
    let a = address();
    let s1 = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    s1.ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    let inc1 = incarnation_of(&s1, &a).await.expect("assigned at creation");
    for i in 0..5 {
        s1.publish(msg(&a, &format!("old{i}"))).await.unwrap();
    }
    s1.ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    assert_eq!(incarnation_of(&s1, &a).await, Some(inc1));
    let c = s1
        .consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(c.incarnation(), Some(inc1));

    let epoch = s1.connection_epoch();
    server.kill();
    server.restart().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while s1.connection_epoch() == epoch {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let s2 = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    assert_eq!(
        incarnation_of(&s2, &a).await,
        Some(inc1),
        "restart changed identity"
    );

    s2.context().delete_stream(a.stream_name()).await.unwrap();
    s2.ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    for i in 0..8 {
        s2.publish(msg(&a, &format!("new{i}"))).await.unwrap();
    }
    let st = s2.stream_stats(&a).await.unwrap();
    assert_eq!(st.last_sequence, 8);
    let inc2 = st.incarnation.expect("assigned at re-creation");
    assert_ne!(inc2, inc1, "re-created stream kept the old identity");
    let c = s2
        .consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(c.incarnation(), Some(inc2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incarnation_for_streams_created_elsewhere() {
    let Some(server) =
        support::NatsServer::start("incarnation_for_streams_created_elsewhere").await
    else {
        return;
    };
    use async_nats::jetstream::stream as js_stream;
    let a = address();
    let s = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let ctx = s.context().clone();
    let raw = js_stream::Config {
        name: a.stream_name(),
        subjects: vec![a.subject_filter()],
        max_messages: 1_000_000,
        max_bytes: 1 << 30,
        max_age: Duration::from_secs(7 * 24 * 3600),
        max_message_size: 1 << 20,
        discard: js_stream::DiscardPolicy::New,
        ..Default::default()
    };
    ctx.create_stream(raw.clone()).await.unwrap();
    assert_eq!(incarnation_of(&s, &a).await, None);
    s.ensure_stream(&StreamSpec::new(a.clone())).await.unwrap();
    let inc = incarnation_of(&s, &a)
        .await
        .expect("assigned by ensure_stream");
    s.ensure_stream(&StreamSpec::new(a.clone())).await.unwrap();
    assert_eq!(incarnation_of(&s, &a).await, Some(inc));

    let copied = ctx
        .get_stream(a.stream_name())
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .config
        .clone();
    assert!(copied.metadata.contains_key(sfd_stream::INCARNATION_KEY));
    ctx.delete_stream(a.stream_name()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut copied = copied;
    copied.metadata.retain(|k, _| !k.starts_with("_nats."));
    ctx.create_stream(copied).await.unwrap();
    let after = incarnation_of(&s, &a).await.expect("metadata was copied");
    assert_ne!(
        after, inc,
        "copied metadata must not alias the old incarnation"
    );
}

fn user_entry(user: &str, password: &str, perms: &NatsPermissions) -> String {
    let list = |v: &[String]| {
        v.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{{user: {user:?}, password: {password:?}, permissions: {{publish: {{allow: [{}]}}, subscribe: {{allow: [{}]}}}}}}",
        list(&perms.publish),
        list(&perms.subscribe)
    )
}

fn as_user(url: &str, user: &str, password: &str) -> ConnectionSettings {
    let mut s = ConnectionSettings::new([url]);
    s.credentials = Some(Credentials::UserPassword {
        user: user.into(),
        password: password.into(),
    });
    s
}

fn tenant_address(tenant: &str) -> StreamAddress {
    StreamAddress::new(TenantId::new(tenant).unwrap(), StreamKind::events())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_permissions_cover_the_ledger_and_isolate_tenants() {
    let a = tenant_address("tenant_a");
    let b = tenant_address("tenant_b");
    let users = vec![
        user_entry(
            "a",
            "pa",
            &NatsPermissions::for_streams(std::slice::from_ref(&a), "_INBOX"),
        ),
        user_entry(
            "b",
            "pb",
            &NatsPermissions::for_streams(std::slice::from_ref(&b), "_INBOX"),
        ),
    ];
    let Some(server) = support::NatsServer::start_with_auth(
        "stream_permissions_cover_the_ledger_and_isolate_tenants",
        &users,
    )
    .await
    else {
        return;
    };

    assert!(
        JetStreamStream::connect_with(
            &ConnectionSettings::new([server.url.as_str()]),
            JetStreamConfig::default()
        )
        .await
        .is_err()
    );

    let mut cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    cfg.max_batch = 2;
    {
        let sa = JetStreamStream::connect_with(
            &as_user(&server.url, "a", "pa"),
            JetStreamConfig::default(),
        )
        .await
        .unwrap();
        sa.ensure_stream(&StreamSpec::work_queue(a.clone()))
            .await
            .unwrap();
        let r = sa
            .publish_batch((1..=3).map(|i| msg(&a, &format!("m{i}"))).collect())
            .await;
        assert!(r.iter().all(Result::is_ok), "{r:?}");
        let c = sa.consumer(cfg.clone()).await.unwrap();
        let mut b1 = c.fetch(Duration::from_secs(2)).await.unwrap();
        b1.deliveries.remove(0).nak(None).await.unwrap();
        let b2 = c.fetch(Duration::from_secs(2)).await.unwrap();
        assert!(
            b2.deliveries.iter().any(|d| d.delivery_count() == 2),
            "{b2:?}"
        );
        std::mem::forget((b1, b2));
    }
    let sa =
        JetStreamStream::connect_with(&as_user(&server.url, "a", "pa"), JetStreamConfig::default())
            .await
            .unwrap();
    let c = sa.consumer(cfg).await.unwrap();
    let rec = c.recover_in_order().await.unwrap();
    assert!(rec.repositioned);
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let b = c.fetch(Duration::from_secs(2)).await.unwrap();
        assert!(!b.deliveries.is_empty());
        for d in b.deliveries {
            seen.push((
                d.message().message_id.as_str().to_owned(),
                d.delivery_count(),
            ));
            d.ack().await.unwrap();
        }
    }
    assert_eq!(seen[0], ("m1".to_string(), 3), "{seen:?}");
    assert_eq!(c.stats().await.unwrap().lag(), 0);
    assert!(sa.stream_stats(&a).await.unwrap().incarnation.is_some());

    // Tenant b: works on its own stream, cannot reach tenant a's stream or ledger.
    let short = JetStreamConfig {
        request_timeout: Duration::from_secs(1),
        ..Default::default()
    };
    let sb = JetStreamStream::connect_with(&as_user(&server.url, "b", "pb"), short)
        .await
        .unwrap();
    sb.ensure_stream(&StreamSpec::work_queue(b.clone()))
        .await
        .unwrap();
    sb.publish(msg(&b, "b1")).await.unwrap();
    assert!(sb.stream_stats(&a).await.is_err());
    assert!(sb.publish(msg(&a, "forged")).await.is_err());
    assert!(
        sb.consumer(ConsumerConfig::new(
            a.clone(),
            ConsumerName::new("core").unwrap()
        ))
        .await
        .is_err()
    );
    let ledger_key = format!("$KV.SFD_ATT_tenant_a_K_events.core.e.{}", 2);
    let _ = sb.context().client().publish(ledger_key, "99".into()).await;
    sb.context().client().flush().await.unwrap();
    let admin = async_nats::jetstream::new(server.admin_client().await);
    let kv = admin
        .get_key_value("SFD_ATT_tenant_a_K_events")
        .await
        .unwrap();
    assert_eq!(
        kv.get("core.e.2").await.unwrap(),
        None,
        "tenant b wrote tenant a's ledger"
    );
    assert_eq!(
        sa.stream_stats(&a).await.unwrap().messages,
        0,
        "tenant b published to tenant a"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ledger_forgery_without_auth_exhausts_a_message() {
    let Some(server) =
        support::NatsServer::start("ledger_forgery_without_auth_exhausts_a_message").await
    else {
        return;
    };
    let a = address();
    let s = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    s.ensure_stream(&StreamSpec::work_queue(a.clone()))
        .await
        .unwrap();
    s.publish(msg(&a, "victim")).await.unwrap();
    let cfg = ConsumerConfig::new(a.clone(), ConsumerName::new("core").unwrap());
    drop(s.consumer(cfg.clone()).await.unwrap());

    let attacker = async_nats::jetstream::new(async_nats::connect(&server.url).await.unwrap());
    let kv = attacker
        .get_key_value(format!("SFD_ATT_{}_K_{}", a.tenant, a.kind))
        .await
        .unwrap();
    kv.put("core.e.1", "99".into()).await.unwrap();

    let fresh = JetStreamStream::connect(&server.url, JetStreamConfig::default())
        .await
        .unwrap();
    let c = fresh.consumer(cfg).await.unwrap();
    let b = c.fetch(Duration::from_secs(2)).await.unwrap();
    assert!(b.deliveries.is_empty());
    assert_eq!(b.exhausted.len(), 1, "forged count did not take effect");
    assert_eq!(b.exhausted[0].delivery_count(), 100);
}
