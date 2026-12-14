//! `PinnedEndpoint`: buffered and streaming exchanges against scripted local servers.

mod common;

use common::*;
use http::{HeaderMap, Method};
use sfd_connectors::egress::{AddressClass, EgressRuleConfig, NetworkMode};
use sfd_connectors::endpoint::{
    EndpointError, EndpointOptions, EndpointSetupError, PinnedEndpoint, StreamError, StreamLimits,
    StreamRequest,
};
use sfd_connectors::http::TransportError;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use url::Url;

const HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";

fn chunk(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:x}\r\n", data.len()).into_bytes();
    v.extend_from_slice(data);
    v.extend_from_slice(b"\r\n");
    v
}

fn endpoint(addr: SocketAddr, tweak: impl FnOnce(&mut EndpointOptions)) -> PinnedEndpoint {
    let env = loopback_env(addr.port());
    let mut opts = EndpointOptions::default();
    tweak(&mut opts);
    let url = Url::parse(&format!("http://127.0.0.1:{}/base", addr.port())).unwrap();
    PinnedEndpoint::new(url, opts, &env.deps.egress).unwrap()
}

fn limits() -> StreamLimits {
    StreamLimits {
        deadline: Duration::from_secs(5),
        idle_timeout: Some(Duration::from_secs(2)),
        max_total_bytes: 1 << 20,
    }
}

async fn open(
    ep: &PinnedEndpoint,
    limits: StreamLimits,
    cancel: &CancellationToken,
) -> sfd_connectors::endpoint::StreamingResponse {
    let url = ep.url_for("/v1/stream");
    ep.send_streaming(
        StreamRequest {
            method: Method::POST,
            url: &url,
            headers: HeaderMap::new(),
            body: b"{}".to_vec(),
        },
        limits,
        cancel,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn streams_lines_split_across_chunks_with_every_terminator() {
    let addr = raw_server(|mut sock| async move {
        let _ = sock.write_all(HEAD).await;
        for part in [
            &b"data: one\r"[..],
            b"\ndata: t",
            b"wo\n\nda",
            b"ta: three\rdata: four",
            b"\r\n",
            b"tail-without-newline",
        ] {
            let _ = sock.write_all(&chunk(part)).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    })
    .await;
    let ep = endpoint(addr, |_| {});
    let resp = open(&ep, limits(), &CancellationToken::new()).await;
    assert_eq!(resp.status, 200);
    let mut lines = resp.lines(64);
    let mut got = Vec::new();
    while let Some(l) = lines.next_line().await.unwrap() {
        got.push(String::from_utf8(l).unwrap());
    }
    assert_eq!(
        got,
        [
            "data: one",
            "data: two",
            "",
            "data: three",
            "data: four",
            "tail-without-newline"
        ]
    );
}

#[tokio::test]
async fn stalled_stream_hits_idle_timeout_and_deadline() {
    let addr = raw_server(|mut sock| async move {
        let _ = sock.write_all(HEAD).await;
        let _ = sock.write_all(&chunk(b"data: first\n")).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    })
    .await;
    let ep = endpoint(addr, |_| {});
    let mut lines = open(
        &ep,
        StreamLimits {
            idle_timeout: Some(Duration::from_millis(200)),
            ..limits()
        },
        &CancellationToken::new(),
    )
    .await
    .lines(1024);
    assert_eq!(lines.next_line().await.unwrap().unwrap(), b"data: first");
    let t = Instant::now();
    assert!(matches!(lines.next_line().await, Err(StreamError::Idle(_))));
    assert!(t.elapsed() < Duration::from_secs(1));

    let mut lines = open(
        &ep,
        StreamLimits {
            deadline: Duration::from_millis(400),
            idle_timeout: None,
            ..limits()
        },
        &CancellationToken::new(),
    )
    .await
    .lines(1024);
    let t = Instant::now();
    let _ = lines.next_line().await;
    assert!(matches!(
        lines.next_line().await,
        Err(StreamError::Transport(TransportError::Timeout(_)))
    ));
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn over_long_line_is_refused_without_buffering_it() {
    let addr = raw_server(|mut sock| async move {
        let _ = sock.write_all(HEAD).await;
        let _ = sock.write_all(&chunk(b"ok\n")).await;
        for _ in 0..100 {
            if sock.write_all(&chunk(&[b'x'; 512])).await.is_err() {
                return;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
    })
    .await;
    let ep = endpoint(addr, |_| {});
    let mut lines = open(&ep, limits(), &CancellationToken::new())
        .await
        .lines(1024);
    assert_eq!(lines.next_line().await.unwrap().unwrap(), b"ok");
    match lines.next_line().await {
        Err(StreamError::LineTooLong { limit: 1024 }) => {}
        other => panic!("{other:?}"),
    }
    assert!(
        lines.response().received() < 4096,
        "{}",
        lines.response().received()
    );
    assert!(matches!(lines.next_line().await, Ok(None)));
}

#[tokio::test]
async fn total_size_bound_is_enforced() {
    let addr = raw_server(|mut sock| async move {
        let _ = sock.write_all(HEAD).await;
        for _ in 0..1000 {
            if sock.write_all(&chunk(b"data: 0123456789\n")).await.is_err() {
                return;
            }
        }
    })
    .await;
    let ep = endpoint(addr, |_| {});
    let mut lines = open(
        &ep,
        StreamLimits {
            max_total_bytes: 1000,
            ..limits()
        },
        &CancellationToken::new(),
    )
    .await
    .lines(1024);
    let mut n = 0;
    let err = loop {
        match lines.next_line().await {
            Ok(Some(_)) => n += 1,
            Ok(None) => panic!("stream ended"),
            Err(e) => break e,
        }
    };
    assert!(
        matches!(err, StreamError::TooLarge { limit: 1000 }),
        "{err:?}"
    );
    assert!(n <= 1000 / 17, "{n}");
}

async fn watched_server() -> (SocketAddr, oneshot::Receiver<Duration>) {
    let (tx, rx) = oneshot::channel();
    let tx = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));
    let addr = raw_server(move |sock| {
        let tx = tx.clone();
        async move {
            let (mut rd, mut wr) = sock.into_split();
            let _ = wr.write_all(HEAD).await;
            let writer = tokio::spawn(async move {
                loop {
                    if wr.write_all(&chunk(b"data: tick\n")).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
            let mut buf = [0u8; 64];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let closed_at = Instant::now();
            writer.abort();
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(closed_at.elapsed());
            }
        }
    })
    .await;
    (addr, rx)
}

#[tokio::test]
async fn cancellation_closes_the_connection() {
    let (addr, closed) = watched_server().await;
    let ep = endpoint(addr, |_| {});
    let cancel = CancellationToken::new();
    let mut lines = open(&ep, limits(), &cancel).await.lines(1024);
    lines.next_line().await.unwrap().unwrap();
    lines.next_line().await.unwrap().unwrap();
    cancel.cancel();
    let t = Instant::now();
    assert!(matches!(
        lines.next_line().await,
        Err(StreamError::Transport(TransportError::Cancelled))
    ));
    assert!(t.elapsed() < Duration::from_millis(100));
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("server did not see the connection close")
        .unwrap();
    drop(lines);
}

#[tokio::test]
async fn dropping_the_response_closes_the_connection() {
    let (addr, closed) = watched_server().await;
    let ep = endpoint(addr, |_| {});
    let mut lines = open(&ep, limits(), &CancellationToken::new())
        .await
        .lines(1024);
    lines.next_line().await.unwrap().unwrap();
    drop(lines);
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("server did not see the connection close")
        .unwrap();
}

#[tokio::test]
async fn endpoint_cancellation_also_stops_streams() {
    let (addr, closed) = watched_server().await;
    let mut ep = endpoint(addr, |_| {});
    let shutdown = CancellationToken::new();
    ep.set_cancellation(shutdown.clone());
    let mut lines = open(&ep, limits(), &CancellationToken::new())
        .await
        .lines(1024);
    lines.next_line().await.unwrap().unwrap();
    shutdown.cancel();
    assert!(lines.next_line().await.is_err());
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn buffered_send_limiter_and_origin() {
    let srv = server(|_| async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        response(200, &[], "hello")
    })
    .await;
    let ep = std::sync::Arc::new(endpoint(srv.addr, |o| {
        o.max_concurrency = 1;
        o.queue_timeout = Some(Duration::from_millis(50));
    }));
    let url = ep.url_for("x");
    assert_eq!(url.path(), "/base/x");
    let (e2, u2) = (ep.clone(), url.clone());
    let first = tokio::spawn(async move {
        e2.send(Method::GET, &u2, HeaderMap::new(), vec![], None)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(matches!(
        ep.send(Method::GET, &url, HeaderMap::new(), vec![], None)
            .await,
        Err(EndpointError::Busy { .. })
    ));
    let r = first.await.unwrap().unwrap();
    assert_eq!(r.body, b"hello");
    assert_eq!(srv.requests()[0].method, "GET");
    assert_eq!(srv.requests()[0].path, "/base/x");

    let other = Url::parse("http://127.0.0.2:1/x").unwrap();
    assert!(matches!(
        ep.send(Method::GET, &other, HeaderMap::new(), vec![], None)
            .await,
        Err(EndpointError::WrongOrigin)
    ));
    assert!(matches!(
        ep.send(
            Method::GET,
            &url,
            HeaderMap::new(),
            vec![],
            Some(Duration::from_millis(50))
        )
        .await,
        Err(EndpointError::Transport(TransportError::Timeout(_)))
    ));
}

#[test]
fn tls_off_loopback_is_a_guard_option() {
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("models.internal".into()),
            cidr: None,
            ports: vec![],
            class: AddressClass::Private,
            allow_plaintext: true,
        }],
    );
    let url = Url::parse("http://models.internal/v1").unwrap();
    assert!(PinnedEndpoint::new(url.clone(), EndpointOptions::default(), &env.deps.egress).is_ok());
    let e = PinnedEndpoint::new(
        url,
        EndpointOptions {
            require_tls_off_loopback: true,
            ..EndpointOptions::default()
        },
        &env.deps.egress,
    )
    .unwrap_err();
    assert!(
        matches!(e, EndpointSetupError::PlaintextOffLoopback { .. }),
        "{e}"
    );
    assert!(e.to_string().contains("http://models.internal:80"), "{e}");
    let srv_port = 9;
    let env = loopback_env(srv_port);
    let url = Url::parse(&format!("http://127.0.0.1:{srv_port}/")).unwrap();
    assert!(
        PinnedEndpoint::new(
            url,
            EndpointOptions {
                require_tls_off_loopback: true,
                ..EndpointOptions::default()
            },
            &env.deps.egress
        )
        .is_ok()
    );
}
