//! Syslog over real sockets: UDP, TCP (both framings), TLS with client certificates, the exposure
//! rule, loss accounting, backpressure, hostile peers and live/replay equivalence.

mod common;

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use sfd_core::source::{Source, SourceError};
use sfd_ingest::netpolicy::{BindRequest, PeerAuthorizer, PeerInfo, default_bind_rule};
use sfd_ingest::syslog::{
    ParseOptions, RepeatCounter, SyslogConfig, SyslogSource, default_mapping, parse_message,
};
use sfd_ingest::{IngestMetrics, JsonlConfig, JsonlMode, JsonlSource, RecordFormat, RetryPolicy};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

fn base(json_cfg: Value) -> SyslogConfig {
    let mut v = json!({
        "retry": {"initial_backoff_ms": 1, "max_backoff_ms": 5},
        "limits": {"batch_max_delay_ms": 10}
    });
    for (k, x) in json_cfg.as_object().unwrap() {
        if k == "limits" {
            for (lk, lv) in x.as_object().unwrap() {
                v["limits"][lk] = lv.clone();
            }
        } else {
            v[k] = x.clone();
        }
    }
    serde_json::from_value(v).unwrap()
}

struct Running {
    sink: Arc<FakeSink>,
    metrics: Arc<IngestMetrics>,
    udp: Option<SocketAddr>,
    tcp: Option<SocketAddr>,
    token: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<Result<(), SourceError>>,
}

impl Running {
    async fn stop(self) -> Arc<FakeSink> {
        self.token.cancel();
        self.task.await.unwrap().unwrap();
        self.sink
    }
}

async fn start(src: SyslogSource) -> Running {
    let (udp, tcp) = (src.udp_addr(), src.tcp_addr());
    let metrics = src.metrics();
    let sink = FakeSink::new();
    let c = ctx(&clock(), vec![]);
    let token = c.shutdown.clone();
    let task = tokio::spawn(Box::new(src).run(c, sink.clone()));
    Running {
        sink,
        metrics,
        udp,
        tcp,
        token,
        task,
    }
}

async fn bind(cfg: SyslogConfig) -> SyslogSource {
    SyslogSource::bind(source_id("syslog"), cfg, None, None)
        .await
        .unwrap()
}

const RFC5424: &str =
    r#"<165>1 2026-12-12T06:00:00.003Z router1 evntslog 42 ID47 [meta@1 site="syd"] link down"#;
const RFC3164: &str = "<34>Dec 12 06:00:01 fw1 sshd[4242]: Failed password for root";

#[tokio::test(flavor = "multi_thread")]
async fn udp_and_tcp_both_framings() {
    let r = start(bind(base(json!({"udp": "127.0.0.1:0", "tcp": "127.0.0.1:0"}))).await).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(format!("{RFC5424}\n").as_bytes(), r.udp.unwrap())
        .await
        .unwrap();
    let mut lf = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    lf.write_all(format!("{RFC3164}\r\n<13>Dec 12 06:00:02 h app: second\n").as_bytes())
        .await
        .unwrap();
    let mut oc = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    let mut body = b"<13>1 2026-12-12T06:00:03Z h a - - - bad ".to_vec();
    body.extend_from_slice(b"\xff\xfe");
    let mut framed = format!("{} ", body.len()).into_bytes();
    framed.extend_from_slice(&body);
    framed.extend_from_slice(b"3 abc");
    oc.write_all(&framed).await.unwrap();
    drop((lf, oc));
    wait_until("five events", || r.sink.events().len() == 5).await;
    let sink = r.stop().await;
    let by_msg = |m: &str| {
        sink.events()
            .into_iter()
            .find(|e| e.attributes.get("message") == Some(&json!(m)))
            .unwrap()
    };
    let e = by_msg("link down");
    assert_eq!(e.kind.as_str(), "syslog.message");
    assert_eq!(
        e.attributes["structured_data"],
        json!({"meta@1": {"site": "syd"}})
    );
    assert_eq!(e.entities[0].id.as_str(), "router1");
    assert_eq!(e.event_time, t("2026-12-12T06:00:00.003Z"));
    let e = by_msg("Failed password for root");
    assert_eq!(
        (
            e.attributes["app_name"].clone(),
            e.attributes["procid"].clone()
        ),
        (json!("sshd"), json!("4242"))
    );
    assert!(
        sink.events()
            .iter()
            .any(|e| e.attributes.get("invalid_utf8") == Some(&json!(true)))
    );
    let e = by_msg("abc");
    assert_eq!(e.attributes["format"], json!("unparsed"));
    assert_eq!(e.attributes["sfd.event_time_source"], json!("ingest_time"));
}

#[tokio::test(flavor = "multi_thread")]
async fn identical_repeats_are_distinct_events_by_default() {
    let r = start(bind(base(json!({"tcp": "127.0.0.1:0"}))).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    for _ in 0..3 {
        s.write_all(format!("{RFC3164}\n").as_bytes())
            .await
            .unwrap();
    }
    drop(s);
    wait_until("three events", || r.sink.events().len() == 3).await;
    let sink = r.stop().await;
    assert_eq!(sink.unique_ids(), 3);
    let mut occ: Vec<i64> = sink
        .events()
        .iter()
        .map(|e| e.attributes["occurrence"].as_i64().unwrap())
        .collect();
    occ.sort();
    assert_eq!(occ, vec![1, 2, 3]);

    let r = start(bind(base(json!({"tcp": "127.0.0.1:0", "identity": "content"}))).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    for _ in 0..3 {
        s.write_all(format!("{RFC3164}\n").as_bytes())
            .await
            .unwrap();
    }
    drop(s);
    wait_until("three deliveries", || r.sink.events().len() == 3).await;
    let sink = r.stop().await;
    assert_eq!(sink.unique_ids(), 1);
}

#[tokio::test]
async fn non_loopback_binds_need_tls_client_certs_an_allowlist_or_an_explicit_opt_in() {
    let err = SyslogSource::bind(
        source_id("s"),
        base(json!({"udp": "0.0.0.0:0"})),
        None,
        None,
    )
    .await
    .err()
    .unwrap();
    assert!(
        err.to_string().contains("insecure_accept_any_peer"),
        "{err}"
    );
    for extra in [
        json!({"udp": "0.0.0.0:0", "allow_peers": ["10.0.0.0/8"]}),
        json!({"tcp": "0.0.0.0:0", "insecure_accept_any_peer": true}),
    ] {
        SyslogSource::bind(source_id("s"), base(extra), None, None)
            .await
            .unwrap();
    }
}

#[derive(Default)]
struct Recorder {
    peers: Mutex<Vec<(SocketAddr, Option<String>)>>,
    deny: bool,
}

impl PeerAuthorizer for Recorder {
    fn check_bind(&self, r: &BindRequest<'_>) -> Result<(), String> {
        default_bind_rule(r)
    }
    fn admit(&self, p: &PeerInfo<'_>) -> bool {
        self.peers
            .lock()
            .unwrap()
            .push((p.addr, p.client_cert_sha256.map(str::to_owned)));
        !self.deny
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_not_admitted_are_refused_and_counted() {
    let policy = Arc::new(Recorder {
        deny: true,
        ..Default::default()
    });
    let src = SyslogSource::bind(
        source_id("s"),
        base(json!({"udp": "127.0.0.1:0", "tcp": "127.0.0.1:0"})),
        Some(policy.clone()),
        None,
    )
    .await
    .unwrap();
    let r = start(src).await;
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(RFC3164.as_bytes(), r.udp.unwrap())
        .await
        .unwrap();
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    let _ = s.write_all(format!("{RFC3164}\n").as_bytes()).await;
    wait_until("two refusals", || {
        r.metrics.snapshot().connections_refused == 2
    })
    .await;
    let m = r.metrics.clone();
    let sink = r.stop().await;
    assert!(sink.events().is_empty());
    assert_eq!(m.snapshot().records_received, 0);
    let src = bind(base(
        json!({"udp": "127.0.0.1:0", "allow_peers": ["10.0.0.0/8"]}),
    ))
    .await;
    let r = start(src).await;
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(RFC3164.as_bytes(), r.udp.unwrap())
        .await
        .unwrap();
    wait_until("refusal", || r.metrics.snapshot().connections_refused == 1).await;
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_overflow_is_dropped_and_counted_exactly() {
    let cfg = base(
        json!({"udp": "127.0.0.1:0", "limits": {"buffer_messages": 4, "per_peer_rate": 0, "global_rate": 0, "batch_max_events": 1}}),
    );
    let r = start(bind(cfg).await).await;
    r.sink
        .script(std::iter::repeat_n(Step::Overloaded, 1_000_000));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sent = 200;
    for i in 0..sent {
        udp.send_to(
            format!("<13>Dec 12 06:00:00 h app: m{i}").as_bytes(),
            r.udp.unwrap(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    wait_until("drops counted", || {
        r.metrics.snapshot().dropped_buffer_full > 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    r.sink.clear_script();
    let m = r.metrics.clone();
    let delivered = || r.sink.events().len() as u64;
    wait_until("accounting balances", || {
        delivered() + m.snapshot().dropped_buffer_full == sent
    })
    .await;
    let dropped = m.snapshot().dropped_buffer_full;
    assert!(dropped >= 150, "only {dropped} dropped: the buffer is 4");
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_rate_limit_drops_and_counts() {
    let cfg =
        base(json!({"udp": "127.0.0.1:0", "limits": {"per_peer_rate": 10, "global_rate": 0}}));
    let r = start(bind(cfg).await).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..100 {
        udp.send_to(
            format!("<13>Dec 12 06:00:00 h app: m{i}").as_bytes(),
            r.udp.unwrap(),
        )
        .await
        .unwrap();
    }
    let m = r.metrics.clone();
    wait_until("all accounted", || {
        r.sink.events().len() as u64 + m.snapshot().dropped_rate_limited == 100
    })
    .await;
    assert!(m.snapshot().dropped_rate_limited >= 80);
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_backpressure_loses_nothing() {
    let cfg = base(
        json!({"tcp": "127.0.0.1:0", "limits": {"buffer_messages": 4, "batch_max_events": 10}}),
    );
    let r = start(bind(cfg).await).await;
    r.sink.script(std::iter::repeat_n(Step::Overloaded, 300));
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    let n = 500;
    let mut all = Vec::new();
    for i in 0..n {
        all.extend_from_slice(format!("<13>Dec 12 06:00:00 h app: m{i}\n").as_bytes());
    }
    s.write_all(&all).await.unwrap();
    drop(s);
    wait_until("all delivered", || r.sink.events().len() == n).await;
    let m = r.metrics.snapshot();
    assert_eq!((m.dropped_buffer_full, m.dropped_rate_limited), (0, 0));
    assert!(m.sink_retries > 0);
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_tcp_peers() {
    let cfg = base(
        json!({"tcp": "127.0.0.1:0", "limits": {"max_message_bytes": 1024, "frame_timeout_ms": 200, "max_connections": 3}}),
    );
    let r = start(bind(cfg).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    s.write_all(b"99999999 <13>x").await.unwrap();
    wait_until("closed", || {
        r.metrics.snapshot().connections_closed_abnormally == 1
    })
    .await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    let mut big = vec![b'<'; 5000];
    big.extend_from_slice(b"\n<13>Dec 12 06:00:00 h app: after\n");
    s.write_all(&big).await.unwrap();
    wait_until("after delivered", || r.sink.events().len() == 1).await;
    assert_eq!(r.metrics.snapshot().records_rejected, 1);
    drop(s);
    // Slow loris: a started frame that never completes is cut off.
    let mut slow = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    slow.write_all(b"<13>never fin").await.unwrap();
    wait_until("slow peer closed", || {
        r.metrics.snapshot().connections_closed_abnormally == 2
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..6 {
        held.push(TcpStream::connect(r.tcp.unwrap()).await.unwrap());
    }
    wait_until("refused", || r.metrics.snapshot().connections_refused >= 3).await;
    drop((held, slow));
    r.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_with_required_client_certificates() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client = CertificateParams::new(vec!["device-1".into()])
        .unwrap()
        .signed_by(&client_key, &issuer)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, pem: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, pem).unwrap();
        p
    };
    let chain = write("server.pem", &server.pem());
    let ca_file = write("ca.pem", &ca.pem());
    let secrets = Arc::new(MapSecrets(HashMap::from([(
        "syslog-key".to_owned(),
        server_key.serialize_pem().into_bytes(),
    )])));
    let cfg = base(json!({
        "tls": {"listen": "0.0.0.0:0", "cert_chain_file": chain, "private_key": "secret://syslog-key",
                "client_ca_file": ca_file, "require_client_cert": true}
    }));
    let policy = Arc::new(Recorder::default());
    let src = SyslogSource::bind(source_id("s"), cfg, Some(policy.clone()), Some(secrets))
        .await
        .unwrap();
    let port = src.tls_addr().unwrap().port();
    let r = start(src).await;

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
        .unwrap();
    let provider = sfd_connectors::tls::crypto_provider();
    let builder = || {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
    };
    let with_cert = builder()
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(client.pem().as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(client_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let send = |cfg: rustls::ClientConfig| async move {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let mut tls = conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await?;
        tls.write_all(format!("{RFC5424}\n").as_bytes()).await?;
        tls.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    send(with_cert).await.unwrap();
    wait_until("tls event", || r.sink.events().len() == 1).await;
    let _ = send(builder().with_no_client_auth()).await;
    wait_until("failed handshake counted", || {
        r.metrics.snapshot().connections_closed_abnormally >= 1
    })
    .await;
    let sink = r.stop().await;
    assert_eq!(sink.events().len(), 1);
    let peers = policy.peers.lock().unwrap().clone();
    assert_eq!(peers.len(), 1);
    assert_eq!(
        peers[0].1.as_ref().map(String::len),
        Some(64),
        "client cert fingerprint"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_drains_what_was_read() {
    let cfg = base(
        json!({"tcp": "127.0.0.1:0", "limits": {"batch_max_delay_ms": 60000, "batch_max_events": 1000}}),
    );
    let r = start(bind(cfg).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    for i in 0..20 {
        s.write_all(format!("<13>Dec 12 06:00:00 h app: m{i}\n").as_bytes())
            .await
            .unwrap();
    }
    s.flush().await.unwrap();
    wait_until("read", || r.metrics.snapshot().records_received == 20).await;
    let sink = r.stop().await;
    assert_eq!(
        sink.events().len(),
        20,
        "buffered events delivered on shutdown"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn syslog_tcp_matches_a_jsonl_fixture_of_the_parsed_records() {
    let lines = [
        RFC5424.to_owned(),
        RFC3164.to_owned(),
        RFC3164.to_owned(),
        "<13>Dec 12 06:00:05 host app[1]: hello".to_owned(),
    ];
    let r = start(bind(base(json!({"tcp": "127.0.0.1:0"}))).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    for l in &lines {
        s.write_all(format!("{l}\n").as_bytes()).await.unwrap();
    }
    drop(s);
    wait_until("live events", || r.sink.events().len() == lines.len()).await;
    let live = r.stop().await.events();

    let mut repeats = RepeatCounter::default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("syslog.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    for l in &lines {
        let mut rec = parse_message(
            l.as_bytes(),
            t("2026-12-12T07:00:00Z"),
            &ParseOptions::default(),
        );
        repeats.annotate(&mut rec);
        writeln!(f, "{rec}").unwrap();
    }
    drop(f);
    let src = JsonlSource::new(
        source_id("syslog"),
        JsonlConfig {
            path,
            mode: JsonlMode::Bounded,
            poll_interval_ms: 10,
            format: RecordFormat::Json(Box::new(default_mapping())),
            limits: Default::default(),
            retry: RetryPolicy::default(),
            lines: Default::default(),
            log_type_field: None,
        },
    )
    .unwrap();
    let sink = FakeSink::new();
    let later = sfd_contracts::ManualClock::new(t("2027-01-01T00:00:00Z"));
    Box::new(src)
        .run(ctx(&later, vec![]), sink.clone())
        .await
        .unwrap();
    assert_eq!(comparable(live), comparable(sink.events()));
}

#[tokio::test(flavor = "multi_thread")]
async fn recorded_frames_replay_to_the_live_events() {
    use sfd_ingest::netpolicy::SyslogTransport;
    use sfd_ingest::syslog::{SyslogFrame, SyslogIdentity, syslog_record};
    let lines = [
        RFC5424,
        RFC3164,
        RFC3164,
        "no pri at all",
        "<13>Dec 12 06:00:09 h a: x",
    ];
    let r = start(bind(base(json!({"tcp": "127.0.0.1:0"}))).await).await;
    let mut s = TcpStream::connect(r.tcp.unwrap()).await.unwrap();
    let peer = s.local_addr().unwrap();
    for l in lines {
        s.write_all(format!("{l}\n").as_bytes()).await.unwrap();
    }
    drop(s);
    wait_until("live", || r.sink.events().len() == lines.len()).await;
    let live = r.stop().await.events();

    let pipeline = sfd_ingest::RecordPipeline::json(
        tenant(),
        source_id("syslog"),
        default_mapping(),
        sfd_contracts::Classification::Internal,
        None,
    )
    .unwrap();
    let mut repeats = RepeatCounter::default();
    let recorded: Vec<_> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let frame = SyslogFrame {
                data: l.as_bytes(),
                transport: SyslogTransport::Tcp,
                peer,
                sequence: i as u64 + 1,
                received_at: t("2026-12-12T07:00:00Z"),
            };
            (
                pipeline.clone(),
                syslog_record(
                    &frame,
                    &ParseOptions::default(),
                    SyslogIdentity::Occurrence,
                    &mut repeats,
                ),
            )
        })
        .collect();
    assert_eq!(replay_records(recorded).await, live);
}
