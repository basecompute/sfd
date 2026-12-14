//! The syslog and email outputs against local fakes: a syslog collector over TCP, TLS and UDP, and
//! a scriptable SMTP server with STARTTLS, implicit TLS and AUTH PLAIN/LOGIN.

mod common;

use base64::Engine;
use common::vendor::*;
use common::*;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sfd_connectors::egress::NetworkMode;
use sfd_connectors::sinks::syslog::{cef_header, cef_value, sd_value};
use sfd_connectors::{AddressClass, EgressRule, OutputSink, SecretRef};
use sfd_plugins::Sink;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

fn acceptor(ca: &Ca, names: &[&str]) -> tokio_rustls::TlsAcceptor {
    let mut params =
        CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(sfd_connectors::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn write_ca(dir: &tempfile::TempDir, ca: &Ca) -> PathBuf {
    let p = dir.path().join("ca.pem");
    std::fs::write(&p, &ca.pem).unwrap();
    p
}

fn env_for(transport: &str, port: u16) -> Env {
    let rule = |host: &str| EgressRule {
        host: Some(host.into()),
        cidr: None,
        ports: vec![port],
        class: AddressClass::Loopback,
        allow_plaintext: false,
        transports: vec![transport.into()],
    };
    let env = env_with_rules(NetworkMode::LocalOnly, vec![rule("127.0.0.1"), rule(HOST)]);
    env.secrets.insert(
        &SecretRef::parse("secret://smtp-password").unwrap(),
        SMTP_PASSWORD,
    );
    env
}

fn build(env: &Env, v: Value) -> OutputSink {
    OutputSink::from_value(v, env.deps.clone()).unwrap_or_else(|e| panic!("{e}"))
}

fn internal() -> Value {
    json!({"max_classification": "internal", "on_exceed": "omit"})
}

#[derive(Clone, Default)]
struct Collected {
    items: Arc<Mutex<Vec<Vec<u8>>>>,
    sni: Arc<Mutex<Vec<Option<String>>>>,
    connections: Arc<Mutex<usize>>,
}

impl Collected {
    fn items(&self) -> Vec<Vec<u8>> {
        self.items.lock().unwrap().clone()
    }
    fn connections(&self) -> usize {
        *self.connections.lock().unwrap()
    }
}

async fn tcp_collector(tls: Option<tokio_rustls::TlsAcceptor>) -> (u16, Collected) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let c = Collected::default();
    let c2 = c.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            *c2.connections.lock().unwrap() += 1;
            let c = c2.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut buf = vec![];
                match tls {
                    Some(a) => {
                        let Ok(mut s) = a.accept(tcp).await else {
                            return;
                        };
                        c.sni
                            .lock()
                            .unwrap()
                            .push(s.get_ref().1.server_name().map(str::to_owned));
                        let _ = s.read_to_end(&mut buf).await;
                    }
                    None => {
                        let mut tcp = tcp;
                        let _ = tcp.read_to_end(&mut buf).await;
                    }
                }
                c.items.lock().unwrap().push(buf);
            });
        }
    });
    (port, c)
}

async fn udp_collector() -> (u16, Collected) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let c = Collected::default();
    let c2 = c.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 70_000];
        while let Ok(n) = sock.recv(&mut buf).await {
            c2.items.lock().unwrap().push(buf[..n].to_vec());
        }
    });
    (port, c)
}

async fn wait_items(c: &Collected, n: usize) -> Vec<Vec<u8>> {
    for _ in 0..200 {
        if c.items().len() >= n {
            return c.items();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    c.items()
}

fn unframe(raw: &[u8]) -> String {
    let s = std::str::from_utf8(raw).unwrap();
    let (len, msg) = s.split_once(' ').unwrap();
    assert_eq!(len.parse::<usize>().unwrap(), msg.len(), "octet count");
    msg.to_owned()
}

fn syslog_config(host: &str, port: u16, extra: Value) -> Value {
    let mut v = json!({
        "id": "hook", "type": "syslog", "host": host, "port": port, "transport": "tcp",
        "timeout": "3s", "connect_timeout": "1s", "rate_limit": null
    });
    if let Value::Object(e) = extra {
        v.as_object_mut().unwrap().extend(e);
    }
    v
}

const SD: &str = "[sfd@32473 event_id=\"evt_5f2c9a0d1e\" finding_id=\"fnd_001\" revision=\"1\" severity=\"high\" status=\"open\" tenant=\"tenant_a\" test=\"false\"]";

#[tokio::test]
async fn syslog_json_over_tcp_exact() {
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(&env, syslog_config("127.0.0.1", port, json!({})));
    let r = s.deliver(&request(finding())).await.unwrap();
    assert!(r.detail.unwrap().contains("syslog://127.0.0.1"));
    let items = wait_items(&c, 1).await;
    assert_eq!(items.len(), 1);
    let msg = unframe(&items[0]);
    let head = format!("<163>1 2026-12-12T06:16:00.000Z dep-lab-1 sfd - finding.created {SD} ");
    assert!(msg.starts_with(&head), "{msg}");
    let body: Value = serde_json::from_str(&msg[head.len()..]).unwrap();
    assert_eq!(body["schema_version"], "1.0");
    assert_eq!(body["origin"]["finding_id"], "fnd_001");
    assert_eq!(body["finding"]["title"], "Unusual outbound data transfer");
    assert!(!msg.contains('\n'));
}

#[tokio::test]
async fn syslog_cef_exact() {
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(
        &env,
        syslog_config(
            "127.0.0.1",
            port,
            json!({"format": "cef", "facility": "authpriv"}),
        ),
    );
    s.deliver(&request(finding())).await.unwrap();
    let msg = unframe(&wait_items(&c, 1).await[0]);
    let head = format!("<83>1 2026-12-12T06:16:00.000Z dep-lab-1 sfd - finding.created {SD} ");
    assert!(msg.starts_with(&head), "{msg}");
    let cef = &msg[head.len()..];
    let rt = finding().created_at.timestamp_millis();
    let expected = format!(
        "CEF:0|Superfluid Defence|SFD|{}|security.suspected_data_exfiltration|Unusual outbound data transfer|8|\
rt={rt} externalId=fnd_001 cat=network-security act=finding.created cn1Label=revision cn1=1 \
cs1Label=status cs1=open cs2Label=confidence cs2=medium cs3Label=analysisState cs3=pending \
cs4Label=eventId cs4=evt_5f2c9a0d1e cs5Label=entities cs5=host:host_042 cs6Label=deployment cs6=dep-lab-1 \
msg=Outbound volume materially exceeds the host's baseline.",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(cef, expected);
}

#[test]
fn cef_and_sd_escaping() {
    assert_eq!(cef_header("a|b\\c=d"), "a\\|b\\\\c=d");
    assert!(!cef_header("x\r\ny").contains(['\r', '\n']));
    assert_eq!(cef_value("a=b\\c|d"), "a\\=b\\\\c|d");
    assert_eq!(cef_value("line1\nline2"), "line1\\nline2");
    assert!(!cef_value("a\r\nb").contains(['\r', '\n']));
    assert_eq!(sd_value("a\"b]c\\d"), "a\\\"b\\]c\\\\d");
    assert!(!sd_value("a\nb").contains('\n'));
}

fn cef_fields(cef: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in cef.chars() {
        if esc {
            out.last_mut().unwrap().push(c);
            esc = false;
        } else if c == '\\' {
            out.last_mut().unwrap().push(c);
            esc = true;
        } else if c == '|' && out.len() < 8 {
            out.push(String::new());
        } else {
            out.last_mut().unwrap().push(c);
        }
    }
    out
}

#[tokio::test]
async fn syslog_hostile_text_cannot_break_cef_or_framing() {
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(
        &env,
        syslog_config("127.0.0.1", port, json!({"format": "cef"})),
    );
    s.deliver(&hostile_request()).await.unwrap();
    let msg = unframe(&wait_items(&c, 1).await[0]);
    assert!(!msg.contains(['\r', '\n']), "line break in {msg:?}");
    assert_clean(&msg, false);
    let cef = &msg[msg.find("CEF:0|").unwrap()..];
    let fields = cef_fields(cef);
    assert_eq!(fields.len(), 8, "{fields:?}");
    assert_eq!(fields[6], "8", "severity field intact");
    assert!(
        fields[5].contains("alert(1)") && fields[5].contains("\\|CEF:0\\|"),
        "{}",
        fields[5]
    );
    let ext = &fields[7];
    let msg_val = ext.split(" msg=").nth(1).unwrap();
    assert!(msg_val.contains("a\\\\b\\=c"), "{msg_val}");
    assert!(
        msg_val.contains("\\n"),
        "line breaks are written as \\n: {msg_val}"
    );
}

#[tokio::test]
async fn syslog_over_tls_verifies_and_frames() {
    let ca1 = ca("syslog CA");
    let (port, c) = tcp_collector(Some(acceptor(&ca1, &[HOST]))).await;
    let env = env_for("syslog", port);
    let dir = tempfile::tempdir().unwrap();
    let s = build(
        &env,
        syslog_config(
            HOST,
            port,
            json!({"transport": "tls", "ca_file": write_ca(&dir, &ca1)}),
        ),
    );
    s.deliver(&request(finding())).await.unwrap();
    let items = wait_items(&c, 1).await;
    let msg = unframe(&items[0]);
    assert!(msg.starts_with("<163>1 "));
    assert_eq!(c.sni.lock().unwrap()[0].as_deref(), Some(HOST));
    assert_eq!(s.describe().destination, format!("syslog://{HOST}:{port}"));

    let other = ca("other CA");
    let (port2, c2) = tcp_collector(Some(acceptor(&other, &[HOST]))).await;
    let env2 = env_for("syslog", port2);
    let s2 = build(
        &env2,
        syslog_config(
            HOST,
            port2,
            json!({"transport": "tls", "ca_file": write_ca(&dir, &ca1)}),
        ),
    );
    let (m, _) = retryable(s2.deliver(&request(finding())).await);
    assert!(m.contains("TLS handshake"), "{m}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        c2.items().iter().all(|i| i.is_empty()),
        "plaintext leaked to an unverified peer"
    );
}

#[tokio::test]
async fn syslog_over_udp_one_datagram() {
    let (port, c) = udp_collector().await;
    let env = env_for("syslog", port);
    let s = build(
        &env,
        syslog_config(
            "127.0.0.1",
            port,
            json!({"transport": "udp", "max_message_bytes": 4096}),
        ),
    );
    s.deliver(&request(finding())).await.unwrap();
    let items = wait_items(&c, 1).await;
    let msg = std::str::from_utf8(&items[0]).unwrap();
    assert!(
        msg.starts_with("<163>1 2026-12-12T06:16:00.000Z "),
        "no octet count over udp: {msg}"
    );
}

#[tokio::test]
async fn syslog_lifecycle_one_message_per_revision() {
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(&env, syslog_config("127.0.0.1", port, json!({})));
    for r in lifecycle() {
        s.deliver(&r).await.unwrap();
    }
    let mut msgs: Vec<String> = wait_items(&c, 4).await.iter().map(|i| unframe(i)).collect();
    msgs.sort_by_key(|m| m.split("revision=\"").nth(1).unwrap()[..1].to_owned());
    let pri: Vec<&str> = msgs.iter().map(|m| m.split('>').next().unwrap()).collect();
    assert_eq!(
        pri,
        ["<163", "<163", "<166", "<163"],
        "a resolve is informational"
    );
    let ids: Vec<&str> = msgs.iter().map(|m| m.split(' ').nth(5).unwrap()).collect();
    assert_eq!(
        ids,
        [
            "finding.created",
            "finding.updated",
            "finding.resolved",
            "finding.updated"
        ]
    );
    assert!(msgs.iter().all(|m| m.contains("finding_id=\"fnd_001\"")));
}

#[tokio::test]
async fn syslog_ceiling_bounds_and_egress() {
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    build(&env, syslog_config("127.0.0.1", port, json!({})))
        .deliver(&confidential_request())
        .await
        .unwrap();
    let raw = String::from_utf8(wait_items(&c, 1).await[0].clone())
        .unwrap()
        .to_lowercase();
    assert!(!raw.contains(&SENTINEL.to_lowercase()));
    let s = build(
        &env,
        syslog_config(
            "127.0.0.1",
            port,
            json!({"redaction": {"max_classification": "internal", "on_exceed": "block"}}),
        ),
    );
    permanent(s.deliver(&confidential_request()).await);
    let s = build(
        &env,
        syslog_config("127.0.0.1", port, json!({"max_message_bytes": 480})),
    );
    let e = permanent(s.deliver(&huge_request()).await);
    assert!(e.contains("max_message_bytes"), "{e}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        c.connections(),
        1,
        "blocked or oversized messages opened connections"
    );

    let kafka = env_for("kafka", port);
    let e = OutputSink::from_value(
        syslog_config("127.0.0.1", port, json!({})),
        kafka.deps.clone(),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("syslog") && e.contains("denied"), "{e}");
    let private = env_with_rules(
        NetworkMode::LocalOnly,
        vec![EgressRule {
            host: Some("10.0.0.5".into()),
            cidr: None,
            ports: vec![601],
            class: AddressClass::Private,
            allow_plaintext: false,
            transports: vec!["syslog".into()],
        }],
    );
    let e = OutputSink::from_value(
        syslog_config("10.0.0.5", 601, json!({})),
        private.deps.clone(),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("unencrypted") || e.contains("plaintext"), "{e}");
    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(&env, syslog_config(HOST, port, json!({})));
    env.dns.set(HOST, vec!["10.1.2.3".parse().unwrap()]);
    let e = s
        .deliver(&request(finding()))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("denied"), "{e}");
    assert!(s.check_health().await.is_err());
    assert_eq!(c.connections(), 0);
}

#[tokio::test]
async fn syslog_unreachable_and_silent_collectors_are_retryable() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let env = env_for("syslog", port);
    retryable(
        build(&env, syslog_config("127.0.0.1", port, json!({})))
            .deliver(&request(finding()))
            .await,
    );
    // A TLS collector that accepts TCP and never answers the handshake.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = vec![];
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let env = env_for("syslog", port);
    let s = build(
        &env,
        syslog_config(
            "127.0.0.1",
            port,
            json!({"transport": "tls", "timeout": "500ms", "connect_timeout": "300ms"}),
        ),
    );
    let t = std::time::Instant::now();
    retryable(s.deliver(&request(finding())).await);
    assert!(t.elapsed() < Duration::from_secs(3));
}

const SMTP_PASSWORD: &str = "smtp-SECRET-PASSWORD-9";

#[derive(Clone)]
struct SmtpScript {
    starttls: bool,
    implicit: bool,
    greeting: String,
    auth_reply: String,
    rcpt_reply: String,
    data_reply: String,
    /// Extra bytes sent right after the STARTTLS answer (an injection attempt).
    inject_after_starttls: bool,
}

impl Default for SmtpScript {
    fn default() -> Self {
        Self {
            starttls: true,
            implicit: false,
            greeting: "220 fake.test ESMTP ready".into(),
            auth_reply: "235 2.7.0 Authentication successful".into(),
            rcpt_reply: "250 2.1.5 OK".into(),
            data_reply: "250 2.0.0 OK queued as Q123".into(),
            inject_after_starttls: false,
        }
    }
}

#[derive(Clone, Default)]
struct SmtpLog {
    commands: Arc<Mutex<Vec<(String, bool)>>>,
    messages: Arc<Mutex<Vec<String>>>,
    connections: Arc<Mutex<usize>>,
    sni: Arc<Mutex<Vec<Option<String>>>>,
}

impl SmtpLog {
    fn commands(&self) -> Vec<(String, bool)> {
        self.commands.lock().unwrap().clone()
    }
    fn messages(&self) -> Vec<String> {
        self.messages.lock().unwrap().clone()
    }
    fn verbs(&self) -> Vec<String> {
        self.commands()
            .iter()
            .map(|(c, _)| c.split([' ', ':']).next().unwrap().to_owned())
            .collect()
    }
}

async fn line<S: AsyncRead + Unpin>(s: &mut S) -> Option<String> {
    let mut out = vec![];
    let mut b = [0u8; 1];
    loop {
        if s.read(&mut b).await.ok()? == 0 {
            return None;
        }
        if b[0] == b'\n' {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b[0]);
    }
}

async fn w<S: AsyncWrite + Unpin>(s: &mut S, t: String) -> std::io::Result<()> {
    s.write_all(format!("{t}\r\n").as_bytes()).await
}

enum Next {
    StartTls,
    Done,
}

async fn smtp_session<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    script: &SmtpScript,
    log: &SmtpLog,
    tls: bool,
    greet: bool,
) -> Next {
    if greet && w(s, script.greeting.clone()).await.is_err() {
        return Next::Done;
    }
    loop {
        let Some(cmd) = line(s).await else {
            return Next::Done;
        };
        log.commands.lock().unwrap().push((cmd.clone(), tls));
        let verb = cmd.split([' ', ':']).next().unwrap().to_ascii_uppercase();
        let reply = match verb.as_str() {
            "EHLO" => {
                let mut r =
                    "250-fake.test greets you\r\n250-SIZE 10000000\r\n250-AUTH PLAIN LOGIN\r\n"
                        .to_owned();
                if script.starttls && !tls {
                    r.push_str("250-STARTTLS\r\n");
                }
                r.push_str("250 8BITMIME");
                r
            }
            "STARTTLS" => {
                let mut r = "220 2.0.0 Ready to start TLS".to_owned();
                if script.inject_after_starttls {
                    r.push_str("\r\n250 injected");
                }
                let _ = w(s, r).await;
                return Next::StartTls;
            }
            "AUTH" => {
                if cmd.to_ascii_uppercase().starts_with("AUTH LOGIN") {
                    let _ = w(s, "334 VXNlcm5hbWU6".into()).await;
                    let u = line(s).await.unwrap_or_default();
                    log.commands.lock().unwrap().push((u, tls));
                    let _ = w(s, "334 UGFzc3dvcmQ6".into()).await;
                    let p = line(s).await.unwrap_or_default();
                    log.commands.lock().unwrap().push((p, tls));
                }
                script.auth_reply.clone()
            }
            "MAIL" => "250 2.1.0 OK".into(),
            "RCPT" => script.rcpt_reply.clone(),
            "DATA" => {
                let _ = w(s, "354 End data with <CR><LF>.<CR><LF>".into()).await;
                let mut msg = String::new();
                loop {
                    let Some(l) = line(s).await else {
                        return Next::Done;
                    };
                    if l == "." {
                        break;
                    }
                    let l = l.strip_prefix('.').map(|x| x.to_owned()).unwrap_or(l);
                    msg.push_str(&l);
                    msg.push_str("\r\n");
                }
                log.messages.lock().unwrap().push(msg);
                script.data_reply.clone()
            }
            "QUIT" => {
                let _ = w(s, "221 2.0.0 Bye".into()).await;
                return Next::Done;
            }
            _ => "502 5.5.2 Command not recognized".into(),
        };
        if w(s, reply).await.is_err() {
            return Next::Done;
        }
    }
}

async fn smtp_server(script: SmtpScript, acceptor: tokio_rustls::TlsAcceptor) -> (u16, SmtpLog) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = SmtpLog::default();
    let l2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            *l2.connections.lock().unwrap() += 1;
            let (script, log, acceptor) = (script.clone(), l2.clone(), acceptor.clone());
            tokio::spawn(async move {
                let mut tcp: TcpStream = tcp;
                if script.implicit {
                    let Ok(mut t) = acceptor.accept(tcp).await else {
                        return;
                    };
                    log.sni
                        .lock()
                        .unwrap()
                        .push(t.get_ref().1.server_name().map(str::to_owned));
                    smtp_session(&mut t, &script, &log, true, true).await;
                    return;
                }
                if let Next::StartTls = smtp_session(&mut tcp, &script, &log, false, true).await {
                    let Ok(mut t) = acceptor.accept(tcp).await else {
                        return;
                    };
                    log.sni
                        .lock()
                        .unwrap()
                        .push(t.get_ref().1.server_name().map(str::to_owned));
                    smtp_session(&mut t, &script, &log, true, false).await;
                }
            });
        }
    });
    (port, log)
}

struct Mail {
    _dir: tempfile::TempDir,
    env: Env,
    log: SmtpLog,
    port: u16,
    ca_file: PathBuf,
}

async fn mail_setup(script: SmtpScript) -> Mail {
    let ca1 = ca("smtp CA");
    let (port, log) = smtp_server(script, acceptor(&ca1, &[HOST])).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_file = write_ca(&dir, &ca1);
    Mail {
        env: env_for("smtp", port),
        _dir: dir,
        log,
        port,
        ca_file,
    }
}

fn mail_config(m: &Mail, extra: Value) -> Value {
    let mut v = json!({
        "id": "hook", "type": "email", "host": HOST, "port": m.port, "ca_file": m.ca_file,
        "from": "sfd@acme.example", "from_name": "SFD Alerts",
        "to": ["soc@acme.example"], "cc": ["ciso@acme.example"],
        "username": "sfd-user", "password": "secret://smtp-password",
        "timeout": "5s", "connect_timeout": "2s", "rate_limit": null,
        "redaction": internal()
    });
    if let Value::Object(e) = extra {
        v.as_object_mut().unwrap().extend(e);
    }
    v
}

fn parse_mail(raw: &str) -> (Vec<(String, String)>, String, String) {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let mut headers: Vec<(String, String)> = vec![];
    for l in head.split("\r\n") {
        if l.starts_with(' ') {
            headers.last_mut().unwrap().1.push_str(l);
        } else {
            let (k, v) = l.split_once(": ").unwrap();
            headers.push((k.to_owned(), v.to_owned()));
        }
    }
    let ct = &headers.iter().find(|(k, _)| k == "Content-Type").unwrap().1;
    let boundary = ct
        .split("boundary=\"")
        .nth(1)
        .unwrap()
        .trim_end_matches('"');
    let mut parts = vec![];
    for p in body.split(&format!("--{boundary}")).skip(1) {
        if p.starts_with("--") {
            break;
        }
        let (_, b64) = p.trim_start_matches("\r\n").split_once("\r\n\r\n").unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.replace("\r\n", "").trim())
            .unwrap();
        parts.push(String::from_utf8(bytes).unwrap());
    }
    (headers, parts[0].clone(), parts[1].clone())
}

fn hdr<'a>(h: &'a [(String, String)], k: &str) -> &'a str {
    &h.iter()
        .find(|(n, _)| n == k)
        .unwrap_or_else(|| panic!("no {k}"))
        .1
}

fn decode_words(v: &str) -> String {
    v.split_whitespace()
        .map(|w| {
            if let Some(b) = w
                .strip_prefix("=?UTF-8?B?")
                .and_then(|w| w.strip_suffix("?="))
            {
                String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).unwrap())
                    .unwrap()
            } else {
                format!("{w} ")
            }
        })
        .collect::<String>()
}

#[tokio::test]
async fn email_starttls_exact_session_and_message() {
    let m = mail_setup(SmtpScript::default()).await;
    let s = build(
        &m.env,
        mail_config(
            &m,
            json!({"dashboard_base_url": "https://sfd.internal:8081"}),
        ),
    );
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some("<sfd.fnd_001@acme.example>"));
    assert!(r.detail.unwrap().contains("queued as Q123"));

    let cmds = m.log.commands();
    let auth =
        base64::engine::general_purpose::STANDARD.encode(format!("\0sfd-user\0{SMTP_PASSWORD}"));
    let expected: Vec<(String, bool)> = [
        ("EHLO acme.example", false),
        ("STARTTLS", false),
        ("EHLO acme.example", true),
        (&*format!("AUTH PLAIN {auth}"), true),
        ("MAIL FROM:<sfd@acme.example>", true),
        ("RCPT TO:<soc@acme.example>", true),
        ("RCPT TO:<ciso@acme.example>", true),
        ("DATA", true),
        ("QUIT", true),
    ]
    .iter()
    .map(|(c, t)| (c.to_string(), *t))
    .collect();
    assert_eq!(cmds, expected);
    assert_eq!(m.log.sni.lock().unwrap()[0].as_deref(), Some(HOST));

    let msgs = m.log.messages();
    let (h, text, html) = parse_mail(&msgs[0]);
    let names: Vec<&str> = h.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            "Date",
            "From",
            "To",
            "Cc",
            "Subject",
            "Message-ID",
            "MIME-Version",
            "Auto-Submitted",
            "X-SFD-Finding-Id",
            "X-SFD-Event",
            "X-SFD-Severity",
            "Content-Type"
        ]
    );
    assert_eq!(hdr(&h, "Date"), "Sat, 12 Dec 2026 06:20:00 +0000");
    assert_eq!(hdr(&h, "From"), "\"SFD Alerts\" <sfd@acme.example>");
    assert_eq!(hdr(&h, "To"), "soc@acme.example");
    assert_eq!(hdr(&h, "Cc"), "ciso@acme.example");
    assert_eq!(
        hdr(&h, "Subject"),
        "[SFD] New: [HIGH] Unusual outbound data transfer"
    );
    assert_eq!(hdr(&h, "Message-ID"), "<sfd.fnd_001@acme.example>");
    assert_eq!(hdr(&h, "Auto-Submitted"), "auto-generated");
    assert_eq!(hdr(&h, "X-SFD-Finding-Id"), "fnd_001");
    assert!(hdr(&h, "Content-Type").starts_with("multipart/alternative; boundary=\"sfd-alt-"));
    assert!(text.contains("Outbound volume materially exceeds the host's baseline."));
    assert!(text.contains("Open in SFD: https://sfd.internal:8081/findings/fnd_001"));
    assert!(
        html.starts_with("<!DOCTYPE html><html><body><h2>New: Unusual outbound data transfer</h2>")
    );
    assert!(html.contains("the host&#39;s baseline"));
    assert!(html.contains("<a href=\"https://sfd.internal:8081/findings/fnd_001\">"));
}

#[tokio::test]
async fn email_implicit_tls_with_auth_login() {
    let m = mail_setup(SmtpScript {
        starttls: false,
        implicit: true,
        ..Default::default()
    })
    .await;
    let s = build(
        &m.env,
        mail_config(&m, json!({"tls": "implicit", "auth_mechanism": "login"})),
    );
    s.deliver(&request(finding())).await.unwrap();
    let cmds = m.log.commands();
    assert!(cmds.iter().all(|(_, tls)| *tls), "everything over TLS");
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let verbs: Vec<&str> = cmds.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(
        &verbs[..4],
        [
            "EHLO acme.example",
            "AUTH LOGIN",
            &b64("sfd-user"),
            &b64(SMTP_PASSWORD)
        ]
    );
    assert_eq!(m.log.messages().len(), 1);
}

#[tokio::test]
async fn email_refuses_a_server_without_starttls() {
    let m = mail_setup(SmtpScript {
        starttls: false,
        ..Default::default()
    })
    .await;
    let s = build(&m.env, mail_config(&m, json!({})));
    let e = permanent(s.deliver(&request(finding())).await);
    assert!(e.contains("does not offer STARTTLS"), "{e}");
    assert_eq!(
        m.log.verbs(),
        ["EHLO"],
        "nothing after EHLO: no AUTH, no MAIL"
    );
}

#[tokio::test]
async fn email_aborts_on_starttls_injection() {
    let m = mail_setup(SmtpScript {
        inject_after_starttls: true,
        ..Default::default()
    })
    .await;
    let s = build(&m.env, mail_config(&m, json!({})));
    let e = permanent(s.deliver(&request(finding())).await);
    assert!(e.contains("after its STARTTLS answer"), "{e}");
    assert_eq!(m.log.verbs(), ["EHLO", "STARTTLS"]);
}

#[tokio::test]
async fn email_replies_are_classified_without_leaking_credentials() {
    for (script, retry, needle) in [
        (
            SmtpScript {
                rcpt_reply: "450 4.2.1 Mailbox busy".into(),
                ..Default::default()
            },
            true,
            "450",
        ),
        (
            SmtpScript {
                rcpt_reply: "550 5.1.1 User unknown\u{1b}[31m".into(),
                ..Default::default()
            },
            false,
            "550 to RCPT TO soc@acme.example: 5.1.1 User unknown",
        ),
        (
            SmtpScript {
                auth_reply: format!("535 5.7.8 bad credentials {SMTP_PASSWORD}"),
                ..Default::default()
            },
            false,
            "535",
        ),
        (
            SmtpScript {
                data_reply: "451 4.3.0 Try later".into(),
                ..Default::default()
            },
            true,
            "451",
        ),
        (
            SmtpScript {
                data_reply: "554 5.6.0 Message rejected".into(),
                ..Default::default()
            },
            false,
            "554",
        ),
        (
            SmtpScript {
                greeting: "554 5.3.2 No service".into(),
                ..Default::default()
            },
            false,
            "554",
        ),
        (
            SmtpScript {
                greeting: "421 4.3.2 Busy".into(),
                ..Default::default()
            },
            true,
            "421",
        ),
    ] {
        let m = mail_setup(script).await;
        let s = build(&m.env, mail_config(&m, json!({})));
        let r = s.deliver(&request(finding())).await;
        let msg = if retry { retryable(r).0 } else { permanent(r) };
        assert!(msg.contains(needle), "{msg}");
        assert!(!msg.contains(SMTP_PASSWORD), "{msg}");
        assert!(!msg.contains('\u{1b}') && !msg.contains('\n'), "{msg:?}");
    }
}

#[tokio::test]
async fn email_header_injection_is_impossible() {
    let m = mail_setup(SmtpScript::default()).await;
    let s = build(
        &m.env,
        mail_config(
            &m,
            json!({"redaction": {"max_classification": "public", "on_exceed": "omit"}}),
        ),
    );
    let mut req = hostile_request();
    req.finding.title = format!("{HOSTILE_TITLE}\r\nBcc: victim@evil.example\r\n\r\n<html>");
    s.deliver(&req).await.unwrap();
    let raw = &m.log.messages()[0];
    let (head, _) = raw.split_once("\r\n\r\n").unwrap();
    for l in head.split("\r\n") {
        assert!(
            l.starts_with(' ')
                || l.split_once(": ")
                    .is_some_and(|(k, _)| k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')),
            "unexpected header line {l:?}"
        );
        assert!(!l.to_ascii_lowercase().starts_with("bcc"), "{l}");
        assert!(!l.contains("X-Injected"), "{l}");
        assert!(l.len() <= 998);
    }
    let rcpts: Vec<String> = m
        .log
        .commands()
        .into_iter()
        .filter(|(c, _)| c.starts_with("RCPT"))
        .map(|(c, _)| c)
        .collect();
    assert_eq!(
        rcpts,
        ["RCPT TO:<soc@acme.example>", "RCPT TO:<ciso@acme.example>"]
    );
    let (h, text, html) = parse_mail(raw);
    let subject = decode_words(hdr(&h, "Subject"));
    assert!(subject.contains("alert(1)"));
    assert_clean(&subject, false);
    assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"));
    assert!(!html.contains("<at>") && !html.contains("<b>x"));
    assert!(!text.contains("https://evil.example") && text.contains("https[:]//evil.example"));
    assert_clean(&text.replace("\r\n", "\n"), true);
}

#[tokio::test]
async fn email_threads_revisions_and_retries_keep_the_message_id() {
    let m = mail_setup(SmtpScript::default()).await;
    let s = build(&m.env, mail_config(&m, json!({})));
    let [created, updated, resolved, reopened] = lifecycle();
    let mut ids = vec![];
    for r in [&created, &updated, &updated, &resolved, &reopened] {
        ids.push(s.deliver(r).await.unwrap().external_id.unwrap());
    }
    assert!(ids.iter().all(|i| i == "<sfd.fnd_001@acme.example>"));
    let heads: Vec<Vec<(String, String)>> =
        m.log.messages().iter().map(|r| parse_mail(r).0).collect();
    let mids: Vec<&str> = heads.iter().map(|h| hdr(h, "Message-ID")).collect();
    assert_eq!(mids[0], "<sfd.fnd_001@acme.example>");
    assert_eq!(mids[1], mids[2], "a retried message keeps its Message-ID");
    assert_ne!(mids[1], mids[3]);
    for h in &heads[1..] {
        assert_eq!(hdr(h, "In-Reply-To"), "<sfd.fnd_001@acme.example>");
        assert_eq!(hdr(h, "References"), "<sfd.fnd_001@acme.example>");
    }
    assert!(hdr(&heads[3], "Subject").contains("Resolved:"));
    assert_eq!(hdr(&heads[3], "X-SFD-Event"), "finding.resolved");
}

#[tokio::test]
async fn email_ceiling_bounds_egress_and_test_marking() {
    let m = mail_setup(SmtpScript::default()).await;
    let mut cfg = mail_config(&m, json!({}));
    cfg.as_object_mut().unwrap().remove("redaction");
    build(&m.env, cfg)
        .deliver(&confidential_request())
        .await
        .unwrap();
    assert!(
        !m.log.messages()[0]
            .to_lowercase()
            .contains(&SENTINEL.to_lowercase())
    );
    let (h, text, _) = parse_mail(&m.log.messages()[0]);
    assert!(!decode_words(hdr(&h, "Subject")).contains(SENTINEL));
    assert!(text.contains("withheld"));
    let before = *m.log.connections.lock().unwrap();
    let s = build(
        &m.env,
        mail_config(
            &m,
            json!({"redaction": {"max_classification": "internal", "on_exceed": "block"}}),
        ),
    );
    permanent(s.deliver(&confidential_request()).await);
    let s = build(&m.env, mail_config(&m, json!({"max_message_bytes": 4096})));
    let e = permanent(s.deliver(&huge_request()).await);
    assert!(e.contains("max_message_bytes"), "{e}");
    assert_eq!(*m.log.connections.lock().unwrap(), before);
    let mut req = request(finding());
    req.synthetic_test = true;
    build(&m.env, mail_config(&m, json!({})))
        .deliver(&req)
        .await
        .unwrap();
    let (h, text, _) = parse_mail(m.log.messages().last().unwrap());
    assert!(hdr(&h, "Subject").starts_with("[SFD] [SFD TEST] New: "));
    assert!(text.contains("(test notification)"));

    let other = env_for("syslog", m.port);
    let e = OutputSink::from_value(mail_config(&m, json!({})), other.deps.clone())
        .unwrap_err()
        .to_string();
    assert!(e.contains("smtp") && e.contains("denied"), "{e}");
    let s = build(&m.env, mail_config(&m, json!({})));
    let before = *m.log.connections.lock().unwrap();
    m.env.dns.set(HOST, vec!["10.1.2.3".parse().unwrap()]);
    let e = s
        .deliver(&request(finding()))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("denied"), "{e}");
    assert_eq!(*m.log.connections.lock().unwrap(), before);
}

#[tokio::test]
async fn email_wrong_ca_and_silent_server() {
    let m = mail_setup(SmtpScript::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let other = write_ca(&dir, &ca("other"));
    let s = build(&m.env, mail_config(&m, json!({"ca_file": other})));
    let (e, _) = retryable(s.deliver(&request(finding())).await);
    assert!(e.contains("TLS handshake"), "{e}");
    assert!(
        m.log.verbs().iter().all(|v| v != "AUTH" && v != "MAIL"),
        "{:?}",
        m.log.verbs()
    );

    // A server that never greets.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = vec![];
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let env = env_for("smtp", port);
    let mut cfg = mail_config(
        &m,
        json!({"port": port, "timeout": "500ms", "connect_timeout": "300ms"}),
    );
    cfg["host"] = json!("127.0.0.1");
    cfg.as_object_mut().unwrap().remove("ca_file");
    cfg["tls"] = json!("none");
    cfg.as_object_mut().unwrap().remove("username");
    cfg.as_object_mut().unwrap().remove("password");
    let s = build(&env, cfg);
    let t = std::time::Instant::now();
    let (e, _) = retryable(s.deliver(&request(finding())).await);
    assert!(e.contains("timed out"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn email_plain_relay_on_loopback_without_credentials() {
    let m = mail_setup(SmtpScript {
        starttls: false,
        ..Default::default()
    })
    .await;
    let mut cfg = mail_config(&m, json!({"tls": "none"}));
    for k in ["username", "password", "ca_file"] {
        cfg.as_object_mut().unwrap().remove(k);
    }
    build(&m.env, cfg)
        .deliver(&request(finding()))
        .await
        .unwrap();
    assert_eq!(
        m.log.verbs(),
        ["EHLO", "MAIL", "RCPT", "RCPT", "DATA", "QUIT"]
    );
}

#[tokio::test]
async fn descriptions_health_and_debug() {
    let m = mail_setup(SmtpScript::default()).await;
    let s = build(&m.env, mail_config(&m, json!({})));
    let d = s.describe();
    assert_eq!(d.kind, "email");
    assert_eq!(d.destination, format!("smtp://{HOST}:{}", m.port));
    assert!(d.leaves_trust_boundary, "mail leaves for mailboxes");
    s.check_health().await.unwrap();
    assert_eq!(
        *m.log.connections.lock().unwrap(),
        0,
        "health sends nothing"
    );
    assert!(!format!("{s:?}").contains(SMTP_PASSWORD));

    let (port, c) = tcp_collector(None).await;
    let env = env_for("syslog", port);
    let s = build(&env, syslog_config("127.0.0.1", port, json!({})));
    let d = s.describe();
    assert_eq!(d.kind, "syslog");
    assert_eq!(d.destination, format!("syslog://127.0.0.1:{port}"));
    assert!(!d.leaves_trust_boundary);
    s.check_health().await.unwrap();
    assert_eq!(c.connections(), 0);
    let mut r = request(finding());
    r.sink_id = sfd_contracts::SinkId::new("other").unwrap();
    permanent(s.deliver(&r).await);
    let token = tokio_util::sync::CancellationToken::new();
    let s =
        build(&env, syslog_config("127.0.0.1", port, json!({}))).with_cancellation(token.clone());
    token.cancel();
    retryable(s.deliver(&request(finding())).await);
    assert_eq!(c.connections(), 0);
}
