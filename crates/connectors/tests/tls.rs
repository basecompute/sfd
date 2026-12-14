//! HTTPS against a local TLS server with a CA generated at test time.

mod common;

use bytes::Bytes;
use common::*;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sfd_connectors::egress::{EgressRuleConfig, NetworkMode};
use sfd_connectors::{AddressClass, WebhookSink};
use sfd_plugins::{Sink, SinkError};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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

fn leaf(
    ca: &Ca,
    names: &[&str],
    expired: bool,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params =
        CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    if expired {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

#[derive(Clone, Default)]
struct Seen {
    sni: Arc<Mutex<Vec<Option<String>>>>,
    hosts: Arc<Mutex<Vec<String>>>,
    handshake_failures: Arc<Mutex<usize>>,
}

async fn tls_server(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> (SocketAddr, Seen) {
    let mut config =
        rustls::ServerConfig::builder_with_provider(sfd_connectors::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let s = s.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(t) => t,
                    Err(_) => {
                        *s.handshake_failures.lock().unwrap() += 1;
                        return;
                    }
                };
                s.sni
                    .lock()
                    .unwrap()
                    .push(tls.get_ref().1.server_name().map(str::to_owned));
                let hosts = s.hosts.clone();
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let hosts = hosts.clone();
                    async move {
                        if let Some(h) = req.headers().get("host") {
                            hosts.lock().unwrap().push(h.to_str().unwrap().to_owned());
                        }
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from_static(br#"{"id":"TLS-1"}"#),
                        )))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn write_ca(dir: &tempfile::TempDir, ca: &Ca) -> PathBuf {
    let p = dir.path().join("ca.pem");
    std::fs::write(&p, &ca.pem).unwrap();
    p
}

fn tls_sink(env: &Env, url: &str, ca_file: Option<PathBuf>) -> WebhookSink {
    sink(env, url, |c| c.ca_file = ca_file)
}

fn cert_error(r: Result<sfd_plugins::DeliveryReceipt, SinkError>) -> String {
    match r {
        Err(SinkError::Retryable { message, .. }) => {
            assert!(message.contains("certificate"), "{message}");
            message
        }
        other => panic!("expected a certificate failure, got {other:?}"),
    }
}

#[tokio::test]
async fn verifies_against_ca_file_and_pins_the_address() {
    let ca1 = ca("SFD Test CA");
    let (cert, key) = leaf(&ca1, &[HOST], false);
    let (addr, seen) = tls_server(cert, key).await;
    let dir = tempfile::tempdir().unwrap();
    let env = loopback_env(addr.port());
    let s = tls_sink(
        &env,
        &format!("https://{HOST}:{}/hook", addr.port()),
        Some(write_ca(&dir, &ca1)),
    );
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some("TLS-1"));
    assert_eq!(
        seen.sni.lock().unwrap().as_slice(),
        &[Some(HOST.to_owned())]
    );
    assert_eq!(
        seen.hosts.lock().unwrap().as_slice(),
        &[format!("{HOST}:{}", addr.port())]
    );
    assert_eq!(env.dns.lookups(HOST), 1);
}

#[tokio::test]
async fn ip_literal_https_uses_ip_san() {
    let ca1 = ca("SFD Test CA");
    let (cert, key) = leaf(&ca1, &["127.0.0.1"], false);
    let (addr, seen) = tls_server(cert, key).await;
    let dir = tempfile::tempdir().unwrap();
    let env = loopback_env(addr.port());
    let s = tls_sink(
        &env,
        &format!("https://127.0.0.1:{}/hook", addr.port()),
        Some(write_ca(&dir, &ca1)),
    );
    s.deliver(&request(finding())).await.unwrap();
    assert_eq!(seen.sni.lock().unwrap().as_slice(), &[None]);
}

#[tokio::test]
async fn rejects_certificate_from_unknown_ca() {
    let trusted = ca("Trusted CA");
    let other = ca("Other CA");
    let (cert, key) = leaf(&other, &[HOST], false);
    let (addr, seen) = tls_server(cert, key).await;
    let dir = tempfile::tempdir().unwrap();
    let env = loopback_env(addr.port());
    let s = tls_sink(
        &env,
        &format!("https://{HOST}:{}/hook", addr.port()),
        Some(write_ca(&dir, &trusted)),
    );
    let m = cert_error(s.deliver(&request(finding())).await);
    assert!(m.contains("UnknownIssuer"), "{m}");
    assert!(seen.hosts.lock().unwrap().is_empty(), "request was sent");
}

#[tokio::test]
async fn rejects_hostname_mismatch() {
    let ca1 = ca("SFD Test CA");
    let (cert, key) = leaf(&ca1, &["other.test"], false);
    let (addr, seen) = tls_server(cert, key).await;
    let dir = tempfile::tempdir().unwrap();
    let env = loopback_env(addr.port());
    let s = tls_sink(
        &env,
        &format!("https://{HOST}:{}/hook", addr.port()),
        Some(write_ca(&dir, &ca1)),
    );
    let m = cert_error(s.deliver(&request(finding())).await);
    assert!(m.contains("not valid for name"), "{m}");
    assert!(seen.hosts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_expired_certificate() {
    let ca1 = ca("SFD Test CA");
    let (cert, key) = leaf(&ca1, &[HOST], true);
    let (addr, seen) = tls_server(cert, key).await;
    let dir = tempfile::tempdir().unwrap();
    let env = loopback_env(addr.port());
    let s = tls_sink(
        &env,
        &format!("https://{HOST}:{}/hook", addr.port()),
        Some(write_ca(&dir, &ca1)),
    );
    let m = cert_error(s.deliver(&request(finding())).await);
    assert!(m.to_lowercase().contains("expired"), "{m}");
    assert!(seen.hosts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn platform_store_does_not_trust_the_test_ca() {
    let ca1 = ca("SFD Test CA");
    let (cert, key) = leaf(&ca1, &[HOST], false);
    let (addr, seen) = tls_server(cert, key).await;
    let env = loopback_env(addr.port());
    let s = tls_sink(&env, &format!("https://{HOST}:{}/hook", addr.port()), None);
    cert_error(s.deliver(&request(finding())).await);
    assert!(seen.hosts.lock().unwrap().is_empty());
}

#[test]
fn ca_file_is_validated() {
    let dir = tempfile::tempdir().unwrap();
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("127.0.0.1".into()),
            cidr: None,
            ports: vec![],
            class: AddressClass::Loopback,
            allow_plaintext: false,
        }],
    );
    let build = |url: &str, ca: PathBuf| {
        let mut c = config(url);
        c.ca_file = Some(ca);
        WebhookSink::new(c, env.deps.clone()).unwrap_err()
    };
    let e = build("https://127.0.0.1/", dir.path().join("missing.pem"));
    assert_eq!(e.path(), "outputs[hook].ca_file");
    let garbage = dir.path().join("garbage.pem");
    std::fs::write(&garbage, "not a certificate").unwrap();
    let e = build("https://127.0.0.1/", garbage.clone());
    assert_eq!(e.path(), "outputs[hook].ca_file");
    let e = build("http://127.0.0.1/", garbage);
    assert_eq!(e.path(), "outputs[hook].ca_file");
    assert!(e.message.contains("not https"), "{e}");
}
