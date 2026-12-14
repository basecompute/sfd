mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use common::{TENANT, free_port, write_file};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::json;

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: rustls::pki_types::CertificateDer<'static>,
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
        der: cert.der().clone(),
        issuer: Issuer::new(params, key),
    }
}

fn write_leaf(ca: &Ca, dir: &Path) {
    let mut params =
        CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    for (name, text) in [("cert.pem", cert.pem()), ("key.pem", key.serialize_pem())] {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, dir.join(name)).unwrap();
    }
}

#[derive(Clone)]
struct Https {
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Full<bytes::Bytes>,
    >,
}

struct Reply {
    status: hyper::StatusCode,
    headers: hyper::HeaderMap,
    body: bytes::Bytes,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[allow(deprecated)] // ring: the provider sfd-connectors and async-nats use (one provider per binary)
fn client(ca: &Ca) -> Https {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der.clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    Https {
        client: hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector),
    }
}

impl Https {
    async fn send(
        &self,
        method: hyper::Method,
        url: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Reply, String> {
        use http_body_util::BodyExt;
        let mut req = hyper::Request::builder().method(method).uri(url);
        let payload = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                bytes::Bytes::from(serde_json::to_vec(b).unwrap())
            }
            None => bytes::Bytes::new(),
        };
        let req = req
            .body(http_body_util::Full::new(payload))
            .map_err(|e| e.to_string())?;
        let res = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "timed out".to_owned())?
            .map_err(|e| format!("{e:?}"))?;
        let status = res.status();
        let headers = res.headers().clone();
        let body = res
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    async fn get(&self, url: &str) -> Result<Reply, String> {
        self.send(hyper::Method::GET, url, None).await
    }

    async fn post(&self, url: &str, body: &serde_json::Value) -> Result<Reply, String> {
        self.send(hyper::Method::POST, url, Some(body)).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_setup_token_cookies_hsts_and_sighup_reload() {
    let dir = tempfile::tempdir().unwrap();
    let tls_dir = dir.path().join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    let first = ca("sfd test CA one");
    write_leaf(&first, &tls_dir);
    let port = free_port();
    let cfg = dir.path().join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
web:
  enabled: true
  listen: "0.0.0.0:{port}"
  tls: {{cert_file: tls/cert.pem, key_file: tls/key.pem, reload_interval: 1h}}
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#
        ),
    );
    let mut child = common::ChildGuard::new(
        common::daemon_command()
            .args(["run", "--config"])
            .arg(&cfg)
            .env("SFD_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    // While no user exists the console names the setup-token file (0600), never the token itself.
    let stderr = child.stderr.take().unwrap();
    let console = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    {
        let console = console.clone();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(stderr).lines();
            while let Some(Ok(line)) = lines.next() {
                let names_the_file = line.contains("setup token") && line.contains("setup-token");
                let mut c = console.lock().unwrap();
                c.push_str(&line);
                c.push('\n');
                drop(c);
                if names_the_file {
                    let _ = tx.send(());
                }
            }
        });
    }
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the console names the setup-token file");
    let token_file = dir.path().join("data/setup-token");
    let token = std::fs::read_to_string(&token_file)
        .expect("the setup token is in the file")
        .trim()
        .to_owned();
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the setup-token file is private");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let logged = console.lock().unwrap().clone();
    assert!(
        !token.is_empty() && !logged.contains(&token),
        "the setup token reached the console:\n{logged}"
    );
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(["users", "setup-token", "--config"])
        .arg(&cfg)
        .env("SFD_LOG", "warn")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), token);
    let base = format!("https://127.0.0.1:{port}");
    let a = client(&first);
    let mut ready = false;
    for _ in 0..200 {
        if a.get(&format!("{base}/v1/setup")).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the TLS listener answers");
    let r = a.get(&format!("{base}/v1/setup")).await.unwrap();
    let hsts = r
        .headers
        .get("strict-transport-security")
        .map(|v| v.to_str().unwrap().to_owned());
    let v = r.json();
    assert_eq!(v["setup_token_required"], true, "{v}");
    assert!(hsts.is_some_and(|h| h.contains("max-age=")), "HSTS on TLS");

    let body = json!({"username": "admin", "password": common::api::PASSWORD});
    let r = a.post(&format!("{base}/v1/setup"), &body).await.unwrap();
    assert!(
        r.status.is_client_error(),
        "setup without the token: {}",
        r.status
    );
    let mut with = body.clone();
    with["setup_token"] = json!(token);
    let r = a.post(&format!("{base}/v1/setup"), &with).await.unwrap();
    assert_eq!(r.status, hyper::StatusCode::CREATED);
    let cookie = r
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("__Host-"), "{cookie}");
    assert!(
        cookie.contains("; Secure") && cookie.contains("HttpOnly"),
        "{cookie}"
    );
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    let r = a.post(&format!("{base}/v1/setup"), &with).await.unwrap();
    assert!(r.status.is_client_error());

    let second = ca("sfd test CA two");
    write_leaf(&second, &tls_dir);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP).unwrap();
    let b = client(&second);
    let mut reloaded = false;
    for _ in 0..100 {
        if b.get(&format!("{base}/v1/setup")).await.is_ok() {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        reloaded,
        "new connections get the new certificate after SIGHUP"
    );
    let r = a.get(&format!("{base}/v1/setup")).await;
    assert!(
        r.is_ok(),
        "an established connection keeps its certificate: {:?}",
        r.err()
    );
    assert!(
        client(&first)
            .get(&format!("{base}/v1/setup"))
            .await
            .is_err()
    );
    assert!(
        child.try_wait().unwrap().is_none(),
        "the daemon kept running"
    );

    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let mut c = child.0.take().unwrap();
    let status = tokio::task::spawn_blocking(move || c.wait().unwrap())
        .await
        .unwrap();
    assert_eq!(status.code(), Some(0));
}
