//! A syslog sender (UDP, TCP, TLS) and a throwaway PKI for tests.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::AsyncWriteExt;

/// How messages are framed on a stream (RFC 6587).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Lf,
    OctetCounting,
}

fn frame(framing: Framing, msg: &[u8]) -> Vec<u8> {
    match framing {
        Framing::Lf => {
            let mut v = msg.to_vec();
            v.push(b'\n');
            v
        }
        Framing::OctetCounting => {
            let mut v = format!("{} ", msg.len()).into_bytes();
            v.extend_from_slice(msg);
            v
        }
    }
}

/// Sends each message as one datagram from an ephemeral loopback-or-any port.
pub async fn send_udp(to: SocketAddr, messages: &[&[u8]]) -> io::Result<SocketAddr> {
    let bind: SocketAddr = if to.is_ipv6() {
        "[::]:0".parse().unwrap_or(to)
    } else {
        "0.0.0.0:0".parse().unwrap_or(to)
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(to).await?;
    for m in messages {
        sock.send(m).await?;
    }
    sock.local_addr()
}

/// Sends the messages over one TCP connection and closes it.
pub async fn send_tcp(
    to: SocketAddr,
    framing: Framing,
    messages: &[&[u8]],
) -> io::Result<SocketAddr> {
    let mut s = tokio::net::TcpStream::connect(to).await?;
    let local = s.local_addr()?;
    for m in messages {
        s.write_all(&frame(framing, m)).await?;
    }
    s.shutdown().await?;
    Ok(local)
}

#[derive(Debug, Clone)]
pub struct TlsClient {
    pub ca_pem: String,
    pub server_name: String,
    pub client_identity: Option<(String, String)>,
}

/// Sends the messages over one TLS connection and closes it.
pub async fn send_tls(
    to: SocketAddr,
    tls: &TlsClient,
    framing: Framing,
    messages: &[&[u8]],
) -> io::Result<SocketAddr> {
    let bad = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(tls.ca_pem.as_bytes()) {
        roots
            .add(c.map_err(|e| bad(e.to_string()))?)
            .map_err(|e| bad(e.to_string()))?;
    }
    let builder =
        rustls::ClientConfig::builder_with_provider(sfd_connectors::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| bad(e.to_string()))?
            .with_root_certificates(roots);
    let cfg = match &tls.client_identity {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => {
            let chain = CertificateDer::pem_slice_iter(chain.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| bad(e.to_string()))?;
            let key =
                PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| bad(e.to_string()))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| bad(e.to_string()))?
        }
    };
    let name = ServerName::try_from(tls.server_name.clone()).map_err(|e| bad(e.to_string()))?;
    let tcp = tokio::net::TcpStream::connect(to).await?;
    let local = tcp.local_addr()?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await?;
    for m in messages {
        s.write_all(&frame(framing, m)).await?;
    }
    s.flush().await?;
    s.shutdown().await?;
    Ok(local)
}

#[derive(Debug, Clone)]
pub struct TestPki {
    pub ca_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

/// [`TestPki`] written to files.
#[derive(Debug, Clone)]
pub struct TestPkiFiles {
    pub ca: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

impl TestPki {
    pub fn generate(server_names: &[&str]) -> Result<Self, String> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let e = |e: rcgen::Error| e.to_string();
        let ca_key = KeyPair::generate().map_err(e)?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(e)?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).map_err(e)?;
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let names: Vec<String> = server_names.iter().map(|s| s.to_string()).collect();
        let server_key = KeyPair::generate().map_err(e)?;
        let server = CertificateParams::new(names)
            .map_err(e)?
            .signed_by(&server_key, &issuer)
            .map_err(e)?;
        let client_key = KeyPair::generate().map_err(e)?;
        let client = CertificateParams::new(vec!["client.test".to_owned()])
            .map_err(e)?
            .signed_by(&client_key, &issuer)
            .map_err(e)?;
        Ok(Self {
            ca_pem: ca.pem(),
            server_cert_pem: server.pem(),
            server_key_pem: server_key.serialize_pem(),
            client_cert_pem: client.pem(),
            client_key_pem: client_key.serialize_pem(),
        })
    }

    /// Writes `ca.pem`, `server.pem`, `server.key`, `client.pem`, `client.key` into `dir`.
    pub fn write_to(&self, dir: &Path) -> io::Result<TestPkiFiles> {
        let write = |name: &str, pem: &str| -> io::Result<PathBuf> {
            let p = dir.join(name);
            std::fs::write(&p, pem)?;
            Ok(p)
        };
        Ok(TestPkiFiles {
            ca: write("ca.pem", &self.ca_pem)?,
            server_cert: write("server.pem", &self.server_cert_pem)?,
            server_key: write("server.key", &self.server_key_pem)?,
            client_cert: write("client.pem", &self.client_cert_pem)?,
            client_key: write("client.key", &self.client_key_pem)?,
        })
    }

    pub fn client(&self, server_name: &str, with_client_cert: bool) -> TlsClient {
        TlsClient {
            ca_pem: self.ca_pem.clone(),
            server_name: server_name.to_owned(),
            client_identity: with_client_cert
                .then(|| (self.client_cert_pem.clone(), self.client_key_pem.clone())),
        }
    }
}
