//! Managed NATS: the bundled local broker (spec 24 "bundled local broker", "managed companion
//! services").

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, ChildStdin, Command};
use tokio::time::Instant;

use crate::config::{DaemonConfig, NatsSync, parse_nats_endpoint};

const WRAPPER: &str = r#"
exec 3<&0
"$@" </dev/null 3<&- &
child=$!
(
  cat <&3 >/dev/null
  kill -TERM "$child" 2>/dev/null
  i=0
  while kill -0 "$child" 2>/dev/null; do
    i=$((i+1))
    if [ "$i" -ge 100 ]; then kill -KILL "$child" 2>/dev/null; break; fi
    sleep 0.1
  done
) </dev/null >/dev/null 2>&1 &
exec 3<&-
wait "$child"
"#;

/// The daemon's connection name on the managed server.
pub const MANAGED_USER: &str = "sfd-daemon";

pub const MANAGED_SERVER_NAME: &str = "sfd-managed-nats";

pub fn authorization_block(tenant: &str, public_nkey: &str) -> Result<String, String> {
    if !(public_nkey.len() == 56
        && public_nkey.starts_with('U')
        && public_nkey
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    {
        return Err("the managed server's client key is not an nkey user public key".to_owned());
    }
    let tenant = sfd_contracts::TenantId::new(tenant.to_owned()).map_err(|e| e.to_string())?;
    let perms = sfd_stream::NatsPermissions::for_streams(
        &[
            sfd_core::codec::events_address(&tenant),
            sfd_core::codec::dead_letter_address(&tenant),
        ],
        "_INBOX",
    );
    let list = |v: &[String]| {
        v.iter()
            .map(|s| format!("\"{}\"", s.replace(['\\', '"'], "")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Ok(format!(
        "authorization {{\n  users = [\n    {{\n      nkey: \"{public_nkey}\"\n      permissions: {{\n        publish: {{ allow: [{}] }}\n        subscribe: {{ allow: [{}] }}\n      }}\n    }}\n  ]\n}}\n",
        list(&perms.publish),
        list(&perms.subscribe),
    ))
}

fn tls_block(cert_file: &Path, key_file: &Path) -> String {
    format!(
        "tls {{\n  cert_file: {}\n  key_file: {}\n  handshake_first: true\n  timeout: 5\n}}\n",
        quote(cert_file),
        quote(key_file)
    )
}

#[derive(Clone)]
pub struct ManagedClient {
    pub seed: String,
    pub tls: sfd_stream::TlsSettings,
}

impl std::fmt::Debug for ManagedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedClient")
            .field("seed", &"<redacted>")
            .field("tls", &self.tls)
            .finish()
    }
}

impl ManagedClient {
    /// Connection settings for `url` (the managed server's loopback URL).
    pub fn settings(&self, url: &str) -> sfd_stream::ConnectionSettings {
        let mut s = sfd_stream::ConnectionSettings::new([url.to_owned()]);
        s.name = Some(MANAGED_USER.into());
        s.credentials = Some(sfd_stream::Credentials::NKeySeed(self.seed.clone()));
        s.tls = Some(self.tls.clone());
        s
    }
}

/// A prepared (configured, not yet started) managed nats-server.
#[derive(Clone)]
pub struct ManagedNats {
    pub binary: PathBuf,
    pub runtime_dir: PathBuf,
    pub store_dir: PathBuf,
    pub conf_file: PathBuf,
    pub pid_file: PathBuf,
    pub log_file: PathBuf,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub startup_timeout: Duration,
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    seed: String,
}

impl std::fmt::Debug for ManagedNats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedNats")
            .field("binary", &self.binary)
            .field("url", &self.url)
            .field("conf_file", &self.conf_file)
            .field("ca_file", &self.ca_file)
            .field("seed", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A running instance.
pub struct RunningNats {
    child: Child,
    stdin: Option<ChildStdin>,
    pub pid: Option<u32>,
}

/// Finds an executable: a path is checked as is, a bare name is searched on `PATH`.
pub fn find_binary(binary: &Path) -> Option<PathBuf> {
    if binary.components().count() > 1 {
        return binary.is_file().then(|| binary.to_owned());
    }
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.join(binary))
        .find(|p| p.is_file())
}

fn quote(p: &Path) -> String {
    let s = p.display().to_string();
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl ManagedNats {
    pub fn prepare(config: &DaemonConfig, tenant: &str) -> Result<Self, String> {
        let server = config
            .managed_server()
            .ok_or_else(|| "stream.managed is false".to_owned())?;
        let binary = find_binary(&server.binary).ok_or_else(|| {
            format!(
                "stream.managed is true but the nats-server binary {:?} was not found{}; \
                 install nats-server (https://docs.nats.io) or set stream.server.binary",
                server.binary.display().to_string(),
                if server.binary.components().count() > 1 {
                    String::new()
                } else {
                    " on PATH".to_owned()
                }
            )
        })?;
        let endpoint = config
            .stream
            .endpoint
            .clone()
            .ok_or_else(|| "stream.endpoint is required".to_owned())?;
        let (host, port) = parse_nats_endpoint(&endpoint)?;
        let port = port.ok_or_else(|| "stream.endpoint needs a port".to_owned())?;
        let runtime_dir = config.data_dir().join("nats");
        let store_dir = config.managed_store_dir();
        for d in [&runtime_dir, &store_dir] {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(d)
                .map_err(|e| format!("cannot create {}: {e}", d.display()))?;
        }
        let (seed, public_nkey) = client_nkey(&runtime_dir.join("client.nk"))?;
        let _ = std::fs::remove_file(runtime_dir.join("client.token"));
        let (ca_file, cert_file, key_file) = server_certificate(&runtime_dir)?;
        let conf_file = runtime_dir.join("nats-server.conf");
        let pid_file = runtime_dir.join("nats-server.pid");
        let log_file = runtime_dir.join("nats-server.log");
        let listen_host = match host.as_str() {
            "localhost" => "127.0.0.1".to_owned(),
            h => h.to_owned(),
        };
        let mut conf = String::new();
        conf.push_str("# Written by sfd at every start; edits are overwritten.\n");
        conf.push_str(&format!("server_name: \"sfd-{tenant}\"\n"));
        conf.push_str(&format!("listen: \"{listen_host}:{port}\"\n"));
        conf.push_str(&format!("pid_file: {}\n", quote(&pid_file)));
        conf.push_str(&format!("log_file: {}\n", quote(&log_file)));
        conf.push_str("logfile_size_limit: 10485760\nlogfile_max_num: 3\n");
        conf.push_str(&authorization_block(tenant, &public_nkey)?);
        conf.push_str(&tls_block(&cert_file, &key_file));
        conf.push_str("jetstream {\n");
        conf.push_str(&format!("  store_dir: {}\n", quote(&store_dir)));
        if server.sync == NatsSync::Always {
            conf.push_str("  sync_interval: always\n");
        }
        conf.push_str("}\n");
        crate::fsperm::write_private(&conf_file, conf.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", conf_file.display()))?;
        Ok(Self {
            binary,
            runtime_dir,
            store_dir,
            conf_file,
            pid_file,
            log_file,
            url: format!("nats://{listen_host}:{port}"),
            host: listen_host,
            port,
            startup_timeout: server.startup_timeout.get(),
            ca_file,
            cert_file,
            key_file,
            seed,
        })
    }

    /// How the daemon's clients connect to this server (nkey; TLS first, pinned to its CA).
    pub fn client(&self) -> ManagedClient {
        ManagedClient {
            seed: self.seed.clone(),
            tls: sfd_stream::TlsSettings {
                root_certificates: vec![self.ca_file.clone()],
                client_certificate: None,
                server_name: Some(MANAGED_SERVER_NAME.to_owned()),
                handshake_first: true,
            },
        }
    }

    /// The last lines of the server log, for error messages.
    pub fn log_tail(&self, lines: usize) -> String {
        let text = std::fs::read_to_string(&self.log_file).unwrap_or_default();
        let all: Vec<&str> = text.lines().collect();
        all[all.len().saturating_sub(lines)..].join("\n")
    }

    async fn port_in_use(&self) -> bool {
        tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .is_ok_and(|r| r.is_ok())
    }

    fn port_held_by_another(&self) -> String {
        format!(
            "{}:{} is held by another process. If it is a nats-server left over from an \
             earlier run, stop it; otherwise choose another stream.endpoint port (a process \
             listening there cannot impersonate the managed server: the daemon talks only to a \
             server that proves this start's certificate, and sends nothing else)",
            self.host, self.port
        )
    }

    pub async fn start(&self) -> Result<RunningNats, String> {
        let deadline = Instant::now() + self.startup_timeout;
        while self.port_in_use().await {
            if Instant::now() >= deadline {
                return Err(format!(
                    "cannot start nats-server: {}",
                    self.port_held_by_another()
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = std::fs::remove_file(&self.pid_file);
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(WRAPPER)
            .arg("sfd-nats-wrapper")
            .arg(&self.binary)
            .arg("-c")
            .arg(&self.conf_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(false)
            .spawn()
            .map_err(|e| format!("cannot spawn nats-server via /bin/sh: {e}"))?;
        let stdin = child.stdin.take();
        let mut running = RunningNats {
            child,
            stdin,
            pid: None,
        };
        loop {
            if let Ok(Some(status)) = running.child.try_wait() {
                let held = if self.port_in_use().await {
                    format!("; {}", self.port_held_by_another())
                } else {
                    String::new()
                };
                return Err(format!(
                    "nats-server exited during startup ({status}){held}; log {}:\n{}",
                    self.log_file.display(),
                    self.log_tail(15)
                ));
            }
            if self.ready().await {
                running.pid = std::fs::read_to_string(&self.pid_file)
                    .ok()
                    .and_then(|s| s.trim().parse().ok());
                return Ok(running);
            }
            if Instant::now() >= deadline {
                running.stop(Duration::from_secs(5)).await;
                return Err(format!(
                    "nats-server did not become ready within {:?}; log {}:\n{}",
                    self.startup_timeout,
                    self.log_file.display(),
                    self.log_tail(15)
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn ready(&self) -> bool {
        let mut settings = self.client().settings(&self.url);
        settings.connection_timeout = Duration::from_millis(500);
        let connect = async {
            let addrs = settings.server_addrs().ok()?;
            let options = settings.connect_options().await.ok()?;
            options.connect(addrs).await.ok()
        };
        let Ok(Some(client)) = tokio::time::timeout(Duration::from_secs(2), connect).await else {
            return false;
        };
        let js = async_nats::jetstream::new(client);
        matches!(
            tokio::time::timeout(Duration::from_secs(2), js.query_account()).await,
            Ok(Ok(_))
        )
    }
}

impl RunningNats {
    /// Waits for the server (wrapper) to exit by itself.
    pub async fn wait(&mut self) -> String {
        match self.child.wait().await {
            Ok(s) => s.to_string(),
            Err(e) => format!("wait failed: {e}"),
        }
    }

    pub async fn stop(&mut self, grace: Duration) -> String {
        self.stdin.take();
        match tokio::time::timeout(grace, self.child.wait()).await {
            Ok(Ok(s)) => s.to_string(),
            Ok(Err(e)) => format!("wait failed: {e}"),
            Err(_) => {
                let _ = self.child.kill().await;
                "did not stop in time; wrapper killed".to_owned()
            }
        }
    }
}

fn client_nkey(path: &Path) -> Result<(String, String), String> {
    let kp = nkeys::KeyPair::new_user();
    let seed = kp
        .seed()
        .map_err(|e| format!("cannot generate the nats-server client key: {e}"))?;
    crate::fsperm::write_private(path, format!("{seed}\n").as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok((seed, kp.public_key()))
}

fn server_certificate(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    let err = |e: rcgen::Error| format!("cannot generate the nats-server certificate: {e}");
    let ca_key = KeyPair::generate().map_err(err)?;
    let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    ca.distinguished_name.push(
        DnType::CommonName,
        "sfd managed nats-server CA (one daemon start)",
    );
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).map_err(err)?;
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().map_err(err)?;
    let mut leaf = CertificateParams::new(vec![MANAGED_SERVER_NAME.to_owned()]).map_err(err)?;
    leaf.distinguished_name
        .push(DnType::CommonName, MANAGED_SERVER_NAME);
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = leaf.signed_by(&key, &issuer).map_err(err)?;
    drop(issuer);
    let files = (
        dir.join("ca.pem"),
        dir.join("server-cert.pem"),
        dir.join("server-key.pem"),
    );
    for (path, pem) in [
        (&files.0, ca_cert.pem()),
        (&files.1, cert.pem()),
        (&files.2, key.serialize_pem()),
    ] {
        crate::fsperm::write_private(path, pem.as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configuration_names_the_nkey_and_tls_first_and_no_secret() {
        let kp = nkeys::KeyPair::new_user();
        let block = authorization_block("t1", &kp.public_key()).unwrap();
        assert!(
            block.contains(&format!("nkey: \"{}\"", kp.public_key())),
            "{block}"
        );
        assert!(
            !block.contains("password") && !block.contains("token"),
            "{block}"
        );
        assert!(authorization_block("t1", "not-a-key").is_err());
        let tls = tls_block(Path::new("/d/c.pem"), Path::new("/d/k.pem"));
        assert!(tls.contains("handshake_first: true"), "{tls}");
    }

    #[test]
    fn every_start_gets_a_new_ca_and_key_and_the_ca_key_is_not_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (ca1, cert1, key1) = server_certificate(dir.path()).unwrap();
        let first = std::fs::read_to_string(&ca1).unwrap();
        let (ca2, _, _) = server_certificate(dir.path()).unwrap();
        assert_ne!(first, std::fs::read_to_string(&ca2).unwrap());
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["ca.pem", "server-cert.pem", "server-key.pem"]);
        for f in [&ca1, &cert1, &key1] {
            let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", f.display());
        }
        let (s1, p1) = client_nkey(&dir.path().join("client.nk")).unwrap();
        let (s2, p2) = client_nkey(&dir.path().join("client.nk")).unwrap();
        assert!(s1.starts_with("SU") && p1.starts_with('U'));
        assert_ne!((s1, p1), (s2, p2));
    }
}
