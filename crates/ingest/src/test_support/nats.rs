//! Launches a private `nats-server -js` on a free loopback port with a temporary store, and kills
//! it on drop (only the process it started).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
// Readiness deadlines in a test harness only (never event logic).
use std::time::Instant;

/// A running `nats-server -js` (JetStream enabled), killed on drop.
pub struct NatsServer {
    child: Child,
    bin: PathBuf,
    port: u16,
    pub url: String,
    store: tempfile::TempDir,
}

fn find_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NATS_SERVER_BIN") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push("/opt/homebrew/bin".into());
    dirs.push("/usr/local/bin".into());
    dirs.into_iter()
        .map(|d| d.join("nats-server"))
        .find(|p| p.is_file())
}

/// Writes a line to stderr unbuffered (visible in `cargo test` output).
pub fn loud(msg: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("bind ephemeral port")
}

fn spawn(bin: &PathBuf, port: u16, store: &std::path::Path) -> Child {
    spawn_with(bin, port, store, &[])
}

fn spawn_with(bin: &PathBuf, port: u16, store: &std::path::Path, extra: &[String]) -> Child {
    Command::new(bin)
        .args(["-js", "-a", "127.0.0.1", "-p", &port.to_string(), "-sd"])
        .arg(store)
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nats-server")
}

/// A TLS-only server (no JetStream readiness probe; waits for the port).
pub struct TlsNatsServer {
    child: Child,
    pub port: u16,
    _store: tempfile::TempDir,
}

impl TlsNatsServer {
    /// A server requiring TLS with `cert`/`key` (PEM files).
    pub async fn start(test: &str, cert: &std::path::Path, key: &std::path::Path) -> Option<Self> {
        let Some(bin) = find_binary() else {
            loud(&format!("SKIPPED nats::{test}: nats-server not found"));
            return None;
        };
        let store = tempfile::tempdir().expect("tempdir");
        let port = free_port();
        let extra = vec![
            "--tls".to_string(),
            "--tlscert".to_string(),
            cert.display().to_string(),
            "--tlskey".to_string(),
            key.display().to_string(),
        ];
        let child = spawn_with(&bin, port, store.path(), &extra);
        let s = TlsNatsServer {
            child,
            port,
            _store: store,
        };
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return Some(s);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("TLS nats-server did not start");
    }
}

impl Drop for TlsNatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl NatsServer {
    /// Starts a server (`test` names the caller in the SKIPPED line).
    pub async fn start(test: &str) -> Option<Self> {
        let Some(bin) = find_binary() else {
            loud(&format!("SKIPPED nats::{test}: nats-server not found"));
            return None;
        };
        for _ in 0..5 {
            let store = tempfile::tempdir().expect("tempdir");
            let port = free_port();
            let child = spawn(&bin, port, store.path());
            let mut s = NatsServer {
                child,
                bin: bin.clone(),
                port,
                url: format!("nats://127.0.0.1:{port}"),
                store,
            };
            if s.wait_ready().await {
                return Some(s);
            }
        }
        panic!("nats-server did not become ready");
    }

    async fn wait_ready(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return false;
            }
            if let Ok(c) = async_nats::connect(&self.url).await
                && async_nats::jetstream::new(c).query_account().await.is_ok()
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    /// SIGKILL (no graceful shutdown).
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Same port, same store.
    pub async fn restart(&mut self) {
        self.kill();
        for _ in 0..20 {
            self.child = spawn(&self.bin, self.port, self.store.path());
            if self.wait_ready().await {
                return;
            }
            self.kill();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nats-server did not restart");
    }
}

impl Drop for NatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
