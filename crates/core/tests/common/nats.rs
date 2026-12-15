//! Spawns a private `nats-server -js` on a free port with a temporary store directory, and kills it
//! on drop.

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sfd_stream::{
    EventStream, JetStreamConfig, JetStreamStream, StreamAddress, StreamKind, StreamSpec,
};

pub struct NatsServer {
    child: Child,
    pub url: String,
    _store: tempfile::TempDir,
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("bind ephemeral port")
}

impl NatsServer {
    pub async fn start(test: &str) -> Option<Self> {
        let Some(bin) = find_binary() else {
            if std::env::var("SFD_REQUIRE_NATS").is_ok_and(|v| v == "1") {
                panic!("SFD_REQUIRE_NATS=1 but nats-server was not found");
            }
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED {test}: nats-server not found (install it or set NATS_SERVER_BIN)"
            );
            return None;
        };
        let mut last_log = String::new();
        for _attempt in 0..5 {
            let store = tempfile::tempdir().expect("tempdir");
            let port = free_port();
            let child = Command::new(&bin)
                .args(["-js", "-a", "127.0.0.1", "-p", &port.to_string(), "-sd"])
                .arg(store.path())
                .stdout(Stdio::null())
                .stderr(
                    std::fs::File::create(store.path().join("stderr.log"))
                        .map_or_else(|_| Stdio::null(), Stdio::from),
                )
                .spawn()
                .expect("spawn nats-server");
            let mut server = NatsServer {
                child,
                url: format!("nats://127.0.0.1:{port}"),
                _store: store,
            };
            if server.wait_ready().await {
                return Some(server);
            }
            last_log = std::fs::read_to_string(server._store.path().join("stderr.log"))
                .unwrap_or_default();
        }
        panic!(
            "nats-server at {} did not become ready: {last_log}",
            bin.display()
        );
    }

    async fn wait_ready(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        let probe = StreamSpec::new(StreamAddress::new(
            sfd_contracts::TenantId::new("probe").unwrap(),
            StreamKind::new("ready").unwrap(),
        ));
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return false;
            }
            if let Ok(js) = JetStreamStream::connect(&self.url, JetStreamConfig::default()).await
                && js.ensure_stream(&probe).await.is_ok()
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }
}

impl Drop for NatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
