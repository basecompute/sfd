//! Test harness: spawns a private `nats-server -js` per test on a free port with a temporary store
//! directory, and kills it on drop.

// Shared by several test crates; not every crate uses every helper.
#![allow(dead_code)]

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct NatsServer {
    child: Child,
    bin: PathBuf,
    port: u16,
    pub url: String,
    store: tempfile::TempDir,
    config: Option<PathBuf>,
    admin: Option<(String, String)>,
}

pub const ADMIN: (&str, &str) = ("harness-admin", "harness-admin-pw");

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

pub fn loud(msg: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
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
            loud(&format!(
                "SKIPPED jetstream::{test}: nats-server not found (install it or set NATS_SERVER_BIN)"
            ));
            return None;
        };
        for _attempt in 0..5 {
            let store = tempfile::tempdir().expect("tempdir");
            let port = free_port();
            let child = spawn(&bin, port, store.path(), None);
            let mut server = NatsServer {
                child,
                bin: bin.clone(),
                port,
                url: format!("nats://127.0.0.1:{port}"),
                store,
                config: None,
                admin: None,
            };
            if server.wait_ready().await {
                return Some(server);
            }
            drop(server);
        }
        panic!("nats-server at {} did not become ready", bin.display());
    }

    pub async fn start_with_auth(test: &str, users: &[String]) -> Option<Self> {
        let Some(bin) = find_binary() else {
            if std::env::var("SFD_REQUIRE_NATS").is_ok_and(|v| v == "1") {
                panic!("SFD_REQUIRE_NATS=1 but nats-server was not found");
            }
            loud(&format!(
                "SKIPPED jetstream::{test}: nats-server not found (install it or set NATS_SERVER_BIN)"
            ));
            return None;
        };
        for _attempt in 0..5 {
            let store = tempfile::tempdir().expect("tempdir");
            let port = free_port();
            let mut all = users.to_vec();
            all.push(format!(
                "{{user: \"{}\", password: \"{}\"}}",
                ADMIN.0, ADMIN.1
            ));
            let conf = format!(
                "listen: 127.0.0.1:{port}\njetstream {{ store_dir: {:?} }}\nauthorization {{ users = [\n{}\n] }}\n",
                store.path().join("js"),
                all.join(",\n")
            );
            let conf_path = store.path().join("server.conf");
            std::fs::write(&conf_path, conf).expect("write server config");
            let child = spawn(&bin, port, store.path(), Some(&conf_path));
            let mut server = NatsServer {
                child,
                bin: bin.clone(),
                port,
                url: format!("nats://127.0.0.1:{port}"),
                store,
                config: Some(conf_path),
                admin: Some((ADMIN.0.into(), ADMIN.1.into())),
            };
            if server.wait_ready().await {
                return Some(server);
            }
            drop(server);
        }
        panic!("nats-server at {} did not become ready", bin.display());
    }

    pub async fn admin_client(&self) -> async_nats::Client {
        let (u, p) = self.admin.clone().expect("server started with auth");
        async_nats::ConnectOptions::with_user_and_password(u, p)
            .connect(&self.url)
            .await
            .expect("admin connect")
    }

    async fn wait_ready(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return false; // exited, probably lost the port race
            }
            let connected = match &self.admin {
                None => async_nats::connect(&self.url).await,
                Some((u, p)) => {
                    async_nats::ConnectOptions::with_user_and_password(u.clone(), p.clone())
                        .connect(&self.url)
                        .await
                }
            };
            if let Ok(client) = connected {
                let js = async_nats::jetstream::new(client);
                if js.query_account().await.is_ok() {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub async fn restart(&mut self) {
        self.kill();
        for _attempt in 0..20 {
            self.child = spawn(
                &self.bin,
                self.port,
                self.store.path(),
                self.config.as_deref(),
            );
            if self.wait_ready().await {
                return;
            }
            self.kill();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("nats-server did not restart on port {}", self.port);
    }
}

fn spawn(
    bin: &PathBuf,
    port: u16,
    store: &std::path::Path,
    config: Option<&std::path::Path>,
) -> Child {
    let mut cmd = Command::new(bin);
    match config {
        Some(conf) => cmd.arg("-c").arg(conf),
        None => cmd
            .args(["-js", "-a", "127.0.0.1", "-p", &port.to_string(), "-sd"])
            .arg(store),
    };
    cmd.stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nats-server")
}

impl Drop for NatsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
