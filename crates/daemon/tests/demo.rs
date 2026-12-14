mod common;

use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::time::Duration;

use common::api::{Api, Auth, PASSWORD};
use common::{free_port, wait_for};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demo_runs_with_seeded_findings() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let child = common::daemon_command()
        .args([
            "demo",
            "--port",
            &port.to_string(),
            "--admin-user",
            "demo-admin",
        ])
        .arg("--data-dir")
        .arg(dir.path().join("demo"))
        .arg("--packs-dir")
        .arg(common::fixtures::packs_dir())
        .env("SFD_DEMO_ADMIN_PASSWORD", PASSWORD)
        .env("SFD_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = common::ChildGuard(Some(child));
    let pid = nix::unistd::Pid::from_raw(child.0.as_ref().unwrap().id() as i32);
    let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
    let stderr = child.0.as_mut().unwrap().stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let tx2 = tx.clone();
    std::thread::spawn(move || {
        for l in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let logs = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let l2 = logs.clone();
    std::thread::spawn(move || {
        for l in BufReader::new(stderr).lines().map_while(Result::ok) {
            l2.lock().unwrap().push_str(&l);
            l2.lock().unwrap().push('\n');
            let _ = tx2.send(l);
        }
    });
    let mut printed = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    while !printed.contains("stop:") {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) => {
                printed.push_str(&l);
                printed.push('\n');
            }
            Err(_) => panic!("the demo did not start: {printed}"),
        }
    }
    let url = format!("http://127.0.0.1:{port}/");
    assert!(printed.contains(&url), "{printed}");
    assert!(printed.contains("SFD DEMO"), "{printed}");
    assert!(
        printed.contains("SCRIPTED model server"),
        "the banner says inference is scripted: {printed}"
    );
    let receiver_url = printed
        .lines()
        .find_map(|l| l.split("webhook receiver:").nth(1))
        .map(|s| s.split_whitespace().next().unwrap().to_owned())
        .expect("the receiver URL is printed");

    let api = Api::http(format!("127.0.0.1:{port}").parse().unwrap());
    let admin = Auth::Session(api.login_ok("demo-admin", PASSWORD).await);
    let health = api.get("/v1/health", &admin).await.json();
    assert_eq!(health["report"]["detail"]["demo"], true, "{health}");
    assert!(
        health["report"]["detail"]["banner"]
            .as_str()
            .is_some_and(|b| b.contains("DEMO")),
        "{health}"
    );
    assert!(health.to_string().contains("demo"), "{health}");

    let findings = wait_for(
        Duration::from_secs(180),
        "demo findings in two packs",
        || async {
            let v = api.get("/v1/findings?limit=200", &admin).await.json();
            let items = v["items"].as_array().cloned().unwrap_or_default();
            let packs: std::collections::BTreeSet<String> = items
                .iter()
                .filter_map(|f| f["pack_id"].as_str().map(str::to_owned))
                .collect();
            (packs.contains("network-security") && packs.contains("compute-infrastructure"))
                .then_some(items)
        },
    )
    .await;
    for pack in ["network-security", "compute-infrastructure"] {
        let f = findings.iter().find(|f| f["pack_id"] == pack).unwrap();
        let id = f["finding_id"].as_str().unwrap();
        let ev = api
            .get(&format!("/v1/findings/{id}/evidence"), &admin)
            .await
            .json();
        assert!(
            ev["items"].as_array().is_some_and(|a| !a.is_empty()),
            "{pack} finding {id} has evidence: {ev}"
        );
    }
    assert!(
        health["report"]["detail"]["demo_note"]
            .as_str()
            .is_some_and(|n| n.contains("SCRIPTED")),
        "{}",
        health["report"]["detail"]["demo_note"]
    );
    let (states, pending) = wait_for(
        Duration::from_secs(180),
        "investigations in several states and a pending approval",
        || async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let list = api.get("/v1/investigations?limit=100", &admin).await.json();
            let states: std::collections::BTreeSet<String> = list["items"]
                .as_array()?
                .iter()
                .map(|i| {
                    format!(
                        "{}/{}",
                        i["status"].as_str().unwrap_or("?"),
                        i["analysis_state"].as_str().unwrap_or("?")
                    )
                })
                .collect();
            let pending = api
                .get("/v1/escalations?state=pending", &admin)
                .await
                .json()["items"]
                .as_array()
                .map_or(0, Vec::len);
            // The compute pack's two escalations wait for approval (its policy requires it); they
            // exist only when its investigator resolves (`pack_scopes` grants metrics).
            (states.len() >= 2 && pending >= 2).then_some((states, pending))
        },
    )
    .await;
    let health_now = api.get("/v1/health", &admin).await.json();
    assert!(
        !health_now.to_string().contains("investigation.unresolved"),
        "every enabled pack's investigator resolves in the demo: {health_now}"
    );
    common::loud(&format!(
        "demo investigations: {states:?}; pending approvals: {pending}"
    ));
    let usage = api.get("/v1/inference/usage", &admin).await;
    assert!(usage.status.is_success(), "{} {}", usage.status, usage.text);
    common::loud(&format!(
        "demo usage: {}",
        usage.text.chars().take(300).collect::<String>()
    ));
    let recorded: serde_json::Value =
        wait_for(Duration::from_secs(60), "recorded deliveries", || async {
            let v: serde_json::Value = common::http_client()
                .get(&receiver_url)
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            v.as_array().is_some_and(|a| !a.is_empty()).then_some(v)
        })
        .await;
    assert!(
        recorded[0]["body"]["data"]["finding"].is_object(),
        "{recorded}"
    );

    let _stream = api.stream(&admin).await;
    let _tail = api.sse("/v1/events/tail", &admin).await;
    let sent = std::time::Instant::now();
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let mut c = child.0.take().unwrap();
    let status = tokio::task::spawn_blocking(move || c.wait().unwrap())
        .await
        .unwrap();
    let took = sent.elapsed();
    common::loud(&format!(
        "demo exited {:?} after SIGTERM in {took:?}",
        status.code()
    ));
    assert_eq!(status.code(), Some(0));
    assert!(
        took < Duration::from_secs(15),
        "exit within the drain bound: {took:?}"
    );
    assert!(
        logs.lock().unwrap().to_lowercase().contains("demo"),
        "a demo banner in the logs"
    );
}

fn demo_command(dir: &std::path::Path, port: u16) -> std::process::Command {
    let mut c = common::daemon_command();
    c.args([
        "demo",
        "--port",
        &port.to_string(),
        "--admin-user",
        "demo-admin",
    ])
    .arg("--data-dir")
    .arg(dir.join("demo"))
    .arg("--packs-dir")
    .arg(common::fixtures::packs_dir())
    .env("SFD_DEMO_ADMIN_PASSWORD", PASSWORD);
    c
}

async fn answers(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        s.write_all(b"GET /v1/setup HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut buf = [0u8; 12];
        s.read_exact(&mut buf).await.ok()?;
        buf.starts_with(b"HTTP/1.1").then_some(())
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), probe).await,
        Ok(Some(()))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demo_never_blocks_on_unread_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut child = common::ChildGuard::new(
        demo_command(dir.path(), port)
            .env("SFD_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()) // never read
            .spawn()
            .unwrap(),
    );
    wait_for(Duration::from_secs(120), "the demo API", || async {
        answers(port).await.then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(child.try_wait().unwrap().is_none(), "still running");
    assert!(
        answers(port).await,
        "still serving with stderr unread (logging does not block)"
    );
    let sent = std::time::Instant::now();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let mut c = child.0.take().unwrap();
    let status = tokio::task::spawn_blocking(move || c.wait().unwrap())
        .await
        .unwrap();
    let took = sent.elapsed();
    common::loud(&format!(
        "demo with unread stderr exited {:?} {took:?} after SIGTERM",
        status.code()
    ));
    assert_eq!(status.code(), Some(0));
    assert!(took < Duration::from_secs(15), "{took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demo_exits_with_parent() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let demo = demo_command(dir.path(), port);
    let mut wrapper = common::ChildGuard::new({
        use std::os::unix::process::CommandExt;
        std::process::Command::new("sh")
            .arg("-c")
            .arg(r#""$@" --exit-with-parent >/dev/null 2>&1 & echo $!; read _"#)
            .arg("sh")
            .arg(demo.get_program())
            .args(demo.get_args())
            .envs(demo.get_envs().filter_map(|(k, v)| Some((k, v?))))
            .env("SFD_LOG", "info")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    });
    let mut line = String::new();
    BufReader::new(wrapper.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid = nix::unistd::Pid::from_raw(line.trim().parse().unwrap());
    struct Kill(nix::unistd::Pid);
    impl Drop for Kill {
        fn drop(&mut self) {
            if nix::sys::signal::kill(self.0, None).is_ok() {
                let _ = nix::sys::signal::kill(self.0, nix::sys::signal::Signal::SIGKILL);
            }
        }
    }
    let _kill = Kill(pid);
    wait_for(Duration::from_secs(120), "the demo API", || async {
        answers(port).await.then_some(())
    })
    .await;
    drop(wrapper.stdin.take());
    let mut w = wrapper.0.take().unwrap();
    tokio::task::spawn_blocking(move || w.wait().unwrap())
        .await
        .unwrap();
    let gone = std::time::Instant::now();
    wait_for(
        Duration::from_secs(20),
        "the demo to exit with its parent",
        || async { nix::sys::signal::kill(pid, None).is_err().then_some(()) },
    )
    .await;
    common::loud(&format!(
        "demo exited {:?} after its parent did",
        gone.elapsed()
    ));
}
