//! Process lifecycle: the worker's environment and limits, restart with backoff, and no orphans
//! after shutdown, after dropping the supervisor, or after the host process dies.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::*;
use sfd_worker::{WorkerStatus, WorkerSupervisor};

fn read_pid(path: &std::path::Path) -> i32 {
    for _ in 0..1200 {
        if let Ok(s) = std::fs::read_to_string(path)
            && let Ok(p) = s.trim().parse()
        {
            return p;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("no pid in {}", path.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clean_environment_private_socket_and_rlimits() {
    let Some(py) = python("clean_environment_private_socket_and_rlimits") else {
        return;
    };
    let dir = scratch();
    let dump = dir.path().join("env.json");
    let mut cfg = rogue_config(&py, "envdump", &["--dump", dump.to_str().unwrap()]);
    cfg.env.insert("EXTRA_ALLOWED".into(), "1".into());
    cfg.inherit_env = vec!["HOME".into()];
    cfg.rlimits.open_files = Some(64);
    cfg.rlimits.cpu_seconds = Some(100);
    let sup = WorkerSupervisor::start(cfg).await.unwrap();
    let info: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&dump).unwrap()).unwrap();
    let env = info["env"].as_object().unwrap();
    let mut keys: Vec<&str> = env.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let allowed = [
        "EXTRA_ALLOWED",
        "HOME",
        "PATH",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONHASHSEED",
        "PYTHONPATH",
        "PYTHONUNBUFFERED",
        "PYTHONUTF8",
        "SFD_WORKER_PROTOCOL",
        "SFD_WORKER_SOCKET",
        "PWD",
        "SHLVL",
        "_",
        "__CF_USER_TEXT_ENCODING",
        "LC_CTYPE",
    ];
    for k in &keys {
        assert!(
            allowed.contains(k),
            "unexpected variable {k} in the worker: {keys:?}"
        );
    }
    assert_eq!(env["PYTHONHASHSEED"], "0");
    assert_eq!(env["PATH"], "/usr/bin:/bin");
    let fds: Vec<i64> = info["fds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    assert!(
        fds.len() <= 4 && fds[..3] == [0, 1, 2],
        "inherited fds: {fds:?}"
    );
    assert_eq!(info["pgid_is_pid"], true);
    let r = &info["rlimits"];
    assert_eq!(r["RLIMIT_NOFILE"], serde_json::json!([64, 64]));
    assert_eq!(r["RLIMIT_CPU"], serde_json::json!([100, 100]));
    assert_eq!(r["RLIMIT_CORE"], serde_json::json!([0, 0]));
    let socket = std::path::PathBuf::from(env["SFD_WORKER_SOCKET"].as_str().unwrap());
    let private = socket.parent().unwrap();
    let mode = std::fs::metadata(private).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    assert_eq!(
        std::fs::canonicalize(info["cwd"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(private).unwrap()
    );
    let private = private.to_path_buf();
    sup.shutdown().await;
    drop(sup);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!private.exists(), "socket directory removed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_kills_the_worker_and_its_children() {
    let Some(py) = python("shutdown_kills_the_worker_and_its_children") else {
        return;
    };
    let dir = scratch();
    let pid_file = dir.path().join("grandchild.pid");
    let sup = WorkerSupervisor::start(rogue_config(
        &py,
        "grandchild",
        &["--pid-file", pid_file.to_str().unwrap()],
    ))
    .await
    .unwrap();
    let worker = sup.pid().unwrap() as i32;
    let grandchild = read_pid(&pid_file);
    assert!(!gone(worker) && !gone(grandchild));
    sup.shutdown().await;
    assert_eq!(sup.status(), WorkerStatus::Stopped);
    assert!(
        wait_gone(worker, Duration::from_secs(5)).await,
        "worker survived"
    );
    assert!(
        wait_gone(grandchild, Duration::from_secs(5)).await,
        "grandchild orphaned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_supervisor_kills_the_process_group() {
    let Some(py) = python("dropping_the_supervisor_kills_the_process_group") else {
        return;
    };
    let dir = scratch();
    let pid_file = dir.path().join("grandchild.pid");
    let sup = WorkerSupervisor::start(rogue_config(
        &py,
        "grandchild",
        &["--pid-file", pid_file.to_str().unwrap()],
    ))
    .await
    .unwrap();
    let worker = sup.pid().unwrap() as i32;
    let grandchild = read_pid(&pid_file);
    drop(sup);
    assert!(
        wait_gone(worker, Duration::from_secs(5)).await,
        "worker survived"
    );
    assert!(
        wait_gone(grandchild, Duration::from_secs(5)).await,
        "grandchild orphaned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarts_with_backoff_after_exit() {
    let Some(py) = python("restarts_with_backoff_after_exit") else {
        return;
    };
    let sup = WorkerSupervisor::start(rogue_config(&py, "normal", &[]))
        .await
        .unwrap();
    for round in 1..=3u64 {
        let pid = sup.pid().unwrap();
        sup.kill();
        assert!(wait_gone(pid as i32, Duration::from_secs(5)).await);
        let st = sup.ready(Duration::from_secs(30)).await.unwrap();
        let WorkerStatus::Ready { generation, .. } = st else {
            panic!("{st:?}")
        };
        assert_eq!(generation, round + 1);
    }
    let h = sup.health();
    assert_eq!(h.restarts, 3);
    assert!(h.last_exit.unwrap().contains("signal: 9"));
    sup.shutdown().await;
}

#[test]
fn host_death_takes_the_worker_down() {
    if std::env::var_os("SFD_WORKER_TEST_HOST").is_some() {
        return host_child();
    }
    let Some(_) = python("host_death_takes_the_worker_down") else {
        return;
    };
    let dir = scratch();
    let pid_file = dir.path().join("worker.pid");
    let mut host = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "host_death_takes_the_worker_down", "--nocapture"])
        .env("SFD_WORKER_TEST_HOST", &pid_file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let worker = read_pid(&pid_file);
    assert!(!gone(worker));
    host.kill().unwrap();
    host.wait().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(
        rt.block_on(wait_gone(worker, Duration::from_secs(10))),
        "worker {worker} outlived its host"
    );
}

#[test]
fn host_death_takes_a_setsid_child_down() {
    if std::env::var_os("SFD_WORKER_TEST_HOST").is_some() {
        return host_child();
    }
    let Some(_) = python("host_death_takes_a_setsid_child_down") else {
        return;
    };
    let dir = scratch();
    let pid_file = dir.path().join("worker.pid");
    let child_file = dir.path().join("child.pid");
    let mut host = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "host_death_takes_a_setsid_child_down",
            "--nocapture",
        ])
        .env("SFD_WORKER_TEST_HOST", &pid_file)
        .env("SFD_WORKER_TEST_CHILD", &child_file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let worker = read_pid(&pid_file);
    let child = read_pid(&child_file);
    assert!(!gone(worker) && !gone(child));
    host.kill().unwrap();
    host.wait().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(
        rt.block_on(wait_gone(worker, Duration::from_secs(10))),
        "worker outlived its host"
    );
    assert!(
        rt.block_on(wait_gone(child, Duration::from_secs(10))),
        "setsid child {child} outlived the host"
    );
}

fn spawning_config(py: &std::path::Path, child_file: &std::path::Path) -> sfd_worker::WorkerConfig {
    let mut cfg = dns_config(py);
    cfg.detector_id = sfd_contracts::DetectorId::new("spawning").unwrap();
    cfg.args = vec![
        "-m".into(),
        "sfd_worker".into(),
        "serve".into(),
        "spawning_detector:SpawningDetector".into(),
    ];
    let fixtures = sdk_dir().join("tests/fixtures").canonicalize().unwrap();
    let src = cfg.env["PYTHONPATH"].clone();
    cfg.env.insert(
        "PYTHONPATH".into(),
        format!("{src}:{}", fixtures.to_string_lossy()),
    );
    cfg.config = serde_json::json!({"pid_file": child_file.to_string_lossy()});
    cfg
}

fn host_child() {
    let pid_file = std::path::PathBuf::from(std::env::var_os("SFD_WORKER_TEST_HOST").unwrap());
    let child_file = std::env::var_os("SFD_WORKER_TEST_CHILD").map(std::path::PathBuf::from);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let py = python("host child").unwrap();
        let cfg = match &child_file {
            Some(c) => spawning_config(&py, c),
            None => dns_config(&py),
        };
        let sup = WorkerSupervisor::start(cfg).await.unwrap();
        std::fs::write(&pid_file, sup.pid().unwrap().to_string()).unwrap();
        tokio::time::sleep(Duration::from_secs(120)).await;
        drop(sup);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn children_that_left_the_group_are_killed() {
    let Some(py) = python("children_that_left_the_group_are_killed") else {
        return;
    };
    for how in ["shutdown", "drop", "worker crash"] {
        let dir = scratch();
        let pid_file = dir.path().join("escapee.pid");
        let mut cfg = rogue_config(
            &py,
            "setsid_child",
            &["--pid-file", pid_file.to_str().unwrap()],
        );
        cfg.limits.health_interval_ms = 200;
        cfg.restart.initial_backoff_ms = 60_000;
        cfg.restart.max_backoff_ms = 60_000;
        let sup = WorkerSupervisor::start(cfg).await.unwrap();
        let worker = sup.pid().unwrap() as i32;
        let escapee = read_pid(&pid_file);
        assert!(!gone(escapee));
        match how {
            "shutdown" => sup.shutdown().await,
            "drop" => drop(sup),
            _ => {
                tokio::time::sleep(Duration::from_millis(1_000)).await;
                std::process::Command::new("/bin/kill")
                    .args(["-KILL", &worker.to_string()])
                    .status()
                    .unwrap();
                assert!(wait_gone(worker, Duration::from_secs(5)).await);
                assert!(
                    wait_gone(escapee, Duration::from_secs(5)).await,
                    "{how}: escapee {escapee} survived"
                );
                sup.shutdown().await;
                continue;
            }
        }
        assert!(
            wait_gone(worker, Duration::from_secs(5)).await,
            "{how}: worker survived"
        );
        assert!(
            wait_gone(escapee, Duration::from_secs(5)).await,
            "{how}: escapee {escapee} survived"
        );
    }
}
