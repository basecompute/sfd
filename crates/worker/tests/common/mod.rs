//! Shared helpers for the worker integration tests: locating the Python SDK's virtualenv, building
//! worker configurations, and a DNS workload.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use sfd_contracts::{Classification, DetectorId, Event};
use sfd_detection::testing::{Classifier, Feed, Rng, event, t};
use sfd_worker::WorkerConfig;

pub fn sdk_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python")
}

pub fn python(test: &str) -> Option<PathBuf> {
    let p = sdk_dir().join(".venv/bin/python");
    let ok = p.exists()
        && std::process::Command::new(&p)
            .args(["-c", "import grpc, google.protobuf"])
            .output()
            .is_ok_and(|o| o.status.success());
    if ok {
        Some(p)
    } else {
        println!(
            "SKIPPED {test}: no Python virtualenv with grpcio at {} (create it with `uv sync` in \
             sdk/python)",
            p.display()
        );
        None
    }
}

fn base(python: &Path, id: &str, args: Vec<String>) -> WorkerConfig {
    let mut cfg = WorkerConfig::new(DetectorId::new(id).unwrap(), python).args(args);
    let src = sdk_dir().join("src").canonicalize().unwrap();
    cfg.env
        .insert("PYTHONPATH".into(), src.to_string_lossy().into_owned());
    cfg.limits.start_timeout_ms = 30_000;
    cfg.limits.call_timeout_ms = 20_000;
    cfg.restart.initial_backoff_ms = 50;
    cfg.restart.max_backoff_ms = 500;
    cfg
}

pub fn dns_config(python: &Path) -> WorkerConfig {
    let mut cfg = base(
        python,
        "dns-tunnel-entropy",
        vec![
            "-m".into(),
            "sfd_worker".into(),
            "serve".into(),
            "sfd_detectors.dns_tunnel:DnsTunnelDetector".into(),
        ],
    );
    cfg.config = serde_json::json!({"window_seconds": 300});
    cfg
}

pub fn rogue_config(python: &Path, mode: &str, extra: &[&str]) -> WorkerConfig {
    let script = sdk_dir()
        .join("tests/fixtures/rogue_worker.py")
        .canonicalize()
        .unwrap();
    let mut args = vec![script.to_string_lossy().into_owned(), mode.to_owned()];
    args.extend(extra.iter().map(|s| s.to_string()));
    base(python, "rogue", args)
}

pub fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("sfdw-test-")
        .tempdir()
        .unwrap()
}

/// True when no process with this pid exists (or it is a zombie we cannot see as alive).
pub fn gone(pid: i32) -> bool {
    nix_kill0(pid).is_err()
}

fn nix_kill0(pid: i32) -> std::io::Result<()> {
    let out = std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()?;
    if out.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("no such process"))
    }
}

pub async fn wait_gone(pid: i32, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if gone(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gone(pid)
}

const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

fn label(rng: &mut Rng, n: usize) -> String {
    (0..n)
        .map(|_| B32[rng.below(32) as usize] as char)
        .collect()
}

fn query(rec: String, src: &str, host: &str, name: String, secs: i64) -> Event {
    event(rec, src, "dns.query", t(secs))
        .entity("host", host)
        .attr("query", name)
        .build()
}

pub fn dns_feed() -> Feed {
    let mut rng = Rng::new(2026);
    let benign = [
        "www.example.com",
        "mail.corp.example.org",
        "api.service.example.io",
        "cdn.assets.example.com",
    ];
    let mut a = Vec::new();
    for s in (0..2400).step_by(10) {
        for (i, h) in ["h1", "h3"].iter().enumerate() {
            a.push(query(
                format!("b-{s}-{i}"),
                "dns-a",
                h,
                benign[(s as usize / 10 + i) % 4].into(),
                s + i as i64,
            ));
        }
    }
    for k in 0..60 {
        let mut e = query(
            format!("tun-{k}"),
            "dns-a",
            "h2",
            format!(
                "{}.{}.c2.evil-example.net",
                label(&mut rng, 24),
                label(&mut rng, 8)
            ),
            360 + 3 * k,
        );
        if k == 17 {
            e.classification = Classification::Confidential;
        }
        a.push(e);
    }
    for k in 0..12 {
        a.push(query(
            format!("cdn-{k}"),
            "dns-a",
            "h1",
            "d41d8cd98f00b204e9800998ecf8427e.cdn.example.com".into(),
            400 + k,
        ));
    }
    a.sort_by(|x, y| (x.event_time, &x.event_id).cmp(&(y.event_time, &y.event_id)));
    let mut b = Vec::new();
    for k in 0..40 {
        b.push(query(
            format!("b2-{k}"),
            "dns-b",
            "h7",
            format!("{}.x.tunnel.example", label(&mut rng, 20)),
            900 + 2 * k,
        ));
    }
    for k in 0..10 {
        b.push(query(
            format!("b3-{k}"),
            "dns-b",
            "h7",
            "www.example.com".into(),
            1900 + 5 * k,
        ));
    }
    let late = query(
        "late-1".into(),
        "dns-a",
        "h2",
        format!("{}.c2.evil-example.net", label(&mut rng, 24)),
        370,
    );
    let mut fix = query(
        "fix-1".into(),
        "dns-a",
        "h2",
        "zz.c2.evil-example.net".into(),
        1700,
    );
    fix.corrects = Some(a[5].event_id.clone());

    let mut c = Classifier::new(Duration::from_secs(30), Some(Duration::from_secs(120)));
    let mut feed = Feed::default();
    let mut ia = a.into_iter().peekable();
    let mut ib = b.into_iter().peekable();
    let mut idle_checked = false;
    let mut extra_done = false;
    loop {
        let next_a = ia.peek().map(|e| e.event_time);
        let next_b = ib.peek().map(|e| e.event_time);
        let take_a = match (next_a, next_b) {
            (None, None) => break,
            (Some(x), Some(y)) => x <= y,
            (Some(_), None) => true,
            (None, Some(_)) => false,
        };
        let e = if take_a { ia.next() } else { ib.next() }.unwrap();
        if !idle_checked && e.event_time >= t(1200) {
            feed.items.push(c.idle_check(t(1200)));
            idle_checked = true;
        }
        let at = e.event_time;
        feed.items.push(c.push(e));
        if !extra_done && at >= t(1800) {
            feed.items.push(c.push(late.clone()));
            feed.items.push(c.push(fix.clone()));
            extra_done = true;
        }
    }
    feed
}
