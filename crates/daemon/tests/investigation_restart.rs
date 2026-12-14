mod common;

use std::collections::BTreeMap;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use common::api::Api;
use common::model_server::{ModelServer, Reply};
use common::receiver::Receiver;
use common::{TENANT, fixtures, loud, tenant, wait_for, write_file};
use serde_json::{Value, json};

const SECRET: &[u8] = b"restart-test-signing-secret-0123456789";
const TYPE: &str = "security.suspected_data_exfiltration";

fn escalate() -> Value {
    json!({
        "decision": "request_escalation",
        "reason_codes": ["cross_source_complexity"],
        "severity_estimate": "high",
        "uncertainty": "high",
        "reason_summary": "Outbound volume and a new destination may be related.",
        "evidence_refs": ["f1", "o1"],
        "requested_capability": "deep_investigation",
        "missing_evidence": ["destination ownership"]
    })
}

fn emit() -> Value {
    json!({
        "decision": "emit_finding",
        "severity_estimate": "high",
        "uncertainty": "low",
        "reason_summary": "Sustained outbound transfer to a destination never seen before.",
        "evidence_refs": ["f1", "o1"],
        "finding": {
            "title": "Probable data staging to a new external destination",
            "summary": "The host sent far more data than its baseline to a destination it had never contacted.",
            "facts": [{"claim": "Outbound volume far above the host's baseline.", "evidence_refs": ["o1"]}],
            "hypotheses": [{"claim": "Possible staging of data for exfiltration", "status": "unconfirmed", "evidence_refs": ["f1"]}],
            "recommended_actions": ["Confirm the destination's ownership with the host owner."]
        }
    })
}

fn strip_clock(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| !k.ends_with("_at"))
                .map(|(k, v)| (k.clone(), strip_clock(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(strip_clock).collect()),
        other => other.clone(),
    }
}

struct Proc(Option<Child>);

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            common::kill_group_if_running(&mut c);
        }
    }
}

struct Run {
    dir: tempfile::TempDir,
    cfg: std::path::PathBuf,
    starts: u32,
    inputs: Vec<fixtures::Input>,
    web_port: u16,
}

impl Run {
    async fn new(model: &ModelServer, receiver: &Receiver) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("sfd-p4r-")
            .tempdir()
            .unwrap();
        let inputs_dir = dir.path().join("inputs");
        std::fs::create_dir_all(&inputs_dir).unwrap();
        std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
        std::fs::write(dir.path().join("secrets/hook-signing"), SECRET).unwrap();
        let set = fixtures::load_packs();
        let inputs = fixtures::inputs_for(
            set.get("network-security").unwrap(),
            "exfil-burst",
            &inputs_dir,
            Some("5s"),
        );
        let web_port = common::free_port();
        let cfg = dir.path().join("sfd.yaml");
        let inference = json!({"inference": {
            "providers": {"local": {
                "type": "superfluid", "endpoint": model.endpoint(), "trust_zone": "local",
                "enabled": true, "timeout": "300s",
                "pricing": {"reasoning": {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 2.0}}
            }},
            "roles": {
                "classifier": {"primary": {"provider": "local", "model": "small"}, "requires": ["generation", "structured-output"]},
                "investigator": {"primary": {"provider": "local", "model": "small"}, "requires": ["generation", "structured-output"]}
            },
            "policies": {"default": {"allowed_providers": ["local"], "allow_external": false}},
            "budgets": {"max_request_cost_usd": 1.0},
            "escalation": {
                "enabled": true, "initial_role": "investigator",
                "stages": [{"id": "deep-local", "routes": [{"provider": "local", "model": "reasoning"}]}],
                "accept_model_requests": true, "max_escalations_per_investigation": 2,
                "max_hosted_cost_usd_per_investigation": 0.0, "max_hosted_cost_usd_per_tenant_day": 0.0,
                "hosted_auto_escalation": false
            }
        }});
        write_file(
            &cfg,
            &format!(
                r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://hook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow: [{{host: 127.0.0.1, ports: [{port}, {model_port}], class: loopback}}]
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://hook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}]}}
delivery: {{idle_poll: 100ms, base_backoff: 1s, max_backoff: 2s}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
investigations:
  enqueue: {{finding_types: [{TYPE}], min_severity: info}}
  swarm: {{enabled: false}}
  lease: 5s
web:
  enabled: true
  listen: "127.0.0.1:{web_port}"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
{inference}
"#,
                sources = fixtures::sources_yaml(&inputs),
                url = receiver.url(),
                port = receiver.addr.port(),
                model_port = model.port,
                packs = fixtures::packs_dir().display(),
                inference = yaml_serde::to_string(&inference).unwrap(),
            ),
        );
        Run {
            dir,
            cfg,
            starts: 0,
            inputs,
            web_port,
        }
    }

    fn log(&self, n: u32) -> String {
        std::fs::read_to_string(self.dir.path().join(format!("daemon-{n}.log"))).unwrap_or_default()
    }

    async fn spawn(&mut self) -> Proc {
        self.starts += 1;
        let log =
            std::fs::File::create(self.dir.path().join(format!("daemon-{}.log", self.starts)))
                .unwrap();
        let mut p = Proc(Some(
            common::daemon_command()
                .args(["run", "--config"])
                .arg(&self.cfg)
                .env(
                    "SFD_LOG",
                    "info,sfd_inference=debug,sfd_investigation=debug",
                )
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap(),
        ));
        let t0 = Instant::now();
        while !self.log(self.starts).contains("sfd daemon running") {
            if let Some(s) = p.0.as_mut().unwrap().try_wait().unwrap() {
                panic!("daemon exited ({s}):\n{}", self.log(self.starts));
            }
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "{}",
                self.log(self.starts)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        p
    }

    fn feed(&self) {
        let mut lines: Vec<(chrono::DateTime<chrono::Utc>, usize, String)> = Vec::new();
        for (k, inp) in self.inputs.iter().enumerate() {
            for (t, l) in &inp.lines {
                lines.push((*t, k, l.clone()));
            }
        }
        lines.sort_by_key(|(t, k, _)| (*t, *k));
        for (_, k, l) in lines {
            common::append(&self.inputs[k].path, &format!("{l}\n"));
        }
    }

    fn api(&self) -> Api {
        Api::http(format!("127.0.0.1:{}", self.web_port).parse().unwrap()).with_setup_token(
            std::fs::read_to_string(self.dir.path().join("data/setup-token")).ok(),
        )
    }

    async fn finding_docs(&self) -> BTreeMap<String, Value> {
        let store = sfd_state::Store::open(&self.dir.path().join("data/state.db"), common::clock())
            .await
            .unwrap();
        let mut c = store.read().await.unwrap();
        let page = sfd_state::Findings::list(
            &mut c,
            &tenant(),
            &sfd_state::FindingFilter::default(),
            sfd_state::FindingSort::CreatedDesc,
            None,
            1000,
        )
        .await
        .unwrap();
        drop(c);
        store.close().await;
        page.items
            .iter()
            .map(|f| (f.finding_id.to_string(), serde_json::to_value(f).unwrap()))
            .collect()
    }
}

async fn wait_complete(receiver: &Receiver, secs: u64) -> String {
    wait_for(
        Duration::from_secs(secs),
        "the analysis to complete",
        || async {
            receiver
                .received()
                .into_iter()
                .find(|d| {
                    d.finding()["type"] == TYPE && d.finding()["analysis_state"] == "complete"
                })
                .map(|d| d.finding_id())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_mid_model_call_recovers() {
    let model = ModelServer::start(&["small", "reasoning"]).await;
    model.push("small", Reply::json(escalate()));
    model.push("reasoning", Reply::json(emit()));
    let receiver = Receiver::start(SECRET).await;
    let mut r1 = Run::new(&model, &receiver).await;
    let mut p = r1.spawn().await;
    r1.feed();
    let fid1 = wait_complete(&receiver, 180).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(p.0.as_ref().unwrap().id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    );
    let _ = p.0.take().unwrap().wait();
    let reference = r1.finding_docs().await;

    let model2 = ModelServer::start(&["small", "reasoning"]).await;
    model2.push("small", Reply::json(escalate()));
    model2.push(
        "reasoning",
        Reply::json(emit()).after(Duration::from_secs(600)),
    );
    model2.push("reasoning", Reply::json(emit()));
    let receiver2 = Receiver::start(SECRET).await;
    let mut r2 = Run::new(&model2, &receiver2).await;
    let mut p = r2.spawn().await;
    r2.feed();
    wait_for(
        Duration::from_secs(180),
        "the stronger stage's call in flight",
        || async { (model2.calls_to("reasoning") == 1).then_some(()) },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(p.0.take().map(|mut c| {
        let _ = c.kill();
        c.wait()
    }));
    loud("SIGKILLed the daemon mid model call");
    let _p2 = r2.spawn().await;
    let fid2 = wait_complete(&receiver2, 300).await;

    let calls: Vec<_> = model2
        .calls()
        .into_iter()
        .filter(|c| c.model == "reasoning")
        .collect();
    loud(&format!(
        "stronger-stage dispatches: {} (idempotency keys {:?})",
        calls.len(),
        calls
            .iter()
            .map(|c| c.idempotency_key.clone())
            .collect::<Vec<_>>()
    ));
    assert_eq!(
        calls.len(),
        2,
        "the interrupted call is dispatched again exactly once"
    );
    assert_eq!(
        model2.calls_to("small"),
        1,
        "the completed triage call is not repeated"
    );
    assert!(calls[0].idempotency_key.is_some(), "the key is sent");
    assert_eq!(calls[0].idempotency_key, calls[1].idempotency_key);

    let api = r2.api();
    let (_, admin) = api.setup("admin", None).await;
    let admin = common::api::Auth::Session(admin.expect("setup"));
    let list = api.get("/v1/investigations", &admin).await.json();
    let inv = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i.to_string().contains(&fid2))
        .cloned()
        .expect("the investigation");
    let id = inv["investigation_id"]
        .as_str()
        .or(inv["id"].as_str())
        .unwrap()
        .to_owned();
    let detail = api
        .get(&format!("/v1/investigations/{id}"), &admin)
        .await
        .json();
    loud(&format!(
        "investigation after the restart (keys {:?}): {}",
        detail
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>()),
        detail.to_string().chars().take(3000).collect::<String>()
    ));
    assert!(
        detail.to_string().contains("ambiguous"),
        "the ambiguous step is recorded: {detail}"
    );
    drop(_p2);
    let after = r2.finding_docs().await;
    assert_eq!(after.len(), reference.len(), "no duplicate finding");
    let of_type = |m: &BTreeMap<String, Value>| m.values().filter(|f| f["type"] == TYPE).count();
    assert_eq!(of_type(&after), 1);
    assert_eq!(fid1, fid2, "deterministic finding ids");
    assert_eq!(
        strip_clock(&after[&fid2]),
        strip_clock(&reference[&fid1]),
        "the same final finding document as the uninterrupted run"
    );

    let recovery = r2
        .log(2)
        .lines()
        .find(|l| l.contains("inference gateway ready"))
        .unwrap_or_default()
        .to_owned();
    loud(&format!("recovery at restart: {recovery}"));
    let store = sfd_state::Store::open(&r2.dir.path().join("data/state.db"), common::clock())
        .await
        .unwrap();
    let ledger = sfd_inference::budget::BudgetLedger::new(store.clone());
    assert!(recovery.contains("kept_unknown: [\"att_"), "{recovery}");
    let outstanding = ledger.outstanding(&tenant()).await.unwrap();
    assert!(
        outstanding.is_empty(),
        "nothing left outstanding: {outstanding:?}"
    );
    let day = sfd_inference::budget::utc_day(chrono::Utc::now());
    let totals = ledger.day_totals(&tenant(), &day).await.unwrap();
    loud(&format!("day totals after recovery: {totals:?}"));
    store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_mid_model_call_exits_within_drain() {
    let model = ModelServer::start(&["small", "reasoning"]).await;
    model.push("small", Reply::json(escalate()));
    model.push(
        "reasoning",
        Reply::json(emit()).after(Duration::from_secs(600)),
    );
    model.push("reasoning", Reply::json(emit()));
    let receiver = Receiver::start(SECRET).await;
    let mut r = Run::new(&model, &receiver).await;
    let mut p = r.spawn().await;
    r.feed();
    wait_for(
        Duration::from_secs(180),
        "the stronger stage's call in flight",
        || async { (model.calls_to("reasoning") == 1).then_some(()) },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = Instant::now();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(p.0.as_ref().unwrap().id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let mut c = p.0.take().unwrap();
    let status = tokio::task::spawn_blocking(move || c.wait().unwrap())
        .await
        .unwrap();
    let took = sent.elapsed();
    loud(&format!(
        "sfd run exited {:?} {took:?} after SIGTERM mid model call (drain 5s)",
        status.code()
    ));
    assert_eq!(status.code(), Some(0), "{}", r.log(1));
    assert!(
        took < Duration::from_secs(10),
        "exit within the drain bound: {took:?}"
    );

    let mut p2 = r.spawn().await;
    let fid = wait_complete(&receiver, 300).await;
    loud(&format!(
        "after the restart the analysis completed ({fid}); stronger-stage calls: {}",
        model.calls_to("reasoning")
    ));

    let pid = nix::unistd::Pid::from_raw(p2.0.as_ref().unwrap().id() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let mut c = p2.0.take().unwrap();
    let status = tokio::task::spawn_blocking(move || c.wait().unwrap())
        .await
        .unwrap();
    loud(&format!("second SIGTERM: exit {:?}", status.code()));
    assert_eq!(status.code(), Some(130), "{status:?}");
}
