mod common;

use std::sync::Arc;
use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, fixtures, loud, tenant, wait_for, write_file};
use serde_json::{Value, json};
use sfd_contracts::{ManualClock, ProviderId, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use sfd_inference::Capability;
use sfd_inference::mock::{MockProvider, MockReply};

const SECRET: &[u8] = b"e2e-test-signing-secret-0123456789";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TYPE: &str = "security.suspected_data_exfiltration";

thread_local! {
    /// Extra `investigations:` keys for the next `start` on this thread (indented YAML).
    static INVESTIGATIONS_EXTRA: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// Extra `sources:` entries for the next `start` on this thread.
    static SOURCES_EXTRA: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn mock(id: &str, models: &[&str]) -> Arc<MockProvider> {
    let mut m = MockProvider::new(ProviderId::new(id).unwrap());
    for model in models {
        m = m.with_model(
            model,
            [
                Capability::Generation,
                Capability::StructuredOutput,
                Capability::ToolCalling,
            ],
            Some(200_000),
        );
    }
    Arc::new(m)
}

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

struct Env {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    receiver: Receiver,
    api: Api,
    operator: Auth,
    admin: Auth,
}

async fn start(
    inference: Value,
    network_mode: &str,
    extra_egress: &str,
    overrides: Vec<(String, Arc<dyn sfd_inference::InferenceProvider>)>,
) -> (Env, Vec<fixtures::Input>, ManualClock) {
    start_with(inference, network_mode, extra_egress, overrides, false).await
}

async fn start_with(
    inference: Value,
    network_mode: &str,
    extra_egress: &str,
    overrides: Vec<(String, Arc<dyn sfd_inference::InferenceProvider>)>,
    real_time: bool,
) -> (Env, Vec<fixtures::Input>, ManualClock) {
    common::test_logs();
    let set = fixtures::load_packs();
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    std::fs::write(
        dir.path().join("secrets/hosted-key"),
        "test-hosted-key-0123456789",
    )
    .unwrap();
    let receiver = Receiver::start(SECRET).await;
    let inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "exfil-burst",
        &inputs_dir,
        real_time.then_some("5s"),
    );
    let cfg_path = dir.path().join("sfd.yaml");
    let doc = json!({"inference": inference});
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h, network_mode: {network_mode}}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:
  - id: webhook
    type: webhook
    endpoint: {url}
    signing_secrets: [secret://webhook-signing]
    redaction: {{max_classification: restricted, on_exceed: mark}}
    min_severity: low
egress:
  allow:
    - {{host: 127.0.0.1, ports: [{port}, 8453, 9], class: loopback}}{extra_egress}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:webhook], destinations: [http://127.0.0.1:{port}]}}, {{secret: secret://hosted-key, consumers: [inference-provider:hosted], destinations: [https://hosted.invalid:443, https://hosted.example.com:443]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 1s, max_backoff: 5s}}
packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
investigations:
  enqueue: {{finding_types: [{TYPE}], min_severity: info}}
  swarm: {{enabled: false}}
  lease: 5s{event_time_duration}{investigations_extra}
web:
  enabled: true
  listen: "127.0.0.1:0"
  session: {{absolute: 30d, idle: 24h}}
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
{inference}
"#,
            sources = fixtures::sources_yaml(&inputs) + &SOURCES_EXTRA.with(|x| x.borrow().clone()),
            url = receiver.url(),
            port = receiver.addr.port(),
            packs = fixtures::packs_dir().display(),
            inference = yaml_serde::to_string(&doc).unwrap(),
            investigations_extra = INVESTIGATIONS_EXTRA.with(|x| x.borrow().clone()),
            event_time_duration = if real_time {
                ""
            } else {
                "\n  max_duration: 1h"
            },
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).expect("config loads");
    let mclock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
    let shared: SharedClock = if real_time {
        common::clock()
    } else {
        Arc::new(mclock.clone())
    };
    let mut options = DaemonOptions::new(shared);
    options.provider_overrides = overrides;
    let resolver = Arc::new(sfd_connectors::egress::StaticResolver::new());
    resolver.set("hosted.example.com", vec!["1.2.3.4".parse().unwrap()]);
    options.egress_resolver = Some(resolver);
    let daemon = Daemon::start(&loaded, options)
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin_s = admin.expect("setup");
    let operator = Auth::Session(api.user(&admin_s, "olivia", "operator").await);
    (
        Env {
            _dir: dir,
            daemon,
            receiver,
            api,
            operator,
            admin: Auth::Session(admin_s),
        },
        inputs,
        mclock,
    )
}

fn local_inference(escalation: bool) -> Value {
    let mut v = json!({
        "providers": {
            "local": {"type": "superfluid", "endpoint": "http://127.0.0.1:8453", "trust_zone": "local", "enabled": true}
        },
        "roles": {
            "classifier": {"primary": {"provider": "local", "model": "small"}, "requires": ["generation", "structured-output"]},
            "investigator": {"primary": {"provider": "local", "model": "small"}, "requires": ["generation", "structured-output"]}
        },
        "policies": {"default": {"allowed_providers": ["local"], "allow_external": false}}
    });
    if escalation {
        v["escalation"] = json!({
            "enabled": true,
            "initial_role": "investigator",
            "stages": [{"id": "deep-local", "routes": [{"provider": "local", "model": "reasoning"}]}],
            "accept_model_requests": true,
            "max_escalations_per_investigation": 2,
            "max_hosted_cost_usd_per_investigation": 0.0,
            "max_hosted_cost_usd_per_tenant_day": 0.0,
            "hosted_auto_escalation": false
        });
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_local_cascade() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small", "reasoning"]);
    local.push_reply(MockReply::json(escalate()));
    local.push_reply(MockReply::json(emit()));
    let (env, inputs, mclock) = start(
        local_inference(true),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
    )
    .await;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;

    let created = wait_for(
        Duration::from_secs(60),
        "finding.created (pending)",
        || async {
            env.receiver
                .received()
                .into_iter()
                .find(|d| d.finding()["type"] == TYPE && d.event_type == "finding.created")
        },
    )
    .await;
    let fid = created.finding_id();
    assert_eq!(
        created.finding()["analysis_state"],
        "pending",
        "{}",
        created.body
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let updated = loop {
        if let Some(d) = env
            .receiver
            .received()
            .into_iter()
            .find(|d| d.finding_id() == fid && d.finding()["analysis_state"] == "complete")
        {
            break d;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out after 120s waiting for finding.updated (complete); {}",
                diagnose(&env, &fid).await
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(updated.event_type, "finding.updated");
    let f = updated.finding();
    assert!(
        f.to_string().contains("destination"),
        "the enrichment is in the delivered revision: {f}"
    );
    assert_eq!(env.receiver.bad_signatures(), 0);
    let calls = local.received();
    assert_eq!(
        calls.len(),
        2,
        "two model calls: triage, then the escalation stage"
    );
    assert_eq!(calls[0].target.model, "small");
    assert_eq!(calls[1].target.model, "reasoning");

    let list = env.api.get("/v1/investigations", &env.operator).await;
    assert!(list.status.is_success(), "{}", list.text);
    let items = list.json()["items"].as_array().cloned().unwrap_or_default();
    let inv = items
        .iter()
        .find(|i| i.to_string().contains(&fid))
        .unwrap_or_else(|| panic!("an investigation of {fid}: {}", list.text));
    let id = inv["investigation_id"]
        .as_str()
        .or(inv["id"].as_str())
        .unwrap()
        .to_owned();
    let detail = env
        .api
        .get(&format!("/v1/investigations/{id}"), &env.operator)
        .await;
    assert!(detail.status.is_success(), "{}", detail.text);
    let d = detail.json();
    assert!(d.to_string().contains("deep-local"), "stage history: {d}");
    let ids: std::collections::BTreeSet<String> = env
        .receiver
        .received()
        .iter()
        .filter(|r| r.finding()["type"] == TYPE)
        .map(|r| r.finding_id())
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    let h = env.daemon.health();
    assert!(h.inference.is_some() && h.investigations.is_some());
    let _ = &env.admin;
    env.daemon.stop().await.unwrap();
    let store = sfd_state::Store::open(&env._dir.path().join("data/state.db"), common::clock())
        .await
        .unwrap();
    let mut c = store.read().await.unwrap();
    let refs = sfd_state::Findings::external_refs(
        &mut c,
        &tenant(),
        &sfd_contracts::FindingId::new(fid).unwrap(),
    )
    .await
    .unwrap();
    assert!(
        refs.len() <= 1,
        "at most one external reference per sink: {refs:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_egress_and_outage() {
    let _serial = SERIAL.lock().await;
    // The small model escalates; the only further stage is a hosted provider, which a local-only
    // deployment can never use.
    let local = mock("local", &["small"]);
    let hosted = mock("hosted", &["frontier"]);
    local.push_reply(MockReply::json(escalate()));
    let mut inference = local_inference(false);
    inference["providers"]["hosted"] = json!({
        "type": "anthropic", "endpoint": "https://hosted.invalid", "trust_zone": "external-hosted",
        "credential_ref": "secret://hosted-key", "enabled": true,
        "models": {"frontier": {"capabilities": ["generation", "structured-output"]}},
        "pricing": {"frontier": {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0}}
    });
    inference["escalation"] = json!({
        "enabled": true,
        "initial_role": "investigator",
        "stages": [{"id": "deep-remote", "routes": [{"provider": "hosted", "model": "frontier"}]}],
        "accept_model_requests": true,
        "max_escalations_per_investigation": 1,
        "max_hosted_cost_usd_per_investigation": 0.0,
        "max_hosted_cost_usd_per_tenant_day": 0.0,
        "hosted_auto_escalation": false
    });
    let started = start(
        inference,
        "external",
        "\n    - {host: hosted.invalid, ports: [443], class: public}",
        vec![
            (
                "local".into(),
                local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
            ),
            (
                "hosted".into(),
                hosted.clone() as Arc<dyn sfd_inference::InferenceProvider>,
            ),
        ],
    )
    .await;
    let (env, inputs, mclock) = started;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let created = wait_for(Duration::from_secs(60), "finding.created", || async {
        env.receiver
            .received()
            .into_iter()
            .find(|d| d.finding()["type"] == TYPE)
    })
    .await;
    let fid = created.finding_id();
    let state = wait_for(
        Duration::from_secs(120),
        "a non-pending analysis state or a wait",
        || async {
            let r = env
                .api
                .get(&format!("/v1/findings/{fid}"), &env.operator)
                .await;
            let s = r.json()["finding"]["analysis_state"]
                .as_str()
                .map(str::to_owned)?;
            (s != "pending" || !local.received().is_empty()).then_some(s)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        hosted.received_count(),
        0,
        "nothing reached the hosted provider"
    );
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    let f = &r.json()["finding"];
    let s = f["analysis_state"].as_str().unwrap_or_default().to_owned();
    loud(&format!("denied egress: analysis_state {state} -> {s}"));
    assert!(
        ["pending", "incomplete", "denied"].contains(&s.as_str()),
        "never cleared: {f}"
    );
    assert_ne!(
        f["status"], "resolved",
        "a denied escalation never resolves the finding: {f}"
    );
    env.daemon.stop().await.unwrap();

    // Outage: every model call fails; the deterministic finding is still created and delivered, and
    // its analysis never reads `complete`.
    let down = mock("local", &["small"]);
    down.set_healthy(false);
    for _ in 0..20 {
        down.push_error(sfd_inference::ProviderError::Connect(
            "model server down".into(),
        ));
    }
    let (env, inputs, mclock) = start(
        local_inference(false),
        "local-only",
        "",
        vec![(
            "local".into(),
            down.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
    )
    .await;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let created = wait_for(
        Duration::from_secs(60),
        "finding.created during the outage",
        || async {
            env.receiver
                .received()
                .into_iter()
                .find(|d| d.finding()["type"] == TYPE)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let fid = created.finding_id();
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    let s = r.json()["finding"]["analysis_state"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_ne!(
        s, "complete",
        "an outage never produces a complete analysis"
    );
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_model_smoke() {
    let _serial = SERIAL.lock().await;
    let models = async {
        let v: Value = common::http_client()
            .get("http://127.0.0.1:8453/v1/models")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        let ids: Vec<String> = v["data"]
            .as_array()?
            .iter()
            .filter_map(|m| m["id"].as_str().map(str::to_owned))
            .collect();
        Some(ids)
    }
    .await
    .unwrap_or_default();
    let (small, large) = ("basecompute/Qwen3-8B", "basecompute/Qwen3.8-27B");
    if !(models.iter().any(|m| m == small) && models.iter().any(|m| m == large)) {
        loud(&format!(
            "SKIPPED real_model_smoke: http://127.0.0.1:8453/v1/models does not serve {small} and {large} ({models:?})"
        ));
        return;
    }
    let mut inference = local_inference(true);
    inference["roles"]["classifier"]["primary"]["model"] = json!(small);
    inference["roles"]["investigator"]["primary"]["model"] = json!(small);
    inference["escalation"]["stages"][0]["routes"][0]["model"] = json!(large);
    let (env, inputs, _clock) = start_with(inference, "local-only", "", Vec::new(), true).await;
    feed_now(&inputs);
    let created = wait_for(Duration::from_secs(60), "finding.created", || async {
        env.receiver
            .received()
            .into_iter()
            .find(|d| d.finding()["type"] == TYPE)
    })
    .await;
    let fid = created.finding_id();
    let state = wait_for(
        Duration::from_secs(600),
        "a settled analysis state",
        || async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let r = env
                .api
                .get(&format!("/v1/findings/{fid}"), &env.operator)
                .await;
            let s = r.json()["finding"]["analysis_state"]
                .as_str()
                .map(str::to_owned)?;
            (s != "pending").then_some(s)
        },
    )
    .await;
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    let f = &r.json()["finding"];
    loud(&format!(
        "real models: analysis_state {state}; finding: {f}"
    ));
    let list = env.api.get("/v1/investigations", &env.admin).await.json();
    if let Some(inv) = list["items"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i.to_string().contains(&fid)).cloned())
    {
        let id = inv["investigation_id"]
            .as_str()
            .or(inv["id"].as_str())
            .unwrap_or_default()
            .to_owned();
        let d = env
            .api
            .get(&format!("/v1/investigations/{id}"), &env.admin)
            .await
            .json();
        for step in d["investigation"]["step_records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            loud(&format!(
                "  step {} {} {} model={} usage={} :: {}",
                step["seq"],
                step["kind"],
                step["outcome"],
                step["model"]["model"],
                step["usage"],
                step["detail"]
            ));
        }
        loud(&format!("  stages: {}", d["stages"]));
        loud(&format!("  outcome: {}", d["outcome"]));
        loud(&format!("  model calls: {}", d["model_calls"]));
    }
    assert!(["complete", "incomplete", "denied"].contains(&state.as_str()));
    assert_ne!(f["status"], "resolved", "no model clears a finding");
    let ids: std::collections::BTreeSet<String> = env
        .receiver
        .received()
        .iter()
        .filter(|r| r.finding()["type"] == TYPE)
        .map(|r| r.finding_id())
        .collect();
    assert_eq!(ids.len(), 1, "one finding id: {ids:?}");
    env.daemon.stop().await.unwrap();
}

fn feed_now(inputs: &[fixtures::Input]) {
    let mut lines: Vec<(chrono::DateTime<chrono::Utc>, usize, String)> = Vec::new();
    for (k, inp) in inputs.iter().enumerate() {
        for (t, l) in &inp.lines {
            lines.push((*t, k, l.clone()));
        }
    }
    lines.sort_by_key(|(t, k, _)| (*t, *k));
    for (_, k, l) in lines {
        common::append(&inputs[k].path, &format!("{l}\n"));
    }
}

async fn diagnose(env: &Env, fid: &str) -> String {
    let list = env.api.get("/v1/investigations", &env.admin).await.json();
    let detail = match list["items"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i.to_string().contains(fid)))
        .and_then(|i| i["investigation_id"].as_str().or(i["id"].as_str()))
    {
        Some(id) => {
            env.api
                .get(&format!("/v1/investigations/{id}"), &env.admin)
                .await
                .text
        }
        None => format!("no investigation of {fid}: {list}"),
    };
    let problems: Vec<String> = env
        .daemon
        .health()
        .problem_details
        .iter()
        .map(|p| format!("{} {:?}: {}", p.kind, p.subject, p.message))
        .collect();
    format!("investigation: {detail}\nhealth problems: {problems:#?}")
}

async fn investigation(env: &Env, fid: &str, statuses: &[&str], secs: u64) -> (String, Value) {
    wait_for(
        Duration::from_secs(secs),
        "the investigation state",
        || async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let list = env.api.get("/v1/investigations", &env.admin).await.json();
            let inv = list["items"]
                .as_array()?
                .iter()
                .find(|i| i.to_string().contains(fid))
                .cloned()?;
            let id = inv["investigation_id"]
                .as_str()
                .or(inv["id"].as_str())?
                .to_owned();
            let d = env
                .api
                .get(&format!("/v1/investigations/{id}"), &env.admin)
                .await
                .json();
            let st = d["investigation"]["status"].as_str()?.to_owned();
            statuses.contains(&st.as_str()).then_some((id, d))
        },
    )
    .await
}

async fn exfil_finding(env: &Env) -> String {
    wait_for(
        Duration::from_secs(120),
        "the exfiltration finding",
        || async {
            env.receiver
                .received()
                .into_iter()
                .find(|d| d.finding()["type"] == TYPE)
                .map(|d| d.finding_id())
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_exhaustion_per_investigation() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small", "reasoning"]);
    local.push_reply(MockReply::json(escalate()).with_usage(900, 120));
    local.push_reply(MockReply::json(emit()).with_usage(900, 120));
    INVESTIGATIONS_EXTRA.with(|x| *x.borrow_mut() = "\n  max_model_tokens: 500".into());
    let (env, inputs, mclock) = start(
        local_inference(true),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
    )
    .await;
    INVESTIGATIONS_EXTRA.with(|x| x.borrow_mut().clear());
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let fid = exfil_finding(&env).await;
    let (_, d) = investigation(
        &env,
        &fid,
        &["budget_exhausted", "completed", "failed"],
        120,
    )
    .await;
    loud(&format!(
        "budget: outcome {} budget {}",
        d["outcome"], d["investigation"]["budget"]
    ));
    assert_eq!(
        d["investigation"]["status"], "budget_exhausted",
        "{}",
        d["outcome"]
    );
    assert_eq!(d["outcome"]["analysis_state"], "incomplete");
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    assert_eq!(r.json()["finding"]["analysis_state"], "incomplete");
    assert_ne!(r.json()["finding"]["status"], "resolved");
    assert!(local.received().len() <= 2);
    env.daemon.stop().await.unwrap();
}

fn hosted_inference(allow_hosted: bool) -> Value {
    let mut v = local_inference(false);
    v["providers"]["hosted"] = json!({
        "type": "anthropic", "endpoint": "https://hosted.example.com", "trust_zone": "external-hosted",
        "credential_ref": "secret://hosted-key", "enabled": true,
        "models": {"frontier": {"capabilities": ["generation", "structured-output"]}},
        "pricing": {"frontier": {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0}}
    });
    v["policies"]["default"] = hosted_policy(allow_hosted);
    v["escalation"] = json!({
        "enabled": true, "initial_role": "investigator",
        "stages": [{"id": "deep-remote", "routes": [{"provider": "hosted", "model": "frontier"}]}],
        "accept_model_requests": true, "max_escalations_per_investigation": 2,
        "max_hosted_cost_usd_per_investigation": 1.0, "max_hosted_cost_usd_per_tenant_day": 5.0,
        "hosted_auto_escalation": false,
        "approval": {"hosted": true}
    });
    v
}

fn hosted_policy(allow: bool) -> Value {
    if allow {
        json!({"allowed_providers": ["local", "hosted"], "allow_external": true})
    } else {
        json!({"allowed_providers": ["local"], "allow_external": false})
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_path_and_dispatch_time_recheck() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small"]);
    let hosted = mock("hosted", &["frontier"]);
    for _ in 0..6 {
        local.push_reply(MockReply::json(escalate()));
    }
    let mut hosted_emit = emit();
    hosted_emit["evidence_refs"] = json!(["f1"]);
    hosted_emit["finding"]["facts"][0]["evidence_refs"] = json!(["f1"]);
    hosted.push_reply(MockReply::json(hosted_emit));
    let (env, inputs, mclock) = start(
        hosted_inference(true),
        "external",
        "\n    - {host: hosted.example.com, ports: [443], class: public}",
        vec![
            (
                "local".into(),
                local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
            ),
            (
                "hosted".into(),
                hosted.clone() as Arc<dyn sfd_inference::InferenceProvider>,
            ),
        ],
    )
    .await;
    let stream = env.api.stream(&env.operator).await;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let fid = exfil_finding(&env).await;

    let pending = wait_for(Duration::from_secs(120), "a pending escalation", || async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let r = env
            .api
            .get("/v1/escalations?state=pending", &env.operator)
            .await;
        if let Some(p) = r.json()["items"]
            .as_array()
            .and_then(|a| a.first().cloned())
        {
            return Some(p);
        }
        let list = env.api.get("/v1/investigations", &env.admin).await.json();
        if let Some(inv) = list["items"].as_array().and_then(|a| a.first().cloned())
            && inv.to_string().contains("completed")
        {
            let id = inv["investigation_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let d = env
                .api
                .get(&format!("/v1/investigations/{id}"), &env.admin)
                .await
                .json();
            for st in d["investigation"]["step_records"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                loud(&format!(
                    "  step {} {} :: {}",
                    st["kind"], st["outcome"], st["detail"]
                ));
            }
            panic!(
                "the investigation ended without a pending escalation: {}",
                d["outcome"]
            );
        }
        None
    })
    .await;
    let esc = pending["escalation_id"].as_str().unwrap().to_owned();
    loud(&format!("pending escalation: {pending}"));
    assert!(
        stream.changes().iter().any(
            |c| c.to_string().contains("escalation") || c.to_string().contains("investigation")
        ),
        "the operator's stream shows the investigation change: {:?}",
        stream.changes()
    );

    let rev = env.api.get("/v1/config", &env.admin).await.json()["revision"]["revision"]
        .as_u64()
        .unwrap();
    let r = env
        .api
        .send(
            reqwest::Method::PUT,
            "/v1/inference/policies/default",
            &env.admin,
            Some(json!({"base_revision": rev, "definition": hosted_policy(false)})),
            &[],
        )
        .await;
    assert!(r.status.is_success(), "narrowing: {} {}", r.status, r.text);

    let r = env
        .api
        .post(
            &format!("/v1/escalations/{esc}/decision"),
            &env.admin,
            json!({"approve": true}),
        )
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let (inv, d) = investigation(
        &env,
        &fid,
        &["completed", "failed", "budget_exhausted"],
        120,
    )
    .await;
    loud(&format!(
        "after the refused dispatch: outcome {}",
        d["outcome"]
    ));
    assert_eq!(
        hosted.received_count(),
        0,
        "nothing reached the hosted provider"
    );
    let stages = d["stages"].to_string();
    assert!(
        stages.contains("denied") || stages.contains("blocked") || stages.contains("Blocked"),
        "the stage history says why: {stages}"
    );
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    assert_ne!(r.json()["finding"]["analysis_state"], "complete");
    assert_ne!(r.json()["finding"]["status"], "resolved");

    let rev = env.api.get("/v1/config", &env.admin).await.json()["revision"]["revision"]
        .as_u64()
        .unwrap();
    let body = |dry: bool, confirm: bool| {
        json!({"base_revision": rev, "definition": hosted_policy(true), "dry_run": dry,
            "confirm_egress_widening": confirm})
    };
    let put = |b: Value| {
        let api = env.api.clone();
        let admin = env.admin.clone();
        async move {
            api.send(
                reqwest::Method::PUT,
                "/v1/inference/policies/default",
                &admin,
                Some(b),
                &[],
            )
            .await
        }
    };
    let dry = put(body(true, false)).await;
    assert!(dry.status.is_success(), "{} {}", dry.status, dry.text);
    assert!(
        dry.text.contains("egress_widening") && dry.text.contains("policy_allows"),
        "{}",
        dry.text
    );
    let refused = put(body(false, false)).await;
    assert_eq!(
        refused.status,
        reqwest::StatusCode::CONFLICT,
        "{}",
        refused.text
    );
    let ok = put(body(false, true)).await;
    assert!(ok.status.is_success(), "{} {}", ok.status, ok.text);

    let r = env
        .api
        .post(
            &format!("/v1/investigations/{inv}/escalations"),
            &env.operator,
            json!({}),
        )
        .await;
    assert!(
        r.status.is_success(),
        "request escalation: {} {}",
        r.status,
        r.text
    );
    loud(&format!("second escalation request: {}", r.text));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let pending = loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let r = env
            .api
            .get("/v1/escalations?state=pending", &env.operator)
            .await;
        if let Some(p) = r.json()["items"].as_array().and_then(|a| {
            a.iter()
                .find(|e| e["escalation_id"] != esc.as_str())
                .cloned()
        }) {
            break p;
        }
        if tokio::time::Instant::now() >= deadline {
            let all = env.api.get("/v1/escalations", &env.admin).await.text;
            panic!(
                "timed out after 120s waiting for the second pending escalation; escalations \
                 (admin): {all}; {}",
                diagnose(&env, &fid).await
            );
        }
    };
    let esc2 = pending["escalation_id"].as_str().unwrap().to_owned();
    let r = env
        .api
        .post(
            &format!("/v1/escalations/{esc2}/decision"),
            &env.admin,
            json!({"approve": true}),
        )
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let dispatched = async {
        for _ in 0..300 {
            if hosted.received_count() >= 1 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        false
    }
    .await;
    if !dispatched {
        let list = env.api.get("/v1/investigations", &env.admin).await.json();
        for inv in list["items"].as_array().cloned().unwrap_or_default() {
            let id = inv["investigation_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let d = env
                .api
                .get(&format!("/v1/investigations/{id}"), &env.admin)
                .await
                .json();
            for st in d["investigation"]["step_records"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                loud(&format!(
                    "  [{id}] {} {} :: {}",
                    st["kind"], st["outcome"], st["detail"]
                ));
            }
        }
        panic!("no hosted dispatch");
    }
    let (_, d) = investigation(&env, &fid, &["completed"], 60).await;
    loud(&format!(
        "after the approved hosted dispatch: outcome {}",
        d["outcome"]
    ));
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconfiguration_mid_model_call() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small", "reasoning"]);
    local.push(sfd_inference::mock::MockStep::Hang);
    local.push_reply(MockReply::json(emit()));
    let (env, inputs, _clock) = start_with(
        local_inference(false),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
        true,
    )
    .await;
    feed_now(&inputs);
    let fid = exfil_finding(&env).await;
    wait_for(
        Duration::from_secs(60),
        "the triage call in flight",
        || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            (local.received().len() == 1).then_some(())
        },
    )
    .await;
    let rev = env.api.get("/v1/config", &env.admin).await.json()["revision"]["revision"]
        .as_u64()
        .unwrap();
    let r = env
        .api
        .send(
            reqwest::Method::PATCH,
            "/v1/outputs/webhook",
            &env.admin,
            Some(json!({"base_revision": rev, "definition": {
                "id": "webhook", "type": "webhook", "endpoint": env.receiver.url(),
                "signing_secrets": ["secret://webhook-signing"],
                "redaction": {"max_classification": "restricted", "on_exceed": "mark"},
                "min_severity": "info"},
                "confirm_egress_widening": true})),
            &[],
        )
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    assert_eq!(r.json()["applied"]["activation"], "live", "{}", r.text);
    local.release();
    let (_, d) = investigation(
        &env,
        &fid,
        &["completed", "failed", "budget_exhausted"],
        180,
    )
    .await;
    loud(&format!(
        "after the reconfiguration: {} calls; outcome {}; pinned config {}",
        local.received().len(),
        d["outcome"],
        d["investigation"]["config_revision"]
    ));
    assert!(
        local.received().len() <= 2,
        "at most one duplicate dispatch"
    );
    for st in d["investigation"]["step_records"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        loud(&format!(
            "  step {} {} :: {}",
            st["kind"], st["outcome"], st["detail"]
        ));
    }
    loud(&format!("  notes: {}", d["notes"]));
    let steps = d["investigation"]["step_records"].to_string();
    assert!(
        steps.contains("ambiguous"),
        "the interrupted call is recorded ambiguous"
    );
    assert!(
        steps.contains("configuration revision 2 is active; this investigation was pinned to 1"),
        "the re-pin is recorded: {steps}"
    );
    assert_eq!(
        d["investigation"]["config_revision"], "2",
        "re-pinned at the step boundary"
    );
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    let state = r.json()["finding"]["analysis_state"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        ["complete", "incomplete"].contains(&state.as_str()),
        "{state}"
    );
    env.daemon.stop().await.unwrap();
}

fn hosted_emit() -> Value {
    let mut e = emit();
    e["evidence_refs"] = json!(["f1"]);
    e["finding"]["facts"][0]["evidence_refs"] = json!(["f1"]);
    e
}

fn hosted_overrides(
    local: &Arc<MockProvider>,
    hosted: &Arc<MockProvider>,
) -> Vec<(String, Arc<dyn sfd_inference::InferenceProvider>)> {
    vec![
        (
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        ),
        (
            "hosted".into(),
            hosted.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        ),
    ]
}

const HOSTED_EGRESS: &str = "\n    - {host: hosted.example.com, ports: [443], class: public}";

async fn follow_up(env: &Env, inv: &str, operator: &Auth) {
    let r = env
        .api
        .post(
            &format!("/v1/investigations/{inv}/escalations"),
            operator,
            json!({}),
        )
        .await;
    assert!(
        r.status.is_success(),
        "request escalation: {} {}",
        r.status,
        r.text
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenant_day_hosted_limit_across_a_day_boundary() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small"]);
    let hosted = mock("hosted", &["frontier"]);
    for _ in 0..6 {
        local.push_reply(MockReply::json(escalate()));
    }
    for _ in 0..3 {
        hosted.push_reply(MockReply::json(hosted_emit()).with_usage(20_000, 2_000));
    }
    let mut inference = hosted_inference(true);
    inference["escalation"]["hosted_auto_escalation"] = json!(true);
    inference["escalation"]["approval"] = json!({});
    inference["escalation"]["max_hosted_cost_usd_per_tenant_day"] = json!(0.12);
    let (env, inputs, mclock) = start(
        inference,
        "external",
        HOSTED_EGRESS,
        hosted_overrides(&local, &hosted),
    )
    .await;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let fid = exfil_finding(&env).await;
    let (inv, d) = investigation(
        &env,
        &fid,
        &["completed", "failed", "budget_exhausted"],
        120,
    )
    .await;
    loud(&format!(
        "day one, first: {} hosted calls; outcome {}",
        hosted.received_count(),
        d["outcome"]
    ));
    assert_eq!(
        hosted.received_count(),
        1,
        "day one's first escalation dispatches: {d}\nhealth: {:#?}",
        env.daemon.health().problem_details
    );

    follow_up(&env, &inv, &env.operator).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let list = env.api.get("/v1/investigations", &env.admin).await.json();
    let latest = list["items"][0]["investigation_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let d1 = env
        .api
        .get(&format!("/v1/investigations/{latest}"), &env.admin)
        .await
        .json();
    loud(&format!(
        "day one, second: outcome {} ; steps {}",
        d1["outcome"], d1["investigation"]["step_records"]
    ));
    assert_eq!(
        hosted.received_count(),
        1,
        "the exhausted tenant-day limit keeps the hosted route closed"
    );
    assert!(
        d1.to_string().contains("budget"),
        "the reason names the budget: {}",
        d1["outcome"]
    );

    mclock.advance_by(chrono::Duration::hours(25));
    let admin = Auth::Session(env.api.login_ok("admin", common::api::PASSWORD).await);
    let operator = Auth::Session(env.api.login_ok("olivia", common::api::PASSWORD).await);
    let r = env
        .api
        .post(
            &format!("/v1/investigations/{latest}/escalations"),
            &operator,
            json!({}),
        )
        .await;
    loud(&format!("day two request: {} {}", r.status, r.text));
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let ok = async {
        for _ in 0..150 {
            if hosted.received_count() == 2 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        false
    }
    .await;
    if !ok {
        let list = env.api.get("/v1/investigations", &admin).await.json();
        loud(&format!("day two: {}", list["items"][0]));
    }
    assert!(ok, "day two: the hosted route is open again");
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_disabled_between_approval_and_dispatch() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small"]);
    let hosted = mock("hosted", &["frontier"]);
    for _ in 0..4 {
        local.push_reply(MockReply::json(escalate()));
    }
    hosted.push_reply(MockReply::json(hosted_emit()));
    let (env, inputs, mclock) = start(
        hosted_inference(true),
        "external",
        HOSTED_EGRESS,
        hosted_overrides(&local, &hosted),
    )
    .await;
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let fid = exfil_finding(&env).await;
    let pending = wait_for(Duration::from_secs(120), "a pending escalation", || async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let r = env
            .api
            .get("/v1/escalations?state=pending", &env.operator)
            .await;
        r.json()["items"]
            .as_array()
            .and_then(|a| a.first().cloned())
    })
    .await;
    let esc = pending["escalation_id"].as_str().unwrap().to_owned();
    let rev = env.api.get("/v1/config", &env.admin).await.json()["revision"]["revision"]
        .as_u64()
        .unwrap();
    let r = env
        .api
        .send(
            reqwest::Method::PATCH,
            "/v1/inference/providers/hosted",
            &env.admin,
            Some(json!({"base_revision": rev, "patch": {"enabled": false}})),
            &[],
        )
        .await;
    assert!(r.status.is_success(), "disable: {} {}", r.status, r.text);
    let r = env
        .api
        .post(
            &format!("/v1/escalations/{esc}/decision"),
            &env.admin,
            json!({"approve": true}),
        )
        .await;
    assert!(r.status.is_success(), "{} {}", r.status, r.text);
    let (_, d) = investigation(
        &env,
        &fid,
        &["completed", "failed", "budget_exhausted"],
        120,
    )
    .await;
    let steps = d["investigation"]["step_records"].to_string();
    loud(&format!("provider disabled: outcome {}", d["outcome"]));
    assert_eq!(
        hosted.received_count(),
        0,
        "the disabled provider is not used"
    );
    assert!(
        steps.contains("refused at dispatch"),
        "the recheck refused: {steps}"
    );
    let r = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await;
    assert_ne!(r.json()["finding"]["analysis_state"], "complete");
    assert_ne!(r.json()["finding"]["status"], "resolved");
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn egress_cuts_off_a_provider_mid_call_then_restores_it() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small", "reasoning"]);
    local.push(sfd_inference::mock::MockStep::Hang);
    local.push_reply(MockReply::json(emit()));
    let (env, inputs, _clock) = start_with(
        local_inference(false),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
        true,
    )
    .await;
    feed_now(&inputs);
    let fid = exfil_finding(&env).await;
    wait_for(
        Duration::from_secs(60),
        "the triage call in flight",
        || async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            (local.received().len() == 1).then_some(())
        },
    )
    .await;

    let policy = env.api.get("/v1/egress", &env.admin).await.json();
    let rev = policy["revision"].as_u64().unwrap();
    let original = policy["allow"].clone();
    let narrowed =
        json!([{"host": "127.0.0.1", "ports": [env.receiver.addr.port()], "class": "loopback"}]);
    let put = |base: u64, allow: &Value, dry: bool, confirm: bool| {
        json!({"base_revision": base, "network_mode": "local-only", "allow": allow,
               "dry_run": dry, "confirm_egress_widening": confirm})
    };
    let dry = env
        .api
        .put("/v1/egress", &env.admin, put(rev, &narrowed, true, false))
        .await;
    assert_eq!(dry.status, reqwest::StatusCode::OK, "{}", dry.text);
    let dry = dry.json();
    loud(&format!("no_longer_allowed: {}", dry["no_longer_allowed"]));
    assert_eq!(
        dry["report"]["valid"], true,
        "cutting a provider off is allowed: {dry}"
    );
    assert!(
        dry["no_longer_allowed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["component"] == "inference_provider" && b["id"] == "local"),
        "{dry}"
    );
    let r = env
        .api
        .put("/v1/egress", &env.admin, put(rev, &narrowed, false, false))
        .await;
    assert_eq!(r.status, reqwest::StatusCode::OK, "{}", r.text);
    let rev = r.json()["applied"]["revision"].as_u64().unwrap();

    // The hanging call was cancelled as an egress denial, recorded on the investigation, which (no
    // other route) waits for an eligible route rather than completing.
    let (_, d) = investigation(&env, &fid, &["waiting", "failed", "budget_exhausted"], 60).await;
    for st in d["investigation"]["step_records"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        loud(&format!(
            "  step {} {} :: {}",
            st["kind"], st["outcome"], st["detail"]
        ));
    }
    loud(&format!("  outcome {} notes {}", d["outcome"], d["notes"]));
    let steps = d["investigation"]["step_records"].to_string();
    assert!(
        steps.contains("egress_denied"),
        "the cause is recorded: {steps}"
    );
    assert_eq!(
        local.received().len(),
        1,
        "nothing dispatched under the narrowed policy"
    );
    let state = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await
        .json()["finding"]["analysis_state"]
        .clone();
    assert_ne!(state, "complete", "{state}");
    let health = env.api.get("/v1/health", &env.admin).await.json();
    let p = health["report"]["problem_details"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["kind"] == "inference.provider" && p["subject"] == "local")
        .cloned()
        .unwrap_or_else(|| panic!("health reports the provider: {health}"));
    loud(&format!("health: {p}"));
    assert!(p["message"].as_str().unwrap().contains("egress"));
    let test = env
        .api
        .post("/v1/inference/providers/local/test", &env.admin, json!({}))
        .await;
    loud(&format!(
        "provider test while refused: {} {}",
        test.status, test.text
    ));
    assert!(
        !test.status.is_success() || test.text.to_lowercase().contains("egress"),
        "{}",
        test.text
    );

    let r = env
        .api
        .put("/v1/egress", &env.admin, put(rev, &original, false, true))
        .await;
    assert_eq!(r.status, reqwest::StatusCode::OK, "{}", r.text);
    let test = env
        .api
        .post("/v1/inference/providers/local/test", &env.admin, json!({}))
        .await;
    loud(&format!(
        "provider test after widening: {} {}",
        test.status, test.text
    ));
    assert!(test.status.is_success(), "{}", test.text);
    assert!(
        !test.text.to_lowercase().contains("egress denied"),
        "{}",
        test.text
    );
    let health = env.api.get("/v1/health", &env.admin).await.json();
    assert!(
        !health["report"]["problem_details"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["kind"] == "inference.provider" && p["subject"] == "local"),
        "{health}"
    );
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn escalation_still_works_after_a_reconfiguration() {
    let _serial = SERIAL.lock().await;
    let local = mock("local", &["small", "reasoning"]);
    local.push_reply(MockReply::json(escalate()));
    local.push_reply(MockReply::json(emit()));
    let (env, inputs, mclock) = start(
        local_inference(true),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
    )
    .await;
    for min_severity in ["low", "info"] {
        let rev = env.api.get("/v1/config", &env.admin).await.json()["revision"]["revision"]
            .as_u64()
            .unwrap();
        let r = env
            .api
            .send(
                reqwest::Method::PATCH,
                "/v1/outputs/webhook",
                &env.admin,
                Some(json!({"base_revision": rev, "definition": {
                    "id": "webhook", "type": "webhook", "endpoint": env.receiver.url(),
                    "signing_secrets": ["secret://webhook-signing"],
                    "redaction": {"max_classification": "restricted", "on_exceed": "mark"},
                    "min_severity": min_severity},
                    "confirm_egress_widening": true})),
                &[],
            )
            .await;
        assert!(r.status.is_success(), "{} {}", r.status, r.text);
        assert_eq!(r.json()["applied"]["activation"], "live", "{}", r.text);
    }
    fixtures::feed_in_event_time(&inputs, &mclock, || env.daemon.health()).await;
    let fid = exfil_finding(&env).await;
    let (_, d) = investigation(
        &env,
        &fid,
        &["completed", "failed", "budget_exhausted"],
        120,
    )
    .await;
    let steps = d["investigation"]["step_records"].to_string();
    loud(&format!(
        "after a reconfiguration: {} model calls; outcome {}; stages {}",
        local.received().len(),
        d["outcome"],
        d["stages"]
    ));
    assert_eq!(
        local.received().len(),
        2,
        "triage, then the escalation stage: {steps}"
    );
    assert_eq!(d["investigation"]["status"], "completed", "{steps}");
    env.daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_record_from_a_trusted_http_source_reaches_the_investigation() {
    let _serial = SERIAL.lock().await;
    SOURCES_EXTRA.with(|x| {
        *x.borrow_mut() = r#"
  - id: ci
    type: http
    listen: api
    trusted_for_context: true
    default_classification: internal
    mapping: {kind: {field: event_type, default: ops.change}, event_time: {field: timestamp}}
"#
        .to_owned()
    });
    let local = mock("local", &["small"]);
    local.push_reply(MockReply::json(json!({
        "decision": "dismiss", "uncertainty": "low",
        "reason_summary": "The transfer falls inside a recorded backup window.",
        "disposition": {"kind": "likely_benign", "fact_refs": ["g1"]},
    })));
    let (env, inputs, mclock) = start(
        local_inference(false),
        "local-only",
        "",
        vec![(
            "local".into(),
            local.clone() as Arc<dyn sfd_inference::InferenceProvider>,
        )],
    )
    .await;
    SOURCES_EXTRA.with(|x| x.borrow_mut().clear());

    let first = fixtures::first_time(&inputs);
    let last = fixtures::last_time(&inputs);
    let change = json!({
        "timestamp": (first - chrono::Duration::minutes(2)).to_rfc3339(),
        "change_id": "CHG-7001",
        "change_kind": "scheduled_job",
        "entities": [{"type": "host", "id": "10.0.0.13"}],
        "start": (first - chrono::Duration::hours(1)).to_rfc3339(),
        "end": (last + chrono::Duration::hours(1)).to_rfc3339(),
        "description": "offsite archive transfer",
        "recorded_by": "ci/pipeline-12",
    });
    let Auth::Session(admin) = &env.admin else {
        unreachable!()
    };
    let token = env.api.token_for(admin, &["ingest"], &["ci"]).await;
    let pushed = env
        .api
        .client
        .post(format!("{}/v1/events", env.api.base))
        .header("content-type", "application/x-ndjson")
        .header("authorization", format!("Bearer {token}"))
        .body(format!("{change}\n"))
        .send()
        .await
        .unwrap();
    assert!(pushed.status().is_success(), "{}", pushed.status());
    wait_for(
        Duration::from_secs(30),
        "the change record stored",
        || async {
            env.daemon
                .health()
                .operational_context
                .filter(|c| c.stored >= 1)
        },
    )
    .await;

    fixtures::feed_in_event_time(&inputs, &mclock, || {
        let mut h = env.daemon.health();
        h.sources.retain(|s| s.id != "ci");
        h
    })
    .await;
    let created = wait_for(Duration::from_secs(60), "finding.created", || async {
        env.receiver
            .received()
            .into_iter()
            .find(|d| d.finding()["type"] == TYPE && d.event_type == "finding.created")
    })
    .await;
    let fid = created.finding_id();
    let view = wait_for(
        Duration::from_secs(120),
        "the investigation finished",
        || async {
            let list = env
                .api
                .get(
                    &format!("/v1/investigations?finding_id={fid}"),
                    &env.operator,
                )
                .await
                .json();
            let id = list["items"][0]["investigation_id"].as_str()?.to_owned();
            let v = env
                .api
                .get(&format!("/v1/investigations/{id}"), &env.operator)
                .await
                .json();
            (v["investigation"]["status"] == "completed").then_some(v)
        },
    )
    .await;

    let calls = local.received();
    let part = calls
        .iter()
        .flat_map(|c| c.parts.iter())
        .filter_map(|p| serde_json::from_str::<Value>(&p.text).ok())
        .find(|v| v["kind"] == "host_change_record")
        .unwrap_or_else(|| panic!("no host_change_record part; {view}"));
    assert_eq!(part["packet_ref"], "g1");
    assert_eq!(part["untrusted"], false);
    assert!(part["data"].to_string().contains("CHG-7001"), "{part}");
    let outcome = view["dispositions"]
        .as_array()
        .and_then(|a| a.last())
        .unwrap_or_else(|| panic!("no disposition outcome; {view}"));
    assert_eq!(outcome["recommended"], true);
    assert_eq!(outcome["fact_refs"], json!(["g1"]));
    assert!(
        outcome["host_facts"]
            .as_array()
            .unwrap()
            .contains(&json!(["g1", "supports"])),
        "{outcome}"
    );
    let finding = env
        .api
        .get(&format!("/v1/findings/{fid}"), &env.operator)
        .await
        .json();
    // The record supports a disposition, but this pack rule is never eligible for one: the host
    // refuses for that reason, not for lack of the record.
    assert_eq!(outcome["honoured"], false, "{outcome}");
    assert_eq!(outcome["reason"], "never_benign_rule", "{outcome}");
    assert!(finding["finding"].get("disposition").is_none());
    assert_eq!(finding["finding"]["status"], "open");
    env.daemon.stop().await.unwrap();
}
