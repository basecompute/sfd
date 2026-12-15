//! `sfd demo`: a real daemon with seeded demo data, for the dashboard's end-to-end tests and for
//! trying SFD.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use sfd_contracts::SharedClock;
use tokio_util::sync::CancellationToken;

use crate::cli::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE};

const SECRET_NAME: &str = "demo-webhook-signing";

#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Vec<serde_json::Value>>>);

async fn record(State(r): State<Recorded>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let mut g = r.0.lock().unwrap_or_else(|e| e.into_inner());
    g.push(serde_json::json!({
        "webhook_id": headers.get("webhook-id").and_then(|v| v.to_str().ok()),
        "event_type": headers.get("sfd-event-type").and_then(|v| v.to_str().ok()),
        "body": v,
    }));
    if g.len() > 10_000 {
        g.remove(0);
    }
    StatusCode::OK
}

async fn list(State(r): State<Recorded>) -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::Value::Array(
        r.0.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    ))
}

struct FixtureInput {
    source_id: String,
    lines: Vec<(chrono::DateTime<chrono::Utc>, String)>,
    source_yaml: String,
    path: PathBuf,
}

fn fixture_inputs(
    set: &sfd_packs::PackSet,
    pack: &str,
    fixture: &str,
    dir: &Path,
) -> Result<Vec<FixtureInput>, String> {
    let p = set
        .get(pack)
        .ok_or_else(|| format!("pack {pack} is not installed"))?;
    let fx = p
        .fixtures()
        .get(fixture)
        .ok_or_else(|| format!("pack {pack} has no fixture {fixture}"))?;
    let mut out = Vec::new();
    for inp in &fx.inputs {
        let (Some(source_id), Some(mapping)) = (inp.source_id.clone(), inp.mapping.clone()) else {
            continue;
        };
        let normaliser = sfd_ingest::Normaliser::new(
            sfd_contracts::TenantId::new("demo").map_err(|e| e.to_string())?,
            source_id.clone(),
            mapping.clone(),
        )
        .map_err(|e| e.to_string())?;
        let mut lines = Vec::new();
        for line in inp.content.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            let e = normaliser
                .normalise(
                    &v,
                    &sfd_ingest::RecordContext {
                        ingest_time: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
                        default_classification: inp.default_classification,
                        offset: None,
                    },
                )
                .map_err(|e| e.to_string())?;
            lines.push((e.event_time, line.to_owned()));
        }
        lines.sort_by_key(|(t, _)| *t);
        let path = dir.join(format!("{source_id}.jsonl"));
        let class = match serde_json::to_value(inp.default_classification) {
            Ok(serde_json::Value::String(s)) => s,
            _ => "unknown".into(),
        };
        let source_yaml = format!(
            "\n  - id: {source_id}\n    type: jsonl\n    path: {}\n    mode: follow\n    poll_interval_ms: 50\n    default_classification: {class}\n    lateness: {{allowed_lateness: {}ms, idle_timeout: 5s}}\n    format: {{\"json\": {}}}\n",
            path.display(),
            fx.lateness.default.allowed_lateness.as_millis(),
            serde_json::to_string(&mapping).map_err(|e| e.to_string())?
        );
        out.push(FixtureInput {
            source_id: source_id.to_string(),
            lines,
            source_yaml,
            path,
        });
    }
    Ok(out)
}

fn read_password() -> Result<String, String> {
    if let Ok(p) = std::env::var("SFD_DEMO_ADMIN_PASSWORD") {
        return Ok(p);
    }
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let p = id[id.len() - 16..].to_owned();
        eprintln!("demo administrator password (generated): {p}");
        return Ok(p);
    }
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// Runs the demo until SIGINT/SIGTERM.
pub async fn run(
    clock: SharedClock,
    port: u16,
    data_dir: &Path,
    admin_user: &str,
    packs_dir: &Path,
    superfluid: bool,
    exit_with_parent: bool,
) -> u8 {
    let password = match read_password() {
        Ok(p) if !p.is_empty() => p,
        _ => {
            eprintln!(
                "error: set SFD_DEMO_ADMIN_PASSWORD or pipe the administrator password on stdin"
            );
            return EXIT_USAGE;
        }
    };
    let r = run_inner(
        clock,
        port,
        data_dir,
        admin_user,
        &password,
        packs_dir,
        superfluid,
        exit_with_parent,
    )
    .await;
    match r {
        Ok(()) => EXIT_OK,
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_inner(
    clock: SharedClock,
    port: u16,
    data_dir: &Path,
    admin_user: &str,
    password: &str,
    packs_dir: &Path,
    superfluid: bool,
    exit_with_parent: bool,
) -> Result<(), String> {
    let data_dir = std::path::absolute(data_dir).map_err(|e| e.to_string())?;
    let packs_dir = std::path::absolute(packs_dir).map_err(|e| e.to_string())?;
    let inputs_dir = data_dir.join("inputs");
    let secrets_dir = data_dir.join("secrets");
    for d in [&data_dir, &inputs_dir, &secrets_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let secret_path = secrets_dir.join(SECRET_NAME);
    if !secret_path.exists() {
        std::fs::write(&secret_path, sfd_api::auth::secrets::new_secret("demo_"))
            .map_err(|e| e.to_string())?;
    }
    let set = sfd_packs::PackSet::load_dir(&packs_dir)
        .map_err(|e| format!("packs directory {}: {e}", packs_dir.display()))?
        .set;
    let mut inputs = fixture_inputs(&set, "network-security", "exfil-burst", &inputs_dir)?;
    inputs.extend(fixture_inputs(
        &set,
        "compute-infrastructure",
        "thermal-throttle",
        &inputs_dir,
    )?);
    let fresh = !data_dir.join("state.db").exists();

    let recorded = Recorded::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let receiver_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stop = CancellationToken::new();
    let app = Router::new()
        .route("/findings", post(record))
        .route("/deliveries", get(list))
        .with_state(recorded.clone());
    let s = stop.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(s.cancelled_owned())
            .await;
    });

    let (models, model_port, inference_label) = if superfluid {
        match superfluid_models().await {
            Some(m) => {
                let label = format!(
                    "Superfluid at 127.0.0.1:8453 (triage {}, deep stage {})",
                    m.0, m.1
                );
                (m, 8453, label)
            }
            None => {
                eprintln!(
                    "note: --superfluid: no generation-capable model answered at \
                     http://127.0.0.1:8453/v1/models; using the scripted model server"
                );
                let port = start_scripted(stop.clone()).await?;
                (
                    ("small".into(), "reasoning".into()),
                    port,
                    SCRIPTED.to_owned(),
                )
            }
        }
    } else {
        let port = start_scripted(stop.clone()).await?;
        (
            ("small".into(), "reasoning".into()),
            port,
            SCRIPTED.to_owned(),
        )
    };
    let real_model = model_port == 8453;
    let sources: String = inputs.iter().map(|i| i.source_yaml.clone()).collect();
    let cfg_path = data_dir.join("sfd.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            "# Written by `sfd demo`: a DEMO configuration (loopback only).\n\
             runtime: {{tenant: demo, health_log_interval: 5m}}\n\
             state: {{provider: sqlite, path: ./state.db, durability: normal}}\n\
             stream: {{provider: in-process}}\n\
             sources:{sources}\
             outputs:\n  - id: webhook\n    type: webhook\n    endpoint: http://{receiver_addr}/findings\n    signing_secrets: [secret://{SECRET_NAME}]\n    redaction: {{max_classification: restricted, on_exceed: mark}}\n    min_severity: low\n\
             egress:\n  allow: [{{host: 127.0.0.1, ports: [{}, {model_port}], class: loopback}}]\n\
             secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://{SECRET_NAME}, consumers: [output:webhook], destinations: [http://{receiver_addr}]}}]}}\n\
             packs:\n  directory: {}\n  enabled: [{{id: network-security}}, {{id: compute-infrastructure}}]\n\
             web: {{enabled: true, listen: \"127.0.0.1:{port}\"}}\n\
             retention: {{enabled: false}}  # seeded fixtures carry historical event times\n\
             knowledge:\n  sources: [{{id: facts, kind: environment_facts}}]\n  proposed_facts: {{enabled: true}}\n\
             investigations:\n  enqueue: {{min_severity: info}}\n  pack_scopes: {{\"*\": [sfd], compute-infrastructure: [sfd, metrics]}}\n{timing}\
             {inference}",
            receiver_addr.port(),
            packs_dir.display(),
            timing = if real_model { REAL_MODEL_TIMING } else { "" },
            inference = inference_yaml(&models, model_port, real_model),
        ),
    )
    .map_err(|e| e.to_string())?;
    let loaded = crate::config::load(&cfg_path).map_err(|e| e.to_string())?;

    {
        let store = sfd_state::Store::open(&loaded.config.state.path, clock.clone())
            .await
            .map_err(|e| e.to_string())?;
        let tenant = loaded.config.tenant().map_err(|e| e.to_string())?;
        let has = {
            let mut c = store.read().await.map_err(|e| e.to_string())?;
            sfd_state::Users::has_users(&mut c, &tenant)
                .await
                .map_err(|e| e.to_string())?
        };
        store.close().await;
        if !has {
            let code =
                crate::admin::create_admin(&cfg_path, clock.clone(), admin_user, password).await;
            if code != EXIT_OK {
                return Err("could not create the demo administrator".into());
            }
        }
    }

    let shutdown = CancellationToken::new();
    tokio::spawn(crate::cli::signal_listener(shutdown.clone()));
    crate::cli::shutdown_watchdog(
        shutdown.clone(),
        loaded.config.runtime.shutdown_drain.get() + Duration::from_secs(5),
    );
    if exit_with_parent {
        crate::cli::exit_with_parent_watch(shutdown.clone());
    }
    let daemon = crate::Daemon::start_with_token(
        &loaded,
        crate::DaemonOptions {
            clock,
            stream_override: None,
            demo: true,
            demo_note: Some(format!("inference: {inference_label}")),
            provider_overrides: Vec::new(),
            egress_resolver: None,
            store_handle: None,
            free_space_probe: None,
        },
        shutdown.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let url = format!(
        "http://127.0.0.1:{}/",
        daemon.api_addr().map_or(port, |a| a.port())
    );
    println!(
        "\n=== SFD DEMO (seeded demo data, loopback only, not a real deployment) ===\n\
         dashboard and API: {url}\n\
         administrator:     {admin_user}\n\
         webhook receiver:  http://{receiver_addr}/deliveries (recorded deliveries)\n\
         inference:         {inference_label}\n\
         data directory:    {}\n\
         stop:              Ctrl-C or SIGTERM to this process\n",
        data_dir.display()
    );
    if fresh {
        tokio::spawn(async move {
            let mut all: Vec<(chrono::DateTime<chrono::Utc>, usize, String)> = Vec::new();
            for (k, i) in inputs.iter().enumerate() {
                for (t, l) in &i.lines {
                    all.push((*t, k, l.clone()));
                }
            }
            all.sort_by_key(|(t, k, _)| (*t, *k));
            for chunk in all.chunks(200) {
                let mut per: std::collections::BTreeMap<usize, String> = Default::default();
                for (_, k, l) in chunk {
                    let s = per.entry(*k).or_default();
                    s.push_str(l);
                    s.push('\n');
                }
                for (k, text) in per {
                    use std::io::Write;
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&inputs[k].path)
                    {
                        let _ = f.write_all(text.as_bytes());
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tracing::info!(
                sources = %inputs.iter().map(|i| i.source_id.clone()).collect::<Vec<_>>().join(", "),
                "demo fixtures fed; findings appear once the sources go idle (about 5 s)"
            );
        });
    }
    let report = daemon.wait().await;
    stop.cancel();
    report.map(|_| ()).map_err(|e| e.to_string())
}

const SCRIPTED: &str = "SCRIPTED model server (canned replies on loopback, not a real model; `--superfluid` uses a local server)";

const REAL_MODEL_TIMING: &str =
    "  max_duration: 600s\n  duration_floor: 420s\n  triage: {call_timeout: 240s}\n";

fn inference_yaml(models: &(String, String), port: u16, real_model: bool) -> String {
    let v = serde_json::json!({"inference": {
        "providers": {"local": {
            "type": "superfluid", "endpoint": format!("http://127.0.0.1:{port}"),
            "trust_zone": "local", "enabled": true, "timeout": "300s",
            "pricing": {models.1.clone(): {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6}}
        }},
        "roles": {
            "classifier": {"primary": {"provider": "local", "model": models.0}, "requires": ["generation", "structured-output"]},
            "investigator": {"primary": {"provider": "local", "model": models.0}, "requires": ["generation", "structured-output"]}
        },
        "policies": {"default": {"allowed_providers": ["local"], "allow_external": false}},
        "budgets": {"max_request_cost_usd": 1.0},
        "escalation": {
            "enabled": true, "initial_role": "investigator",
            "stages": [if real_model {
                serde_json::json!({"id": "deep-local", "routes": [{"provider": "local", "model": models.1}], "timeout": "300s"})
            } else {
                serde_json::json!({"id": "deep-local", "routes": [{"provider": "local", "model": models.1}]})
            }],
            "accept_model_requests": true, "max_escalations_per_investigation": 2,
            "max_hosted_cost_usd_per_investigation": 0.0, "max_hosted_cost_usd_per_tenant_day": 0.0,
            "hosted_auto_escalation": false,
            "approval": {"packs": ["compute-infrastructure"]}
        }
    }});
    yaml_serde::to_string(&v).unwrap_or_default()
}

async fn superfluid_models() -> Option<(String, String)> {
    let body = tokio::time::timeout(Duration::from_secs(3), async {
        let mut s = tokio::net::TcpStream::connect("127.0.0.1:8453")
            .await
            .ok()?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"GET /v1/models HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .ok()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.ok()?;
        Some(buf)
    })
    .await
    .ok()??;
    let text = String::from_utf8_lossy(&body);
    let json = text.split_once("\r\n\r\n")?.1;
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let ids: Vec<String> = v["data"]
        .as_array()?
        .iter()
        .filter(|m| m["capabilities"]["workload"]["causal_generation"] == true)
        .filter_map(|m| m["id"].as_str().map(str::to_owned))
        .collect();
    let small = ids
        .iter()
        .find(|i| i.contains("8B"))
        .or(ids.first())?
        .clone();
    let large = ids
        .iter()
        .find(|i| i.contains("27B"))
        .cloned()
        .unwrap_or_else(|| small.clone());
    Some((small, large))
}

async fn start_scripted(stop: CancellationToken) -> Result<u16, String> {
    use axum::response::IntoResponse;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let app = Router::new()
        .route(
            "/v1/models",
            get(|| async {
                let data: Vec<serde_json::Value> = ["small", "reasoning"]
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "id": m, "object": "model", "owned_by": "superfluid", "loaded": true,
                            "meta": {"n_ctx": 32768}, "runtime": {"id": "scripted"},
                            "capabilities": {"descriptor_version": 1, "workload": {"causal_generation": true}}
                        })
                    })
                    .collect();
                axum::Json(serde_json::json!({"object": "list", "data": data}))
            }),
        )
        .route("/health", get(|| async { axum::Json(serde_json::json!({"status": "ok"})) }))
        .route(
            "/v1/chat/completions",
            post(move |body: Bytes| {
                let counter = counter.clone();
                async move {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    let model = v["model"].as_str().unwrap_or("small").to_owned();
                    let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let decision = scripted_decision(&model, n, &String::from_utf8_lossy(&body));
                    let text = decision.to_string();
                    let usage = serde_json::json!({"prompt_tokens": 1800, "completion_tokens": 220, "total_tokens": 2020});
                    if v["stream"] == true {
                        let chunk = |delta: serde_json::Value, finish: serde_json::Value, usage: serde_json::Value| {
                            let mut c = serde_json::json!({"id": "chatcmpl-demo", "object": "chat.completion.chunk", "model": model,
                                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
                            if !usage.is_null() {
                                c["usage"] = usage;
                            }
                            format!("data: {c}\n\n")
                        };
                        let mut out = chunk(serde_json::json!({"role": "assistant", "content": text}), serde_json::Value::Null, serde_json::Value::Null);
                        out.push_str(&chunk(serde_json::json!({}), serde_json::json!("stop"), usage));
                        out.push_str("data: [DONE]\n\n");
                        ([("content-type", "text/event-stream")], out).into_response()
                    } else {
                        axum::Json(serde_json::json!({
                            "id": "chatcmpl-demo", "object": "chat.completion", "model": model,
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                            "usage": usage
                        }))
                        .into_response()
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    Ok(port)
}

fn scripted_decision(model: &str, n: u64, request: &str) -> serde_json::Value {
    if request.contains("You are one specialist in a team") {
        let mut report = serde_json::json!({
            "findings_of_fact": [],
            "hypotheses": [{"claim": "Scripted demo specialist: the activity fits the deterministic finding.", "status": "unconfirmed"}],
            "undetermined": ["Scripted demo specialist: whether the activity was authorised."],
            "leaning": "inconclusive", "leaning_refs": [], "severity_estimate": null
        });
        if request.contains("evidence_requests") {
            report["evidence_requests"] = serde_json::json!([]);
        }
        return report;
    }
    if request.contains("You are the lead of a team") {
        return serde_json::json!({
            "decision": "emit_finding", "severity_estimate": "high", "uncertainty": "medium",
            "reason_summary": "Scripted demo lead: the reports do not contradict the finding.",
            "evidence_refs": ["s1"], "disagreements": [], "disposition": null,
            "finding": {
                "title": "Scripted demo analysis",
                "summary": "A scripted demo lead reconciled the specialists' reports (not a real model).",
                "facts": [],
                "hypotheses": [{"claim": "Scripted lead hypothesis for the demo", "status": "unconfirmed", "evidence_refs": ["s1"]}],
                "recommended_actions": ["Review the evidence in the dashboard."]
            }
        });
    }
    let mut emit = serde_json::json!({
        "decision": "emit_finding", "severity_estimate": "high", "uncertainty": "low",
        "reason_summary": "Scripted demo analysis: the anomaly is consistent with the finding.",
        "evidence_refs": ["f1"],
        "finding": {
            "title": "Scripted demo analysis",
            "summary": "A scripted demo model confirmed the deterministic finding (not a real model).",
            "facts": [{"claim": "The detector's observation backs this finding.", "evidence_refs": ["f1"]}],
            "hypotheses": [{"claim": "Scripted hypothesis for the demo", "status": "unconfirmed", "evidence_refs": ["f1"]}],
            "recommended_actions": ["Review the evidence in the dashboard."]
        }
    });
    if request.contains("proposed_facts") {
        emit["proposed_facts"] = serde_json::json!([
            {"statement": "Scripted demo proposal: this entity runs a scheduled transfer."}
        ]);
    }
    if model != "small" {
        return emit;
    }
    match n % 3 {
        0 => serde_json::json!({
            "decision": "request_escalation", "reason_codes": ["cross_source_complexity"],
            "severity_estimate": "high", "uncertainty": "high",
            "reason_summary": "Scripted demo triage: needs a deeper look.",
            "evidence_refs": ["f1"], "requested_capability": "deep_investigation",
            "missing_evidence": ["owner confirmation"]
        }),
        1 => emit,
        _ => serde_json::json!({
            "decision": "dismiss", "uncertainty": "low",
            "reason_summary": "Scripted demo triage: matches a known benign pattern."
        }),
    }
}
