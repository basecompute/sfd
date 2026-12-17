//! Runs the investigation stage for one finding of a kept replay state store, wired as the daemon
//! wires it, and prints the result as one JSON line. Driver: scripts/eval/investigate.py.
//!
//! usage: triage_eval <config.yaml> <state.db> <finding id> [--now RFC3339] [--manual]
//!        [--max-wall SECONDS]
//!
//! The clock starts at --now (default: a minute after the finding's last revision) and moves at
//! wall speed, so the configured time limits apply as they would in the daemon.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sfd_contracts::common::TimeRange;
use sfd_contracts::{Clock, FindingId, InvestigationStatus, Observation, SharedClock};
use sfd_daemon::analysis::{AnalysisHost, analysis_config, orchestrator};
use sfd_investigation::ops::{StartOutcome, StartRequest};
use sfd_investigation::planner::{EnqueueOutcome, policy_selects};
use sfd_state::{Findings, ObservationQuery, Observations, Store};
use tokio_util::sync::CancellationToken;

/// The finding's own time, moving at wall speed, plus skipped waits.
struct ShiftedClock {
    base: DateTime<Utc>,
    started: Instant,
    skipped_ms: AtomicI64,
}

impl Clock for ShiftedClock {
    fn now(&self) -> DateTime<Utc> {
        self.base
            + chrono::Duration::from_std(self.started.elapsed()).unwrap_or_default()
            + chrono::Duration::milliseconds(self.skipped_ms.load(Ordering::Relaxed))
    }
}

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

async fn creating_observation(
    store: &Store,
    tenant: &sfd_contracts::TenantId,
    f: &sfd_contracts::Finding,
) -> Result<Option<Observation>, String> {
    let Some(entity) = f.entities.first().cloned() else {
        return Ok(None);
    };
    let window = TimeRange::new(
        f.first_observed_at - chrono::Duration::days(1),
        f.created_at + chrono::Duration::days(1),
    )
    .map_err(|e| e.to_string())?;
    let mut conn = store.read().await.map_err(|e| e.to_string())?;
    let found = Observations::find(
        &mut conn,
        tenant,
        &ObservationQuery {
            entity: Some(entity),
            entity_type: None,
            signal_types: Vec::new(),
            window,
            limit: 100_000,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let at_creation = |o: &&Observation| {
        (o.created_at - f.created_at).num_milliseconds().abs() < 1
            && o.evidence_refs.iter().all(|e| f.evidence_refs.contains(e))
    };
    Ok(found
        .iter()
        .filter(at_creation)
        .find(|o| o.dedupe_key == f.dedupe_key)
        .or_else(|| found.iter().find(at_creation))
        .cloned())
}

async fn run() -> Result<Value, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        return Err(
            "usage: triage_eval <config.yaml> <state.db> <finding id> [--now RFC3339] [--manual] \
             [--max-wall SECONDS]"
                .into(),
        );
    }
    let manual = args.iter().any(|a| a == "--manual");
    let max_wall = arg_after(&args, "--max-wall")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1800);
    let loaded = sfd_daemon::config::load(&PathBuf::from(&args[0])).map_err(|e| e.to_string())?;
    let config = loaded.config;
    let tenant = config.tenant()?;
    let finding_id = FindingId::new(args[2].clone()).map_err(|e| e.to_string())?;

    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    let db = scratch.path().join("state.db");
    std::fs::copy(&args[1], &db).map_err(|e| format!("{}: {e}", args[1]))?;
    let wal = format!("{}-wal", args[1]);
    if std::path::Path::new(&wal).exists() {
        std::fs::copy(&wal, scratch.path().join("state.db-wal")).map_err(|e| e.to_string())?;
    }

    let probe: SharedClock = Arc::new(sfd_contracts::SystemClock);
    let before = {
        let store = Store::open(&db, probe).await.map_err(|e| e.to_string())?;
        let mut conn = store.read().await.map_err(|e| e.to_string())?;
        let f = Findings::get(&mut conn, &tenant, &finding_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no finding {finding_id}"))?;
        drop(conn);
        store.close().await;
        f
    };
    let base = match arg_after(&args, "--now") {
        Some(t) => DateTime::parse_from_rfc3339(&t)
            .map_err(|e| format!("--now: {e}"))?
            .with_timezone(&Utc),
        None => before.updated_at.unwrap_or(before.created_at) + chrono::Duration::seconds(60),
    };
    let shifted = Arc::new(ShiftedClock {
        base,
        started: Instant::now(),
        skipped_ms: AtomicI64::new(0),
    });
    let clock: SharedClock = shifted.clone();
    let store = Store::open(&db, clock.clone())
        .await
        .map_err(|e| e.to_string())?;
    let observation = creating_observation(&store, &tenant, &before).await?;

    let packs = sfd_daemon::packs::load_runtime(&config);
    if !packs.errors.is_empty() {
        return Err(format!("packs: {}", packs.errors.join("; ")));
    }
    let analysis = analysis_config(&config)
        .map_err(|e| e.join("; "))?
        .ok_or("the configuration has no `inference` section")?;
    let host = AnalysisHost::new(Vec::new(), None);
    let (gateway, issues) = host
        .gateway_for(&config, Some(&analysis), 1, &tenant, &store, &clock)
        .await?;
    let gateway = gateway.ok_or("no inference gateway")?;
    let routing = match packs.routing.clone() {
        Some(r) => r,
        None => config.routing_policy()?,
    };
    let investigators = packs
        .compiled
        .as_ref()
        .map(|c| c.investigators())
        .ok_or("no compiled packs")?;
    let knowledge = sfd_daemon::knowledge::service(&config, &tenant, &store, &clock)?;
    let orch = orchestrator(
        &host,
        &analysis,
        &config,
        1,
        &tenant,
        &store,
        &clock,
        gateway,
        routing,
        &[],
        investigators,
        knowledge,
    )?;

    let mandatory = observation.as_ref().is_some_and(sfd_plugins::is_mandatory);
    let selected = policy_selects(&orch.config(), &before, mandatory);
    let mut result = json!({
        "finding_id": finding_id,
        "policy_selected": selected,
        "creating_observation": observation.as_ref().map(|o| o.observation_id.to_string()),
        "clock_base": shifted.base,
        "activation_issues": issues.iter().map(|i| format!("{i:?}")).collect::<Vec<_>>(),
        "before": before,
    });
    let enqueue = match (&observation, selected, manual) {
        (Some(obs), true, _) => {
            let mut tx = store.begin_write().await.map_err(|e| e.to_string())?;
            let out = orch
                .enqueue_for_finding_in(&mut tx, &before, obs)
                .await
                .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            result["path"] = json!("created");
            match out {
                EnqueueOutcome::Created(id) | EnqueueOutcome::Existing(id) => Ok(id),
                other => Err(format!("{other:?}")),
            }
        }
        (_, _, true) => {
            result["path"] = json!("manual");
            let out = orch
                .start(
                    StartRequest {
                        finding_id: Some(finding_id.clone()),
                        entities: Vec::new(),
                        time_range: None,
                        pack_id: None,
                        deeper: false,
                        idempotency_key: "triage-eval".into(),
                    },
                    "eval",
                )
                .await
                .map_err(|e| e.to_string())?;
            match out {
                StartOutcome::Started { investigation_id }
                | StartOutcome::Existing { investigation_id } => Ok(investigation_id),
                StartOutcome::Refused { reason } => Err(reason),
            }
        }
        (None, true, false) => Err("no creating observation found".into()),
        (_, false, false) => Err("not selected by the enqueue policy".into()),
    };
    let id = match enqueue {
        Ok(id) => id,
        Err(reason) => {
            result["not_run"] = json!(reason);
            store.close().await;
            return Ok(result);
        }
    };

    let token = CancellationToken::new();
    let started = Instant::now();
    let mut gave_up = false;
    loop {
        let ran = orch
            .run_once("triage-eval", &token)
            .await
            .map_err(|e| e.to_string())?;
        let view = orch
            .get(&id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("the investigation disappeared")?;
        if !matches!(
            view.investigation.status,
            InvestigationStatus::Queued
                | InvestigationStatus::Running
                | InvestigationStatus::Waiting
        ) {
            break;
        }
        if started.elapsed() > Duration::from_secs(max_wall) {
            gave_up = true;
            break;
        }
        if ran.is_none() {
            let now = clock.now();
            let due = [view.queue.not_before, view.queue.wake_at]
                .into_iter()
                .flatten()
                .filter(|t| *t > now)
                .min();
            match due {
                Some(t) => {
                    shifted
                        .skipped_ms
                        .fetch_add((t - now).num_milliseconds() + 1, Ordering::Relaxed);
                }
                None => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }
    }
    let wall_ms = started.elapsed().as_millis() as u64;
    let view = orch
        .get(&id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("the investigation disappeared")?;
    let (mut input, mut output) = (0u64, 0u64);
    for s in &view.investigation.step_records {
        if let Some(u) = s.usage {
            input += u.input_tokens;
            output += u.output_tokens;
        }
    }
    let after = {
        let mut conn = store.read().await.map_err(|e| e.to_string())?;
        Findings::get(&mut conn, &tenant, &finding_id)
            .await
            .map_err(|e| e.to_string())?
    };
    result["wall_ms"] = json!(wall_ms);
    result["skipped_ms"] = json!(shifted.skipped_ms.load(Ordering::Relaxed));
    result["gave_up"] = json!(gave_up);
    result["input_tokens"] = json!(input);
    result["output_tokens"] = json!(output);
    result["investigation"] = serde_json::to_value(&view).map_err(|e| e.to_string())?;
    result["after"] = serde_json::to_value(&after).map_err(|e| e.to_string())?;
    store.close().await;
    Ok(result)
}

#[tokio::main]
async fn main() {
    match run().await {
        Ok(v) => println!("{v}"),
        Err(e) => {
            println!("{}", json!({"harness_error": e}));
            std::process::exit(1);
        }
    }
}
