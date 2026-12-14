//! Operator commands over the state store and the configured outputs (see [`crate::cli`] for what a
//! second process may safely do while the daemon runs).

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use sfd_connectors::SinkDeps;
use sfd_contracts::{FindingId, FindingStatus, SharedClock, SinkId, TenantId};
use sfd_findings::{DeliveryAdmin, RetryOutcome, TestDeliveryOutcome, TokioTimer};
use sfd_state::{FindingFilter, FindingSort, Findings, Outbox, OutboxFilter, OutboxState, Store};
use tokio_util::sync::CancellationToken;

use crate::cli::{EXIT_CONFIG, EXIT_FAILURE, EXIT_OK};
use crate::config::LoadedConfig;
use crate::wiring;

/// Exit code for "the requested object does not exist / the operation was refused".
pub const EXIT_NOT_FOUND: u8 = 5;

pub async fn check_report(loaded: &LoadedConfig) -> (String, Vec<String>) {
    check_report_with(loaded, false).await
}

async fn knowledge_report(loaded: &LoadedConfig) -> String {
    let c = &loaded.config;
    let mut states = Vec::new();
    if c.knowledge.is_some()
        && c.state.path.is_file()
        && let Ok(tenant) = c.tenant()
    {
        let clock: SharedClock = std::sync::Arc::new(sfd_contracts::SystemClock);
        if let Ok(store) = crate::state_care::open_store(c, clock.clone()).await {
            if let Ok(Some(s)) = crate::knowledge::service(c, &tenant, &store, &clock) {
                states = s.status().await.unwrap_or_default();
            }
            store.close().await;
        }
    }
    crate::knowledge::describe(c, &states)
}

pub async fn check_report_with(loaded: &LoadedConfig, offline: bool) -> (String, Vec<String>) {
    let (mut text, mut problems) = check_report_inner(loaded).await;
    text.push_str(&knowledge_report(loaded).await);
    if let Ok(Some(a)) = crate::analysis::analysis_config(&loaded.config) {
        use std::fmt::Write;
        if offline {
            let _ = writeln!(
                text,
                "  inference: model servers not contacted (--offline): routes and capabilities \
                 unverified"
            );
        } else {
            let _ = writeln!(
                text,
                "  inference: contacting the configured model servers (read-only capability \
                 requests; use --offline to skip)"
            );
            match loaded.config.tenant() {
                Ok(tenant) => {
                    let clock: sfd_contracts::SharedClock =
                        std::sync::Arc::new(sfd_contracts::SystemClock);
                    match sfd_state::Store::open_temporary(clock.clone()).await {
                        Ok(store) => {
                            let (errs, warns) = crate::analysis::validate_online(
                                &loaded.config,
                                &a,
                                &tenant,
                                &store,
                                &clock,
                            )
                            .await;
                            for w in warns {
                                let _ = writeln!(text, "  warning: {w}");
                            }
                            for e in errs {
                                let _ = writeln!(text, "  error: {e}");
                                problems.push(e);
                            }
                            store.close().await;
                        }
                        Err(e) => problems.push(format!("inference validation: {e}")),
                    }
                }
                Err(e) => problems.push(e.to_string()),
            }
        }
    }
    {
        use std::fmt::Write;
        let packs = crate::packs::load_runtime(&loaded.config);
        let (lines, missing) =
            crate::analysis::deployment_grant_report(&loaded.config, &packs.requested_grants);
        if !lines.is_empty() {
            let _ = writeln!(
                text,
                "  deployment grants (what each enabled pack requests):"
            );
            for l in lines {
                let _ = writeln!(text, "    {l}");
            }
        }
        for m in missing {
            let _ = writeln!(text, "  warning: {m}");
        }
        if !packs.future_skew_version_changes.is_empty() {
            let _ = writeln!(
                text,
                "  note: the deployment's future-event bound (pipeline.max_future_skew or a \
                 source's max_future_skew) changes the version of these pack detectors, so \
                 their state (baselines, open windows) starts fresh: {}",
                packs.future_skew_version_changes.join(", ")
            );
        }
        if let (Ok(Some(a)), Some(c)) = (
            crate::analysis::analysis_config(&loaded.config),
            &packs.compiled,
        ) {
            for (_, m) in crate::analysis::unresolved_investigators(&a, &c.investigators()) {
                let _ = writeln!(text, "  INVESTIGATOR UNRESOLVED: {m}");
            }
        }
    }
    if let Ok(Some(a)) = crate::analysis::analysis_config(&loaded.config) {
        use std::fmt::Write;
        let packs = crate::packs::load_runtime(&loaded.config);
        if let Some(compiled) = &packs.compiled {
            let query_sources = crate::wiring::egress_guard(&loaded.config)
                .ok()
                .and_then(|egress| {
                    crate::wiring::build_query_sources(
                        &loaded.config,
                        &sfd_connectors::query::QueryDeps {
                            egress,
                            secrets: crate::wiring::secret_resolver(&loaded.config),
                            clock: std::sync::Arc::new(sfd_contracts::SystemClock),
                        },
                        &tokio_util::sync::CancellationToken::new(),
                    )
                    .ok()
                })
                .unwrap_or_default();
            let offer = crate::analysis::offer(&a, &query_sources).await;
            for f in compiled.investigation_fit(&offer) {
                for p in f.problems {
                    let _ = writeln!(text, "  warning: {p}");
                }
            }
        }
    }
    (text, problems)
}

async fn check_report_inner(loaded: &LoadedConfig) -> (String, Vec<String>) {
    let c = &loaded.config;
    let mut o = String::new();
    let mut problems = Vec::new();

    let secrets = wiring::secret_resolver(c);
    match wiring::egress_guard(c) {
        Err(e) => problems.push(e),
        Ok(egress) => {
            let deps = SinkDeps {
                egress,
                secrets: secrets.clone(),
            };
            match wiring::build_sinks(c, &deps, &CancellationToken::new()) {
                Err(e) => problems.push(e),
                Ok(sinks) if sinks.is_empty() => {
                    let _ = writeln!(o, "  outputs: none (findings are stored, not delivered)");
                }
                Ok(sinks) => {
                    let _ = writeln!(o, "  outputs:");
                    for d in wiring::describe_sinks(&sinks) {
                        let route = c.outputs.iter().find(|x| x.id == d.id);
                        let _ = writeln!(
                            o,
                            "    - {}: {} {} (address class {}, {}), max classification {:?} \
                             (above: {:?}), {}, secrets {}",
                            d.id,
                            d.kind,
                            d.destination,
                            d.address_class.as_str(),
                            if d.leaves_trust_boundary {
                                "LEAVES the trust boundary"
                            } else {
                                "stays inside the trust boundary"
                            },
                            d.max_classification,
                            d.on_exceed,
                            if d.signed { "signed" } else { "unsigned" },
                            list_or_any(
                                route
                                    .map(|r| r.secret_refs())
                                    .unwrap_or_default()
                                    .into_iter()
                            )
                        );
                        if let Some(r) = route {
                            let r = &r.route;
                            let _ = writeln!(
                                o,
                                "      routing: min_severity {:?}, packs {}, types {}, events {}, \
                                 preliminary {}{}",
                                r.min_severity,
                                list_or_any(r.packs.iter().map(|p| p.to_string())),
                                list_or_any(r.types.iter().map(|t| t.to_string())),
                                r.events
                                    .iter()
                                    .map(|e| sfd_findings::routing::event_name(*e))
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                r.deliver_preliminary,
                                if r.deliver_likely_benign {
                                    ", findings marked likely benign included"
                                } else {
                                    ""
                                }
                            );
                        }
                    }
                }
            }
        }
    }
    problems.extend(wiring::check_signing_secrets(c, &*secrets).await);

    let packs = crate::packs::load_runtime(c);
    problems.extend(crate::workers::findings_pack_conflicts(c, &packs));
    if packs.installed.is_empty() && packs.not_loaded.is_empty() {
        let _ = writeln!(o, "  packs: none installed");
    } else {
        let _ = writeln!(o, "  packs:");
        for p in &packs.installed {
            let _ = writeln!(
                o,
                "    - {} {} [{}] content hash {}",
                p.id,
                p.version,
                if p.enabled {
                    "enabled"
                } else {
                    "installed, not enabled"
                },
                p.content_hash
            );
        }
    }
    for n in &packs.not_loaded {
        let _ = writeln!(
            o,
            "    - {n} [installed, not enabled: not opened at run time]"
        );
    }
    if let Some(pc) = &c.packs {
        let limits = serde_json::to_value(pc.effective_rule_limits()).unwrap_or_default();
        let pairs: Vec<String> = limits
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        let _ = writeln!(
            o,
            "  pack rule limits ({}; a pack may lower them, never raise them): {}",
            if pc.rule_limits.is_some() {
                "packs.rule_limits"
            } else {
                "defaults, packs.rule_limits unset"
            },
            pairs.join(", ")
        );
    }
    for w in &packs.warnings {
        let _ = writeln!(o, "  warning: {w}");
    }
    if !packs.route_decisions.is_empty() {
        let _ = writeln!(o, "  pack route recommendations:");
        for d in &packs.route_decisions {
            let _ = writeln!(
                o,
                "    - {} -> {}: {}",
                d.pack_id,
                d.sink,
                crate::config::setting_name(&d.outcome)
            );
        }
    }
    if !packs.install_coverage.is_null() {
        let _ = writeln!(o, "  install-time coverage:");
        for line in crate::packs::coverage_lines(&packs.install_coverage) {
            let _ = writeln!(o, "    {line}");
        }
    }
    problems.extend(packs.errors.iter().cloned());
    (o, problems)
}

fn list_or_any(items: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = items.collect();
    if v.is_empty() {
        "any".into()
    } else {
        v.join(", ")
    }
}

pub(crate) async fn open_store(
    loaded: &LoadedConfig,
    clock: SharedClock,
) -> Result<(Store, TenantId), u8> {
    let c = &loaded.config;
    let tenant = c.tenant().map_err(|e| {
        eprintln!("error: {e}");
        EXIT_CONFIG
    })?;
    if !c.state.path.is_file() {
        eprintln!(
            "error: no state database at {} (has the daemon run with this configuration?)",
            c.state.path.display()
        );
        return Err(EXIT_FAILURE);
    }
    let store = crate::state_care::open_store(c, clock).await.map_err(|e| {
        eprintln!("error: {e}");
        EXIT_FAILURE
    })?;
    Ok((store, tenant))
}

pub async fn packs_check(path: &Path, clock: SharedClock) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let Some(pc) = &loaded.config.packs else {
        println!("no packs section: nothing to check");
        return EXIT_OK;
    };
    let full = crate::packs::load_full(&loaded.config);
    println!(
        "checking every pack in {} with all its files (fixtures and evaluations included)",
        pc.directory.display()
    );
    for p in &full.installed {
        println!(
            "ok	{}	{}	{}",
            p.id,
            p.version,
            if p.enabled { "enabled" } else { "not enabled" }
        );
    }
    let mut failed = false;
    for m in full.errors.iter().chain(&full.warnings) {
        failed = true;
        println!("FAILED	{m}");
    }
    if failed {
        eprintln!(
            "error: pack check failed (a pack that fails only here, e.g. on a fixture, still \
             loads under `sfd run`, which does not read evaluation material)"
        );
        EXIT_CONFIG
    } else {
        EXIT_OK
    }
}

pub async fn packs_list(path: &Path, clock: SharedClock) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let packs = crate::packs::load_runtime(&loaded.config);
    if packs.installed.is_empty() && packs.not_loaded.is_empty() {
        println!(
            "no packs installed in {}",
            loaded
                .config
                .packs
                .as_ref()
                .map(|p| p.directory.display().to_string())
                .unwrap_or_else(|| "(no packs section)".into())
        );
    }
    for p in &packs.installed {
        println!(
            "{}\t{}\t{}\t{}",
            p.id,
            p.version,
            if p.enabled { "enabled" } else { "disabled" },
            p.content_hash
        );
        if !p.required_kinds.is_empty() {
            println!("    requires: {}", p.required_kinds.join(", "));
        }
        if !p.optional_kinds.is_empty() {
            println!("    optional: {}", p.optional_kinds.join(", "));
        }
    }
    // Installed but not enabled: listed by directory name only (a running deployment never opens
    // them; `sfd packs check` loads and checks every pack).
    for n in &packs.not_loaded {
        println!("{n}\tdisabled\t(not loaded; `sfd packs check` reads it)");
    }
    if !packs.install_coverage.is_null() {
        println!("install-time coverage:");
        for line in crate::packs::coverage_lines(&packs.install_coverage) {
            println!("    {line}");
        }
    }
    for d in &packs.route_decisions {
        println!(
            "route recommendation: {} -> {}: {}",
            d.pack_id,
            d.sink,
            crate::config::setting_name(&d.outcome)
        );
    }
    for w in &packs.warnings {
        eprintln!("warning: {w}");
    }
    for e in &packs.errors {
        eprintln!("error: {e}");
    }
    if packs.errors.is_empty() {
        EXIT_OK
    } else {
        EXIT_CONFIG
    }
}

fn parse_status(s: &str) -> Option<FindingStatus> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
}

pub async fn findings_list(path: &Path, clock: SharedClock, status: &[String], limit: u32) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let mut statuses = Vec::new();
    for s in status {
        match parse_status(s) {
            Some(st) => statuses.push(st),
            None => {
                eprintln!("error: unknown status {s:?}");
                return crate::cli::EXIT_USAGE;
            }
        }
    }
    let (store, tenant) = match open_store(&loaded, clock).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let filter = FindingFilter {
        statuses,
        ..FindingFilter::default()
    };
    let result = async {
        let mut conn = store.read().await?;
        Findings::list(
            &mut conn,
            &tenant,
            &filter,
            FindingSort::UpdatedDesc,
            None,
            limit,
        )
        .await
    }
    .await;
    store.close().await;
    match result {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok(page) => {
            println!("ID\tTYPE\tSEVERITY\tSTATUS\tANALYSIS\tREVISION\tLAST OBSERVED\tPACK\tTITLE");
            for f in &page.items {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    f.finding_id,
                    f.finding_type,
                    name(&f.severity),
                    name(&f.status),
                    name(&f.analysis_state),
                    f.revision,
                    f.last_observed_at
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    f.pack_id,
                    f.title
                );
            }
            if page.next.is_some() {
                println!("(more; raise --limit)");
            }
            EXIT_OK
        }
    }
}

fn name<T: serde::Serialize>(v: &T) -> String {
    crate::config::setting_name(v)
}

pub async fn changes_list(path: &Path, clock: SharedClock, limit: u32) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let trusted = wiring::context_sources(&loaded.config);
    let (store, tenant) = match open_store(&loaded, clock).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let result = async {
        let mut conn = store.read().await?;
        sfd_state::ChangeRecords::list(&mut conn, &tenant, None, None, limit).await
    }
    .await;
    store.close().await;
    match result {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok(page) => {
            println!("ID\tKIND\tSTART\tEND\tSOURCE\tTRUSTED\tTARGETS\tRECORDED BY\tDESCRIPTION");
            let ts = |t: chrono::DateTime<chrono::Utc>| {
                t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            };
            for c in &page.items {
                let targets: Vec<String> = c
                    .entities
                    .iter()
                    .map(|e| format!("{}:{}", e.entity_type, e.id))
                    .chain(
                        c.selectors
                            .iter()
                            .map(|s| format!("{}:{}*", s.entity_type, s.id_prefix)),
                    )
                    .collect();
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    c.change_id,
                    c.kind.as_str(),
                    ts(c.starts_at),
                    ts(c.ends_at),
                    c.source_id,
                    if trusted.contains(&c.source_id) {
                        "yes"
                    } else {
                        "no (ignored)"
                    },
                    sfd_contracts::text::neutralise_inline(&targets.join(",")),
                    c.recorded_by,
                    c.description
                );
            }
            if page.next.is_some() {
                println!("(more; raise --limit)");
            }
            EXIT_OK
        }
    }
}

pub async fn findings_show(path: &Path, clock: SharedClock, id: &str) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let Ok(fid) = FindingId::new(id.to_owned()) else {
        eprintln!("error: {id:?} is not a finding id (fnd_...)");
        return crate::cli::EXIT_USAGE;
    };
    let (store, tenant) = match open_store(&loaded, clock).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let result = async {
        let mut conn = store.read().await?;
        let f = Findings::get(&mut conn, &tenant, &fid).await?;
        let history = Findings::history(&mut conn, &tenant, &fid).await?;
        let filter = OutboxFilter {
            finding_id: Some(fid.clone()),
            ..OutboxFilter::default()
        };
        let deliveries = Outbox::list(&mut conn, &tenant, &filter, None, 200).await?;
        Ok::<_, sfd_state::StateError>((f, history, deliveries))
    }
    .await;
    store.close().await;
    match result {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok((None, _, _)) => {
            eprintln!("error: no finding {id}");
            EXIT_NOT_FOUND
        }
        Ok((Some(f), history, deliveries)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&f).unwrap_or_else(|_| "{}".into())
            );
            println!("revisions:");
            for r in &history {
                println!(
                    "  {}\t{}\t{}",
                    r.revision,
                    r.revised_at
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    serde_json::to_string(&r.change)
                        .unwrap_or_default()
                        .chars()
                        .take(160)
                        .collect::<String>()
                );
            }
            println!("deliveries:");
            for d in deliveries.items.iter().rev() {
                println!(
                    "  {}\t{}\trevision {}\t{}\t{}\tattempts {}",
                    d.event_id,
                    d.sink_id,
                    d.revision,
                    d.event_type,
                    d.state.as_str(),
                    d.attempts
                );
            }
            EXIT_OK
        }
    }
}

pub async fn deliveries_list(
    path: &Path,
    clock: SharedClock,
    state: Option<&str>,
    sink: Option<&str>,
    limit: u32,
) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let state = match state {
        None => None,
        Some(s) => {
            match serde_json::from_value::<OutboxState>(serde_json::Value::String(s.to_owned())) {
                Ok(st) => Some(st),
                Err(_) => {
                    eprintln!("error: unknown state {s:?} (pending, leased, delivered, dead)");
                    return crate::cli::EXIT_USAGE;
                }
            }
        }
    };
    let sink_id = match sink.map(|s| SinkId::new(s.to_owned())).transpose() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return crate::cli::EXIT_USAGE;
        }
    };
    let (store, tenant) = match open_store(&loaded, clock).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let filter = OutboxFilter {
        state,
        sink_id,
        finding_id: None,
    };
    let result = async {
        let mut conn = store.read().await?;
        Outbox::list(&mut conn, &tenant, &filter, None, limit).await
    }
    .await;
    store.close().await;
    match result {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok(page) => {
            println!(
                "EVENT ID\tSINK\tFINDING\tREVISION\tTYPE\tSTATE\tATTEMPTS\tNEXT ATTEMPT\tERROR"
            );
            for d in &page.items {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    d.event_id,
                    d.sink_id,
                    d.finding_id,
                    d.revision,
                    d.event_type,
                    d.state.as_str(),
                    d.attempts,
                    d.next_attempt_at
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    d.dead_reason
                        .as_deref()
                        .or(d.last_error.as_deref())
                        .unwrap_or("")
                );
            }
            if page.next_before.is_some() {
                println!("(more; raise --limit)");
            }
            EXIT_OK
        }
    }
}

pub async fn deliveries_retry(path: &Path, clock: SharedClock, event_id: &str) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let (store, tenant) = match open_store(&loaded, clock).await {
        Ok(s) => s,
        Err(code) => return code,
    };
    let r = DeliveryAdmin::new(store.clone())
        .retry_dead(&tenant, event_id, &format!("cli:{}", whoami()))
        .await;
    store.close().await;
    match r {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok(RetryOutcome::Requeued) => {
            println!("requeued {event_id}: it will be delivered on the worker's next poll");
            EXIT_OK
        }
        Ok(RetryOutcome::NotFound) => {
            eprintln!("error: no delivery {event_id}");
            EXIT_NOT_FOUND
        }
        Ok(RetryOutcome::NotDead { state }) => {
            eprintln!(
                "error: delivery {event_id} is {}; only dead-lettered deliveries can be retried",
                state.as_str()
            );
            EXIT_NOT_FOUND
        }
        Ok(RetryOutcome::Superseded { delivered_revision }) => {
            eprintln!(
                "error: refused: revision {delivered_revision} of the same finding was already \
                 delivered to this sink; re-sending an older revision would roll the destination \
                 back (nothing is lost: the newer delivery carried the full finding)"
            );
            EXIT_NOT_FOUND
        }
    }
}

fn whoami() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "operator".into())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

pub async fn outputs_test(path: &Path, clock: SharedClock, sink_id: &str) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let Some(_) = c.outputs.iter().find(|o| o.id.as_str() == sink_id) else {
        eprintln!(
            "error: no output {sink_id:?} in the configuration (configured: {})",
            list_or_any(c.outputs.iter().map(|o| o.id.to_string()))
        );
        return EXIT_NOT_FOUND;
    };
    let secrets = wiring::secret_resolver(c);
    let egress = match wiring::egress_guard(c) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_CONFIG;
        }
    };
    let sinks =
        match wiring::build_sinks(c, &SinkDeps { egress, secrets }, &CancellationToken::new()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_CONFIG;
            }
        };
    let Some(sink) = sinks
        .into_iter()
        .find(|s| sfd_plugins::Sink::id(&**s).as_str() == sink_id)
    else {
        return EXIT_NOT_FOUND;
    };
    std::fs::create_dir_all(c.data_dir()).ok();
    let (store, tenant) = match c.tenant() {
        Ok(t) => match crate::state_care::open_store(c, clock).await {
            Ok(s) => (s, t),
            Err(e) => {
                eprintln!("error: {e}");
                return EXIT_FAILURE;
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_CONFIG;
        }
    };
    let deployment = match wiring::deployment_id(&store, &tenant, c).await {
        Ok(d) => d,
        Err(e) => {
            store.close().await;
            eprintln!("error: deployment id: {e}");
            return EXIT_FAILURE;
        }
    };
    let timeout = Duration::from_secs(60);
    let r = sfd_findings::send_test_delivery(
        &store,
        &tenant,
        &*sink,
        &deployment,
        &TokioTimer,
        timeout,
        &format!("cli:{}", whoami()),
    )
    .await;
    store.close().await;
    match r {
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
        Ok(TestDeliveryOutcome::Delivered { receipt }) => {
            println!(
                "test delivery to {sink_id} succeeded{}",
                receipt
                    .external_id
                    .map(|i| format!(" (external id {i})"))
                    .unwrap_or_default()
            );
            EXIT_OK
        }
        Ok(TestDeliveryOutcome::Failed { retryable, message }) => {
            eprintln!(
                "error: test delivery to {sink_id} failed ({}): {message}",
                if retryable { "retryable" } else { "permanent" }
            );
            EXIT_FAILURE
        }
        Ok(TestDeliveryOutcome::TimedOut) => {
            eprintln!("error: test delivery to {sink_id} timed out after {timeout:?}");
            EXIT_FAILURE
        }
    }
}
