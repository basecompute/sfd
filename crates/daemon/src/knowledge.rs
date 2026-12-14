//! Knowledge sources in the daemon: the service, its refresh loop, `config check` text and the `sfd
//! knowledge` / `sfd cases` commands.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Subcommand;
use sfd_contracts::common::EntityRef;
use sfd_contracts::indicator::Indicator;
use sfd_contracts::{Classification, EntityId, EntityType, SharedClock, TenantId};
use sfd_knowledge::{KnowledgeDeps, KnowledgeService, LookupContext};
use sfd_state::{
    Cases, EnvironmentFacts, FactDecision, FactScope, FactStatus, NewEnvironmentFact, Store,
};
use tokio_util::sync::CancellationToken;

use crate::cli::{EXIT_CONFIG, EXIT_FAILURE, EXIT_OK};
use crate::config::{DaemonConfig, DurationSetting};
use crate::ops::EXIT_NOT_FOUND;

const TICK: Duration = Duration::from_secs(30);

/// The service for `config`; `None` without a `knowledge` section.
pub fn service(
    config: &DaemonConfig,
    tenant: &TenantId,
    store: &Store,
    clock: &SharedClock,
) -> Result<Option<KnowledgeService>, String> {
    let Some(k) = &config.knowledge else {
        return Ok(None);
    };
    Ok(Some(KnowledgeService::new(KnowledgeDeps {
        tenant: tenant.clone(),
        store: store.clone(),
        clock: clock.clone(),
        egress: crate::wiring::egress_guard_with(config, None)?,
        secrets: crate::wiring::secret_resolver(config),
        config: k.clone(),
    })))
}

/// Applies the case settings, then refreshes due datasets and knowledge health until `stop`.
pub async fn run(service: KnowledgeService, stop: CancellationToken) {
    if let Err(e) = service.apply_case_settings().await {
        tracing::warn!(error = %e, "knowledge: case settings not applied");
    }
    loop {
        for r in service.refresh_due().await {
            match r {
                Ok(r) => tracing::info!(source = %r.source, outcome = %r.outcome,
                    records = r.records, "knowledge dataset refreshed"),
                Err(e) => tracing::warn!(error = %e, "knowledge dataset refresh failed"),
            }
        }
        service.refresh_health().await;
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(TICK) => {}
        }
    }
}

pub fn describe(config: &DaemonConfig, states: &[sfd_knowledge::SourceStatus]) -> String {
    let mut o = String::new();
    let Some(k) = &config.knowledge else {
        let _ = writeln!(
            o,
            "  knowledge: not configured (no knowledge sources; investigations see no asset \
             context, environment facts, runbooks or similar cases). Case memory is still \
             recorded in the local store"
        );
        return o;
    };
    let egress = k.egress();
    let _ = writeln!(
        o,
        "  knowledge: {} source(s); case memory {} (at most {} cases); proposed facts {}",
        k.sources.len(),
        if k.cases.enabled { "on" } else { "off" },
        k.cases.max_rows,
        if k.proposed_facts.enabled {
            "offered to model stages (stored as proposals until an operator confirms)"
        } else {
            "off"
        },
    );
    for s in &k.sources {
        let st = states.iter().find(|x| x.id == s.id);
        let fresh = match st {
            None => "freshness unknown (no state database yet)".to_owned(),
            Some(x) => match (x.loaded_at, x.stale) {
                (None, _) if s.kind.has_local() && s.mode.uses_local() => {
                    "dataset NOT LOADED".to_owned()
                }
                (None, _) => "no local dataset".to_owned(),
                (Some(t), stale) => format!(
                    "{} record(s) loaded {}{}",
                    x.records,
                    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    if stale { " (STALE)" } else { "" }
                ),
            },
        };
        let _ = writeln!(
            o,
            "    - {} ({}): {}, mode {}; {}",
            s.id,
            s.kind.as_str(),
            if s.is_enabled() {
                "enabled"
            } else {
                "disabled"
            },
            s.mode.as_str(),
            fresh
        );
        let mine: Vec<_> = egress.iter().filter(|e| e.source == s.id).collect();
        if mine.is_empty() && s.is_enabled() {
            let _ = writeln!(o, "        leaves the machine: nothing");
        }
        for e in mine {
            let _ = writeln!(
                o,
                "        leaves the machine ({}): to {} ({}): {}",
                e.what,
                e.origin,
                sfd_connectors::outbound::redact_url(&sfd_knowledge::config::template_base(&e.url)),
                e.sends
            );
            if let Some(c) = e.max_classification {
                let _ = writeln!(
                    o,
                    "        ceiling: indicators from data above `{}` are withheld",
                    Classification::from(c).as_str()
                );
            }
        }
        if let Some(why) = st.and_then(|x| x.egress_blocked.as_ref()) {
            let _ = writeln!(o, "        BLOCKED by the egress policy: {why}");
        }
    }
    if !k.never_send.domain_suffixes.is_empty() || !k.never_send.cidrs.is_empty() {
        let _ = writeln!(
            o,
            "    never sent to an external provider (besides private, loopback and link-local \
             addresses and internal host names): {}",
            k.never_send
                .domain_suffixes
                .iter()
                .chain(k.never_send.cidrs.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    o
}

#[derive(Debug, Subcommand)]
pub enum KnowledgeCommand {
    /// The configured knowledge sources: kind, mode, what leaves the machine.
    List {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Each source's dataset: records, load time, staleness, last error.
    Status {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Load a dataset file (or directory) into a source. Safe while the daemon runs.
    Import {
        /// Source id (`knowledge.sources[].id`).
        source: String,
        file: PathBuf,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Re-read a source's configured path or download its URL now (all sources without an id).
    Refresh {
        source: Option<String>,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Look an indicator up as an investigation would (audited; honours mode and ceiling).
    Lookup {
        /// A CVE id, hash, IP address, domain, URL or ATT&CK id or name.
        indicator: String,
        /// Classification of the data the indicator comes from (default internal).
        #[arg(long, default_value = "internal")]
        classification: String,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Environment facts.
    Facts {
        #[command(subcommand)]
        command: FactsCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum FactsCommand {
    /// Facts, newest first.
    List {
        /// proposed, confirmed or rejected.
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Write a fact about an entity (`<type>:<id>`) or, with `--prefix`, about every entity
    /// of the type whose id starts with `<id>`.
    Add {
        /// `<entity type>:<entity id>`, e.g. `host:backup-01`.
        entity: String,
        statement: String,
        #[arg(long)]
        prefix: bool,
        /// e.g. `30d`.
        #[arg(long)]
        expires_in: Option<String>,
        #[arg(long, default_value = "internal")]
        classification: String,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Confirm a fact a model stage proposed: it becomes an environment fact.
    Confirm {
        id: String,
        #[arg(long)]
        expires_in: Option<String>,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Reject a proposed fact.
    Reject {
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
    Remove {
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum CasesCommand {
    /// Case memory, most recently updated first.
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// One case (by case id or finding id).
    Show {
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum IncidentsCommand {
    /// Incidents (related open findings linked by the host), most recent activity first.
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, short)]
        config: PathBuf,
    },
    /// One incident with its member findings (by incident id or a member's finding id).
    Show {
        id: String,
        #[arg(long, short)]
        config: PathBuf,
    },
}

fn actor() -> String {
    format!(
        "cli:{}",
        std::env::var("USER")
            .ok()
            .filter(|u| !u.is_empty() && u.len() <= 64 && u.is_ascii())
            .unwrap_or_else(|| "operator".into())
    )
}

struct Opened {
    config: DaemonConfig,
    store: Store,
    tenant: TenantId,
    service: Option<KnowledgeService>,
    clock: SharedClock,
}

async fn open(path: &Path, clock: SharedClock) -> Result<Opened, u8> {
    let (loaded, _) = crate::cli::load_effective(path, clock.clone()).await?;
    let (store, tenant) = crate::ops::open_store(&loaded, clock.clone()).await?;
    let service = match service(&loaded.config, &tenant, &store, &clock) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            store.close().await;
            return Err(EXIT_CONFIG);
        }
    };
    Ok(Opened {
        config: loaded.config,
        store,
        tenant,
        service,
        clock,
    })
}

fn need_service(o: &Opened) -> Result<&KnowledgeService, u8> {
    o.service.as_ref().ok_or_else(|| {
        eprintln!("error: the configuration has no `knowledge` section");
        EXIT_CONFIG
    })
}

fn fail(e: impl std::fmt::Display) -> u8 {
    eprintln!("error: {e}");
    EXIT_FAILURE
}

fn classification(s: &str) -> Result<Classification, u8> {
    match s {
        "public" | "internal" | "confidential" | "restricted" => Ok(Classification::from_label(s)),
        _ => {
            eprintln!("error: classification is public, internal, confidential or restricted");
            Err(EXIT_CONFIG)
        }
    }
}

fn expiry(o: &Opened, s: Option<&str>) -> Result<Option<chrono::DateTime<chrono::Utc>>, u8> {
    let Some(s) = s else { return Ok(None) };
    let d = DurationSetting::parse(s).map_err(|e| {
        eprintln!("error: --expires-in: {e}");
        EXIT_CONFIG
    })?;
    Ok(Some(
        o.clock.now() + chrono::Duration::from_std(d.get()).unwrap_or(chrono::Duration::days(30)),
    ))
}

fn ts(t: Option<chrono::DateTime<chrono::Utc>>) -> String {
    t.map_or_else(
        || "-".to_owned(),
        |t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

fn inline(s: &str) -> String {
    sfd_contracts::text::neutralise_inline(s).into_owned()
}

pub async fn knowledge(command: KnowledgeCommand, clock: SharedClock) -> u8 {
    let path = match &command {
        KnowledgeCommand::List { config }
        | KnowledgeCommand::Status { config }
        | KnowledgeCommand::Import { config, .. }
        | KnowledgeCommand::Refresh { config, .. }
        | KnowledgeCommand::Lookup { config, .. } => config.clone(),
        KnowledgeCommand::Facts { command } => match command {
            FactsCommand::List { config, .. }
            | FactsCommand::Add { config, .. }
            | FactsCommand::Confirm { config, .. }
            | FactsCommand::Reject { config, .. }
            | FactsCommand::Remove { config, .. } => config.clone(),
        },
    };
    let o = match open(&path, clock).await {
        Ok(o) => o,
        Err(code) => return code,
    };
    let code = match run_knowledge(&o, command).await {
        Ok(()) => EXIT_OK,
        Err(code) => code,
    };
    o.store.close().await;
    code
}

async fn run_knowledge(o: &Opened, command: KnowledgeCommand) -> Result<(), u8> {
    match command {
        KnowledgeCommand::List { .. } => {
            let states = match &o.service {
                Some(s) => s.status().await.map_err(fail)?,
                None => Vec::new(),
            };
            print!("{}", describe(&o.config, &states));
        }
        KnowledgeCommand::Status { .. } => {
            let s = need_service(o)?;
            println!(
                "ID\tKIND\tENABLED\tMODE\tCEILING\tRECORDS\tLOADED\tSTALE\tBREAKER\tLAST ERROR"
            );
            for x in s.status().await.map_err(fail)? {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    x.id,
                    x.kind,
                    x.enabled,
                    x.mode,
                    Classification::from(x.max_classification).as_str(),
                    x.records,
                    ts(x.loaded_at),
                    if x.stale { "yes" } else { "no" },
                    x.breaker.as_deref().unwrap_or("-"),
                    inline(
                        x.egress_blocked
                            .as_deref()
                            .or(x.last_error.as_deref())
                            .unwrap_or("-")
                    ),
                );
            }
        }
        KnowledgeCommand::Import { source, file, .. } => {
            let s = need_service(o)?;
            let r = s
                .import_path(&source, &file, &actor(), "import")
                .await
                .map_err(fail)?;
            println!(
                "{}: {} ({} record(s), {} removed, {} row(s) skipped)",
                r.source, r.outcome, r.records, r.removed, r.skipped_rows
            );
        }
        KnowledgeCommand::Refresh { source, .. } => {
            let s = need_service(o)?;
            let ids: Vec<String> = match source {
                Some(id) => vec![id],
                None => s
                    .config()
                    .enabled_sources()
                    .filter(|x| x.path.is_some() || x.url.is_some())
                    .map(|x| x.id.clone())
                    .collect(),
            };
            let mut failed = false;
            for id in ids {
                match s.refresh(&id).await {
                    Ok(Some(r)) => {
                        println!("{}: {} ({} record(s))", r.source, r.outcome, r.records)
                    }
                    Ok(None) => println!("{id}: nothing to refresh (no path or url)"),
                    Err(e) => {
                        eprintln!("error: {e}");
                        failed = true;
                    }
                }
            }
            if failed {
                return Err(EXIT_FAILURE);
            }
        }
        KnowledgeCommand::Lookup {
            indicator,
            classification: class,
            ..
        } => {
            let s = need_service(o)?;
            let class = classification(&class)?;
            let ctx = LookupContext::operator(&actor());
            let results = match Indicator::parse_hinted(&indicator, true) {
                Some(i) if i.kind != sfd_contracts::IndicatorKind::Technique => {
                    println!("indicator: {} ({})", i.value, i.kind);
                    s.lookup(&i, class, &ctx).await
                }
                _ => s.technique(&indicator).await,
            };
            if results.is_empty() {
                println!("no enabled source answers this kind of indicator");
            }
            for r in results {
                println!(
                    "{} ({}): {}{}; answered from {}; trust {}; dataset loaded {}; fetched {}",
                    r.source,
                    r.source_kind,
                    r.status.as_str(),
                    r.reason.map(|x| format!(" ({x})")).unwrap_or_default(),
                    r.mode_used,
                    r.trust,
                    ts(r.loaded_at),
                    ts(r.fetched_at),
                );
                for rec in r.records {
                    println!("    {}", inline(&rec.to_string()));
                }
            }
        }
        KnowledgeCommand::Facts { command } => run_facts(o, command).await?,
    }
    Ok(())
}

async fn run_facts(o: &Opened, command: FactsCommand) -> Result<(), u8> {
    let t = &o.tenant;
    match command {
        FactsCommand::List { status, limit, .. } => {
            let status = match status.as_deref() {
                None => None,
                Some(s) => Some(FactStatus::parse(s).ok_or_else(|| {
                    eprintln!("error: --status is proposed, confirmed or rejected");
                    EXIT_CONFIG
                })?),
            };
            let mut conn = o.store.read().await.map_err(fail)?;
            let page = EnvironmentFacts::list(&mut conn, t, status, None, None, limit)
                .await
                .map_err(fail)?;
            println!("ID\tSTATUS\tSCOPE\tCLASS\tAUTHOR\tCREATED\tEXPIRES\tPROPOSED BY\tSTATEMENT");
            for f in &page.items {
                println!(
                    "{}\t{}\t{}:{}{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    f.fact_id,
                    f.status.as_str(),
                    f.scope.entity_type,
                    inline(&f.scope.value),
                    if f.scope.match_kind == "prefix" {
                        "*"
                    } else {
                        ""
                    },
                    f.classification.as_str(),
                    inline(&f.author),
                    ts(Some(f.created_at)),
                    ts(f.expires_at),
                    f.provenance
                        .as_ref()
                        .map(|p| format!(
                            "{} {} {}",
                            p.investigation_id,
                            p.stage,
                            p.model.as_deref().unwrap_or("-")
                        ))
                        .unwrap_or_else(|| "-".into()),
                    inline(&f.statement),
                );
            }
            if page.next.is_some() {
                println!("(more; raise --limit)");
            }
        }
        FactsCommand::Add {
            entity,
            statement,
            prefix,
            expires_in,
            classification: class,
            ..
        } => {
            let Some((ty, id)) = entity.split_once(':') else {
                eprintln!("error: the entity is `<type>:<id>`, e.g. host:backup-01");
                return Err(EXIT_CONFIG);
            };
            let scope = if prefix {
                if id.chars().count() < sfd_state::MIN_FACT_PREFIX_CHARS {
                    eprintln!(
                        "error: a prefix needs at least {} characters",
                        sfd_state::MIN_FACT_PREFIX_CHARS
                    );
                    return Err(EXIT_CONFIG);
                }
                FactScope::prefix(ty, id)
            } else {
                match (EntityType::new(ty.to_owned()), EntityId::new(id.to_owned())) {
                    (Ok(ty), Ok(id)) => FactScope::exact(&EntityRef::new(ty, id)),
                    _ => {
                        eprintln!("error: not a valid entity type or id");
                        return Err(EXIT_CONFIG);
                    }
                }
            };
            let new = NewEnvironmentFact {
                status: FactStatus::Confirmed,
                scope,
                statement,
                author: actor(),
                classification: classification(&class)?,
                expires_at: expiry(o, expires_in.as_deref())?,
                provenance: None,
            };
            let mut tx = o
                .store
                .begin_write_as("cli.knowledge")
                .await
                .map_err(fail)?;
            let f = EnvironmentFacts::insert(
                &mut tx,
                t,
                &new,
                sfd_state::DEFAULT_MAX_ENVIRONMENT_FACTS,
            )
            .await
            .map_err(fail)?;
            tx.commit().await.map_err(fail)?;
            println!("{} added", f.fact_id);
        }
        FactsCommand::Confirm { id, expires_in, .. } => {
            let until = expiry(o, expires_in.as_deref())?;
            decide(o, &id, true, until).await?;
        }
        FactsCommand::Reject { id, .. } => decide(o, &id, false, None).await?,
        FactsCommand::Remove { id, .. } => {
            let mut tx = o
                .store
                .begin_write_as("cli.knowledge")
                .await
                .map_err(fail)?;
            let removed = EnvironmentFacts::remove(&mut tx, t, &id, &actor())
                .await
                .map_err(fail)?;
            tx.commit().await.map_err(fail)?;
            if !removed {
                eprintln!("error: no fact {id}");
                return Err(EXIT_NOT_FOUND);
            }
            println!("{id} removed");
        }
    }
    Ok(())
}

async fn decide(
    o: &Opened,
    id: &str,
    confirm: bool,
    until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), u8> {
    let mut tx = o
        .store
        .begin_write_as("cli.knowledge")
        .await
        .map_err(fail)?;
    let d = EnvironmentFacts::decide(&mut tx, &o.tenant, id, confirm, &actor(), until)
        .await
        .map_err(fail)?;
    match d {
        FactDecision::Decided(f) => {
            tx.commit().await.map_err(fail)?;
            println!("{} {}", f.fact_id, f.status.as_str());
            Ok(())
        }
        FactDecision::NotProposed(f) => {
            eprintln!(
                "error: {} is already {}; only a proposed fact can be confirmed or rejected",
                f.fact_id,
                f.status.as_str()
            );
            Err(EXIT_NOT_FOUND)
        }
        FactDecision::NotFound => {
            eprintln!("error: no fact {id}");
            Err(EXIT_NOT_FOUND)
        }
    }
}

pub async fn cases(command: CasesCommand, clock: SharedClock) -> u8 {
    let path = match &command {
        CasesCommand::List { config, .. } | CasesCommand::Show { config, .. } => config.clone(),
    };
    let o = match open(&path, clock).await {
        Ok(o) => o,
        Err(code) => return code,
    };
    let result: Result<(), u8> = async {
        let mut conn = o.store.read().await.map_err(fail)?;
        match command {
            CasesCommand::List { limit, .. } => {
                let page = Cases::list(&mut conn, &o.tenant, None, None, limit)
                    .await
                    .map_err(fail)?;
                println!("ID\tFINDING\tTYPE\tPACK\tSTATUS\tREVIEW\tVERDICT\tMODEL CONCLUSION (UNREVIEWED)\tUPDATED");
                for c in &page.items {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        c.case_id,
                        c.finding_id,
                        c.finding_type,
                        c.pack_id,
                        c.finding_status,
                        c.review_status(),
                        c.verdict.map_or("none yet", |v| v.as_str()),
                        c.model_conclusion
                            .as_ref()
                            .map_or("-".to_owned(), |m| inline(&m.decision)),
                        ts(Some(c.updated_at)),
                    );
                }
                if page.next.is_some() {
                    println!("(more; raise --limit)");
                }
            }
            CasesCommand::Show { id, .. } => {
                let mut found = Cases::get(&mut conn, &o.tenant, &id, None)
                    .await
                    .map_err(fail)?;
                if found.is_none()
                    && let Ok(fid) = sfd_contracts::FindingId::new(id.clone())
                {
                    found = Cases::get_by_finding(&mut conn, &o.tenant, &fid, None)
                        .await
                        .map_err(fail)?;
                }
                let Some(c) = found else {
                    eprintln!("error: no case {id}");
                    return Err(EXIT_NOT_FOUND);
                };
                println!("case {} (finding {})", c.case_id, c.finding_id);
                println!("  type {} pack {} severity {} status {}", c.finding_type, c.pack_id, c.severity, c.finding_status);
                println!(
                    "  operator verdict: {}",
                    match c.verdict {
                        Some(v) => format!(
                            "{} by {} at {}",
                            v.as_str(),
                            c.verdict_by.as_deref().unwrap_or("?"),
                            ts(c.verdict_at)
                        ),
                        None => "none yet (unreviewed)".to_owned(),
                    }
                );
                if let Some(m) = &c.model_conclusion {
                    println!(
                        "  model conclusion, unreviewed: {} ({}){}",
                        inline(&m.decision),
                        m.stage.as_deref().unwrap_or("-"),
                        m.summary
                            .as_ref()
                            .map(|s| format!(": {}", inline(s)))
                            .unwrap_or_default()
                    );
                }
                if let Some(d) = &c.disposition {
                    println!("  disposition: {}", inline(&d.to_string()));
                }
                println!("  signals: {}", c.signal_types.join(", "));
                println!(
                    "  entities: {}",
                    inline(
                        &c.entities
                            .iter()
                            .map(|e| format!("{}:{}", e.entity_type, e.id))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                );
                println!("  indicators: {}", inline(&c.indicators.join(", ")));
                println!(
                    "  investigation: {}  classification: {}  updated: {}",
                    c.investigation_id.as_deref().unwrap_or("-"),
                    c.classification.as_str(),
                    ts(Some(c.updated_at))
                );
            }
        }
        Ok(())
    }
    .await;
    o.store.close().await;
    match result {
        Ok(()) => EXIT_OK,
        Err(code) => code,
    }
}

pub async fn incidents(command: IncidentsCommand, clock: SharedClock) -> u8 {
    use sfd_state::Incidents;
    let path = match &command {
        IncidentsCommand::List { config, .. } | IncidentsCommand::Show { config, .. } => {
            config.clone()
        }
    };
    let o = match open(&path, clock).await {
        Ok(o) => o,
        Err(code) => return code,
    };
    let result: Result<(), u8> = async {
        let mut conn = o.store.read().await.map_err(fail)?;
        match command {
            IncidentsCommand::List { limit, .. } => {
                let page = Incidents::list(&mut conn, &o.tenant, None, None, limit)
                    .await
                    .map_err(fail)?;
                println!("ID\tSEVERITY\tMEMBERS\tPACKS\tCLASS\tFIRST ACTIVITY\tLAST ACTIVITY");
                for i in &page.items {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        i.incident_id,
                        i.severity.as_str(),
                        i.member_count,
                        i.packs
                            .iter()
                            .map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                        i.classification.as_str(),
                        ts(Some(i.first_activity)),
                        ts(Some(i.last_activity)),
                    );
                }
                if page.next.is_some() {
                    println!("(more; raise --limit)");
                }
            }
            IncidentsCommand::Show { id, .. } => {
                let mut incident_id = id.clone();
                if let Ok(fid) = sfd_contracts::FindingId::new(id.clone())
                    && let Some(i) = Incidents::of_finding(&mut conn, &o.tenant, &fid, None)
                        .await
                        .map_err(fail)?
                {
                    incident_id = i;
                }
                let Some(d) = Incidents::get(&mut conn, &o.tenant, &incident_id, None)
                    .await
                    .map_err(fail)?
                else {
                    eprintln!("error: no incident {}", inline(&id));
                    return Err(EXIT_NOT_FOUND);
                };
                let i = &d.incident;
                println!(
                    "incident {}: severity {} classification {} members {}",
                    i.incident_id,
                    i.severity.as_str(),
                    i.classification.as_str(),
                    d.members.len()
                );
                println!(
                    "  activity {} .. {}",
                    ts(Some(i.first_activity)),
                    ts(Some(i.last_activity))
                );
                println!(
                    "FINDING\tPACK\tTYPE\tSEVERITY\tSTATUS\tLIKELY BENIGN\tLINKED BY\tSHARED\tWITH"
                );
                for m in &d.members {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        m.finding_id,
                        m.pack_id,
                        inline(&m.finding_type),
                        m.severity.as_str(),
                        m.status.as_str(),
                        if m.likely_benign { "yes" } else { "no" },
                        m.reason.kind.as_str(),
                        inline(&m.reason.keys.join(",")),
                        m.reason
                            .with
                            .as_ref()
                            .map_or("-".to_owned(), |f| f.to_string()),
                    );
                }
            }
        }
        Ok(())
    }
    .await;
    o.store.close().await;
    match result {
        Ok(()) => EXIT_OK,
        Err(code) => code,
    }
}
