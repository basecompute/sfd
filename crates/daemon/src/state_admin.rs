use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use sfd_contracts::{SharedClock, TenantId};
use sfd_state::{
    AuditVerifyOptions, BackupOptions, FileAnchorSink, PurgeOptions, RestoreOptions, Store,
    retention::tenants,
};

use crate::cli::{EXIT_AUDIT_BROKEN, EXIT_FAILURE, EXIT_OK, EXIT_USAGE, load_or_report};
use crate::ops::EXIT_NOT_FOUND;
use crate::state_care::{
    backup_target, open_store, prepare_backup_dir, prune_backups, store_options,
};

#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Take a consistent backup of the live store (safe while the daemon runs: the writer is
    /// never held). Without --output: a new `sfd-backup-<UTC time>` directory in
    /// `state.backup.directory` (older ones beyond `state.backup.keep` are removed).
    Create {
        #[arg(long, short)]
        config: PathBuf,
        /// The new backup directory (must not exist; its parent must).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Verify a backup directory: manifest (and its MAC with the audit key of --config),
    /// size and SHA-256, integrity, schema, migrations, row counts and every audit chain, and
    /// list the accounts and configuration it holds. The first line is the verdict, saying
    /// whether the signature was checked. Without --config the default configuration
    /// (`$SFD_CONFIG`, else /etc/sfd/sfd.yaml when it exists) supplies the audit key. Exit 0
    /// when consistent and verified (or when no configuration or audit key exists: the
    /// verdict then says the signature was NOT checked), 1 when it is not valid, 5 when it
    /// does not exist, 7 when consistent but NOT authenticated although a configuration with
    /// an audit key exists or could not be read (`--no-verify-signature` accepts that).
    Verify {
        dir: PathBuf,
        /// The configuration whose `state.audit` key authenticates the backup.
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Check the backup without its signature, even where an audit key is configured
        /// (exit 0 when consistent; the verdict says the signature was NOT checked).
        #[arg(long)]
        no_verify_signature: bool,
    },
    /// Restore a backup to the configured `state.path`. The daemon must be stopped (the data
    /// directory's sfd.lock must be free); a data directory that is not empty needs --force.
    /// Prints what the restore means for events, deliveries and the audit trail.
    Restore {
        dir: PathBuf,
        #[arg(long, short)]
        config: PathBuf,
        /// Replace the state database of a data directory that is not empty (it is kept as
        /// `<state.db>.pre-restore-<time>`).
        #[arg(long)]
        force: bool,
        /// The tenant id (`runtime.tenant`), instead of typing it at the prompt.
        #[arg(long)]
        confirm: Option<String>,
        /// Accept a backup without a manifest MAC although an audit key is configured (one
        /// taken before the key existed). A wrong MAC is never accepted.
        #[arg(long)]
        allow_unauthenticated: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RetentionCommand {
    /// What each data class would delete now under the active `retention:` policies (a dry
    /// run: nothing is deleted; safe while the daemon runs).
    Plan {
        #[arg(long, short)]
        config: PathBuf,
        /// Only this tenant (default: every tenant with data).
        #[arg(long)]
        tenant: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PurgeCommand {
    /// Delete all of a tenant's data (the daemon must be stopped). Configuration history,
    /// the audit chain's head and anchor and the purge record are kept; the audit records too
    /// unless --include-audit. Type the tenant id to confirm, or pass --confirm <tenant id>.
    Tenant {
        tenant: String,
        #[arg(long, short)]
        config: PathBuf,
        #[arg(long)]
        confirm: Option<String>,
        /// Also delete the audit records (after their chain verifies).
        #[arg(long)]
        include_audit: bool,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Delete the data about one entity, `TYPE/ID` (e.g. `host/web-01`): observations, the
    /// entity record, aliases, relationships and evidence only they cite. Type the reference
    /// to confirm, or pass --confirm TYPE/ID.
    Entity {
        entity: String,
        #[arg(long, short)]
        config: PathBuf,
        /// Default: `runtime.tenant`.
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        confirm: Option<String>,
        /// Also delete findings naming the entity and investigations linked to it.
        #[arg(long)]
        include_derived: bool,
        #[arg(long, default_value = "")]
        reason: String,
    },
}

/// `sfd backup ...`.
pub async fn backup(command: BackupCommand, clock: SharedClock) -> u8 {
    match command {
        BackupCommand::Create { config, output } => backup_create(&config, clock, output).await,
        BackupCommand::Verify {
            dir,
            config,
            no_verify_signature,
        } => backup_verify(&dir, config.as_deref(), no_verify_signature).await,
        BackupCommand::Restore {
            dir,
            config,
            force,
            confirm,
            allow_unauthenticated,
        } => {
            backup_restore(
                &dir,
                &config,
                clock,
                force,
                confirm.as_deref(),
                allow_unauthenticated,
            )
            .await
        }
    }
}

/// `sfd retention ...`.
pub async fn retention(command: RetentionCommand, clock: SharedClock) -> u8 {
    match command {
        RetentionCommand::Plan { config, tenant } => {
            retention_plan(&config, clock, tenant.as_deref()).await
        }
    }
}

/// `sfd purge ...`.
pub async fn purge(command: PurgeCommand, clock: SharedClock) -> u8 {
    match command {
        PurgeCommand::Tenant {
            tenant,
            config,
            confirm,
            include_audit,
            reason,
        } => {
            purge_tenant(
                &config,
                clock,
                &tenant,
                confirm.as_deref(),
                include_audit,
                &reason,
            )
            .await
        }
        PurgeCommand::Entity {
            entity,
            config,
            tenant,
            confirm,
            include_derived,
            reason,
        } => {
            purge_entity(
                &config,
                clock,
                &entity,
                tenant.as_deref(),
                confirm.as_deref(),
                include_derived,
                &reason,
            )
            .await
        }
    }
}

fn existing_store(c: &crate::config::DaemonConfig) -> Result<(), u8> {
    if c.state.path.is_file() {
        Ok(())
    } else {
        eprintln!(
            "error: no state database at {} (has the daemon run with this configuration?)",
            c.state.path.display()
        );
        Err(EXIT_FAILURE)
    }
}

fn data_lock(data_dir: &Path) -> Result<std::fs::File, Option<String>> {
    let path = data_dir.join("sfd.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| Some(format!("{}: {e}", path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(None),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(Some(format!("cannot lock {}: {e}", path.display())))
        }
    }
}

fn lock_or_report(data_dir: &Path, what: &str) -> Result<std::fs::File, u8> {
    data_lock(data_dir).map_err(|e| {
        match e {
            None => eprintln!(
                "error: an sfd daemon is running on the data directory {} (sfd.lock is held); \
                 stop it before {what}",
                data_dir.display()
            ),
            Some(e) => eprintln!("error: {e}"),
        }
        EXIT_FAILURE
    })
}

async fn backup_create(path: &Path, clock: SharedClock, output: Option<PathBuf>) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let data_dir = c.data_dir();
    let (target, keep) = match (&output, &c.state.backup) {
        (Some(o), _) => {
            if crate::state_config::inside(&std::path::absolute(o).unwrap_or(o.clone()), &data_dir)
            {
                eprintln!(
                    "error: {} is inside the data directory {}: a backup there is lost with it",
                    o.display(),
                    data_dir.display()
                );
                return EXIT_USAGE;
            }
            (o.clone(), None)
        }
        (None, Some(b)) => {
            if let Err(e) = prepare_backup_dir(&b.directory, &data_dir) {
                eprintln!("error: state.backup.directory: {e}");
                return EXIT_FAILURE;
            }
            (
                backup_target(&b.directory, clock.now()),
                Some((b.directory.clone(), b.keep)),
            )
        }
        (None, None) => {
            eprintln!("error: give --output DIR, or configure state.backup.directory for backups");
            return EXIT_USAGE;
        }
    };
    if let Err(code) = existing_store(c) {
        return code;
    }
    let store = match open_store(c, clock.clone()).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let opts = BackupOptions {
        max_duration: c
            .state
            .backup
            .as_ref()
            .and_then(|b| b.max_duration)
            .map_or(BackupOptions::default().max_duration, |d| d.get()),
        ..BackupOptions::default()
    };
    let r = store.backup_to(&target, &opts).await;
    store.close().await;
    match r {
        Ok(r) => {
            let m = &r.manifest;
            println!("backup written: {}", r.path.display());
            println!(
                "  taken at {} (schema version {}), database {} bytes, sha256 {}",
                m.created_at.to_rfc3339(),
                m.schema_version,
                m.database_bytes,
                m.database_sha256
            );
            println!(
                "  tenants: {}; audit chains verified: {}",
                if m.tenants.is_empty() {
                    "none".to_owned()
                } else {
                    m.tenants.join(", ")
                },
                m.audit_chains
                    .iter()
                    .map(|(t, a)| format!("{t} through seq {}", a.head_seq))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "  snapshot {} ms, total {} ms; the writer was not held",
                r.snapshot_us / 1000,
                r.total_us / 1000
            );
            println!("  not included: {}", m.not_included.join("; "));
            match &m.mac_key_id {
                Some(k) => println!("  authenticated: manifest MAC'd under key {k}"),
                None => println!(
                    "  NOT authenticated: no state.audit key is configured, so the manifest \
                     carries no MAC ({UNAUTHENTICATED})"
                ),
            }
            if let Some((dir, keep)) = keep {
                prune_backups(&dir, keep as usize, clock.now());
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: backup failed: {e}");
            EXIT_FAILURE
        }
    }
}

const UNAUTHENTICATED: &str = "an unauthenticated backup is checked for consistency and schema \
    only: someone who can write to the backup can add an administrator or a service token, or \
    replace the current configuration revision, and re-seal the manifest; only the contents \
    listed here would show it. Configure state.audit.key_ref: backups are then MAC'd and such \
    changes are refused";

fn print_authenticated(auth: Option<bool>) {
    match auth {
        Some(true) => println!(
            "authenticated: yes (the manifest MAC verifies under the configured audit key)"
        ),
        Some(false) => {
            println!(
                "authenticated: NO: NOT authenticated (no manifest MAC, or it does not verify)"
            );
            println!("WARNING: {UNAUTHENTICATED}");
        }
        None => {
            println!("authenticated: NOT authenticated (no audit key to check the manifest MAC)");
            println!("WARNING: {UNAUTHENTICATED}");
        }
    }
}

fn print_contents(contents: Option<&sfd_state::BackupContents>) {
    let Some(c) = contents else {
        return;
    };
    println!("contents (what a restore would install):");
    for (t, k) in &c.tenants {
        println!(
            "  tenant {t}: {} users ({} administrators, {} enabled), {} live service tokens ({} \
             admin), {} configuration revisions (current {})",
            k.users,
            k.administrators,
            k.enabled_administrators,
            k.live_tokens,
            k.admin_tokens,
            k.config_revisions,
            k.current_config_revision
                .map_or_else(|| "none".to_owned(), |r| r.to_string())
        );
    }
}

async fn manifest_keys(
    c: &crate::config::DaemonConfig,
) -> Result<Vec<sfd_state::AuditKey>, String> {
    let (current, previous) = crate::state_care::audit_keys(c).await?;
    Ok(current.into_iter().chain(previous).collect())
}

const DEFAULT_CONFIG: &str = "/etc/sfd/sfd.yaml";

enum KeySource {
    NoConfiguration,
    Unkeyed,
    Keys(Vec<sfd_state::AuditKey>),
    Unavailable(String),
}

async fn verify_keys(config: Option<&Path>) -> Result<KeySource, u8> {
    let (path, explicit) = match config {
        Some(p) => (p.to_path_buf(), true),
        None => match std::env::var_os("SFD_CONFIG").filter(|v| !v.is_empty()) {
            Some(p) => (PathBuf::from(p), false),
            None if Path::new(DEFAULT_CONFIG).exists() => (PathBuf::from(DEFAULT_CONFIG), false),
            None => return Ok(KeySource::NoConfiguration),
        },
    };
    let loaded = if explicit {
        load_or_report(&path)?
    } else {
        match crate::config::load(&path) {
            Ok(l) => l,
            Err(e) => {
                return Ok(KeySource::Unavailable(format!(
                    "the default configuration {} could not be read: {e}",
                    path.display()
                )));
            }
        }
    };
    if loaded.config.state.audit.is_none() {
        return Ok(KeySource::Unkeyed);
    }
    Ok(match manifest_keys(&loaded.config).await {
        Ok(k) if !k.is_empty() => KeySource::Keys(k),
        Ok(_) => KeySource::Unkeyed,
        Err(why) => KeySource::Unavailable(format!(
            "the audit key of {} is unavailable: {why}",
            path.display()
        )),
    })
}

async fn backup_verify(dir: &Path, config: Option<&Path>, no_verify_signature: bool) -> u8 {
    if !dir.is_dir() {
        eprintln!("error: no backup directory at {}", dir.display());
        return EXIT_NOT_FOUND;
    }
    let source = if no_verify_signature {
        KeySource::NoConfiguration
    } else {
        match verify_keys(config).await {
            Ok(s) => s,
            Err(code) => return code,
        }
    };
    let keys = match &source {
        KeySource::Keys(k) => k.clone(),
        _ => Vec::new(),
    };
    match Store::verify_backup_with(dir, &keys).await {
        Ok(v) => {
            // The verdict first: never "OK" without saying whether it is authenticated.
            println!("{}", v.verdict());
            let how = "to check the signature, run `sfd backup verify <dir> --config <the \
                       configuration with state.audit>`";
            let code = if !v.ok {
                EXIT_FAILURE
            } else if v.authentication.is_verified() {
                EXIT_OK
            } else if no_verify_signature {
                println!("signature not checked: --no-verify-signature");
                EXIT_OK
            } else {
                match &source {
                    KeySource::NoConfiguration => {
                        println!(
                            "signature not checked: no configuration was given or found; {how}"
                        );
                        EXIT_OK
                    }
                    KeySource::Unkeyed => {
                        println!("signature not checked: the configuration has no state.audit key");
                        EXIT_OK
                    }
                    KeySource::Unavailable(why) => {
                        println!("signature not checked: {why}");
                        println!(
                            "exit {}: a configuration with an audit key exists, so this backup is \
                             NOT authenticated; fix the key and verify again, or pass \
                             --no-verify-signature to accept it unauthenticated",
                            crate::cli::EXIT_NOT_AUTHENTICATED
                        );
                        crate::cli::EXIT_NOT_AUTHENTICATED
                    }
                    KeySource::Keys(_) => {
                        println!(
                            "exit {}: the configured audit key could not authenticate this \
                             backup; pass --no-verify-signature to accept it unauthenticated",
                            crate::cli::EXIT_NOT_AUTHENTICATED
                        );
                        crate::cli::EXIT_NOT_AUTHENTICATED
                    }
                }
            };
            if let Some(m) = &v.manifest {
                println!(
                    "backup {}: taken at {}, schema version {}, database {} bytes, tenants {}",
                    dir.display(),
                    m.created_at.to_rfc3339(),
                    m.schema_version,
                    m.database_bytes,
                    m.tenants.join(", ")
                );
            }
            print_authenticated(v.authenticated);
            print_contents(v.contents.as_ref());
            if v.ok {
                println!(
                    "checks passed: checksum, integrity, schema, migrations, row counts and audit \
                     chains"
                );
            } else {
                println!("problems:");
                for p in &v.problems {
                    println!("  {p}");
                }
            }
            code
        }
        Err(e) => {
            eprintln!("error: verifying {}: {e}", dir.display());
            EXIT_FAILURE
        }
    }
}

async fn backup_restore(
    dir: &Path,
    path: &Path,
    clock: SharedClock,
    force: bool,
    confirm: Option<&str>,
    allow_unauthenticated: bool,
) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    if !dir.is_dir() {
        eprintln!("error: no backup directory at {}", dir.display());
        return EXIT_NOT_FOUND;
    }
    let data_dir = c.data_dir();
    crate::fsperm::restrict_umask();
    if let Err(e) =
        crate::fsperm::prepare_data_dir(&data_dir, c.state.allow_insecure_data_directory)
    {
        eprintln!("error: data directory {}: {e}", data_dir.display());
        return EXIT_FAILURE;
    }
    let lock = match lock_or_report(&data_dir, "restoring") {
        Ok(l) => l,
        Err(code) => return code,
    };
    let others: Vec<String> = std::fs::read_dir(&data_dir)
        .map(|it| {
            it.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != "sfd.lock")
                .collect()
        })
        .unwrap_or_default();
    if !others.is_empty() && !force {
        eprintln!(
            "error: the data directory {} is not empty ({}); restore refused. Restore into an \
             empty data directory, or pass --force to replace its state database (the files \
             there stay; the replaced database is kept as <state.db>.pre-restore-<time>)",
            data_dir.display(),
            others.join(", ")
        );
        return EXIT_FAILURE;
    }
    let mut opts = RestoreOptions::new(clock);
    opts.overwrite = force;
    opts.allow_unauthenticated = allow_unauthenticated;
    opts.store_options = match store_options(c).await {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let keys: Vec<sfd_state::AuditKey> = opts
        .store_options
        .audit_key
        .iter()
        .chain(opts.store_options.audit_previous_keys.iter())
        .cloned()
        .collect();
    let v = match Store::verify_backup_with(dir, &keys).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: verifying {}: {e}", dir.display());
            return EXIT_FAILURE;
        }
    };
    let missing_mac_only = !v.ok
        && v.authenticated == Some(false)
        && v.problems.iter().all(|p| p.contains("no manifest MAC"));
    let (v, authenticated) = if missing_mac_only && allow_unauthenticated {
        match Store::verify_backup(dir).await {
            Ok(u) => (u, Some(false)),
            Err(e) => {
                eprintln!("error: verifying {}: {e}", dir.display());
                return EXIT_FAILURE;
            }
        }
    } else {
        let a = v.authenticated;
        (v, a)
    };
    if let Some(m) = &v.manifest {
        println!(
            "backup {}: taken at {}, schema version {}, tenants {}",
            dir.display(),
            m.created_at.to_rfc3339(),
            m.schema_version,
            m.tenants.join(", ")
        );
    }
    print_authenticated(authenticated);
    print_contents(v.contents.as_ref());
    if !v.ok {
        println!("backup INVALID; nothing was restored:");
        for p in &v.problems {
            println!("  {p}");
        }
        if missing_mac_only {
            println!(
                "  (a backup taken before the audit key was configured restores only with \
                 --allow-unauthenticated; check the contents above first)"
            );
        }
        return EXIT_FAILURE;
    }
    println!(
        "This replaces the state of {} with the backup's.",
        c.state.path.display()
    );
    let tenant = c.runtime.tenant.clone();
    if !confirmed(&tenant, confirm, "tenant id", "restored") {
        return EXIT_USAGE;
    }
    let r = Store::restore_from(dir, &c.state.path, &opts).await;
    drop(lock);
    match r {
        Ok(r) => {
            println!(
                "restored {} to {}: schema version {} -> {}, integrity {}",
                dir.display(),
                r.target.display(),
                r.schema_from,
                r.schema_to,
                if r.integrity.ok { "ok" } else { "NOT ok" }
            );
            println!("authentication: {}", r.authentication.describe());
            print_authenticated(r.authenticated);
            print_contents(Some(&r.contents));
            for (t, s) in &r.audit_chains {
                println!("  audit chain of tenant {t}: {s:?}");
            }
            if let Some(old) = &r.replaced {
                println!(
                    "the replaced database was kept at {} (with its -wal and -shm); remove it \
                     once satisfied",
                    old.display()
                );
            }
            println!();
            println!("{}", r.notice);
            if let Some(an) = c.state.audit.as_ref().and_then(|a| a.anchors.as_ref()) {
                println!();
                println!(
                    "Audit anchors: {} holds chain heads exported after this backup was taken. \
                     The daemon compares them at start and reports the restored (shorter) chain \
                     as a critical store.integrity problem, and stops exporting anchors, until \
                     you move that file aside (keep it with the incident record).",
                    an.path.display()
                );
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: restore refused or failed (nothing was replaced): {e}");
            EXIT_FAILURE
        }
    }
}

async fn retention_plan(path: &Path, clock: SharedClock, tenant: Option<&str>) -> u8 {
    let loaded = match crate::cli::load_effective(path, clock.clone()).await {
        Ok((l, _)) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    if let Err(code) = existing_store(c) {
        return code;
    }
    let engine = match crate::state_care::engine(c) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return crate::cli::EXIT_CONFIG;
        }
    };
    let store = match open_store(c, clock).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let result = async {
        let list = match tenant {
            Some(t) => vec![TenantId::new(t.to_owned()).map_err(|e| e.to_string())?],
            None => tenants(&store).await.map_err(|e| e.to_string())?,
        };
        let mut reports = Vec::new();
        for t in &list {
            reports.push(engine.dry_run(&store, t).await.map_err(|e| e.to_string())?);
        }
        Ok::<_, String>(reports)
    }
    .await;
    store.close().await;
    let reports = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    if !c.retention.enabled() {
        println!("note: retention.enabled is false: the daemon does not run these policies");
    }
    if reports.is_empty() {
        println!("retention plan: no tenant has stored data");
    }
    for r in &reports {
        println!(
            "retention plan for tenant {} (dry run at {}; nothing was deleted):",
            r.tenant,
            r.started_at.to_rfc3339()
        );
        let mut total = 0u64;
        for k in &r.classes {
            total += k.deleted;
            let more = if k.backlog_capped { "+" } else { "" };
            let expired = if k.expired > 0 {
                format!(", {} excerpts/records marked expired", k.expired)
            } else {
                String::new()
            };
            println!(
                "  {:<15} would delete {}{more} rows{expired}  (policy {})",
                k.class.as_str(),
                k.deleted,
                k.policy
            );
        }
        for e in &r.external {
            let due = match e.due {
                Some(n) => {
                    total += n;
                    format!("{n} records")
                }
                None => "an unknown number of records".to_owned(),
            };
            println!(
                "  {:<15} would delete {due}  (not seen for {}s)",
                e.name, e.horizon_secs
            );
        }
        println!("  total: {total} rows");
        println!(
            "  never deleted by retention: active findings and their deliveries, unfinished \
             investigations, pending deliveries, entries without expiry; the audit log only \
             under retention.audit.max_age (keeping at least keep_min_records)"
        );
    }
    EXIT_OK
}

fn confirmed(expected: &str, given: Option<&str>, what: &str, action: &str) -> bool {
    let typed = match given {
        Some(g) => g.to_owned(),
        None => {
            let mut err = std::io::stderr();
            let _ = write!(
                err,
                "This changes stored data and cannot be undone. Type the {what} ({expected}) to \
                 confirm: "
            );
            let _ = err.flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            line
        }
    };
    let ok = typed.trim() == expected;
    if !ok {
        eprintln!("error: the confirmation does not match {expected:?}; nothing was {action}");
    }
    ok
}

fn print_purge(r: &sfd_state::PurgeReport) {
    println!(
        "purge {} ({} of tenant {}): complete",
        r.purge_id, r.kind, r.tenant
    );
    let deleted: Vec<String> = r
        .deleted
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(t, n)| format!("{t} {n}"))
        .collect();
    println!(
        "  deleted rows: {}",
        if deleted.is_empty() {
            "none".to_owned()
        } else {
            deleted.join(", ")
        }
    );
    println!("  NOT purged (by design):");
    for k in &r.retained {
        println!("    - {k}");
    }
    if let Some(a) = &r.audit_anchor {
        println!("  audit chain anchor: seq {} hash {}", a.seq, a.hash);
    }
    println!("  the purge is recorded in the tenant's audit chain and in data_purges");
}

async fn run_purge<F, Fut>(mut call: F) -> Result<sfd_state::PurgeReport, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = sfd_state::Result<sfd_state::PurgeReport>>,
{
    loop {
        let r = call().await.map_err(|e| e.to_string())?;
        if r.complete {
            return Ok(r);
        }
        eprintln!("purge {}: continuing (resumable batches)...", r.purge_id);
    }
}

async fn purge_tenant(
    path: &Path,
    clock: SharedClock,
    tenant: &str,
    confirm: Option<&str>,
    include_audit: bool,
    reason: &str,
) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let t = match TenantId::new(tenant.to_owned()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: tenant {tenant:?}: {e}");
            return EXIT_USAGE;
        }
    };
    if let Err(code) = existing_store(c) {
        return code;
    }
    // Users, sessions, tokens and checkpoints go too: never under a running daemon.
    let lock = match lock_or_report(&c.data_dir(), "purging a tenant") {
        Ok(l) => l,
        Err(code) => return code,
    };
    if !confirmed(t.as_str(), confirm, "tenant id", "purged") {
        return EXIT_USAGE;
    }
    let store = match open_store(c, clock).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let opts = PurgeOptions {
        requested_by: "cli:sfd purge tenant".into(),
        reason: reason.to_owned(),
        include_audit,
        ..PurgeOptions::default()
    };
    let r = run_purge(|| sfd_state::purge_tenant(&store, &t, &opts)).await;
    store.close().await;
    drop(lock);
    match r {
        Ok(r) => {
            print_purge(&r);
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: purge failed (run it again to resume): {e}");
            EXIT_FAILURE
        }
    }
}

async fn purge_entity(
    path: &Path,
    clock: SharedClock,
    entity: &str,
    tenant: Option<&str>,
    confirm: Option<&str>,
    include_derived: bool,
    reason: &str,
) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let Some((ty, id)) = entity
        .split_once('/')
        .filter(|(t, i)| !t.is_empty() && !i.is_empty())
    else {
        eprintln!("error: the entity must be given as TYPE/ID (e.g. host/web-01)");
        return EXIT_USAGE;
    };
    let t = match tenant.map_or_else(
        || c.tenant(),
        |t| TenantId::new(t.to_owned()).map_err(|e| format!("tenant {t:?}: {e}")),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_USAGE;
        }
    };
    if let Err(code) = existing_store(c) {
        return code;
    }
    if !confirmed(entity, confirm, "entity reference", "purged") {
        return EXIT_USAGE;
    }
    let store = match open_store(c, clock).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let opts = PurgeOptions {
        requested_by: "cli:sfd purge entity".into(),
        reason: reason.to_owned(),
        include_derived,
        ..PurgeOptions::default()
    };
    let r = run_purge(|| sfd_state::purge_entity(&store, &t, ty, id, &opts)).await;
    store.close().await;
    match r {
        Ok(r) => {
            print_purge(&r);
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: purge failed (run it again to resume): {e}");
            EXIT_FAILURE
        }
    }
}

pub async fn db_check(path: &Path, clock: SharedClock) -> u8 {
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let c = &loaded.config;
    let db = &c.state.path;
    if !db.is_file() {
        eprintln!("error: no state database at {}", db.display());
        return EXIT_FAILURE;
    }
    let (opts, key_unavailable) =
        crate::state_care::store_options_without_key_if_unavailable(c).await;
    if let Some(why) = &key_unavailable {
        println!("MAC not verified: key unavailable: {why}");
    }
    let store = match Store::open_with(db, clock, opts).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", db.display());
            return EXIT_FAILURE;
        }
    };
    let max = c.state.maintenance.integrity_max.get();
    let mut code = EXIT_OK;
    match store.integrity_check(100, max).await {
        Ok(r) if r.ok => println!(
            "state database {}: integrity check passed{}",
            db.display(),
            if r.completed {
                ""
            } else {
                " (stopped at the time limit)"
            }
        ),
        Ok(r) => {
            println!("state database {}: integrity check FAILED", db.display());
            for m in r.messages {
                println!("  {m}");
            }
            code = EXIT_FAILURE;
        }
        Err(e) => {
            eprintln!("error: {e}");
            code = EXIT_FAILURE;
        }
    }
    let audit = c.state.audit.clone().unwrap_or_default();
    let opts = AuditVerifyOptions {
        full: true,
        max_duration: max,
        ..AuditVerifyOptions::default()
    };
    let mut broken = false;
    match store.verify_audit_all(&opts).await {
        Ok(reports) => {
            for r in reports {
                match &r.problem {
                    None => println!(
                        "audit chain of tenant {}: {} records verified through seq {} ({} with a \
                         verified MAC, {} unkeyed, {} with a MAC not verified){}{}",
                        r.tenant,
                        r.records,
                        r.through_seq,
                        r.keyed_records,
                        r.unkeyed_records,
                        r.unverifiable_records,
                        if r.complete {
                            ""
                        } else {
                            " (stopped at the time limit)"
                        },
                        if r.unverifiable_records > 0 {
                            "; MAC not verified: key unavailable (hash chain verified only)"
                        } else {
                            ""
                        }
                    ),
                    Some(p) => {
                        broken = true;
                        println!(
                            "audit chain of tenant {} BROKEN at seq {}: {:?}: {}",
                            p.tenant, p.seq, p.kind, p.detail
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("error: audit verification could not run: {e}");
            code = EXIT_FAILURE;
        }
    }
    if audit.key_ref.is_none() {
        println!(
            "note: the audit chain is unkeyed (no state.audit.key_ref): this detects accidental \
             corruption and edits that did not recompute the hashes, not a writer with database \
             access who recomputes the chain"
        );
    }
    if let Some(an) = &audit.anchors {
        match FileAnchorSink::latest(&an.path) {
            Ok(latest) => match store.check_audit_anchors(&latest).await {
                Ok(problems) if problems.is_empty() => println!(
                    "audit anchors {}: {} chain head(s) match",
                    an.path.display(),
                    latest.len()
                ),
                Ok(problems) => {
                    broken = true;
                    for p in problems {
                        println!(
                            "audit anchors: tenant {} does NOT match its exported anchor at seq \
                             {}: {:?}: {}",
                            p.tenant, p.seq, p.kind, p.detail
                        );
                    }
                }
                Err(e) => {
                    eprintln!("error: checking the audit anchors: {e}");
                    code = EXIT_FAILURE;
                }
            },
            Err(e) => {
                broken = true;
                println!("audit anchors {}: unreadable: {e}", an.path.display());
            }
        }
    }
    match store.storage_status().await {
        Ok(s) => {
            let d = &s.database;
            println!(
                "storage: database file {} bytes ({} live, {} free pages, auto_vacuum {}), quota \
                 level {:?}",
                d.file_bytes, d.live_bytes, d.freelist_count, d.auto_vacuum, s.level
            );
            for p in &s.problems {
                println!(
                    "  {:?} limit: {:?} uses {} bytes (limit {})",
                    p.level, p.scope, p.used, p.limit
                );
            }
        }
        Err(e) => eprintln!("warning: storage usage could not be measured: {e}"),
    }
    store.close().await;
    if code == EXIT_OK && broken {
        EXIT_AUDIT_BROKEN
    } else {
        code
    }
}
