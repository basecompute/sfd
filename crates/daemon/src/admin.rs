//! Administrative CLI commands: users, service tokens, configuration adopt/export.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use sfd_api::auth::password::{PasswordHasher, check_policy};
use sfd_api::auth::secrets::{SERVICE_TOKEN_PREFIX, hash_secret, new_secret};
use sfd_contracts::SharedClock;
use sfd_contracts::canonical::canonical_json;
use sfd_state::{
    ConfigRevisions, NewConfigRevision, NewServiceToken, ServiceTokens, Store, TokenScope, Users,
};

use crate::cli::{EXIT_CONFIG, EXIT_FAILURE, EXIT_OK, EXIT_USAGE, load_or_report};
use crate::ops::EXIT_NOT_FOUND;

fn whoami() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "operator".into())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

async fn open(
    path: &Path,
    clock: SharedClock,
    create: bool,
) -> Result<(crate::config::LoadedConfig, Store, sfd_contracts::TenantId), u8> {
    let loaded = load_or_report(path)?;
    let c = &loaded.config;
    let tenant = c.tenant().map_err(|e| {
        eprintln!("error: {e}");
        EXIT_CONFIG
    })?;
    if !create && !c.state.path.is_file() {
        eprintln!(
            "error: no state database at {} (has the daemon run with this configuration?)",
            c.state.path.display()
        );
        return Err(EXIT_FAILURE);
    }
    if create {
        let _ = std::fs::create_dir_all(c.data_dir());
    }
    let store = crate::state_care::open_store(c, clock).await.map_err(|e| {
        eprintln!("error: {e}");
        EXIT_FAILURE
    })?;
    Ok((loaded, store, tenant))
}

fn read_password() -> Result<String, String> {
    if std::io::stdin().is_terminal() {
        let a = rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?;
        let b = rpassword::prompt_password("Repeat password: ").map_err(|e| e.to_string())?;
        if a != b {
            return Err("the passwords differ".into());
        }
        Ok(a)
    } else {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }
}

/// Creates the first administrator (offline alternative to web setup).
pub async fn users_create_admin(path: &Path, clock: SharedClock, username: &str) -> u8 {
    let password = match read_password() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: cannot read the password: {e}");
            return EXIT_USAGE;
        }
    };
    create_admin(path, clock, username, &password).await
}

pub fn users_setup_token(path: &Path) -> u8 {
    use std::io::Read;
    let loaded = match load_or_report(path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let file = crate::api::setup_token_path(&loaded.config);
    let mut text = String::new();
    let read = std::fs::File::open(&file).and_then(|f| f.take(4096).read_to_string(&mut text));
    match read {
        Ok(_) if !text.trim().is_empty() => {
            println!("{}", text.trim());
            EXIT_OK
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("error: {}: {e}", file.display());
            EXIT_FAILURE
        }
        _ => {
            eprintln!(
                "error: no setup token at {}: setup is complete (a user exists), \
                 web.setup_token configures the token, or the daemon has not started since; \
                 start the daemon, or create the first administrator with `sfd users \
                 create-admin`",
                file.display()
            );
            EXIT_NOT_FOUND
        }
    }
}

pub(crate) async fn create_admin(
    path: &Path,
    clock: SharedClock,
    username: &str,
    password: &str,
) -> u8 {
    if let Err(e) = check_policy(password, username) {
        eprintln!("error: {}", e.message);
        return EXIT_USAGE;
    }
    let (loaded, store, tenant) = match open(path, clock, true).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    let params = loaded
        .config
        .web
        .password
        .and_then(|p| sfd_api::PasswordParams::new(p.memory_kib, p.iterations, p.parallelism).ok())
        .unwrap_or_default();
    let hash = match PasswordHasher::new(params).hash(password).await {
        Ok(h) => h,
        Err(e) => {
            store.close().await;
            eprintln!("error: hashing failed: {}", e.message);
            return EXIT_FAILURE;
        }
    };
    let r = async {
        let mut tx = store.begin_write_as("cli.admin").await?;
        let u = Users::create_initial_administrator(&mut tx, &tenant, username, &hash).await?;
        tx.commit().await?;
        Ok::<_, sfd_state::StateError>(u)
    }
    .await;
    store.close().await;
    match r {
        Ok(u) => {
            println!("created administrator {} ({})", u.username, u.user_id);
            EXIT_OK
        }
        Err(sfd_state::StateError::SetupAlreadyDone) => {
            eprintln!(
                "error: users already exist; create further users in the dashboard or with the \
                 API as an administrator"
            );
            EXIT_NOT_FOUND
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

fn parse_scope(s: &str) -> Option<TokenScope> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
}

/// Issues a service token; prints its secret once.
pub const TOKEN_DEFAULT_DAYS: u32 = 90;
/// Longest lifetime `--expires-days` accepts (the API's maximum).
pub const TOKEN_MAX_DAYS: u32 = 730;

/// `sfd tokens create`.
#[allow(clippy::too_many_arguments)]
pub async fn tokens_create(
    path: &Path,
    clock: SharedClock,
    name: &str,
    scopes: &[String],
    expires_days: Option<u32>,
    sources: &[String],
    never_expires: bool,
) -> u8 {
    let mut set = std::collections::BTreeSet::new();
    for s in scopes {
        match parse_scope(s) {
            Some(x) => {
                set.insert(x);
            }
            None => {
                eprintln!(
                    "error: unknown scope {s:?} (ingest, read_findings, read_all, operate, admin, metrics)"
                );
                return EXIT_USAGE;
            }
        }
    }
    if set.is_empty() {
        eprintln!("error: at least one --scope is required");
        return EXIT_USAGE;
    }
    let ingest = set.contains(&sfd_state::TokenScope::Ingest);
    match (ingest, sources.is_empty()) {
        (true, true) => {
            eprintln!(
                "error: an ingest token must be bound to the sources it may push to: add \
                 --source <source id> (repeatable)"
            );
            return EXIT_USAGE;
        }
        (false, false) => {
            eprintln!("error: --source applies to tokens with the ingest scope only");
            return EXIT_USAGE;
        }
        _ => {}
    }
    if sources.len() > 64
        || sources
            .iter()
            .any(|s| sfd_contracts::SourceId::new(s.clone()).is_err())
    {
        eprintln!("error: --source: 1-64 valid source ids");
        return EXIT_USAGE;
    }
    if never_expires && expires_days.is_some() {
        eprintln!("error: --never-expires and --expires-days exclude each other");
        return EXIT_USAGE;
    }
    let days = expires_days.unwrap_or(TOKEN_DEFAULT_DAYS);
    if !never_expires && (days == 0 || days > TOKEN_MAX_DAYS) {
        eprintln!("error: --expires-days must be 1-{TOKEN_MAX_DAYS}");
        return EXIT_USAGE;
    }
    let (loaded, store, tenant) = match open(path, clock.clone(), false).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    for s in sources {
        if !loaded.config.sources.iter().any(|c| &c.id == s) {
            eprintln!("warning: source {s:?} is not in the active configuration");
        }
    }
    let secret = new_secret(SERVICE_TOKEN_PREFIX);
    let new = NewServiceToken {
        name: name.to_owned(),
        token_hash: hash_secret(&secret),
        scopes: set,
        expires_at: (!never_expires).then(|| clock.now() + chrono::Duration::days(i64::from(days))),
    };
    let actor = format!("cli:{}", whoami());
    let r = async {
        let mut tx = store.begin_write_as("cli.admin").await?;
        let t = if ingest {
            ServiceTokens::create_bound(&mut tx, &tenant, &new, &actor, sources).await?
        } else {
            ServiceTokens::create(&mut tx, &tenant, &new, &actor).await?
        };
        if never_expires {
            sfd_state::AuditLog::append(
                &mut tx,
                &tenant,
                sfd_state::NewAuditRecord::new(
                    actor.clone(),
                    "token.created_without_expiry",
                    format!("token/{}", t.token_id),
                    serde_json::json!({"note": "created on the command line with --never-expires"}),
                ),
            )
            .await?;
        }
        tx.commit().await?;
        Ok::<_, sfd_state::StateError>(t)
    }
    .await;
    store.close().await;
    match r {
        Ok(t) => {
            println!("token id: {}", t.token_id);
            match t.expires_at {
                Some(e) => println!(
                    "expires: {}",
                    e.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                ),
                None => println!("expires: never (--never-expires; audited)"),
            }
            if ingest {
                println!("may push to: {}", sources.join(", "));
            }
            println!("secret (shown once; store it now): {secret}");
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

pub async fn tokens_list(path: &Path, clock: SharedClock) -> u8 {
    let (_, store, tenant) = match open(path, clock, false).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    let r = async {
        let mut conn = store.read().await?;
        let page = ServiceTokens::list(&mut conn, &tenant, None, 500).await?;
        let mut details = std::collections::BTreeMap::new();
        for t in &page.items {
            if let Some(d) = ServiceTokens::details(&mut conn, &tenant, &t.token_id).await? {
                details.insert(t.token_id.clone(), d);
            }
        }
        Ok::<_, sfd_state::StateError>((page, details))
    }
    .await;
    store.close().await;
    match r {
        Ok((page, details)) => {
            for t in page.items.iter().filter(|t| {
                t.revoked_at.is_none() && t.scopes.contains(&sfd_state::TokenScope::Ingest)
            }) {
                let d = details.get(&t.token_id);
                if d.is_none_or(|d| d.source_ids.is_none()) {
                    eprintln!(
                        "WARNING: ingest token {} ({}) is not bound to any source{}: it may push \
                         to every push source. Bind it (PUT /v1/tokens/{}/sources) or revoke it \
                         and create a bound one (`sfd tokens create --scope ingest --source ID`)",
                        t.token_id,
                        t.name,
                        if d.is_some_and(|d| d.legacy_unbound) {
                            " (created before source binding)"
                        } else {
                            ""
                        },
                        t.token_id
                    );
                }
            }
            println!("ID\tNAME\tSCOPES\tSOURCES\tCREATED\tEXPIRES\tREVOKED\tLAST USED");
            let ts = |t: Option<chrono::DateTime<chrono::Utc>>| {
                t.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                    .unwrap_or_else(|| "-".into())
            };
            for t in page.items {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    t.token_id,
                    t.name,
                    t.scopes
                        .iter()
                        .map(crate::config::setting_name)
                        .collect::<Vec<_>>()
                        .join(","),
                    details
                        .get(&t.token_id)
                        .and_then(|d| d.source_ids.as_ref())
                        .map(|s| s.join(","))
                        .unwrap_or_else(|| "-".into()),
                    ts(Some(t.created_at)),
                    ts(t.expires_at),
                    ts(t.revoked_at),
                    ts(t.last_used_at)
                );
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

pub async fn tokens_revoke(path: &Path, clock: SharedClock, id: &str) -> u8 {
    let (_, store, tenant) = match open(path, clock, false).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    let r = async {
        let mut tx = store.begin_write_as("cli.admin").await?;
        let done =
            ServiceTokens::revoke(&mut tx, &tenant, id, &format!("cli:{}", whoami())).await?;
        tx.commit().await?;
        Ok::<_, sfd_state::StateError>(done)
    }
    .await;
    store.close().await;
    match r {
        Ok(true) => {
            println!("revoked {id}");
            EXIT_OK
        }
        Ok(false) => {
            eprintln!("error: no active token {id}");
            EXIT_NOT_FOUND
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

/// Commits the configuration file as a new revision (the file becomes authoritative again).
pub async fn config_adopt_file(path: &Path, clock: SharedClock, confirm_widening: bool) -> u8 {
    let (loaded, store, tenant) = match open(path, clock, true).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    let doc = loaded.config.to_document();
    let r = async {
        let mut conn = store.read().await?;
        let cur = ConfigRevisions::current(&mut conn, &tenant).await?;
        drop(conn);
        if let Some(c) = &cur
            && canonical_json(&c.document) == canonical_json(&doc)
            && c.summary.author.starts_with("file:")
        {
            return Ok(Ok(None));
        }
        // Widening against the active revision: listed, and refused unless confirmed; audited once
        // committed.
        let widened = cur
            .as_ref()
            .map(|c| crate::widening::widening(&c.document, &doc))
            .unwrap_or_default();
        if !widened.is_empty() && !confirm_widening {
            return Ok(Err(widened));
        }
        let validator = crate::daemon::validate_document;
        let rev = store
            .commit_config(
                &tenant,
                NewConfigRevision {
                    base_revision: cur.map(|c| c.summary.revision),
                    document: doc,
                    author: loaded.author(),
                    comment: format!("adopted with `sfd config adopt-file` by {}", whoami()),
                },
                &validator,
            )
            .await?;
        if !widened.is_empty() {
            let mut tx = store.begin_write_as("daemon.adopt_file").await?;
            sfd_state::AuditLog::append(
                &mut tx,
                &tenant,
                sfd_state::NewAuditRecord::new(
                    format!("cli:{}", whoami()),
                    "config.egress_widened",
                    format!("config/revision/{}", rev.summary.revision),
                    serde_json::json!({"via": "sfd config adopt-file", "widening": widened}),
                ),
            )
            .await?;
            tx.commit().await?;
        }
        Ok::<_, sfd_state::StateError>(Ok(Some(rev.summary.revision)))
    }
    .await;
    store.close().await;
    match r {
        Ok(Err(widened)) => {
            eprintln!("error: adopting the file widens egress or inference:");
            for w in &widened {
                eprintln!("  - {} ({}): {}", w.kind, w.id, w.description);
            }
            eprintln!("repeat with --confirm-egress-widening to adopt it");
            EXIT_CONFIG
        }
        Ok(Ok(None)) => {
            println!("the file is already the active configuration");
            EXIT_OK
        }
        Ok(Ok(Some(rev))) => {
            println!(
                "committed the file as revision {rev}; a running daemon uses it from its next \
                 restart (or apply the change through the API to activate it now)"
            );
            EXIT_OK
        }
        Err(sfd_state::StateError::InvalidConfig(v)) => {
            eprintln!("error: {v}");
            EXIT_CONFIG
        }
        Err(e) => {
            eprintln!("error: {e}");
            EXIT_FAILURE
        }
    }
}

/// Writes the active revision as YAML to `output` (or stdout).
pub async fn config_export(path: &Path, clock: SharedClock, output: Option<&PathBuf>) -> u8 {
    let (_, store, tenant) = match open(path, clock, false).await {
        Ok(x) => x,
        Err(c) => return c,
    };
    let r = async {
        let mut conn = store.read().await?;
        ConfigRevisions::current(&mut conn, &tenant).await
    }
    .await;
    store.close().await;
    let cur = match r {
        Ok(Some(c)) => c,
        Ok(None) => {
            eprintln!("error: no configuration revision yet");
            return EXIT_NOT_FOUND;
        }
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let yaml = match yaml_serde::to_string(&cur.document) {
        Ok(y) => y,
        Err(e) => {
            eprintln!("error: {e}");
            return EXIT_FAILURE;
        }
    };
    let text = format!(
        "# Active configuration revision {} (by {}, {}). Paths are absolute and defaults are \
         expanded.\n{yaml}",
        cur.summary.revision,
        cur.summary.author,
        cur.summary
            .created_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    match output {
        None => {
            let _ = std::io::stdout().write_all(text.as_bytes());
            EXIT_OK
        }
        Some(p) => match std::fs::write(p, text) {
            Ok(()) => {
                println!("wrote revision {} to {}", cur.summary.revision, p.display());
                EXIT_OK
            }
            Err(e) => {
                eprintln!("error: {}: {e}", p.display());
                EXIT_FAILURE
            }
        },
    }
}
