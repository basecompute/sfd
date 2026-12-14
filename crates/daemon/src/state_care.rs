use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sfd_api::control::{MetricFamily, MetricKind, MetricSample};
use sfd_contracts::{SharedClock, TenantId};
use sfd_state::{
    AuditKey, AuditProblem, AuditVerifyOptions, BackupManifest, BackupOptions, DataClass,
    Durability, ExternalPass, ExternalRetention, FileAnchorSink, KvState, QuotaScope, ReadConn,
    ReclaimOptions, RetentionEngine, StorageLevel, Store, StoreOptions, TelemetrySnapshot, WriteTx,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::{DaemonConfig, DurabilitySetting};
use crate::health::{HealthProblem, HealthSnapshot, ProblemSeverity as S, prob};
use crate::maintenance::SharedMaintenance;
use crate::state_config::BackupConfig;

pub const BACKUP_PREFIX: &str = "sfd-backup-";

pub async fn audit_keys(c: &DaemonConfig) -> Result<(Option<AuditKey>, Vec<AuditKey>), String> {
    let Some(a) = &c.state.audit else {
        return Ok((None, Vec::new()));
    };
    let Some(current) = &a.key_ref else {
        return Ok((None, Vec::new()));
    };
    let resolver = crate::wiring::secret_resolver(c);
    let use_ = sfd_connectors::secret::SecretUse::new("state", "audit", None);
    let missing = c.missing_grants();
    let resolve = |id: String, reference: String| {
        let resolver = resolver.clone();
        let use_ = use_.clone();
        let ungranted = missing
            .iter()
            .any(|m| m.secret == reference && m.consumer == "state:audit");
        async move {
            let why = |e: String| key_unavailable(&reference, ungranted, &e);
            let r = sfd_connectors::SecretRef::parse(&reference).map_err(|e| why(e.to_string()))?;
            let v = resolver
                .resolve_for(&r, &use_)
                .await
                .map_err(|e| why(e.to_string()))?;
            AuditKey::new(id, v.expose().to_vec()).map_err(|e| why(e.to_string()))
        }
    };
    let key = resolve(a.key_id().to_owned(), current.clone()).await?;
    let mut previous = Vec::new();
    for k in &a.previous_keys {
        previous.push(resolve(k.key_id.clone(), k.key_ref.clone()).await?);
    }
    Ok((Some(key), previous))
}

fn key_unavailable(reference: &str, ungranted: bool, error: &str) -> String {
    if ungranted {
        format!(
            "the audit key {reference} (state.audit) is not granted to consumer state:audit; \
             add under `secrets.grants` in the configuration file:\n  - {{secret: {reference}, \
             consumers: [state:audit]}}\n({error})"
        )
    } else {
        format!(
            "the audit key {reference} (state.audit, consumer state:audit) cannot be read: \
             {error}"
        )
    }
}

pub async fn store_options(c: &DaemonConfig) -> Result<StoreOptions, String> {
    let (audit_key, audit_previous_keys) = audit_keys(c).await?;
    let d = StoreOptions::default();
    Ok(StoreOptions {
        durability: match c.state.durability {
            DurabilitySetting::Full => Durability::Full,
            DurabilitySetting::Normal => Durability::Normal,
        },
        full_fsync: c.state.full_fsync,
        telemetry: c.state.maintenance.telemetry_options(),
        wal_size_limit: c.state.wal_size_limit.or(d.wal_size_limit),
        storage_quotas: c.storage.quotas(),
        audit_key,
        audit_previous_keys,
        ..d
    })
}

pub async fn store_options_without_key_if_unavailable(
    c: &DaemonConfig,
) -> (StoreOptions, Option<String>) {
    match store_options(c).await {
        Ok(o) => (o, None),
        Err(why) => {
            let mut keyless = c.clone();
            keyless.state.audit = None;
            match store_options(&keyless).await {
                Ok(o) => (o, Some(why)),
                Err(e) => (StoreOptions::default(), Some(format!("{why}; {e}"))),
            }
        }
    }
}

pub async fn open_store(c: &DaemonConfig, clock: SharedClock) -> Result<Store, String> {
    let opts = store_options(c).await?;
    Store::open_with(&c.state.path, clock, opts)
        .await
        .map_err(|e| format!("cannot open {}: {e}", c.state.path.display()))
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = sfd_state::Result<T>> + Send + 'a>>;

struct EntityState {
    horizon: Duration,
    activity: sfd_core::EntityActivity,
    by_write_time: bool,
}

impl ExternalRetention for EntityState {
    fn name(&self) -> &str {
        "entity_state"
    }

    fn horizon(&self) -> Duration {
        self.horizon
    }

    fn pass<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        tenant: &'a TenantId,
        cutoff: DateTime<Utc>,
        after: Option<String>,
        limit: u32,
    ) -> BoxFut<'a, ExternalPass> {
        Box::pin(async move {
            let p = if self.by_write_time {
                self.activity
                    .expire_by_write_time(tx, tenant, cutoff, after.as_deref(), limit)
                    .await?
            } else {
                self.activity
                    .expire(tx, tenant, cutoff, after.as_deref(), limit)
                    .await?
            };
            Ok(ExternalPass {
                deleted: p.deleted,
                next_after: p.next_after,
            })
        })
    }

    fn count<'a>(
        &'a self,
        db: &'a mut ReadConn,
        tenant: &'a TenantId,
        cutoff: DateTime<Utc>,
        cap: u32,
    ) -> BoxFut<'a, Option<u64>> {
        Box::pin(async move {
            let mut n = 0u64;
            let mut after: Option<String> = None;
            loop {
                let page = KvState::scan(
                    db,
                    tenant,
                    self.activity.namespace(),
                    "",
                    after.as_deref(),
                    1000,
                )
                .await?;
                for e in &page.entries {
                    let due = if self.by_write_time {
                        e.updated_at < cutoff
                    } else {
                        let r = sfd_core::EntityActivityRecord::decode(&e.value)?;
                        r.last_seen.is_none_or(|t| t < cutoff)
                    };
                    if due {
                        n += 1;
                    }
                }
                if n >= u64::from(cap) {
                    return Ok(Some(u64::from(cap)));
                }
                match page.next_after {
                    Some(a) => after = Some(a),
                    None => return Ok(Some(n)),
                }
            }
        })
    }
}

/// The retention engine of `c` (`retention:`, with `entity_state` registered).
pub fn engine(c: &DaemonConfig) -> Result<RetentionEngine, String> {
    let r = &c.retention;
    let mut e = RetentionEngine::new(r.policies(c.stream.events.max_age.get()), r.budget())
        .map_err(|e| format!("retention: {e}"))?
        .with_max_rows_per_run(r.max_rows_per_run())
        .age_by_write_time(r.age_by_write_time());
    if let Some(h) = r.entity_state() {
        e = e
            .with_external(Arc::new(EntityState {
                horizon: h,
                activity: sfd_core::EntityActivity::new(),
                by_write_time: r.age_by_write_time(),
            }))
            .map_err(|e| format!("retention: {e}"))?;
    }
    Ok(e)
}

/// Retention as run by this process.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RetentionStatus {
    pub enabled: bool,
    pub every_secs: u64,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_complete: Option<bool>,
    pub deleted_total: BTreeMap<String, u64>,
    pub backlog: BTreeMap<String, u64>,
    pub incomplete_runs: u32,
    pub failures: u32,
    pub failures_total: u64,
    pub last_error: Option<String>,
    pub runs: u64,
    pub last_run_deleted: u64,
    pub max_run_deleted: u64,
    pub plan_at_start: BTreeMap<String, u64>,
    pub first_run_on_store: Option<bool>,
    pub plan_error: Option<String>,
}

/// Scheduled backups.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct BackupStatus {
    pub directory: PathBuf,
    pub every_secs: u64,
    pub keep: u32,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_path: Option<PathBuf>,
    pub last_database_bytes: Option<u64>,
    pub failures: u32,
    pub failures_total: u64,
    pub last_error: Option<String>,
    pub overdue: Option<String>,
}

/// Audit-chain integrity beyond the periodic verification (kept in the store's telemetry).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AuditStatus {
    pub keyed: bool,
    pub key_id: Option<String>,
    pub verify_error: Option<String>,
    pub anchors_path: Option<PathBuf>,
    pub anchor_problems: Vec<AuditProblem>,
    pub anchor_check_error: Option<String>,
    pub last_export_at: Option<DateTime<Utc>>,
    pub last_export_error: Option<String>,
    pub export_suspended: Option<String>,
}

/// Free-page reclamation.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ReclaimStatus {
    pub last_at: Option<DateTime<Utc>>,
    pub free_pages_after: u64,
    pub reclaimed_pages_total: u64,
    pub note: Option<String>,
}

/// Everything [`run`] reports (kept in [`crate::maintenance::MaintenanceState`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CareStatus {
    pub retention: RetentionStatus,
    pub storage_error: Option<String>,
    pub reclaim: ReclaimStatus,
    pub backup: Option<BackupStatus>,
    pub audit: AuditStatus,
}

/// What [`run`] does, built by [`start`].
pub struct CarePlan {
    retention: Option<(RetentionEngine, Duration, Duration)>,
    storage_check: Duration,
    reclaim: Option<(Duration, Duration)>,
    backup: Option<(BackupConfig, PathBuf)>,
    audit_verify: Duration,
    anchors: Option<(FileAnchorSink, Duration)>,
}

pub async fn start(
    store: &Store,
    file: &DaemonConfig,
    active: &DaemonConfig,
    state: &SharedMaintenance,
) -> Result<CarePlan, String> {
    store
        .set_storage_quotas(active.storage.quotas())
        .map_err(|e| format!("storage: {e}"))?;
    let mut st = CareStatus::default();
    let r = &active.retention;
    st.retention.enabled = r.enabled();
    st.retention.every_secs = r.every().as_secs();
    let retention = if r.enabled() {
        Some((engine(active)?, r.every(), r.start_delay()))
    } else {
        None
    };
    let data_dir = file.data_dir();
    let backup = file.state.backup.clone().map(|b| {
        // An untrusted directory is reported at once and its entries are not believed: the schedule
        // then tries, and fails, visibly.
        let trusted = crate::fsperm::check_private_dir(&b.directory, "the backup directory");
        st.backup = Some(BackupStatus {
            directory: b.directory.clone(),
            every_secs: b.every.get().as_secs(),
            keep: b.keep,
            last_success_at: match &trusted {
                Ok(()) => newest_backup(&b.directory, store.clock().now()).map(|(_, t)| t),
                Err(_) => None,
            },
            failures: u32::from(trusted.is_err()),
            failures_total: u64::from(trusted.is_err()),
            last_error: trusted.err(),
            ..Default::default()
        });
        (b, data_dir.clone())
    });
    let audit = file.state.audit.clone().unwrap_or_default();
    st.audit.keyed = audit.key_ref.is_some();
    st.audit.key_id = audit.key_ref.as_ref().map(|_| audit.key_id().to_owned());
    let anchors = match &audit.anchors {
        None => None,
        Some(an) => {
            let sink = FileAnchorSink::new(&an.path, &data_dir)
                .map_err(|e| format!("state.audit.anchors.path {}: {e}", an.path.display()))?;
            st.audit.anchors_path = Some(an.path.clone());
            match FileAnchorSink::latest(&an.path) {
                Ok(latest) => match store.check_audit_anchors(&latest).await {
                    Ok(problems) => {
                        for p in &problems {
                            tracing::error!(tenant = %p.tenant, seq = p.seq, kind = ?p.kind,
                                anchors = %an.path.display(),
                                "audit chain does not match its exported anchor: {}", p.detail);
                        }
                        if !problems.is_empty() {
                            st.audit.export_suspended =
                                Some("the chain does not match the exported anchors".into());
                        } else if !latest.is_empty() {
                            tracing::info!(anchors = latest.len(), path = %an.path.display(),
                                "audit chain matches its exported anchors");
                        }
                        st.audit.anchor_problems = problems;
                    }
                    Err(e) => {
                        st.audit.anchor_check_error = Some(e.to_string());
                        st.audit.export_suspended = Some("the anchor check failed".into());
                    }
                },
                Err(e) => {
                    st.audit.anchor_check_error = Some(format!("{}: {e}", an.path.display()));
                    st.audit.export_suspended = Some("the anchor file cannot be read".into());
                }
            }
            Some((sink, an.every()))
        }
    };
    state.lock().unwrap_or_else(|e| e.into_inner()).care = st;
    let s = &active.storage;
    Ok(CarePlan {
        retention,
        storage_check: s.check_every(),
        reclaim: s.reclaim_every().map(|e| (e, s.reclaim_max())),
        backup,
        audit_verify: audit.verify_every(),
        anchors,
    })
}

fn with_care(state: &SharedMaintenance, f: impl FnOnce(&mut CareStatus)) {
    f(&mut state.lock().unwrap_or_else(|e| e.into_inner()).care);
}

async fn or_stop<F: Future>(stop: &CancellationToken, f: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        v = f => Some(v),
    }
}

/// The schedule (until `stop`); exports the audit anchors once more at the end.
pub async fn run(store: Store, plan: CarePlan, state: SharedMaintenance, stop: CancellationToken) {
    let t0 = Instant::now();
    let mut next_storage = t0;
    let mut next_reclaim = plan.reclaim.map(|(e, _)| t0 + e);
    let mut next_retention = plan.retention.as_ref().map(|(_, _, d)| t0 + *d);
    let mut next_verify = t0;
    let mut full_verify = true;
    let mut next_export = plan.anchors.as_ref().map(|_| t0);
    let mut next_backup = plan.backup.as_ref().map(|_| t0);
    if let Some((engine, every, delay)) = &plan.retention
        && or_stop(
            &stop,
            send_boxed(plan_at_start(&store, engine, *every, *delay, &state)),
        )
        .await
        .is_none()
    {
        return;
    }
    loop {
        let now = Instant::now();
        if now >= next_storage {
            next_storage = now + plan.storage_check;
            match or_stop(&stop, send_boxed(store.storage_status())).await {
                None => break,
                Some(Ok(_)) => with_care(&state, |c| c.storage_error = None),
                Some(Err(e)) => with_care(&state, |c| c.storage_error = Some(e.to_string())),
            }
        }
        if next_verify <= now {
            let opts = AuditVerifyOptions {
                full: full_verify,
                ..AuditVerifyOptions::default()
            };
            match or_stop(&stop, send_boxed(store.verify_audit_all(&opts))).await {
                None => break,
                Some(Ok(reports)) => {
                    full_verify = false;
                    let problem = reports.iter().find_map(|r| r.problem.clone());
                    let incomplete = reports.iter().any(|r| !r.complete);
                    next_verify = now
                        + if incomplete && problem.is_none() {
                            Duration::from_secs(1)
                        } else {
                            plan.audit_verify
                        };
                    with_care(&state, |c| {
                        c.audit.verify_error = None;
                        if let Some(p) = problem
                            && c.audit.export_suspended.is_none()
                        {
                            c.audit.export_suspended = Some(format!(
                                "the audit chain of tenant {} failed verification",
                                p.tenant
                            ));
                        }
                    });
                }
                Some(Err(e)) => {
                    next_verify = now + plan.audit_verify;
                    with_care(&state, |c| c.audit.verify_error = Some(e.to_string()));
                }
            }
        }
        if let (Some(at), Some((sink, every))) = (next_export, &plan.anchors)
            && at <= now
        {
            next_export = Some(now + *every);
            if or_stop(&stop, export_anchors(&store, sink, &state))
                .await
                .is_none()
            {
                break;
            }
        }
        if let (Some(at), Some((engine, every, _))) = (next_retention, &plan.retention)
            && at <= now
        {
            next_retention = Some(now + *every);
            match or_stop(&stop, send_boxed(engine.run_all(&store))).await {
                None => break,
                Some(r) => {
                    record_retention(&store, &state, r);
                    if with_status(&state, |c| c.retention.last_complete == Some(false)) {
                        next_retention = Some(now + (*every).min(Duration::from_secs(60)));
                    }
                }
            }
        }
        if let (Some(at), Some((every, max))) = (next_reclaim, plan.reclaim)
            && at <= now
        {
            next_reclaim = Some(now + every);
            let opts = ReclaimOptions {
                max_duration: max,
                ..ReclaimOptions::default()
            };
            match or_stop(&stop, send_boxed(store.reclaim_free_pages(opts))).await {
                None => break,
                Some(Ok(r)) => {
                    let at = store.clock().now();
                    with_care(&state, |c| {
                        c.reclaim.last_at = Some(at);
                        c.reclaim.free_pages_after = r.free_pages_after;
                        c.reclaim.reclaimed_pages_total +=
                            r.free_pages_before.saturating_sub(r.free_pages_after);
                        c.reclaim.note = r.note.clone();
                    });
                }
                Some(Err(e)) => tracing::warn!(error = %e, "reclaiming free pages failed"),
            }
        }
        if let (Some(at), Some((b, data_dir))) = (next_backup, &plan.backup)
            && at <= now
        {
            let wall = store.clock().now();
            let every = chrono::Duration::from_std(b.every.get()).unwrap_or(chrono::TimeDelta::MAX);
            let last = with_status(&state, |c| {
                c.backup.as_ref().and_then(|b| b.last_success_at)
            });
            if last.is_none_or(|t| wall - t >= every) {
                match or_stop(&stop, send_boxed(scheduled_backup(&store, b, data_dir))).await {
                    None => break,
                    Some(Ok((path, bytes, created))) => {
                        tracing::info!(path = %path.display(), bytes, "scheduled backup written");
                        next_backup = Some(now + Duration::from_secs(1));
                        with_care(&state, |c| {
                            if let Some(s) = &mut c.backup {
                                s.last_success_at = Some(created);
                                s.last_path = Some(path);
                                s.last_database_bytes = Some(bytes);
                                s.failures = 0;
                                s.last_error = None;
                            }
                        });
                    }
                    Some(Err(e)) => {
                        tracing::error!(error = %e, directory = %b.directory.display(),
                            "scheduled backup failed");
                        next_backup = Some(now + b.every.get().min(Duration::from_secs(300)));
                        with_care(&state, |c| {
                            if let Some(s) = &mut c.backup {
                                s.failures += 1;
                                s.failures_total += 1;
                                s.last_error = Some(e);
                            }
                        });
                    }
                }
            } else {
                next_backup = Some(now + Duration::from_secs(1));
            }
            let started =
                store.clock().now() - chrono::Duration::from_std(t0.elapsed()).unwrap_or_default();
            with_care(&state, |c| {
                if let Some(s) = &mut c.backup {
                    let since = s.last_success_at.unwrap_or(started);
                    let limit = every.checked_mul(2).unwrap_or(chrono::TimeDelta::MAX);
                    s.overdue = (wall - since > limit).then(|| {
                        format!(
                            "no successful backup since {} (state.backup.every is {})",
                            since.to_rfc3339(),
                            b.every
                        )
                    });
                }
            });
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    if let Some((sink, _)) = &plan.anchors {
        export_anchors(&store, sink, &state).await;
    }
}

fn with_status<T>(state: &SharedMaintenance, f: impl FnOnce(&CareStatus) -> T) -> T {
    f(&state.lock().unwrap_or_else(|e| e.into_inner()).care)
}

fn send_boxed<'a, T>(
    f: impl std::future::Future<Output = T> + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(f)
}

/// Exports the chain heads (a short read plus an fsynced append) unless export is suspended.
fn export_anchors<'a>(
    store: &'a Store,
    sink: &'a FileAnchorSink,
    state: &'a SharedMaintenance,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    send_boxed(async move {
        if with_status(state, |c| c.audit.export_suspended.is_some()) {
            return;
        }
        let r = send_boxed(store.export_audit_anchors(sink)).await;
        let at = store.clock().now();
        with_care(state, |c| match r {
            Ok(_) => {
                c.audit.last_export_at = Some(at);
                c.audit.last_export_error = None;
            }
            Err(e) => {
                tracing::error!(error = %e, path = %sink.path().display(),
                    "exporting audit anchors failed");
                c.audit.last_export_error = Some(e.to_string());
            }
        });
    })
}

async fn plan_at_start(
    store: &Store,
    engine: &RetentionEngine,
    every: Duration,
    delay: Duration,
    state: &SharedMaintenance,
) {
    let result = async {
        let mut plan: BTreeMap<String, u64> = BTreeMap::new();
        let mut first = true;
        for t in sfd_state::retention::tenants(store).await? {
            if !RetentionEngine::status(store, &t).await?.is_empty() {
                first = false;
            }
            let r = engine.dry_run(store, &t).await?;
            for k in &r.classes {
                *plan.entry(k.class.as_str().to_owned()).or_default() += k.deleted;
            }
            for e in &r.external {
                *plan.entry(e.name.clone()).or_default() += e.due.unwrap_or(0);
            }
        }
        Ok::<_, sfd_state::StateError>((plan, first))
    }
    .await;
    match result {
        Ok((plan, first)) => {
            let total: u64 = plan.values().sum();
            let list: Vec<String> = plan
                .iter()
                .filter(|(_, n)| **n > 0)
                .map(|(k, n)| format!("{k} {n}"))
                .collect();
            let msg = format!(
                "retention plan at start (dry run): the {} run in {} would delete {total} rows                  ({}); each run is bounded by retention.budget.max_run and continues in later                  runs, then every {}",
                if first {
                    "FIRST run on this store"
                } else {
                    "next"
                },
                crate::config::DurationSetting(delay),
                if list.is_empty() {
                    "nothing".to_owned()
                } else {
                    list.join(", ")
                },
                crate::config::DurationSetting(every),
            );
            if first && total > 0 {
                tracing::warn!(total, "{msg}");
            } else {
                tracing::info!(total, "{msg}");
            }
            with_care(state, |c| {
                c.retention.plan_at_start = plan;
                c.retention.first_run_on_store = Some(first);
                c.retention.plan_error = None;
            });
        }
        Err(e) => {
            tracing::warn!(error = %e, "retention plan at start (dry run) failed");
            with_care(state, |c| c.retention.plan_error = Some(e.to_string()));
        }
    }
}

fn record_retention(
    store: &Store,
    state: &SharedMaintenance,
    r: sfd_state::Result<Vec<sfd_state::RetentionReport>>,
) {
    let at = store.clock().now();
    with_care(state, |c| {
        let s = &mut c.retention;
        s.last_run_at = Some(at);
        match r {
            Ok(reports) => {
                s.failures = 0;
                s.last_error = None;
                s.backlog.clear();
                let mut complete = true;
                for rep in &reports {
                    complete &= rep.complete;
                    for k in &rep.classes {
                        *s.deleted_total
                            .entry(k.class.as_str().to_owned())
                            .or_default() += k.deleted;
                        if k.backlog > 0 {
                            *s.backlog.entry(k.class.as_str().to_owned()).or_default() += k.backlog;
                        }
                    }
                    for e in &rep.external {
                        *s.deleted_total.entry(e.name.clone()).or_default() += e.deleted;
                        if !e.complete {
                            *s.backlog.entry(e.name.clone()).or_default() += e.due.unwrap_or(0);
                        }
                    }
                }
                let deleted: u64 = reports.iter().map(|r| r.deleted()).sum();
                s.runs += 1;
                s.last_run_deleted = deleted;
                s.max_run_deleted = s.max_run_deleted.max(deleted);
                if deleted > 0 {
                    tracing::info!(deleted, complete, "retention run");
                }
                s.last_complete = Some(complete);
                s.incomplete_runs = if complete { 0 } else { s.incomplete_runs + 1 };
            }
            Err(e) => {
                tracing::error!(error = %e, "retention run failed");
                s.failures += 1;
                s.failures_total += 1;
                s.last_error = Some(e.to_string());
            }
        }
    });
}

pub fn newest_backup(dir: &Path, now: DateTime<Utc>) -> Option<(PathBuf, DateTime<Utc>)> {
    backups(dir, now).into_iter().next()
}

/// Backups in `dir`, newest first.
pub fn backups(dir: &Path, now: DateTime<Utc>) -> Vec<(PathBuf, DateTime<Utc>)> {
    let all = all_backups(dir);
    let limit = now
        .checked_add_signed(chrono::Duration::minutes(5))
        .unwrap_or(now);
    let (future, past): (Vec<_>, Vec<_>) = all.into_iter().partition(|(_, t)| *t > limit);
    for (p, t) in &future {
        tracing::warn!(path = %p.display(), created_at = %t.to_rfc3339(),
            "ignoring a backup entry dated in the future (not counted, not pruned)");
    }
    past
}

fn all_backups(dir: &Path) -> Vec<(PathBuf, DateTime<Utc>)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(PathBuf, DateTime<Utc>)> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(BACKUP_PREFIX))
        .filter_map(|e| {
            let text =
                std::fs::read_to_string(e.path().join(sfd_state::BACKUP_MANIFEST_FILE)).ok()?;
            let m: BackupManifest = serde_json::from_str(&text).ok()?;
            Some((e.path(), m.created_at))
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    out
}

/// A new backup directory name in `dir` for `at`.
pub fn backup_target(dir: &Path, at: DateTime<Utc>) -> PathBuf {
    let base = format!("{BACKUP_PREFIX}{}", at.format("%Y%m%dT%H%M%SZ"));
    let mut p = dir.join(&base);
    let mut n = 1;
    while p.exists() {
        p = dir.join(format!("{base}-{n}"));
        n += 1;
    }
    p
}

pub fn prepare_backup_dir(dir: &Path, data_dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    crate::fsperm::check_private_dir(dir, "the backup directory")?;
    let real = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Ok(data) = data_dir.canonicalize()
        && real.starts_with(&data)
    {
        return Err(format!(
            "backup directory {} is inside the data directory {}",
            dir.display(),
            data.display()
        ));
    }
    Ok(())
}

async fn scheduled_backup(
    store: &Store,
    b: &BackupConfig,
    data_dir: &Path,
) -> Result<(PathBuf, u64, DateTime<Utc>), String> {
    prepare_backup_dir(&b.directory, data_dir)?;
    let target = backup_target(&b.directory, store.clock().now());
    let opts = BackupOptions {
        max_duration: b
            .max_duration
            .map_or(BackupOptions::default().max_duration, |d| d.get()),
        ..BackupOptions::default()
    };
    let handle = tokio::runtime::Handle::current();
    let store2 = store.clone();
    let target2 = target.clone();
    let report = tokio::task::spawn_blocking(move || {
        handle.block_on(async move { store2.backup_to(&target2, &opts).await })
    })
    .await
    .map_err(|e| format!("backup task: {e}"))?
    .map_err(|e| e.to_string())?;
    prune_backups(&b.directory, b.keep as usize, store.clock().now());
    Ok((
        report.path,
        report.manifest.database_bytes,
        report.manifest.created_at,
    ))
}

pub fn prune_backups(dir: &Path, keep: usize, now: DateTime<Utc>) {
    for (path, _) in backups(dir, now).into_iter().skip(keep) {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => tracing::info!(path = %path.display(), "removed an old backup"),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot remove an old backup")
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!(".{BACKUP_PREFIX}")) && name.contains(".partial-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// What is given up at a hard limit covering `scope`.
pub fn refused_at_hard_limit(scope: &QuotaScope) -> String {
    let what = |c: DataClass| match c {
        DataClass::RawEvents => {
            "raw-event buffering is refused (evidence relies on excerpts or reports expiry)"
                .to_owned()
        }
        DataClass::Evidence => {
            "evidence excerpts are not stored (references, hashes and expiry are kept)".to_owned()
        }
        DataClass::Usage => {
            "inference usage detail rows are not stored (the budget ledger keeps working)"
                .to_owned()
        }
        other => format!(
            "nothing is refused: {other} is never refused (shorten its retention or add disk)"
        ),
    };
    match scope {
        QuotaScope::TenantClass { class, .. } => what(*class),
        QuotaScope::TenantTotal { .. } | QuotaScope::Database => format!(
            "{}; {}; {}. Audit records, findings, observations, investigations, deliveries, \
             checkpoints, configuration, entities and key-value state are never refused",
            what(DataClass::RawEvents),
            what(DataClass::Evidence),
            what(DataClass::Usage)
        ),
    }
}

fn scope_name(scope: &QuotaScope) -> (Option<String>, String) {
    match scope {
        QuotaScope::TenantClass { tenant, class } => (
            Some(tenant.clone()),
            format!("tenant {tenant}'s {class} data"),
        ),
        QuotaScope::TenantTotal { tenant } => {
            (Some(tenant.clone()), format!("tenant {tenant}'s data"))
        }
        QuotaScope::Database => (None, "the state database".to_owned()),
    }
}

/// Health problems of storage, retention, backups and audit integrity.
pub fn problems(t: &TelemetrySnapshot, c: &CareStatus) -> Vec<HealthProblem> {
    let mut out = Vec::new();
    if let Some(s) = &t.maintenance.storage {
        for p in &s.problems {
            let (subject, name) = scope_name(&p.scope);
            match p.level {
                StorageLevel::Ok => {}
                StorageLevel::Soft => out.push(prob(
                    "store.quota",
                    S::Warning,
                    subject,
                    format!(
                        "{name} uses {} bytes, over its soft limit of {} bytes (nothing is \
                         refused yet; shorten retention or raise the limit)",
                        p.used, p.limit
                    ),
                )),
                StorageLevel::Hard => out.push(prob(
                    "store.quota",
                    S::Critical,
                    subject,
                    format!(
                        "CRITICAL: {name} uses {} bytes, at or over its HARD limit of {} bytes: \
                         {}",
                        p.used,
                        p.limit,
                        refused_at_hard_limit(&p.scope)
                    ),
                )),
            }
        }
    }
    if let Some(e) = &c.storage_error {
        out.push(prob(
            "store.quota",
            S::Warning,
            None,
            format!("storage usage could not be measured: {e}"),
        ));
    }
    let r = &c.retention;
    if r.failures > 0 {
        out.push(prob(
            "store.retention",
            S::Warning,
            None,
            format!(
                "retention failed {} time(s) in a row (records are not pruned): {}",
                r.failures,
                r.last_error.as_deref().unwrap_or("unknown error")
            ),
        ));
    }
    if r.incomplete_runs >= 3 {
        let backlog: Vec<String> = r.backlog.iter().map(|(k, n)| format!("{k} {n}")).collect();
        out.push(prob(
            "store.retention",
            S::Warning,
            None,
            format!(
                "retention is behind: {} runs in a row ended with rows still due ({}); raise \
                 retention.budget.max_run or run it more often",
                r.incomplete_runs,
                backlog.join(", ")
            ),
        ));
    }
    if let Some(b) = &c.backup {
        if let Some(e) = &b.last_error {
            out.push(prob(
                "store.backup",
                S::Warning,
                Some(b.directory.display().to_string()),
                format!(
                    "scheduled backup failed ({} time(s) in a row): {e}",
                    b.failures
                ),
            ));
        }
        if let Some(o) = &b.overdue {
            out.push(prob(
                "store.backup",
                S::Warning,
                Some(b.directory.display().to_string()),
                format!("backup overdue: {o}"),
            ));
        }
    }
    for (tenant, v) in &t.maintenance.audit {
        if let Some(p) = &v.problem {
            out.push(prob(
                "store.integrity",
                S::Critical,
                Some(tenant.clone()),
                format!(
                    "CRITICAL: the audit chain of tenant {tenant} failed verification at seq {} \
                     ({:?}): {}",
                    p.seq, p.kind, p.detail
                ),
            ));
        }
    }
    let a = &c.audit;
    let path = a
        .anchors_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    for p in &a.anchor_problems {
        out.push(prob(
            "store.integrity",
            S::Critical,
            Some(p.tenant.clone()),
            format!(
                "CRITICAL: the audit chain of tenant {} does not match its exported anchor at \
                 seq {} ({:?}: {}): records were rewritten or deleted, or an older database was \
                 restored. Anchor export is suspended; keep {path} as evidence (move it aside to \
                 accept the current chain)",
                p.tenant, p.seq, p.kind, p.detail
            ),
        ));
    }
    if let Some(e) = &a.anchor_check_error {
        out.push(prob(
            "store.integrity",
            S::Critical,
            None,
            format!("CRITICAL: the audit anchors could not be checked: {e}"),
        ));
    }
    if let Some(e) = &a.verify_error {
        out.push(prob(
            "store.integrity",
            S::Warning,
            None,
            format!("audit chain verification could not run: {e}"),
        ));
    }
    if let Some(e) = &a.last_export_error {
        out.push(prob(
            "store.integrity",
            S::Warning,
            None,
            format!("exporting audit anchors to {path} failed: {e}"),
        ));
    }
    out
}

fn fam(
    name: &str,
    help: &str,
    kind: MetricKind,
    samples: Vec<(Vec<(&str, String)>, f64)>,
) -> MetricFamily {
    MetricFamily {
        name: name.to_owned(),
        help: help.to_owned(),
        kind,
        samples: samples
            .into_iter()
            .map(|(l, v)| MetricSample {
                labels: l.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
                value: v,
            })
            .collect(),
    }
}

fn unix(t: Option<DateTime<Utc>>) -> f64 {
    t.map_or(0.0, |t| t.timestamp() as f64)
}

/// `/metrics` families of retention, storage, backups and audit integrity.
pub fn metrics(h: &HealthSnapshot) -> Vec<MetricFamily> {
    use MetricKind::{Counter, Gauge};
    let mut out = Vec::new();
    if let Some(c) = &h.state_care {
        let r = &c.retention;
        out.push(fam(
            "sfd_retention_deleted_total",
            "Rows deleted by retention since start, by data class.",
            Counter,
            r.deleted_total
                .iter()
                .map(|(k, v)| (vec![("class", k.clone())], *v as f64))
                .collect(),
        ));
        out.push(fam(
            "sfd_retention_backlog_rows",
            "Rows still due after the last retention run, by data class.",
            Gauge,
            r.backlog
                .iter()
                .map(|(k, v)| (vec![("class", k.clone())], *v as f64))
                .collect(),
        ));
        out.push(fam(
            "sfd_retention_last_run_unix",
            "Time of the last retention run (0: none yet).",
            Gauge,
            vec![(vec![], unix(r.last_run_at))],
        ));
        out.push(fam(
            "sfd_retention_failures_total",
            "Failed retention runs since start.",
            Counter,
            vec![(vec![], r.failures_total as f64)],
        ));
        out.push(fam(
            "sfd_store_reclaimed_pages_total",
            "Free pages returned to the file system since start.",
            Counter,
            vec![(vec![], c.reclaim.reclaimed_pages_total as f64)],
        ));
        if let Some(b) = &c.backup {
            out.push(fam(
                "sfd_backup_last_success_unix",
                "Time of the newest successful backup (0: none).",
                Gauge,
                vec![(vec![], unix(b.last_success_at))],
            ));
            out.push(fam(
                "sfd_backup_failures_total",
                "Failed scheduled backups since start.",
                Counter,
                vec![(vec![], b.failures_total as f64)],
            ));
        }
        if c.audit.anchors_path.is_some() {
            out.push(fam(
                "sfd_audit_anchor_last_export_unix",
                "Time of the last audit anchor export (0: none since start).",
                Gauge,
                vec![(vec![], unix(c.audit.last_export_at))],
            ));
        }
    }
    if let Some(t) = &h.store {
        let m = &t.maintenance;
        if let Some(s) = &m.storage {
            let mut bytes = Vec::new();
            let mut rows = Vec::new();
            for tu in &s.tenants {
                for (class, u) in &tu.classes {
                    let l = vec![("tenant", tu.tenant.clone()), ("class", class.to_string())];
                    bytes.push((l.clone(), u.bytes as f64));
                    rows.push((l, u.rows as f64));
                }
            }
            out.push(fam(
                "sfd_store_usage_bytes",
                "Logical bytes stored, by tenant and data class.",
                Gauge,
                bytes,
            ));
            out.push(fam(
                "sfd_store_usage_rows",
                "Rows stored, by tenant and data class.",
                Gauge,
                rows,
            ));
            let d = &s.database;
            out.push(fam(
                "sfd_store_database_bytes",
                "The state database file: file size, live pages, free pages.",
                Gauge,
                vec![
                    (vec![("kind", "file".to_owned())], d.file_bytes as f64),
                    (vec![("kind", "live".to_owned())], d.live_bytes as f64),
                    (
                        vec![("kind", "free".to_owned())],
                        (d.freelist_count * d.page_size) as f64,
                    ),
                ],
            ));
            out.push(fam(
                "sfd_store_quota_level",
                "Worst storage quota level: 0 ok, 1 soft limit, 2 hard limit.",
                Gauge,
                vec![(
                    vec![],
                    match s.level {
                        StorageLevel::Ok => 0.0,
                        StorageLevel::Soft => 1.0,
                        StorageLevel::Hard => 2.0,
                    },
                )],
            ));
            out.push(fam(
                "sfd_store_raw_events_refused_total",
                "Raw-event buffer writes refused at a hard limit since start.",
                Counter,
                vec![(vec![], s.raw_events_refused as f64)],
            ));
        }
        out.push(fam(
            "sfd_audit_verified_seq",
            "Last audit record verified, by tenant.",
            Gauge,
            m.audit
                .iter()
                .map(|(t, v)| (vec![("tenant", t.clone())], v.through_seq as f64))
                .collect(),
        ));
        let problems = m.audit.values().filter(|v| v.problem.is_some()).count()
            + h.state_care
                .as_ref()
                .map_or(0, |c| c.audit.anchor_problems.len());
        out.push(fam(
            "sfd_audit_integrity_problems",
            "Audit chains failing verification or their exported anchors (0 when intact).",
            Gauge,
            vec![(vec![], problems as f64)],
        ));
    }
    out
}
