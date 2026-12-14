use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sfd_state::{
    AuditRetention, DataClass, EvidenceRetention, KvNamespaceRetention, Limit,
    ProcessedIdRetention, RetentionBudget, RetentionPolicies, StorageQuotas,
};

use crate::config::{DaemonConfig, DurationOrNone, DurationSetting, IdleTimeout};

const DAY: u64 = 86_400;

/// Default horizon of the external `entity_state` class (core's entity activity records).
pub const DEFAULT_ENTITY_STATE_HORIZON: Duration = Duration::from_secs(90 * DAY);
/// Default retention schedule.
pub const DEFAULT_RETENTION_EVERY: Duration = Duration::from_secs(3600);
/// Default delay before the first retention run after a start.
pub const DEFAULT_RETENTION_START_DELAY: Duration = Duration::from_secs(300);
/// Default audit-chain verification schedule.
pub const DEFAULT_AUDIT_VERIFY_EVERY: Duration = Duration::from_secs(600);
/// Default anchor export schedule.
pub const DEFAULT_ANCHOR_EVERY: Duration = Duration::from_secs(300);
pub const DEFAULT_AUDIT_KEY_ID: &str = "default";

/// `retention:` (README "Retention").
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub every: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_delay: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observations: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRetentionConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entities: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub investigations: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deliveries: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_feed: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cases: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditRetentionConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed_ids: Option<ProcessedIdsRetentionConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub kv_namespaces: BTreeMap<String, KvNamespaceRetentionConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_state: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<RetentionBudgetConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_by: Option<AgeBy>,
}

/// `retention.age_by`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgeBy {
    WriteTime,
    EventTime,
}

/// Default `retention.budget.max_rows_per_run`.
pub const DEFAULT_MAX_ROWS_PER_RUN: u64 = 100_000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvidenceRetentionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpts: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_active_finding_excerpts: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expired_records: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tombstones: Option<DurationOrNone>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditRetentionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_min_records: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessedIdsRetentionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_horizon: Option<DurationSetting>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KvNamespaceRetentionConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionBudgetConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_rows: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_transaction: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_run: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rows_per_run: Option<u64>,
}

fn age(v: Option<DurationOrNone>, default: Option<Duration>) -> Option<Duration> {
    match v {
        None => default,
        Some(IdleTimeout::Disabled) => None,
        Some(IdleTimeout::After(d)) => Some(d.get()),
    }
}

impl RetentionConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    pub fn every(&self) -> Duration {
        self.every
            .map_or(DEFAULT_RETENTION_EVERY, DurationSetting::get)
    }

    pub fn start_delay(&self) -> Duration {
        self.start_delay
            .map_or(DEFAULT_RETENTION_START_DELAY, DurationSetting::get)
    }

    /// The `entity_state` horizon; `None` when disabled.
    pub fn entity_state(&self) -> Option<Duration> {
        age(self.entity_state, Some(DEFAULT_ENTITY_STATE_HORIZON))
    }

    /// The policies, given the events stream's `max_age` (the processed-id horizon's floor).
    pub fn policies(&self, events_max_age: Duration) -> RetentionPolicies {
        let d = RetentionPolicies::default();
        let ev = self.evidence.clone().unwrap_or_default();
        let au = self.audit.clone().unwrap_or_default();
        RetentionPolicies {
            observations: age(self.observations, d.observations),
            evidence: EvidenceRetention {
                excerpt_max_age: age(ev.excerpts, d.evidence.excerpt_max_age),
                keep_active_finding_excerpts: ev
                    .keep_active_finding_excerpts
                    .unwrap_or(d.evidence.keep_active_finding_excerpts),
                expired_record_max_age: age(ev.expired_records, d.evidence.expired_record_max_age),
                tombstone_max_age: age(ev.tombstones, d.evidence.tombstone_max_age),
            },
            entities: age(self.entities, d.entities),
            findings: age(self.findings, d.findings),
            investigations: age(self.investigations, d.investigations),
            deliveries: age(self.deliveries, d.deliveries),
            change_feed: age(self.change_feed, d.change_feed),
            usage: age(self.usage, d.usage),
            cases: age(self.cases, d.cases),
            audit: AuditRetention {
                max_age: age(au.max_age, d.audit.max_age),
                keep_min_records: au.keep_min_records.unwrap_or(d.audit.keep_min_records),
            },
            processed_ids: ProcessedIdRetention {
                min_horizon: self
                    .processed_ids
                    .as_ref()
                    .and_then(|p| p.min_horizon)
                    .map_or_else(
                        || d.processed_ids.min_horizon.max(events_max_age),
                        DurationSetting::get,
                    ),
            },
            kv_namespaces: self
                .kv_namespaces
                .iter()
                .map(|(ns, k)| {
                    (
                        ns.clone(),
                        KvNamespaceRetention {
                            max_age: k.max_age.map(DurationSetting::get),
                            max_entries: k.max_entries,
                        },
                    )
                })
                .collect(),
        }
    }

    pub fn budget(&self) -> RetentionBudget {
        let d = RetentionBudget::default();
        let b = self.budget.clone().unwrap_or_default();
        RetentionBudget {
            batch_rows: b.batch_rows.unwrap_or(d.batch_rows),
            max_tx_duration: b
                .max_transaction
                .map_or(d.max_tx_duration, DurationSetting::get),
            max_run_duration: b.max_run.map_or(d.max_run_duration, DurationSetting::get),
            ..d
        }
    }

    /// `retention.budget.max_rows_per_run`.
    pub fn max_rows_per_run(&self) -> u64 {
        self.budget
            .as_ref()
            .and_then(|b| b.max_rows_per_run)
            .unwrap_or(DEFAULT_MAX_ROWS_PER_RUN)
    }

    /// Observations and entities aged by when they were stored (the default).
    pub fn age_by_write_time(&self) -> bool {
        self.age_by.unwrap_or(AgeBy::WriteTime) == AgeBy::WriteTime
    }
}

/// A soft and a hard limit in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitConfig {
    pub soft: u64,
    pub hard: u64,
}

/// `storage:` (README "Storage quotas").
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<LimitConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_total: Option<LimitConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tenant_class: BTreeMap<String, LimitConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_every: Option<DurationSetting>,
    /// How often free pages are returned to the file system (default 1h; `none`: never).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reclaim_every: Option<DurationOrNone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reclaim_max: Option<DurationSetting>,
}

impl StorageConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn quotas(&self) -> StorageQuotas {
        let l = |c: LimitConfig| Limit {
            soft: c.soft,
            hard: c.hard,
        };
        StorageQuotas {
            tenant_class: self
                .tenant_class
                .iter()
                .filter_map(|(k, v)| Some((DataClass::parse(k)?, l(*v))))
                .collect(),
            tenant_total: self.tenant_total.map(l),
            database: self.database.map(l),
        }
    }

    pub fn check_every(&self) -> Duration {
        self.check_every
            .map_or(Duration::from_secs(60), DurationSetting::get)
    }

    pub fn reclaim_every(&self) -> Option<Duration> {
        age(self.reclaim_every, Some(Duration::from_secs(3600)))
    }

    pub fn reclaim_max(&self) -> Duration {
        self.reclaim_max
            .map_or(Duration::from_secs(5), DurationSetting::get)
    }
}

fn default_backup_every() -> DurationSetting {
    DurationSetting::secs(DAY)
}
fn default_backup_keep() -> u32 {
    7
}

/// `state.backup`: scheduled backups (README "Backups").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    pub directory: PathBuf,
    #[serde(default = "default_backup_every")]
    pub every: DurationSetting,
    #[serde(default = "default_backup_keep")]
    pub keep: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<DurationSetting>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditPreviousKey {
    pub key_id: String,
    pub key_ref: String,
}

/// `state.audit.anchors`: exported chain heads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorsConfig {
    /// A JSON-lines file outside the data directory (its directory must exist).
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every: Option<DurationSetting>,
}

impl AnchorsConfig {
    pub fn every(&self) -> Duration {
        self.every
            .map_or(DEFAULT_ANCHOR_EVERY, DurationSetting::get)
    }
}

/// `state.audit` (README "Audit-chain integrity").
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub previous_keys: Vec<AuditPreviousKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_every: Option<DurationSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchors: Option<AnchorsConfig>,
}

impl AuditConfig {
    pub fn key_id(&self) -> &str {
        self.key_id.as_deref().unwrap_or(DEFAULT_AUDIT_KEY_ID)
    }

    pub fn verify_every(&self) -> Duration {
        self.verify_every
            .map_or(DEFAULT_AUDIT_VERIFY_EVERY, DurationSetting::get)
    }
}

/// Every secret reference of `state.audit` (needed grants: consumer `state:audit`).
pub fn audit_secret_refs(c: &DaemonConfig) -> Vec<String> {
    let Some(a) = &c.state.audit else {
        return Vec::new();
    };
    a.key_ref
        .iter()
        .cloned()
        .chain(a.previous_keys.iter().map(|k| k.key_ref.clone()))
        .collect()
}

fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `p` is the data directory or inside it (lexically; the runtime checks real paths too).
pub fn inside(p: &Path, data_dir: &Path) -> bool {
    lexical(p).starts_with(lexical(data_dir))
}

pub fn resolve_paths(c: &mut DaemonConfig, base: &Path) {
    let r = |p: &Path| {
        if p.is_absolute() || p.as_os_str().is_empty() {
            p.to_path_buf()
        } else {
            base.join(p)
        }
    };
    if let Some(b) = &mut c.state.backup {
        b.directory = r(&b.directory);
    }
    if let Some(a) = c.state.audit.as_mut().and_then(|a| a.anchors.as_mut()) {
        a.path = r(&a.path);
    }
}

fn valid_key_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_graphic())
}

/// Every problem of the sections above, with its YAML path.
pub fn validate(c: &DaemonConfig, errs: &mut Vec<String>) {
    let r = &c.retention;
    for (name, v) in [
        ("every", r.every),
        (
            "processed_ids.min_horizon",
            r.processed_ids.as_ref().and_then(|p| p.min_horizon),
        ),
    ] {
        if v.is_some_and(|d| d.get().is_zero()) {
            errs.push(format!("retention.{name} must be greater than zero"));
        }
    }
    let ev = r.evidence.clone().unwrap_or_default();
    for (name, v) in [
        ("observations", r.observations),
        ("entities", r.entities),
        ("findings", r.findings),
        ("investigations", r.investigations),
        ("deliveries", r.deliveries),
        ("change_feed", r.change_feed),
        ("usage", r.usage),
        ("entity_state", r.entity_state),
        ("evidence.excerpts", ev.excerpts),
        ("evidence.expired_records", ev.expired_records),
        ("evidence.tombstones", ev.tombstones),
        ("audit.max_age", r.audit.as_ref().and_then(|a| a.max_age)),
    ] {
        if v.and_then(IdleTimeout::get).is_some_and(|d| d.is_zero()) {
            errs.push(format!(
                "retention.{name} must be greater than zero (or `none` to keep everything)"
            ));
        }
    }
    for (ns, k) in &r.kv_namespaces {
        if k.max_age.is_some_and(|d| d.get().is_zero()) || k.max_entries == Some(0) {
            errs.push(format!(
                "retention.kv_namespaces.{ns}: max_age and max_entries must be greater than zero"
            ));
        }
        if let Err(e) = sfd_state::validate_namespace(ns) {
            errs.push(format!("retention.kv_namespaces.{ns}: {e}"));
        }
    }
    if let Some(b) = &r.budget {
        if b.batch_rows == Some(0) {
            errs.push("retention.budget.batch_rows must be at least 1".into());
        }
        if b.max_rows_per_run == Some(0) {
            errs.push("retention.budget.max_rows_per_run must be at least 1".into());
        }
        for (name, v) in [
            ("max_transaction", b.max_transaction),
            ("max_run", b.max_run),
        ] {
            if v.is_some_and(|d| d.get().is_zero()) {
                errs.push(format!("retention.budget.{name} must be greater than zero"));
            }
        }
    }
    let max_age = c.stream.events.max_age.get();
    let policies = r.policies(max_age);
    let before = errs.len();
    if policies.processed_ids.min_horizon < max_age {
        errs.push(format!(
            "retention.processed_ids.min_horizon {} is shorter than stream.events.max_age {}: \
             a committed message whose acknowledgement was lost could be redelivered after its \
             processed id was deleted",
            DurationSetting(policies.processed_ids.min_horizon),
            DurationSetting(max_age)
        ));
    }
    if let Some(a) = policies.audit.max_age
        && a < sfd_state::MIN_AUDIT_RETENTION
    {
        errs.push(format!(
            "retention.audit.max_age {} is below the minimum audit retention of 30d (audit \
             records must outlive the incidents they document)",
            DurationSetting(a)
        ));
    }
    if policies.audit.max_age.is_some() && policies.audit.keep_min_records == 0 {
        errs.push("retention.audit.keep_min_records must be at least 1".into());
    }
    if errs.len() == before
        && let Err(e) = policies.validate(Some(max_age))
    {
        let msg = e.to_string();
        let msg = msg.strip_prefix("invalid record: ").unwrap_or(&msg);
        errs.push(format!("retention.{msg}"));
    }

    let s = &c.storage;
    let limits = s
        .database
        .iter()
        .map(|l| ("storage.database".to_owned(), *l))
        .chain(
            s.tenant_total
                .iter()
                .map(|l| ("storage.tenant_total".to_owned(), *l)),
        )
        .chain(
            s.tenant_class
                .iter()
                .map(|(k, l)| (format!("storage.tenant_class.{k}"), *l)),
        );
    for (path, l) in limits {
        if l.hard == 0 || l.soft > l.hard {
            errs.push(format!(
                "{path}: need 0 < hard and soft <= hard (bytes), found soft {} hard {}",
                l.soft, l.hard
            ));
        }
    }
    for k in s.tenant_class.keys() {
        if DataClass::parse(k).is_none() {
            errs.push(format!(
                "storage.tenant_class.{k}: unknown data class (one of {})",
                DataClass::ALL.map(DataClass::as_str).join(", ")
            ));
        }
    }
    for (name, v) in [
        ("check_every", s.check_every),
        ("reclaim_max", s.reclaim_max),
    ] {
        if v.is_some_and(|d| d.get().is_zero()) {
            errs.push(format!("storage.{name} must be greater than zero"));
        }
    }
    if s.reclaim_every
        .and_then(IdleTimeout::get)
        .is_some_and(|d| d.is_zero())
    {
        errs.push("storage.reclaim_every must be greater than zero (or `none`)".into());
    }

    let data_dir = c.data_dir();
    if let Some(b) = &c.state.backup {
        if b.directory.as_os_str().is_empty() {
            errs.push("state.backup.directory must not be empty".into());
        } else if inside(&b.directory, &data_dir) {
            errs.push(format!(
                "state.backup.directory {} is inside the data directory {}: a backup must \
                 survive the loss of the data directory; choose a directory outside it",
                b.directory.display(),
                data_dir.display()
            ));
        }
        if b.every.get() < Duration::from_secs(60) {
            errs.push("state.backup.every must be at least 1m".into());
        }
        if b.keep == 0 {
            errs.push("state.backup.keep must be at least 1".into());
        }
        if b.max_duration.is_some_and(|d| d.get().is_zero()) {
            errs.push("state.backup.max_duration must be greater than zero".into());
        }
    }
    if let Some(a) = &c.state.audit {
        if let Some(r) = &a.key_ref
            && sfd_connectors::SecretRef::parse(r).is_err()
        {
            errs.push(format!(
                "state.audit.key_ref {r:?}: must be a secret:// reference (the key never \
                 appears in configuration)"
            ));
        }
        if a.key_ref.is_none() && (a.key_id.is_some() || !a.previous_keys.is_empty()) {
            errs.push(
                "state.audit: key_id and previous_keys need key_ref (the current key)".into(),
            );
        }
        if !valid_key_id(a.key_id()) {
            errs.push("state.audit.key_id must be 1-64 printable ASCII characters".into());
        }
        let mut ids = vec![a.key_id().to_owned()];
        for (i, k) in a.previous_keys.iter().enumerate() {
            if !valid_key_id(&k.key_id) {
                errs.push(format!(
                    "state.audit.previous_keys[{i}].key_id must be 1-64 printable ASCII characters"
                ));
            }
            if ids.contains(&k.key_id) {
                errs.push(format!(
                    "state.audit.previous_keys[{i}].key_id {:?} is used twice",
                    k.key_id
                ));
            }
            ids.push(k.key_id.clone());
            if sfd_connectors::SecretRef::parse(&k.key_ref).is_err() {
                errs.push(format!(
                    "state.audit.previous_keys[{i}].key_ref must be a secret:// reference"
                ));
            }
        }
        if a.verify_every.is_some_and(|d| d.get().is_zero()) {
            errs.push("state.audit.verify_every must be greater than zero".into());
        }
        if let Some(an) = &a.anchors {
            if an.path.file_name().is_none() {
                errs.push("state.audit.anchors.path must name a file".into());
            } else if inside(&an.path, &data_dir) {
                errs.push(format!(
                    "state.audit.anchors.path {} is inside the data directory {}: whoever can \
                     rewrite the database could rewrite the anchors too; choose a path outside it",
                    an.path.display(),
                    data_dir.display()
                ));
            }
            if an.every.is_some_and(|d| d.get().is_zero()) {
                errs.push("state.audit.anchors.every must be greater than zero".into());
            }
        }
    }
}

/// The effective retention per class: (class, deleted after, cutoff basis).
pub fn retention_table(c: &DaemonConfig) -> Vec<(&'static str, String, &'static str)> {
    let r = &c.retention;
    let write = r.age_by_write_time();
    let p = r.policies(c.stream.events.max_age.get());
    let age = |d: Option<Duration>| match d {
        None => "never (kept)".to_owned(),
        Some(d) => DurationSetting(d).to_string(),
    };
    let mut kv = "its own expiry".to_owned();
    for (ns, k) in &p.kv_namespaces {
        let _ = write!(
            kv,
            "; {ns}: {}{}",
            k.max_age
                .map_or(String::new(), |a| format!("{} ", DurationSetting(a))),
            k.max_entries
                .map_or(String::new(), |n| format!("max {n} entries"))
        );
    }
    vec![
        (
            "raw_events",
            "its own expiry".into(),
            "buffer TTL set at write (clock)",
        ),
        (
            "observations",
            age(p.observations),
            if write {
                "clock (stored_at)"
            } else {
                "EVENT time (window end)"
            },
        ),
        (
            "evidence excerpts",
            format!(
                "{}{}",
                age(p.evidence.excerpt_max_age),
                if p.evidence.keep_active_finding_excerpts {
                    " (kept while an active finding cites it)"
                } else {
                    ""
                }
            ),
            "clock (retrieved_at)",
        ),
        (
            "evidence records",
            format!(
                "{} after expiry (never while a retained finding cites it; tombstone left)",
                age(p.evidence.expired_record_max_age)
            ),
            "clock (expired_at)",
        ),
        (
            "evidence tombstones",
            age(p.evidence.tombstone_max_age),
            "clock (deleted_at)",
        ),
        (
            "entities",
            age(p.entities),
            if write {
                "clock (stored_at)"
            } else {
                "EVENT time (last seen)"
            },
        ),
        (
            "findings",
            format!(
                "{} after closing (never open/acknowledged/investigating)",
                age(p.findings)
            ),
            "clock (closed_at)",
        ),
        (
            "investigations",
            format!("{} after finishing", age(p.investigations)),
            "clock (completed_at)",
        ),
        (
            "deliveries",
            format!("{} after delivered/dead (never pending)", age(p.deliveries)),
            "clock (updated_at)",
        ),
        ("change_feed", age(p.change_feed), "clock (recorded_at)"),
        ("usage", age(p.usage), "clock (at)"),
        (
            "audit",
            match p.audit.max_age {
                None => "never (kept: everything)".to_owned(),
                Some(a) => format!(
                    "{} (keeping at least {} records)",
                    DurationSetting(a),
                    p.audit.keep_min_records
                ),
            },
            "clock (recorded_at)",
        ),
        (
            "processed_ids",
            format!(
                "own expiry, not before {}",
                DurationSetting(p.processed_ids.min_horizon)
            ),
            "clock (first_seen_at)",
        ),
        ("kv", kv, "clock (expires_at, updated_at)"),
        (
            "entity_state",
            age(r.entity_state()),
            "EVENT time (last seen)",
        ),
    ]
}

pub fn event_time_classes(c: &DaemonConfig) -> Vec<&'static str> {
    let r = &c.retention;
    let p = r.policies(c.stream.events.max_age.get());
    let mut out = Vec::new();
    if !r.enabled() {
        return out;
    }
    if !r.age_by_write_time() {
        if p.observations.is_some() {
            out.push("observations");
        }
        if p.entities.is_some() {
            out.push("entities");
        }
    }
    if r.entity_state().is_some() {
        out.push("entity_state");
    }
    out
}

/// The `config check` lines for retention, storage, backups and audit integrity.
pub fn describe(c: &DaemonConfig) -> String {
    let mut o = String::new();
    let r = &c.retention;
    if r.enabled() {
        let b = r.budget();
        let _ = writeln!(
            o,
            "  retention: ON. First run {} after start (it logs a dry-run summary at start), then \
             every {}; each run stops after {} or {} rows (batches of at most {} rows per \
             transaction) and the rest continues in later runs. `sfd retention plan` shows the \
             counts now. Deletes:",
            DurationSetting(r.start_delay()),
            DurationSetting(r.every()),
            DurationSetting(b.max_run_duration),
            r.max_rows_per_run(),
            b.batch_rows
        );
        let _ = writeln!(o, "    {:<20} {:<32} deleted after", "class", "cutoff on");
        for (class, after, basis) in retention_table(c) {
            let _ = writeln!(o, "    {class:<20} {basis:<32} {after}");
        }
        let event = event_time_classes(c);
        if !event.is_empty() {
            let _ = writeln!(
                o,
                "  note: {} {} aged by EVENT time: a backfill or replay of old events is deleted \
                 from {} by the first run after it. Set {} to `none` (or longer than the \
                 backfilled period) while backfilling{}",
                event.join(", "),
                if event.len() == 1 { "is" } else { "are" },
                if event.len() == 1 { "it" } else { "them" },
                if event.len() == 1 { "it" } else { "them" },
                if r.age_by_write_time() {
                    ""
                } else {
                    " (or remove retention.age_by: event_time)"
                }
            );
        }
    } else {
        let _ = writeln!(
            o,
            "  retention: DISABLED (retention.enabled: false): the store grows without bound; \
             `sfd retention plan` shows what the policies would delete"
        );
    }
    let s = &c.storage;
    let q = s.quotas();
    if q == StorageQuotas::default() {
        let _ = writeln!(
            o,
            "  storage quotas: none (usage is measured every {})",
            DurationSetting(s.check_every())
        );
    } else {
        let mut parts = Vec::new();
        if let Some(l) = s.database {
            parts.push(format!("database soft {} hard {} bytes", l.soft, l.hard));
        }
        if let Some(l) = s.tenant_total {
            parts.push(format!("per tenant soft {} hard {} bytes", l.soft, l.hard));
        }
        for (k, l) in &s.tenant_class {
            parts.push(format!("{k} soft {} hard {} bytes", l.soft, l.hard));
        }
        let _ = writeln!(
            o,
            "  storage quotas: {} (checked every {}; at a hard limit raw-event buffering, then \
             evidence excerpts, then inference usage detail are given up; nothing else is \
             refused)",
            parts.join(", "),
            DurationSetting(s.check_every())
        );
    }
    let _ = writeln!(
        o,
        "  free-page reclamation: {}; WAL file truncated to {} after checkpoints",
        match s.reclaim_every() {
            Some(d) => format!("every {}", DurationSetting(d)),
            None => "off".into(),
        },
        match c.state.wal_size_limit {
            Some(n) => format!("{n} bytes"),
            None => "64 MiB (default)".into(),
        }
    );
    match &c.state.backup {
        Some(b) => {
            let _ = writeln!(
                o,
                "  backups: every {} to {}, keeping {}",
                b.every,
                b.directory.display(),
                b.keep
            );
        }
        None => {
            let _ = writeln!(
                o,
                "  backups: not scheduled (state.backup); `sfd backup create` takes one on demand"
            );
        }
    }
    let a = c.state.audit.clone().unwrap_or_default();
    if a.key_ref.is_some() {
        let _ = writeln!(
            o,
            "  backups (scheduled and `sfd backup create`) are MAC'd under the audit key: \
             `sfd backup verify --config` and `sfd backup restore` refuse an altered backup"
        );
    } else {
        let _ = writeln!(
            o,
            "  note: backups are NOT authenticated (no state.audit.key_ref): someone who can write \
             to a backup can add an administrator or a service token, or replace the current \
             configuration revision, and re-seal it; configure the audit key so backups are MAC'd"
        );
    }
    match &a.key_ref {
        Some(k) => {
            let _ = writeln!(
                o,
                "  audit chain: KEYED (HMAC-SHA256 under {k}, key id {}): a writer with database \
                 access but without the key cannot rewrite, insert or append records without \
                 detection; verified at start and every {}",
                a.key_id(),
                DurationSetting(a.verify_every())
            );
        }
        None => {
            let _ = writeln!(
                o,
                "  WARNING: the audit chain is UNKEYED (no state.audit.key_ref). Its hash chain \
                 detects accidental corruption and records that were edited, removed or \
                 truncated without recomputing the hashes; it does NOT detect a writer with \
                 database access who rewrites records and recomputes the chain and its head. \
                 Configure state.audit.key_ref (a secret:// reference granted to state:audit) \
                 and state.audit.anchors (a file outside the data directory) to detect that. \
                 Verified at start and every {}",
                DurationSetting(a.verify_every())
            );
        }
    }
    match &a.anchors {
        Some(an) => {
            let _ = writeln!(
                o,
                "  audit anchors: chain heads exported every {} (and at shutdown) to {}; checked \
                 at start (a rewritten or rolled-back chain is a critical store.integrity \
                 problem)",
                DurationSetting(an.every()),
                an.path.display()
            );
        }
        None => {
            let _ = writeln!(
                o,
                "  audit anchors: not exported (state.audit.anchors): deleting the newest \
                 records together with the head, or restoring an older database, is not \
                 detectable"
            );
        }
    }
    o
}
