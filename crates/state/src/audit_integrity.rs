//! Audit-chain integrity beyond the hash chain.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::TenantId;
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::audit::AuditHashInput;
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::store::Store;
use crate::store::sealed::Sealed;

const MAC_TAG: &[u8] = b"SFD-AUDIT-MAC-V1";

/// A key for the keyed audit chain.
#[derive(Clone)]
pub struct AuditKey {
    key_id: String,
    secret: Arc<[u8]>,
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl AuditKey {
    /// `key_id`: 1-64 printable bytes, recorded with each MAC (for rotation).
    pub fn new(key_id: impl Into<String>, secret: Vec<u8>) -> Result<Self> {
        let key_id = key_id.into();
        crate::auth::check_text("audit key id", &key_id, 64)?;
        if secret.len() < 32 {
            return Err(StateError::InvalidRecord(
                "an audit key needs at least 32 bytes".into(),
            ));
        }
        Ok(Self {
            key_id,
            secret: secret.into(),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// HMAC-SHA256 (hex) of `msg` under this key; callers prefix their own domain tag.
    pub(crate) fn mac_bytes(&self, msg: &[u8]) -> String {
        hex::encode(hmac_sha256(&self.secret, msg))
    }

    /// The MAC of record `seq` of `tenant` whose hash is `hash` (module docs).
    pub fn mac(&self, tenant: &str, seq: u64, hash: &str) -> String {
        let mut msg = Vec::with_capacity(MAC_TAG.len() + 16 + tenant.len() + hash.len());
        msg.extend_from_slice(MAC_TAG);
        msg.extend_from_slice(&(tenant.len() as u64).to_be_bytes());
        msg.extend_from_slice(tenant.as_bytes());
        msg.extend_from_slice(&seq.to_be_bytes());
        msg.extend_from_slice(hash.as_bytes());
        hex::encode(hmac_sha256(&self.secret, &msg))
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

/// Constant-time comparison of two hex MACs.
fn mac_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Options for [`Store::verify_audit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditVerifyOptions {
    pub full: bool,
    pub chunk_records: u32,
    pub max_duration: Duration,
}

impl Default for AuditVerifyOptions {
    fn default() -> Self {
        Self {
            full: false,
            chunk_records: 1000,
            max_duration: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditProblemKind {
    Missing,
    PrevHashMismatch,
    HashMismatch,
    MacMismatch,
    MacMissing,
    UnknownKey,
    HeadMismatch,
    Truncated,
    AnchorMismatch,
    AnchorMacMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProblem {
    pub tenant: String,
    pub seq: u64,
    pub kind: AuditProblemKind,
    pub detail: String,
}

/// Result of [`Store::verify_audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub tenant: String,
    /// Verification started after this sequence number (0: genesis; the anchor's otherwise).
    pub from_seq: u64,
    pub through_seq: u64,
    pub through_hash: Option<String>,
    pub records: u64,
    pub keyed_records: u64,
    pub unkeyed_records: u64,
    /// With a MAC that could not be checked because this store has no key.
    pub unverifiable_records: u64,
    pub keyed: bool,
    pub complete: bool,
    pub chunks: u32,
    pub max_chunk_us: u64,
    pub duration_us: u64,
    pub verified_at: DateTime<Utc>,
    pub problem: Option<AuditProblem>,
}

/// Summary kept in the telemetry snapshot per tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifySummary {
    pub verified_at: DateTime<Utc>,
    pub through_seq: u64,
    pub complete: bool,
    pub keyed: bool,
    pub problem: Option<AuditProblem>,
}

/// An exported chain head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedAnchor {
    pub tenant: String,
    pub seq: u64,
    pub hash: String,
    pub mac: Option<String>,
    pub key_id: Option<String>,
    pub exported_at: DateTime<Utc>,
}

/// Where exported anchors go.
pub trait AnchorSink: Send + Sync {
    fn publish(&self, anchors: &[ExportedAnchor]) -> Result<()>;
}

#[derive(Debug, Clone)]
pub struct FileAnchorSink {
    path: PathBuf,
}

impl FileAnchorSink {
    /// Refuses a path inside `data_dir` (where a database writer could rewrite it too).
    pub fn new(path: impl Into<PathBuf>, data_dir: &Path) -> Result<Self> {
        let path = path.into();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent.canonicalize()?;
        let data = data_dir.canonicalize()?;
        if parent.starts_with(&data) {
            return Err(StateError::InvalidRecord(format!(
                "audit anchor file {} is inside the data directory {}",
                path.display(),
                data.display()
            )));
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The latest anchor per tenant in `path` (later lines win).
    pub fn latest(path: &Path) -> Result<Vec<ExportedAnchor>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut latest: BTreeMap<String, ExportedAnchor> = BTreeMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let a: ExportedAnchor = serde_json::from_str(line)
                .map_err(|e| StateError::Corrupt(format!("anchor file line: {e}")))?;
            latest.insert(a.tenant.clone(), a);
        }
        Ok(latest.into_values().collect())
    }
}

impl AnchorSink for FileAnchorSink {
    fn publish(&self, anchors: &[ExportedAnchor]) -> Result<()> {
        let mut o = std::fs::OpenOptions::new();
        o.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&self.path)?;
        let mut buf = String::new();
        for a in anchors {
            buf.push_str(
                &serde_json::to_string(a).map_err(|e| StateError::Corrupt(e.to_string()))?,
            );
            buf.push('\n');
        }
        f.write_all(buf.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LogAnchorSink;

impl AnchorSink for LogAnchorSink {
    fn publish(&self, anchors: &[ExportedAnchor]) -> Result<()> {
        for a in anchors {
            tracing::info!(
                target: "sfd_state::audit_anchor",
                tenant = %a.tenant,
                seq = a.seq,
                hash = %a.hash,
                mac = a.mac.as_deref().unwrap_or(""),
                key_id = a.key_id.as_deref().unwrap_or(""),
                exported_at = %a.exported_at.to_rfc3339(),
                "audit chain anchor"
            );
        }
        Ok(())
    }
}

/// Keys and verification positions of one store.
#[derive(Debug, Default)]
pub(crate) struct AuditIntegrity {
    pub(crate) current: std::sync::RwLock<Option<Arc<AuditKey>>>,
    keys: std::sync::RwLock<HashMap<String, Arc<AuditKey>>>,
    cursors: std::sync::Mutex<HashMap<String, Cursor>>,
}

#[derive(Debug, Clone)]
struct Cursor {
    seq: u64,
    hash: String,
    keyed_seen: bool,
}

impl AuditIntegrity {
    pub(crate) fn new(current: Option<AuditKey>, previous: Vec<AuditKey>) -> Self {
        let s = Self::default();
        s.set(current, previous);
        s
    }

    pub(crate) fn set(&self, current: Option<AuditKey>, previous: Vec<AuditKey>) {
        let current = current.map(Arc::new);
        let mut keys: HashMap<String, Arc<AuditKey>> = previous
            .into_iter()
            .map(|k| (k.key_id.clone(), Arc::new(k)))
            .collect();
        if let Some(k) = &current {
            keys.insert(k.key_id.clone(), k.clone());
        }
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = current;
        *self.keys.write().unwrap_or_else(|p| p.into_inner()) = keys;
    }

    pub(crate) fn current(&self) -> Option<Arc<AuditKey>> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn key(&self, id: &str) -> Option<Arc<AuditKey>> {
        self.keys
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
    }

    fn has_keys(&self) -> bool {
        !self
            .keys
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }
}

struct Row9 {
    seq: u64,
    recorded_at: String,
    actor: String,
    action: String,
    target: String,
    detail: String,
    prev_hash: String,
    hash: String,
    mac: Option<String>,
    key_id: Option<String>,
}

impl Store {
    pub fn set_audit_keys(&self, current: Option<AuditKey>, previous: Vec<AuditKey>) {
        self.audit_integrity().set(current, previous);
    }

    /// Verifies `tenant`'s chain in bounded chunks (module docs).
    pub async fn verify_audit(
        &self,
        tenant: &TenantId,
        opts: &AuditVerifyOptions,
    ) -> Result<AuditVerifyReport> {
        let began = Instant::now();
        let deadline = began + opts.max_duration;
        let integ = self.audit_integrity();
        let t = tenant.as_str().to_owned();
        let chunk = opts.chunk_records.max(1);
        let (anchor_seq, anchor_hash, anchor_mac, anchor_key) = {
            let mut r = self.read().await?;
            let row = sqlx::query(
                "SELECT anchor_seq, anchor_hash, anchor_mac, anchor_key_id FROM audit_anchors \
                 WHERE tenant_id = ?",
            )
            .bind(&t)
            .fetch_optional(r.conn())
            .await?;
            match row {
                Some(row) => (
                    to_u64(row.try_get("anchor_seq")?, "seq")?,
                    Some(row.try_get::<String, _>("anchor_hash")?),
                    row.try_get::<Option<String>, _>("anchor_mac")?,
                    row.try_get::<Option<String>, _>("anchor_key_id")?,
                ),
                None => (0, None, None, None),
            }
        };
        let mut report = AuditVerifyReport {
            tenant: t.clone(),
            from_seq: anchor_seq,
            through_seq: anchor_seq,
            through_hash: anchor_hash.clone(),
            records: 0,
            keyed_records: 0,
            unkeyed_records: 0,
            unverifiable_records: 0,
            keyed: integ.current().is_some(),
            complete: false,
            chunks: 0,
            max_chunk_us: 0,
            duration_us: 0,
            verified_at: self.clock().now(),
            problem: None,
        };
        let problem = |seq: u64, kind: AuditProblemKind, detail: String| AuditProblem {
            tenant: t.clone(),
            seq,
            kind,
            detail,
        };
        let resume = if opts.full {
            None
        } else {
            integ
                .cursors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&t)
                .cloned()
                .filter(|c| c.seq >= anchor_seq)
        };
        let mut cur = match resume {
            Some(c) => c,
            None => {
                if let (Some(h), Some(m)) = (&anchor_hash, &anchor_mac)
                    && integ.has_keys()
                {
                    match anchor_key.as_deref().and_then(|k| integ.key(k)) {
                        Some(k) if mac_eq(&k.mac(&t, anchor_seq, h), m) => {}
                        Some(_) => {
                            report.problem = Some(problem(
                                anchor_seq,
                                AuditProblemKind::AnchorMacMismatch,
                                "the retention anchor's MAC does not verify".into(),
                            ));
                        }
                        None => {
                            report.problem = Some(problem(
                                anchor_seq,
                                AuditProblemKind::UnknownKey,
                                format!("anchor key id {anchor_key:?} is not configured"),
                            ));
                        }
                    }
                }
                Cursor {
                    seq: anchor_seq,
                    hash: anchor_hash
                        .clone()
                        .unwrap_or_else(|| crate::audit::GENESIS_HASH.to_owned()),
                    keyed_seen: anchor_mac.is_some(),
                }
            }
        };
        report.from_seq = cur.seq;
        while report.problem.is_none() {
            if Instant::now() >= deadline {
                break;
            }
            let c0 = Instant::now();
            let rows = {
                let mut r = self.read().await?;
                sqlx::query(
                    "SELECT seq, recorded_at, actor, action, target, detail, prev_hash, hash, mac, \
                       key_id FROM audit_log WHERE tenant_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                )
                .bind(&t)
                .bind(to_i64(cur.seq, "seq")?)
                .bind(i64::from(chunk))
                .fetch_all(r.conn())
                .await?
            };
            report.chunks += 1;
            let n = rows.len();
            for row in rows {
                let r = Row9 {
                    seq: to_u64(row.try_get("seq")?, "seq")?,
                    recorded_at: row.try_get("recorded_at")?,
                    actor: row.try_get("actor")?,
                    action: row.try_get("action")?,
                    target: row.try_get("target")?,
                    detail: row.try_get("detail")?,
                    prev_hash: row.try_get("prev_hash")?,
                    hash: row.try_get("hash")?,
                    mac: row.try_get("mac")?,
                    key_id: row.try_get("key_id")?,
                };
                if r.seq != cur.seq + 1 {
                    report.problem = Some(problem(
                        cur.seq + 1,
                        AuditProblemKind::Missing,
                        "record absent".into(),
                    ));
                    break;
                }
                if r.prev_hash != cur.hash {
                    report.problem = Some(problem(
                        r.seq,
                        AuditProblemKind::PrevHashMismatch,
                        "does not link to its predecessor".into(),
                    ));
                    break;
                }
                let computed = AuditHashInput {
                    tenant_id: &t,
                    seq: r.seq,
                    recorded_at: &r.recorded_at,
                    actor: &r.actor,
                    action: &r.action,
                    target: &r.target,
                    detail: &r.detail,
                    prev_hash: &r.prev_hash,
                }
                .hash_hex();
                if computed != r.hash {
                    report.problem = Some(problem(
                        r.seq,
                        AuditProblemKind::HashMismatch,
                        "content does not hash to the stored hash".into(),
                    ));
                    break;
                }
                match (&r.mac, &r.key_id) {
                    (Some(mac), key_id) => {
                        cur.keyed_seen = true;
                        if !integ.has_keys() {
                            report.unverifiable_records += 1;
                        } else {
                            match key_id.as_deref().and_then(|k| integ.key(k)) {
                                Some(k) if mac_eq(&k.mac(&t, r.seq, &r.hash), mac) => {
                                    report.keyed_records += 1;
                                }
                                Some(_) => {
                                    report.problem = Some(problem(
                                        r.seq,
                                        AuditProblemKind::MacMismatch,
                                        "MAC does not verify: rewritten without the key".into(),
                                    ));
                                    break;
                                }
                                None => {
                                    report.problem = Some(problem(
                                        r.seq,
                                        AuditProblemKind::UnknownKey,
                                        format!("key id {key_id:?} is not configured"),
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                    (None, _) => {
                        if cur.keyed_seen {
                            report.problem = Some(problem(
                                r.seq,
                                AuditProblemKind::MacMissing,
                                "unkeyed record after keyed records: written without the key"
                                    .into(),
                            ));
                            break;
                        }
                        report.unkeyed_records += 1;
                    }
                }
                cur.seq = r.seq;
                cur.hash = r.hash;
                report.records += 1;
            }
            report.max_chunk_us = report.max_chunk_us.max(micros(c0.elapsed()));
            if report.problem.is_none() && n < chunk as usize {
                report.complete = true;
                break;
            }
        }
        report.through_seq = cur.seq;
        report.through_hash = (cur.seq > 0).then(|| cur.hash.clone());
        if report.problem.is_none() && report.complete {
            let mut r = self.read().await?;
            let head: Option<(i64, String)> =
                sqlx::query_as("SELECT last_seq, last_hash FROM audit_heads WHERE tenant_id = ?")
                    .bind(&t)
                    .fetch_optional(r.conn())
                    .await?;
            match head {
                None if cur.seq > 0 => {
                    report.problem = Some(problem(
                        cur.seq,
                        AuditProblemKind::HeadMismatch,
                        "records exist but the head row is missing".into(),
                    ));
                }
                Some((s, h)) => {
                    let s = to_u64(s, "seq")?;
                    if s < cur.seq || (s == cur.seq && h != cur.hash) {
                        report.problem = Some(problem(
                            s,
                            AuditProblemKind::HeadMismatch,
                            "the head row disagrees with the records".into(),
                        ));
                    }
                }
                None => {}
            }
        }
        {
            let mut cursors = integ.cursors.lock().unwrap_or_else(|p| p.into_inner());
            if report.problem.is_none() {
                cursors.insert(t.clone(), cur);
            } else {
                cursors.remove(&t);
            }
        }
        report.duration_us = micros(began.elapsed());
        self.record_unheld_owner("maintenance.audit_verify", began.elapsed());
        self.record_audit_verification(&report);
        if let Some(p) = &report.problem {
            tracing::error!(
                tenant = %p.tenant,
                seq = p.seq,
                kind = ?p.kind,
                "audit chain verification failed: {}",
                p.detail
            );
        }
        Ok(report)
    }

    /// [`Store::verify_audit`] for every tenant with an audit chain.
    pub async fn verify_audit_all(
        &self,
        opts: &AuditVerifyOptions,
    ) -> Result<Vec<AuditVerifyReport>> {
        let tenants: Vec<String> = {
            let mut r = self.read().await?;
            sqlx::query_scalar("SELECT tenant_id FROM audit_heads ORDER BY tenant_id")
                .fetch_all(r.conn())
                .await?
        };
        let mut out = Vec::new();
        for t in tenants {
            let t = TenantId::new(t).map_err(|e| StateError::Corrupt(e.to_string()))?;
            out.push(self.verify_audit(&t, opts).await?);
        }
        Ok(out)
    }

    pub async fn export_audit_anchors<S: AnchorSink + ?Sized>(
        &self,
        sink: &S,
    ) -> Result<Vec<ExportedAnchor>> {
        let anchors = self.audit_heads_now().await?;
        sink.publish(&anchors)?;
        Ok(anchors)
    }

    /// Every tenant's chain head as it would be exported now (no sink involved).
    pub async fn audit_heads_now(&self) -> Result<Vec<ExportedAnchor>> {
        let now = self.clock().now();
        type HeadRow = (String, i64, String, Option<String>, Option<String>);
        let rows: Vec<HeadRow> = {
            let mut r = self.read().await?;
            sqlx::query_as(
                "SELECT h.tenant_id, h.last_seq, h.last_hash, l.mac, l.key_id FROM audit_heads h \
                 LEFT JOIN audit_log l ON l.tenant_id = h.tenant_id AND l.seq = h.last_seq \
                 ORDER BY h.tenant_id",
            )
            .fetch_all(r.conn())
            .await?
        };
        let anchors = rows
            .into_iter()
            .map(
                |(tenant, seq, hash, mac, key_id)| -> Result<ExportedAnchor> {
                    Ok(ExportedAnchor {
                        tenant,
                        seq: to_u64(seq, "seq")?,
                        hash,
                        mac,
                        key_id,
                        exported_at: now,
                    })
                },
            )
            .collect::<Result<Vec<_>>>()?;
        Ok(anchors)
    }

    pub async fn check_audit_anchors(
        &self,
        anchors: &[ExportedAnchor],
    ) -> Result<Vec<AuditProblem>> {
        let mut problems = Vec::new();
        let mut r = self.read().await?;
        for a in anchors {
            let head: Option<i64> =
                sqlx::query_scalar("SELECT last_seq FROM audit_heads WHERE tenant_id = ?")
                    .bind(&a.tenant)
                    .fetch_optional(r.conn())
                    .await?;
            let head = head.map(|h| to_u64(h, "seq")).transpose()?.unwrap_or(0);
            if head < a.seq {
                problems.push(AuditProblem {
                    tenant: a.tenant.clone(),
                    seq: a.seq,
                    kind: AuditProblemKind::Truncated,
                    detail: format!(
                        "the chain ends at {head}, before the anchor exported at {}",
                        a.exported_at.to_rfc3339()
                    ),
                });
                continue;
            }
            let hash: Option<String> =
                sqlx::query_scalar("SELECT hash FROM audit_log WHERE tenant_id = ? AND seq = ?")
                    .bind(&a.tenant)
                    .bind(to_i64(a.seq, "seq")?)
                    .fetch_optional(r.conn())
                    .await?;
            let mismatch = match hash {
                Some(h) => (h != a.hash).then_some("the record has a different hash"),
                None => {
                    let local: Option<(i64, String)> = sqlx::query_as(
                        "SELECT anchor_seq, anchor_hash FROM audit_anchors WHERE tenant_id = ?",
                    )
                    .bind(&a.tenant)
                    .fetch_optional(r.conn())
                    .await?;
                    match local {
                        Some((s, h)) if to_u64(s, "seq")? == a.seq => {
                            (h != a.hash).then_some("the retention anchor has a different hash")
                        }
                        Some((s, _)) if to_u64(s, "seq")? > a.seq => None,
                        _ => Some("the record is missing and no retention anchor covers it"),
                    }
                }
            };
            if let Some(why) = mismatch {
                problems.push(AuditProblem {
                    tenant: a.tenant.clone(),
                    seq: a.seq,
                    kind: AuditProblemKind::AnchorMismatch,
                    detail: why.into(),
                });
            }
        }
        Ok(problems)
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}
