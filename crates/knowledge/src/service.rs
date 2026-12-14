//! The knowledge service: lookups (mode, ceiling, cache, limits, breaker, audit), loading, status.

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sfd_connectors::SecretResolver;
use sfd_connectors::egress::EgressGuard;
use sfd_connectors::endpoint::{EndpointOptions, PinnedEndpoint};
use sfd_connectors::secret::SecretUse;
use sfd_contracts::common::EntityRef;
use sfd_contracts::indicator::{Indicator, IndicatorKind, is_internal_ip};
use sfd_contracts::{Classification, EffectiveClassification, SharedClock, TenantId};
use sfd_state::{
    AuditLog, CaseSettings, Cases, EnvironmentFacts, FactScope, FactStatus, KnowledgeRecord,
    KnowledgeSourceState, KnowledgeStore, KvExpect, KvState, NewAuditRecord, NewEnvironmentFact,
    RateCounters, Store,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::{KnowledgeConfig, LookupMethod, Mode, SourceConfig, SourceKind};
use crate::parse::{self, clean, clean_value};

const KV_NAMESPACE: &str = "sfd.knowledge";
const KV_HASH_KEY: &str = "audit-indicator-key";
const USER_AGENT: &str = "sfd-knowledge";
pub const MAX_RECORDS_PER_RESULT: u32 = 4;

pub struct KnowledgeDeps {
    pub tenant: TenantId,
    pub store: Store,
    pub clock: SharedClock,
    pub egress: Arc<EgressGuard>,
    pub secrets: Arc<dyn SecretResolver>,
    pub config: KnowledgeConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupContext {
    pub actor: String,
    pub investigation_id: Option<String>,
}

impl LookupContext {
    pub fn investigation(id: &str) -> Self {
        Self {
            actor: "investigation".into(),
            investigation_id: Some(id.to_owned()),
        }
    }

    pub fn operator(actor: &str) -> Self {
        Self {
            actor: actor.to_owned(),
            investigation_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupStatus {
    Hit,
    Miss,
    Withheld,
    Unavailable,
    RateLimited,
}

impl LookupStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Withheld => "withheld",
            Self::Unavailable => "unavailable",
            Self::RateLimited => "rate_limited",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceResult {
    pub source: String,
    pub source_kind: String,
    pub status: LookupStatus,
    pub mode_used: String,
    pub trust: String,
    pub untrusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub records: Vec<Value>,
    pub classification: Classification,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunbookMatch {
    pub source: String,
    pub matched_by: String,
    pub record: KnowledgeRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadReport {
    pub source: String,
    pub outcome: String,
    pub records: u64,
    pub removed: u64,
    pub skipped_rows: u64,
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KnowledgeError {
    #[error("no knowledge source {0:?} is configured")]
    UnknownSource(String),
    #[error("source {0:?} is disabled")]
    Disabled(String),
    #[error("source {id}: {message}")]
    Load { id: String, message: String },
    #[error("state: {0}")]
    State(String),
}

impl From<sfd_state::StateError> for KnowledgeError {
    fn from(e: sfd_state::StateError) -> Self {
        Self::State(e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub id: String,
    pub kind: String,
    pub enabled: bool,
    pub mode: String,
    pub max_classification: EffectiveClassification,
    pub egress: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_blocked: Option<String>,
    pub records: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_live_error: Option<String>,
    #[serde(default)]
    pub refreshable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeProblem {
    pub kind: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Default, Clone)]
struct Breaker {
    failures: u32,
    open_until: Option<DateTime<Utc>>,
    trips: u64,
    last_error: Option<String>,
    last_error_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct Counters {
    lookups: BTreeMap<(String, &'static str), u64>,
    loads_ok: BTreeMap<String, u64>,
    loads_failed: BTreeMap<String, u64>,
    withheld_at: BTreeMap<String, DateTime<Utc>>,
}

enum Live {
    Ready(Box<PinnedEndpoint>),
    Blocked(String),
}

struct Inner {
    tenant: TenantId,
    store: Store,
    clock: SharedClock,
    config: KnowledgeConfig,
    secrets: Arc<dyn SecretResolver>,
    egress: Arc<EgressGuard>,
    live: BTreeMap<String, Live>,
    never_nets: Vec<ipnet::IpNet>,
    breakers: Mutex<BTreeMap<String, Breaker>>,
    counters: Mutex<Counters>,
    hash_key: tokio::sync::OnceCell<Vec<u8>>,
    health: Mutex<Vec<KnowledgeProblem>>,
}

#[derive(Clone)]
pub struct KnowledgeService {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for KnowledgeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnowledgeService")
            .field("sources", &self.inner.config.sources.len())
            .finish_non_exhaustive()
    }
}

enum LiveAnswer {
    Hit(Map<String, Value>),
    Miss,
}

fn endpoint_options(s: &SourceConfig, download: bool) -> EndpointOptions {
    EndpointOptions {
        timeout: if download {
            s.timeout.0.max(Duration::from_secs(120))
        } else {
            s.timeout.0
        },
        connect_timeout: s.connect_timeout.0,
        max_concurrency: 2,
        rate_limit: None,
        queue_timeout: Some(s.timeout.0),
        max_response_bytes: if download {
            usize::try_from(s.max_dataset_bytes).unwrap_or(usize::MAX)
        } else {
            s.max_response_bytes
        },
        ca_file: s.ca_file.clone(),
        require_tls_off_loopback: false,
        pool_idle_timeout: Duration::from_secs(60),
    }
}

fn encode(value: &str) -> String {
    use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
    const SET: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(value, SET).to_string()
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn record_kind(kind: SourceKind, indicator: IndicatorKind) -> &'static str {
    match (kind, indicator) {
        (SourceKind::MitreAttack, _) => "technique",
        (SourceKind::CisaKev, _) => "kev",
        (SourceKind::Cve, _) => "vulnerability",
        (SourceKind::AssetInventory, _) => "asset",
        (SourceKind::Runbooks, _) => "runbook",
        _ => "indicator",
    }
}

impl KnowledgeService {
    pub fn new(d: KnowledgeDeps) -> Self {
        let mut live = BTreeMap::new();
        for s in d.config.enabled_sources() {
            if let Some(l) = &s.lookup
                && s.mode.uses_live()
            {
                let state = match url::Url::parse(&crate::config::template_base(&l.url_template)) {
                    Err(e) => Live::Blocked(format!("invalid URL template: {e}")),
                    Ok(u) => match PinnedEndpoint::new(u, endpoint_options(s, false), &d.egress) {
                        Ok(e) => Live::Ready(Box::new(e)),
                        Err(e) => Live::Blocked(e.to_string()),
                    },
                };
                live.insert(s.id.clone(), state);
            }
        }
        let never_nets = d
            .config
            .never_send
            .cidrs
            .iter()
            .filter_map(|c| c.parse().ok())
            .collect();
        Self {
            inner: Arc::new(Inner {
                tenant: d.tenant,
                store: d.store,
                clock: d.clock,
                config: d.config,
                secrets: d.secrets,
                egress: d.egress,
                live,
                never_nets,
                breakers: Mutex::new(BTreeMap::new()),
                counters: Mutex::new(Counters::default()),
                hash_key: tokio::sync::OnceCell::new(),
                health: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn config(&self) -> &KnowledgeConfig {
        &self.inner.config
    }

    pub fn tenant(&self) -> &TenantId {
        &self.inner.tenant
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    fn now(&self) -> DateTime<Utc> {
        self.inner.clock.now()
    }

    pub async fn apply_case_settings(&self) -> Result<(), KnowledgeError> {
        let c = &self.inner.config.cases;
        let mut tx = self
            .inner
            .store
            .begin_write_as("knowledge.settings")
            .await?;
        let want = CaseSettings {
            enabled: c.enabled,
            max_rows: c.max_rows,
        };
        if Cases::settings(&mut tx, &self.inner.tenant).await? != want {
            Cases::configure(&mut tx, &self.inner.tenant, want).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    pub fn is_internal(&self, indicator: &Indicator) -> bool {
        if indicator.is_internal(&self.inner.config.never_send.domain_suffixes) {
            return true;
        }
        indicator
            .host()
            .and_then(|h| h.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| {
                is_internal_ip(ip) || self.inner.never_nets.iter().any(|n| n.contains(&ip))
            })
    }

    fn count(&self, source: &str, result: &'static str) {
        let mut c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *c.lookups.entry((source.to_owned(), result)).or_default() += 1;
        if result == "withheld" {
            let now = self.inner.clock.now();
            c.withheld_at.insert(source.to_owned(), now);
        }
    }

    async fn hash_key(&self) -> Result<&Vec<u8>, KnowledgeError> {
        self.inner
            .hash_key
            .get_or_try_init(|| async {
                let mut tx = self.inner.store.begin_write_as("knowledge.key").await?;
                if let Some(e) =
                    KvState::get(&mut tx, &self.inner.tenant, KV_NAMESPACE, KV_HASH_KEY).await?
                {
                    return Ok(e.value);
                }
                let mut h = Sha256::new();
                for _ in 0..2 {
                    h.update(sfd_state::random_id("k_", tx.now()).as_bytes());
                }
                let key = h.finalize().to_vec();
                KvState::put(
                    &mut tx,
                    &self.inner.tenant,
                    KV_NAMESPACE,
                    KV_HASH_KEY,
                    &key,
                    KvExpect::Absent,
                )
                .await?;
                tx.commit().await?;
                Ok(key)
            })
            .await
    }

    pub async fn indicator_hash(&self, key: &str) -> Result<String, KnowledgeError> {
        let k = self.hash_key().await?;
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(k)
            .map_err(|e| KnowledgeError::State(e.to_string()))?;
        mac.update(key.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit(
        &self,
        tx: &mut sfd_state::WriteTx,
        s: &SourceConfig,
        subject_kind: &str,
        subject_key: &str,
        class: Classification,
        ctx: &LookupContext,
        result: &str,
        reason: Option<&str>,
        hash: &str,
    ) -> Result<(), KnowledgeError> {
        let plain = class.effective() <= EffectiveClassification::Internal;
        AuditLog::append(
            tx,
            &self.inner.tenant,
            NewAuditRecord::new(
                ctx.actor.clone(),
                "knowledge.lookup",
                format!("knowledge/source/{}", s.id),
                json!({
                    "source": s.id,
                    "source_kind": s.kind.as_str(),
                    "mode": s.mode.as_str(),
                    "indicator_kind": subject_kind,
                    "indicator_hmac": hash,
                    "indicator": plain.then(|| subject_key.split_once(':').map_or(subject_key, |(_, v)| v)),
                    "indicator_classification": class,
                    "investigation_id": ctx.investigation_id,
                    "result": result,
                    "reason": reason,
                }),
            ),
        )
        .await?;
        Ok(())
    }

    fn base_result(&self, s: &SourceConfig, live: bool) -> SourceResult {
        SourceResult {
            source: s.id.clone(),
            source_kind: s.kind.as_str().to_owned(),
            status: LookupStatus::Miss,
            mode_used: "none".into(),
            trust: s.trust(live).to_owned(),
            untrusted: !(s.kind.is_internal() && !live && s.url.is_none()),
            loaded_at: None,
            fetched_at: None,
            reason: None,
            records: Vec::new(),
            classification: s.record_classification(),
        }
    }

    pub async fn lookup(
        &self,
        indicator: &Indicator,
        class: Classification,
        ctx: &LookupContext,
    ) -> Vec<SourceResult> {
        let mut out = Vec::new();
        for s in self.inner.config.enabled_sources() {
            if !s.indicator_kinds().contains(&indicator.kind) {
                continue;
            }
            out.push(
                self.lookup_at(
                    s,
                    record_kind(s.kind, indicator.kind),
                    if matches!(s.kind, SourceKind::IndicatorFeed | SourceKind::HttpLookup) {
                        indicator.key()
                    } else {
                        indicator.value.clone()
                    },
                    indicator.kind.as_str(),
                    &indicator.key(),
                    &indicator.value,
                    class,
                    !s.kind.is_internal() && self.is_internal(indicator),
                    ctx,
                )
                .await,
            );
        }
        out
    }

    pub async fn asset(
        &self,
        entity: &EntityRef,
        class: Classification,
        ctx: &LookupContext,
    ) -> Vec<SourceResult> {
        let key = parse::asset_key(entity.entity_type.as_str(), entity.id.as_str());
        let mut out = Vec::new();
        for s in self
            .inner
            .config
            .enabled_sources()
            .filter(|s| s.kind == SourceKind::AssetInventory)
        {
            let mut r = self
                .lookup_at(
                    s,
                    "asset",
                    key.clone(),
                    entity.entity_type.as_str(),
                    &key,
                    entity.id.as_str(),
                    class,
                    false,
                    ctx,
                )
                .await;
            if r.mode_used == "live" || r.mode_used == "cache" {
                r.records = r
                    .records
                    .iter()
                    .filter_map(Value::as_object)
                    .map(|m| {
                        parse::asset_from_fields(entity.entity_type.as_str(), entity.id.as_str(), m)
                    })
                    .collect();
            }
            out.push(r);
        }
        out
    }

    pub async fn technique(&self, id_or_name: &str) -> Vec<SourceResult> {
        let q = id_or_name.trim();
        let upper = q.to_ascii_uppercase();
        let (kinds, key): (&[&str], String) =
            if Indicator::parse_as(IndicatorKind::Technique, q).is_some() {
                (&["technique"], upper)
            } else if upper.starts_with("TA") && upper[2..].bytes().all(|b| b.is_ascii_digit()) {
                (&["tactic"], upper)
            } else if upper.starts_with('M')
                && upper.len() == 5
                && upper[1..].bytes().all(|b| b.is_ascii_digit())
            {
                (&["mitigation"], upper)
            } else {
                (
                    &["technique", "tactic"],
                    format!("name:{}", q.to_lowercase()),
                )
            };
        let mut out = Vec::new();
        for s in self
            .inner
            .config
            .enabled_sources()
            .filter(|s| s.kind == SourceKind::MitreAttack)
        {
            let mut r = self.base_result(s, false);
            for kind in kinds {
                self.local(s, kind, &key, &mut r).await;
                if r.status == LookupStatus::Hit {
                    break;
                }
            }
            self.count(&s.id, r.status.as_str());
            out.push(r);
        }
        out
    }

    pub async fn runbook_for(
        &self,
        finding_type: &str,
        pack: Option<&str>,
        tags: &[String],
        max: Option<EffectiveClassification>,
    ) -> Option<RunbookMatch> {
        let mut conn = self.inner.store.read().await.ok()?;
        self.runbook_for_on(&mut conn, finding_type, pack, tags, max)
            .await
    }

    /// By finding type, then tag, then pack; first source and record in key order.
    pub async fn runbook_for_on<D: sfd_state::Db>(
        &self,
        db: &mut D,
        finding_type: &str,
        pack: Option<&str>,
        tags: &[String],
        max: Option<EffectiveClassification>,
    ) -> Option<RunbookMatch> {
        let sources: Vec<String> = self
            .inner
            .config
            .enabled_sources()
            .filter(|s| s.kind == SourceKind::Runbooks)
            .map(|s| s.id.clone())
            .collect();
        if sources.is_empty() {
            return None;
        }
        let keys = std::iter::once(format!("type:{finding_type}"))
            .chain(tags.iter().take(8).map(|t| format!("tag:{t}")))
            .chain(pack.map(|p| format!("pack:{p}")));
        for key in keys {
            if key.len() > 500 {
                continue;
            }
            let found = KnowledgeStore::lookup(
                db,
                &self.inner.tenant,
                "runbook",
                &key,
                Some(&sources),
                max,
                1,
            )
            .await
            .ok()?;
            if let Some(record) = found.into_iter().next() {
                return Some(RunbookMatch {
                    source: record.source_id.clone(),
                    matched_by: key.split(':').next().unwrap_or_default().to_owned(),
                    record,
                });
            }
        }
        None
    }

    async fn local(&self, s: &SourceConfig, kind: &str, key: &str, r: &mut SourceResult) {
        r.mode_used = "local".into();
        let found = async {
            let mut conn = self.inner.store.read().await?;
            let state = KnowledgeStore::source(&mut conn, &self.inner.tenant, &s.id).await?;
            let records = if key.len() > 500 {
                Vec::new()
            } else {
                KnowledgeStore::lookup(
                    &mut conn,
                    &self.inner.tenant,
                    kind,
                    key,
                    Some(std::slice::from_ref(&s.id)),
                    None,
                    MAX_RECORDS_PER_RESULT,
                )
                .await?
            };
            Ok::<_, sfd_state::StateError>((state, records))
        }
        .await;
        match found {
            Err(e) => {
                r.status = LookupStatus::Unavailable;
                r.reason = Some("store_unavailable".into());
                tracing::warn!(source = %s.id, error = %e, "knowledge lookup: store read failed");
            }
            Ok((state, records)) => {
                r.loaded_at = state.as_ref().and_then(|x| x.loaded_at);
                if r.loaded_at.is_none() {
                    r.status = LookupStatus::Unavailable;
                    r.reason = Some("dataset_not_loaded".into());
                } else if records.is_empty() {
                    r.status = LookupStatus::Miss;
                } else {
                    r.status = LookupStatus::Hit;
                    r.classification = records
                        .iter()
                        .fold(r.classification, |c, x| c.join(x.classification));
                    r.records = records.into_iter().map(|x| x.data).collect();
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn lookup_at(
        &self,
        s: &SourceConfig,
        local_kind: &str,
        local_key: String,
        subject_kind: &str,
        subject_key: &str,
        subject_value: &str,
        class: Classification,
        internal: bool,
        ctx: &LookupContext,
    ) -> SourceResult {
        let mut r = self.base_result(s, false);
        if s.mode.uses_local() {
            self.local(s, local_kind, &local_key, &mut r).await;
            if s.mode == Mode::Local || r.status == LookupStatus::Hit {
                self.count(&s.id, r.status.as_str());
                return r;
            }
        }
        let local_loaded_at = r.loaded_at;
        let mut r = self.base_result(s, true);
        r.loaded_at = local_loaded_at;
        let outcome = self
            .live(
                s,
                subject_kind,
                subject_key,
                subject_value,
                class,
                internal,
                ctx,
                &mut r,
            )
            .await;
        if let Err(e) = outcome {
            r.status = LookupStatus::Unavailable;
            r.reason = Some("store_unavailable".into());
            tracing::warn!(source = %s.id, error = %e, "knowledge lookup: store write failed");
        }
        self.count(&s.id, r.status.as_str());
        r
    }

    #[allow(clippy::too_many_arguments)]
    async fn live(
        &self,
        s: &SourceConfig,
        subject_kind: &str,
        subject_key: &str,
        subject_value: &str,
        class: Classification,
        internal: bool,
        ctx: &LookupContext,
        r: &mut SourceResult,
    ) -> Result<(), KnowledgeError> {
        let now = self.now();
        let tenant = &self.inner.tenant;
        let hash = self.indicator_hash(subject_key).await?;
        let finish = |r: &mut SourceResult, status: LookupStatus, reason: &str| {
            r.status = status;
            r.reason = Some(reason.to_owned());
        };
        // Never sent: above the ceiling, or internal.
        let withheld = if class.effective() > s.max_classification {
            Some("above_ceiling")
        } else if internal {
            Some("internal_indicator")
        } else {
            None
        };
        if let Some(reason) = withheld {
            finish(r, LookupStatus::Withheld, reason);
            let mut tx = self.inner.store.begin_write_as("knowledge.lookup").await?;
            self.audit(
                &mut tx,
                s,
                subject_kind,
                subject_key,
                class,
                ctx,
                "withheld",
                Some(reason),
                &hash,
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        let cached = {
            let mut conn = self.inner.store.read().await?;
            KnowledgeStore::cache_get(&mut conn, tenant, &s.id, subject_key, now).await?
        };
        if let Some(c) = cached {
            r.mode_used = "cache".into();
            r.fetched_at = Some(c.fetched_at);
            r.status = if c.hit {
                r.records = vec![c.data];
                LookupStatus::Hit
            } else {
                LookupStatus::Miss
            };
            r.classification = r.classification.join(c.classification);
            let mut tx = self.inner.store.begin_write_as("knowledge.lookup").await?;
            self.audit(
                &mut tx,
                s,
                subject_kind,
                subject_key,
                class,
                ctx,
                "cached",
                Some(r.status.as_str()),
                &hash,
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        let unavailable = {
            let b = self
                .inner
                .breakers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            match (
                b.get(&s.id).and_then(|b| b.open_until),
                self.inner.live.get(&s.id),
            ) {
                (Some(until), _) if until > now => Some("circuit_open".to_owned()),
                (_, Some(Live::Blocked(_))) => Some("egress_denied".to_owned()),
                (_, None) => Some("not_configured".to_owned()),
                _ => None,
            }
        };
        if let Some(reason) = unavailable {
            finish(r, LookupStatus::Unavailable, &reason);
            let mut tx = self.inner.store.begin_write_as("knowledge.lookup").await?;
            self.audit(
                &mut tx,
                s,
                subject_kind,
                subject_key,
                class,
                ctx,
                "unavailable",
                Some(&reason),
                &hash,
            )
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        {
            let mut tx = self.inner.store.begin_write_as("knowledge.lookup").await?;
            let mut limited = None;
            if let Some(inv) = &ctx.investigation_id {
                let limit = u64::from(self.inner.config.limits.live_lookups_per_investigation);
                let out = RateCounters::try_increment(
                    &mut tx,
                    tenant,
                    &format!("knowledge:inv:{inv}"),
                    chrono::Duration::days(1),
                    limit,
                )
                .await?;
                if !out.is_counted() {
                    limited = Some("investigation_limit");
                }
            }
            if limited.is_none() {
                let out = RateCounters::try_increment(
                    &mut tx,
                    tenant,
                    &format!("knowledge:src:{}", s.id),
                    chrono::Duration::minutes(1),
                    u64::from(s.rate_limit.per_minute),
                )
                .await?;
                if !out.is_counted() {
                    limited = Some("source_limit");
                }
            }
            if let Some(reason) = limited {
                finish(r, LookupStatus::RateLimited, reason);
                self.audit(
                    &mut tx,
                    s,
                    subject_kind,
                    subject_key,
                    class,
                    ctx,
                    "rate_limited",
                    Some(reason),
                    &hash,
                )
                .await?;
                tx.commit().await?;
                return Ok(());
            }
            tx.commit().await?;
        }
        r.mode_used = "live".into();
        let answer = self.fetch(s, subject_kind, subject_value).await;
        let now = self.now();
        let mut tx = self.inner.store.begin_write_as("knowledge.lookup").await?;
        match answer {
            Ok(a) => {
                self.breaker_ok(&s.id);
                r.fetched_at = Some(now);
                let (hit, data, ttl) = match a {
                    LiveAnswer::Hit(fields) => (true, Value::Object(fields), s.cache_ttl.0),
                    LiveAnswer::Miss => (false, Value::Null, s.negative_cache_ttl.0),
                };
                let label = s.record_classification().join(class);
                KnowledgeStore::cache_put(
                    &mut tx,
                    tenant,
                    &s.id,
                    subject_key,
                    hit,
                    &data,
                    label,
                    now + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::hours(1)),
                    sfd_state::DEFAULT_MAX_CACHE_ROWS,
                )
                .await?;
                r.classification = label;
                r.status = if hit {
                    r.records = vec![data];
                    LookupStatus::Hit
                } else {
                    LookupStatus::Miss
                };
                self.audit(
                    &mut tx,
                    s,
                    subject_kind,
                    subject_key,
                    class,
                    ctx,
                    r.status.as_str(),
                    None,
                    &hash,
                )
                .await?;
            }
            Err(reason) => {
                self.breaker_failed(s, &reason, now);
                finish(r, LookupStatus::Unavailable, &reason);
                self.audit(
                    &mut tx,
                    s,
                    subject_kind,
                    subject_key,
                    class,
                    ctx,
                    "error",
                    Some(&reason),
                    &hash,
                )
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    fn breaker_ok(&self, source: &str) {
        let mut b = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(e) = b.get_mut(source) {
            e.failures = 0;
            e.open_until = None;
            e.last_error = None;
        }
    }

    fn breaker_failed(&self, s: &SourceConfig, reason: &str, now: DateTime<Utc>) {
        let mut b = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let e = b.entry(s.id.clone()).or_default();
        e.failures += 1;
        e.last_error = Some(reason.to_owned());
        e.last_error_at = Some(now);
        if e.failures >= s.breaker.failures || e.open_until.is_some() {
            e.open_until = Some(
                now + chrono::Duration::from_std(s.breaker.cooldown.0)
                    .unwrap_or(chrono::Duration::minutes(5)),
            );
            e.trips += 1;
        }
    }

    async fn headers(&self, s: &SourceConfig, origin: String) -> Result<http::HeaderMap, String> {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        );
        h.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static(USER_AGENT),
        );
        if let Some(cfg) = &s.header {
            let secret = self
                .inner
                .secrets
                .resolve_for(
                    &cfg.secret,
                    &SecretUse::new("knowledge", &s.id, Some(origin)),
                )
                .await
                .map_err(|_| "secret_unavailable".to_owned())?;
            let mut bytes = cfg.prefix.clone().into_bytes();
            bytes.extend_from_slice(secret.expose());
            let mut value = http::HeaderValue::from_bytes(&bytes)
                .map_err(|_| "secret_not_a_header_value".to_owned())?;
            value.set_sensitive(true);
            let name = http::header::HeaderName::from_bytes(cfg.name.as_bytes())
                .map_err(|_| "invalid_header_name".to_owned())?;
            h.insert(name, value);
        }
        Ok(h)
    }

    async fn fetch(
        &self,
        s: &SourceConfig,
        subject_kind: &str,
        subject_value: &str,
    ) -> Result<LiveAnswer, String> {
        let (Some(l), Some(Live::Ready(endpoint))) = (&s.lookup, self.inner.live.get(&s.id)) else {
            return Err("not_configured".into());
        };
        let rendered = l
            .url_template
            .replace("{indicator}", &encode(subject_value))
            .replace("{kind}", &encode(subject_kind));
        let url = url::Url::parse(&rendered).map_err(|_| "invalid_url".to_owned())?;
        let mut headers = self.headers(s, endpoint.destination().origin()).await?;
        let (method, body) = match l.method {
            LookupMethod::Get => (http::Method::GET, Vec::new()),
            LookupMethod::Post => {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                (
                    http::Method::POST,
                    json!({"indicator": subject_value, "kind": subject_kind})
                        .to_string()
                        .into_bytes(),
                )
            }
        };
        let resp = endpoint
            .send(method, &url, headers, body, None)
            .await
            .map_err(|e| {
                use sfd_connectors::endpoint::EndpointError as E;
                use sfd_connectors::http::TransportError as T;
                match e {
                    E::Busy { .. } => "busy",
                    E::WrongOrigin => "wrong_origin",
                    E::Transport(T::Denied(_)) => "egress_denied",
                    E::Transport(T::Timeout(_)) => "timeout",
                    E::Transport(_) => "unreachable",
                }
                .to_owned()
            })?;
        let status = resp.status.as_u16();
        if l.not_found_status.contains(&status) {
            return Ok(LiveAnswer::Miss);
        }
        if !resp.status.is_success() {
            return Err(format!("http_{status}"));
        }
        if resp.over_limit {
            return Err("response_too_large".into());
        }
        let doc: Value =
            serde_json::from_slice(&resp.body).map_err(|_| "malformed_response".to_owned())?;
        if let Some(p) = &l.found
            && !truthy(doc.pointer(p))
        {
            return Ok(LiveAnswer::Miss);
        }
        let mut fields = Map::new();
        if l.fields.is_empty() {
            fields.insert(
                "response".into(),
                clean_value(&doc, parse::MAX_FIELD_CHARS, 0),
            );
        } else {
            for (name, p) in &l.fields {
                if let Some(v) = doc.pointer(p).filter(|v| !v.is_null()) {
                    fields.insert(clean(name, 64), clean_value(v, parse::MAX_FIELD_CHARS, 1));
                }
            }
            if fields.is_empty() && l.found.is_none() {
                return Ok(LiveAnswer::Miss);
            }
        }
        if Value::Object(fields.clone()).to_string().len() > 16 * 1024 {
            return Err("response_too_large".into());
        }
        Ok(LiveAnswer::Hit(fields))
    }

    fn source_cfg(&self, id: &str) -> Result<&SourceConfig, KnowledgeError> {
        self.inner
            .config
            .source(id)
            .ok_or_else(|| KnowledgeError::UnknownSource(id.to_owned()))
    }

    fn load_err(source: &str, message: impl std::fmt::Display) -> KnowledgeError {
        KnowledgeError::Load {
            id: source.to_owned(),
            message: message.to_string(),
        }
    }

    async fn failed(&self, s: &SourceConfig, e: &KnowledgeError) {
        {
            let mut c = self
                .inner
                .counters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *c.loads_failed.entry(s.id.clone()).or_default() += 1;
        }
        let message = match e {
            KnowledgeError::Load { message, .. } => message.clone(),
            other => other.to_string(),
        };
        if let Ok(mut tx) = self.inner.store.begin_write_as("knowledge.load").await {
            let noted = KnowledgeStore::note_failure(
                &mut tx,
                &self.inner.tenant,
                &s.id,
                s.kind.as_str(),
                &clean(&message, 300),
            )
            .await;
            if noted.is_ok() {
                let _ = tx.commit().await;
            }
        }
    }

    async fn store_dataset(
        &self,
        s: &SourceConfig,
        records: Vec<sfd_state::NewKnowledgeRecord>,
        skipped: u64,
        hash: &str,
        origin: &str,
    ) -> Result<LoadReport, KnowledgeError> {
        {
            let mut conn = self.inner.store.read().await?;
            let state = KnowledgeStore::source(&mut conn, &self.inner.tenant, &s.id).await?;
            if state
                .as_ref()
                .is_some_and(|x| x.loaded_at.is_some() && x.content_hash.as_deref() == Some(hash))
            {
                drop(conn);
                KnowledgeStore::touch(&self.inner.store, &self.inner.tenant, &s.id).await?;
                return Ok(LoadReport {
                    source: s.id.clone(),
                    outcome: "unchanged".into(),
                    records: state.map_or(0, |x| x.records),
                    removed: 0,
                    skipped_rows: skipped,
                    origin: origin.to_owned(),
                });
            }
        }
        let out = KnowledgeStore::load(
            &self.inner.store,
            &self.inner.tenant,
            &s.id,
            s.kind.as_str(),
            origin,
            Some(hash),
            &records,
            500,
        )
        .await?;
        {
            let mut c = self
                .inner
                .counters
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *c.loads_ok.entry(s.id.clone()).or_default() += 1;
        }
        let mut tx = self.inner.store.begin_write_as("knowledge.load").await?;
        AuditLog::append(
            &mut tx,
            &self.inner.tenant,
            NewAuditRecord::new(
                "knowledge",
                "knowledge.dataset.loaded",
                format!("knowledge/source/{}", s.id),
                json!({"kind": s.kind.as_str(), "origin": origin, "records": out.records,
                       "removed": out.removed, "skipped_rows": skipped, "content_hash": hash}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(LoadReport {
            source: s.id.clone(),
            outcome: "loaded".into(),
            records: out.records,
            removed: out.removed,
            skipped_rows: skipped,
            origin: origin.to_owned(),
        })
    }

    async fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
        let meta = tokio::fs::symlink_metadata(path)
            .await
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{} is a symbolic link", path.display()));
        }
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if meta.len() > max {
            return Err(format!(
                "{} is {} bytes, over the limit of {max}",
                path.display(),
                meta.len()
            ));
        }
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() as u64 > max {
            return Err(format!("{} grew over the limit of {max}", path.display()));
        }
        Ok(bytes)
    }

    async fn dir_files(
        dir: &Path,
        extensions: &[&str],
        max_files: usize,
    ) -> Result<Vec<std::path::PathBuf>, String> {
        let mut rd = tokio::fs::read_dir(dir)
            .await
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut files = Vec::new();
        while let Some(entry) = rd.next_entry().await.map_err(|e| e.to_string())? {
            let p = entry.path();
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| extensions.contains(&e.to_ascii_lowercase().as_str()));
            let regular = entry.file_type().await.is_ok_and(|t| t.is_file());
            if ext_ok && regular {
                files.push(p);
                if files.len() > max_files {
                    return Err(format!(
                        "{} holds more than {max_files} dataset files",
                        dir.display()
                    ));
                }
            }
        }
        files.sort();
        Ok(files)
    }

    pub async fn import_path(
        &self,
        source_id: &str,
        path: &Path,
        actor: &str,
        origin: &str,
    ) -> Result<LoadReport, KnowledgeError> {
        let s = self.source_cfg(source_id)?;
        let result = self.import_path_inner(s, path, actor, origin).await;
        if let Err(e) = &result {
            self.failed(s, e).await;
        }
        result
    }

    async fn import_path_inner(
        &self,
        s: &SourceConfig,
        path: &Path,
        actor: &str,
        origin: &str,
    ) -> Result<LoadReport, KnowledgeError> {
        let err = |m: String| Self::load_err(&s.id, m);
        if !s.kind.has_local() {
            return Err(err(format!(
                "a `{}` source has no local dataset",
                s.kind.as_str()
            )));
        }
        let name = |p: &Path| {
            p.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned()
        };
        if s.kind == SourceKind::EnvironmentFacts {
            let bytes = Self::read_bounded(path, 1024 * 1024).await.map_err(err)?;
            return self.import_facts(s, &bytes, actor).await;
        }
        let is_dir = tokio::fs::metadata(path).await.is_ok_and(|m| m.is_dir());
        let mut hasher = Sha256::new();
        let mut records = Vec::new();
        let mut skipped = 0;
        if is_dir {
            let (exts, max_files, max_file): (&[&str], usize, u64) = match s.kind {
                SourceKind::Runbooks => (
                    &["md", "yaml", "yml"],
                    parse::MAX_RUNBOOKS,
                    parse::MAX_RUNBOOK_FILE_BYTES,
                ),
                SourceKind::Cve => (&["json"], 100_000, s.max_dataset_bytes),
                _ => {
                    return Err(err(format!(
                        "{} is a directory; a `{}` dataset is one file",
                        path.display(),
                        s.kind.as_str()
                    )));
                }
            };
            let mut total = 0u64;
            for file in Self::dir_files(path, exts, max_files).await.map_err(err)? {
                let bytes = Self::read_bounded(&file, max_file).await.map_err(err)?;
                total += bytes.len() as u64;
                if total > s.max_dataset_bytes {
                    return Err(err(format!(
                        "{} holds more than {} bytes of datasets",
                        path.display(),
                        s.max_dataset_bytes
                    )));
                }
                hasher.update(name(&file).as_bytes());
                hasher.update([0]);
                hasher.update(&bytes);
                let (r, sk) = parse::dataset(s, &bytes, &name(&file))
                    .map_err(|e| err(format!("{}: {e}", name(&file))))?;
                skipped += sk;
                records.extend(r);
                if records.len() > s.max_records as usize {
                    return Err(err(format!("more than {} records", s.max_records)));
                }
            }
            if records.is_empty() {
                return Err(err(format!("{} holds no dataset file", path.display())));
            }
            let mut seen = std::collections::BTreeSet::new();
            records.retain(|r| seen.insert((r.kind.clone(), r.key.clone())));
        } else {
            let max = if s.kind == SourceKind::Runbooks {
                parse::MAX_RUNBOOK_FILE_BYTES
            } else {
                s.max_dataset_bytes
            };
            let bytes = Self::read_bounded(path, max).await.map_err(err)?;
            hasher.update(&bytes);
            let (r, sk) = parse::dataset(s, &bytes, &name(path)).map_err(|e| err(e.to_string()))?;
            records = r;
            skipped = sk;
        }
        let hash = format!("sha256:{}", hex::encode(hasher.finalize()));
        self.store_dataset(s, records, skipped, &hash, origin).await
    }

    async fn import_facts(
        &self,
        s: &SourceConfig,
        bytes: &[u8],
        actor: &str,
    ) -> Result<LoadReport, KnowledgeError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct FileFact {
            entity_type: String,
            #[serde(default)]
            entity_id: Option<String>,
            #[serde(default)]
            id_prefix: Option<String>,
            statement: String,
            #[serde(default)]
            expires_at: Option<DateTime<Utc>>,
            #[serde(default)]
            classification: Option<EffectiveClassification>,
        }
        let err = |m: String| Self::load_err(&s.id, m);
        let text = std::str::from_utf8(bytes).map_err(|_| err("not valid UTF-8".into()))?;
        let facts: Vec<FileFact> =
            yaml_serde::from_str(text).map_err(|e| err(format!("not a list of facts: {e}")))?;
        if facts.len() > 1000 {
            return Err(err("more than 1000 facts in one file".into()));
        }
        let mut tx = self.inner.store.begin_write_as("knowledge.load").await?;
        for (i, f) in facts.iter().enumerate() {
            let scope = match (&f.entity_id, &f.id_prefix) {
                (Some(id), None) => FactScope {
                    entity_type: f.entity_type.clone(),
                    match_kind: "exact".into(),
                    value: id.clone(),
                },
                (None, Some(p)) => FactScope::prefix(&f.entity_type, p),
                _ => return Err(err(format!("fact {i}: give entity_id or id_prefix"))),
            };
            EnvironmentFacts::insert(
                &mut tx,
                &self.inner.tenant,
                &NewEnvironmentFact {
                    status: FactStatus::Confirmed,
                    scope,
                    statement: clean(&f.statement, sfd_state::MAX_FACT_STATEMENT_CHARS),
                    author: actor.to_owned(),
                    classification: f
                        .classification
                        .map(Classification::from)
                        .unwrap_or_else(|| s.record_classification()),
                    expires_at: f.expires_at,
                    provenance: None,
                },
                sfd_state::DEFAULT_MAX_ENVIRONMENT_FACTS,
            )
            .await
            .map_err(|e| err(format!("fact {i}: {e}")))?;
        }
        tx.commit().await?;
        Ok(LoadReport {
            source: s.id.clone(),
            outcome: "facts_imported".into(),
            records: facts.len() as u64,
            removed: 0,
            skipped_rows: 0,
            origin: "import".into(),
        })
    }

    pub async fn refresh(&self, source_id: &str) -> Result<Option<LoadReport>, KnowledgeError> {
        let s = self.source_cfg(source_id)?;
        if !s.is_enabled() {
            return Err(KnowledgeError::Disabled(s.id.clone()));
        }
        if let Some(path) = &s.path {
            return self
                .import_path(&s.id, path, "knowledge", "file")
                .await
                .map(Some);
        }
        let Some(raw) = &s.url else { return Ok(None) };
        let result = self.download(s, raw).await;
        if let Err(e) = &result {
            self.failed(s, e).await;
        }
        result.map(Some)
    }

    async fn download(&self, s: &SourceConfig, raw: &str) -> Result<LoadReport, KnowledgeError> {
        let err = |m: String| Self::load_err(&s.id, m);
        let url = url::Url::parse(raw).map_err(|e| err(format!("url: {e}")))?;
        let endpoint =
            PinnedEndpoint::new(url.clone(), endpoint_options(s, true), &self.inner.egress)
                .map_err(|e| err(format!("refused by the egress policy: {e}")))?;
        let headers = self
            .headers(s, endpoint.destination().origin())
            .await
            .map_err(err)?;
        let resp = endpoint
            .send(http::Method::GET, &url, headers, Vec::new(), None)
            .await
            .map_err(|e| err(format!("download failed: {e}")))?;
        if !resp.status.is_success() {
            return Err(err(format!(
                "download answered HTTP {}",
                resp.status.as_u16()
            )));
        }
        if resp.over_limit {
            return Err(err(format!(
                "the download is larger than max_dataset_bytes ({})",
                s.max_dataset_bytes
            )));
        }
        let name = url
            .path_segments()
            .and_then(|mut p| p.next_back().map(str::to_owned))
            .unwrap_or_default();
        let (records, skipped) =
            parse::dataset(s, &resp.body, &name).map_err(|e| err(e.to_string()))?;
        let hash = format!("sha256:{}", hex::encode(Sha256::digest(&resp.body)));
        self.store_dataset(s, records, skipped, &hash, "url").await
    }

    pub async fn refresh_due(&self) -> Vec<Result<LoadReport, KnowledgeError>> {
        let now = self.now();
        let mut out = Vec::new();
        for s in self.inner.config.enabled_sources() {
            if !s.mode.uses_local() || (s.path.is_none() && s.url.is_none()) {
                continue;
            }
            let state = match self.inner.store.read().await {
                Ok(mut conn) => KnowledgeStore::source(&mut conn, &self.inner.tenant, &s.id)
                    .await
                    .ok()
                    .flatten(),
                Err(_) => None,
            };
            let last = state.and_then(|x| x.last_attempt_at.or(x.loaded_at));
            let due = last.is_none_or(|t| {
                now >= t + chrono::Duration::from_std(s.refresh.0)
                    .unwrap_or(chrono::Duration::days(1))
            });
            if !due {
                continue;
            }
            match self.refresh(&s.id).await {
                Ok(Some(r)) => out.push(Ok(r)),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(source = %s.id, error = %e, "knowledge refresh failed");
                    out.push(Err(e));
                }
            }
        }
        out
    }

    fn stale(
        &self,
        s: &SourceConfig,
        state: Option<&KnowledgeSourceState>,
        now: DateTime<Utc>,
    ) -> bool {
        if !s.is_enabled() || !s.mode.uses_local() || (s.path.is_none() && s.url.is_none()) {
            return false;
        }
        match state.and_then(|x| x.loaded_at) {
            None => true,
            Some(t) => {
                now > t + chrono::Duration::from_std(s.refresh.0 * 3)
                    .unwrap_or(chrono::Duration::days(3))
            }
        }
    }

    pub async fn status(&self) -> Result<Vec<SourceStatus>, KnowledgeError> {
        let now = self.now();
        let states: BTreeMap<String, KnowledgeSourceState> = {
            let mut conn = self.inner.store.read().await?;
            KnowledgeStore::sources(&mut conn, &self.inner.tenant)
                .await?
                .into_iter()
                .map(|s| (s.source_id.clone(), s))
                .collect()
        };
        let egress = self.inner.config.egress();
        let breakers = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        Ok(self
            .inner
            .config
            .sources
            .iter()
            .map(|s| {
                let st = states.get(&s.id);
                let b = breakers.get(&s.id);
                let blocked = match self.inner.live.get(&s.id) {
                    Some(Live::Blocked(why)) => Some(why.clone()),
                    _ => s
                        .url
                        .as_ref()
                        .filter(|_| s.is_enabled())
                        .and_then(|u| self.inner.egress.check(u).err().map(|e| e.to_string())),
                };
                SourceStatus {
                    id: s.id.clone(),
                    kind: s.kind.as_str().to_owned(),
                    enabled: s.is_enabled(),
                    mode: s.mode.as_str().to_owned(),
                    max_classification: s.max_classification,
                    egress: egress
                        .iter()
                        .filter(|e| e.source == s.id)
                        .map(|e| format!("{} {}", e.what, e.origin))
                        .collect(),
                    egress_blocked: blocked,
                    records: st.map_or(0, |x| x.records),
                    loaded_at: st.and_then(|x| x.loaded_at),
                    last_attempt_at: st.and_then(|x| x.last_attempt_at),
                    last_error: st.and_then(|x| x.last_error.clone()),
                    stale: self.stale(s, st, now),
                    breaker: (s.is_enabled() && s.mode.uses_live()).then(|| {
                        match b.and_then(|b| b.open_until) {
                            Some(t) if t > now => "open",
                            Some(_) => "half_open",
                            None => "closed",
                        }
                        .to_owned()
                    }),
                    last_live_error: b.and_then(|b| b.last_error.clone()),
                    refreshable: s.is_enabled() && (s.path.is_some() || s.url.is_some()),
                }
            })
            .collect())
    }

    pub async fn problems(&self) -> Vec<KnowledgeProblem> {
        let now = self.now();
        let mut out = Vec::new();
        let Ok(status) = self.status().await else {
            return out;
        };
        let withheld = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .withheld_at
            .clone();
        for s in status.iter().filter(|s| s.enabled) {
            if s.stale {
                out.push(KnowledgeProblem {
                    kind: "knowledge.source_stale".into(),
                    source: s.id.clone(),
                    message: match (s.loaded_at, &s.last_error) {
                        (None, Some(e)) => format!("the dataset was never loaded: {e}"),
                        (None, None) => "the dataset was never loaded".into(),
                        (Some(t), e) => format!(
                            "the dataset was last loaded at {}{}",
                            t.to_rfc3339(),
                            e.as_ref()
                                .map(|e| format!(" (last error: {e})"))
                                .unwrap_or_default()
                        ),
                    },
                });
            }
            if let Some(why) = &s.egress_blocked {
                out.push(KnowledgeProblem {
                    kind: "knowledge.source_unreachable".into(),
                    source: s.id.clone(),
                    message: format!("refused by the egress policy: {why}"),
                });
            } else if s.breaker.as_deref() == Some("open") || s.last_live_error.is_some() {
                out.push(KnowledgeProblem {
                    kind: "knowledge.source_unreachable".into(),
                    source: s.id.clone(),
                    message: format!(
                        "live lookups are failing ({}); breaker {}; investigations get `unavailable`",
                        s.last_live_error.as_deref().unwrap_or("unknown"),
                        s.breaker.as_deref().unwrap_or("closed")
                    ),
                });
            }
            if withheld
                .get(&s.id)
                .is_some_and(|t| now - *t < chrono::Duration::hours(1))
            {
                out.push(KnowledgeProblem {
                    kind: "knowledge.lookups_withheld".into(),
                    source: s.id.clone(),
                    message: format!(
                        "lookups were withheld in the last hour (indicators above the source's \
                         ceiling `{}` or internal); investigations got `withheld`",
                        Classification::from(s.max_classification).as_str()
                    ),
                });
            }
        }
        out
    }

    /// Recomputes [`Self::problems`] and keeps the result for [`Self::cached_problems`].
    pub async fn refresh_health(&self) {
        let p = self.problems().await;
        *self.inner.health.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    pub fn cached_problems(&self) -> Vec<KnowledgeProblem> {
        self.inner
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn metrics(&self) -> Vec<(&'static str, String, String, u64)> {
        let c = self
            .inner
            .counters
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let b = self
            .inner
            .breakers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<(&'static str, String, String, u64)> = c
            .lookups
            .iter()
            .map(|((s, r), n)| {
                (
                    "sfd_knowledge_lookups_total",
                    s.clone(),
                    (*r).to_owned(),
                    *n,
                )
            })
            .collect();
        out.extend(
            c.loads_ok
                .iter()
                .map(|(s, n)| ("sfd_knowledge_loads_total", s.clone(), "ok".to_owned(), *n)),
        );
        out.extend(c.loads_failed.iter().map(|(s, n)| {
            (
                "sfd_knowledge_loads_total",
                s.clone(),
                "failed".to_owned(),
                *n,
            )
        }));
        out.extend(b.iter().map(|(s, x)| {
            (
                "sfd_knowledge_breaker_trips_total",
                s.clone(),
                String::new(),
                x.trips,
            )
        }));
        out
    }
}
