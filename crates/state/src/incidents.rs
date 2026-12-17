//! Incidents (migration 0020, data class `findings`): open findings that share an entity or an
//! indicator within a time window.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::indicator::{Indicator, extract_json, extract_text};
use sfd_contracts::{
    Classification, EffectiveClassification, Finding, FindingId, FindingStatus, PackId, Severity,
    TenantId,
};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::Result;
use crate::records::{clearance_rank, from_doc, page_limit, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};

pub const DEFAULT_INCIDENT_WINDOW_SECS: u64 = 24 * 3600;
pub const MAX_INCIDENT_WINDOW_SECS: u64 = 30 * 24 * 3600;
pub const DEFAULT_MAX_INCIDENT_MEMBERS: u32 = 32;
pub const MAX_INCIDENT_MEMBERS: u32 = 256;
pub const MAX_LINK_ENTITIES: usize = 16;
pub const MAX_LINK_INDICATORS: usize = 16;
pub const LINK_PROBE_LIMIT: u32 = 8;
const MAX_REASON_KEYS: usize = 4;
const MAX_EVIDENCE_READ: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentSettings {
    pub enabled: bool,
    pub window_seconds: u64,
    pub max_members: u32,
}

impl Default for IncidentSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            window_seconds: DEFAULT_INCIDENT_WINDOW_SECS,
            max_members: DEFAULT_MAX_INCIDENT_MEMBERS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Origin,
    SharedEntity,
    SharedIndicator,
}

impl LinkKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::SharedEntity => "shared_entity",
            Self::SharedIndicator => "shared_indicator",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkReason {
    pub kind: LinkKind,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with: Option<FindingId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentMember {
    pub finding_id: FindingId,
    /// The finding's title (untrusted text).
    #[serde(default)]
    pub title: String,
    pub pack_id: PackId,
    pub finding_type: String,
    pub severity: Severity,
    pub status: FindingStatus,
    pub likely_benign: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub low_priority: bool,
    pub classification: Classification,
    pub first_activity: DateTime<Utc>,
    pub last_activity: DateTime<Utc>,
    pub joined_at: DateTime<Utc>,
    pub reason: LinkReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub incident_id: String,
    pub first_activity: DateTime<Utc>,
    pub last_activity: DateTime<Utc>,
    pub severity: Severity,
    pub classification: Classification,
    pub member_count: u32,
    pub packs: Vec<PackId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentDetail {
    pub incident: Incident,
    pub members: Vec<IncidentMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentCursor {
    pub last_activity: DateTime<Utc>,
    pub incident_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentPage {
    pub items: Vec<Incident>,
    pub next: Option<IncidentCursor>,
}

/// What [`Incidents::on_finding_write`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkOutcome {
    pub incident_id: Option<String>,
    pub joined: bool,
    pub created: bool,
    pub full: bool,
    pub benign_on_shared_entity: Vec<FindingId>,
}

#[derive(Debug, Clone, Copy)]
pub struct Incidents;

fn entity_key(e: &EntityRef) -> String {
    format!("{}:{}", e.entity_type.as_str(), e.id.as_str())
}

fn incident_id_of(founder: &FindingId) -> String {
    format!("inc_{}", founder.as_str().trim_start_matches("fnd_"))
}

impl Incidents {
    pub async fn settings<D: Db>(db: &mut D, tenant: &TenantId) -> Result<IncidentSettings> {
        let row = sqlx::query(
            "SELECT enabled, window_seconds, max_members FROM incident_settings \
             WHERE tenant_id = ?",
        )
        .bind(tenant.as_str())
        .fetch_optional(db.conn())
        .await?;
        Ok(match row {
            None => IncidentSettings::default(),
            Some(r) => IncidentSettings {
                enabled: r.try_get::<i64, _>("enabled")? != 0,
                window_seconds: u64::try_from(r.try_get::<i64, _>("window_seconds")?)
                    .unwrap_or(DEFAULT_INCIDENT_WINDOW_SECS),
                max_members: u32::try_from(r.try_get::<i64, _>("max_members")?)
                    .unwrap_or(DEFAULT_MAX_INCIDENT_MEMBERS),
            },
        })
    }

    pub async fn configure(tx: &mut WriteTx, tenant: &TenantId, s: IncidentSettings) -> Result<()> {
        sqlx::query(
            "INSERT INTO incident_settings (tenant_id, enabled, window_seconds, max_members) \
             VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET \
               enabled = excluded.enabled, window_seconds = excluded.window_seconds, \
               max_members = excluded.max_members",
        )
        .bind(tenant.as_str())
        .bind(i64::from(s.enabled))
        .bind(i64::try_from(s.window_seconds.clamp(1, MAX_INCIDENT_WINDOW_SECS)).unwrap_or(1))
        .bind(i64::from(s.max_members.clamp(2, MAX_INCIDENT_MEMBERS)))
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    async fn link_keys(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
    ) -> Result<Vec<(&'static str, String)>> {
        let mut keys: Vec<(&'static str, String)> = finding
            .entities
            .iter()
            .take(MAX_LINK_ENTITIES)
            .map(|e| ("entity", entity_key(e)))
            .collect();
        let mut indicators: BTreeSet<Indicator> = BTreeSet::new();
        for e in &finding.entities {
            if let Some(i) = Indicator::parse_hinted(e.id.as_str(), false) {
                indicators.insert(i);
            }
        }
        let ids: Vec<_> = finding
            .evidence_refs
            .iter()
            .take(MAX_EVIDENCE_READ)
            .cloned()
            .collect();
        if !ids.is_empty() {
            let set = crate::EvidenceStore::get_many(tx, tenant, &ids).await?;
            for rec in &set.records {
                if let Some(x) = &rec.excerpt {
                    extract_json(&x.content, &mut indicators, MAX_LINK_INDICATORS * 2);
                }
            }
        }
        extract_text(
            &finding.summary,
            false,
            &mut indicators,
            MAX_LINK_INDICATORS * 2,
        );
        keys.extend(
            indicators
                .iter()
                .take(MAX_LINK_INDICATORS)
                .map(|i| ("indicator", i.key())),
        );
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    async fn incident_of(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &FindingId,
    ) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(of_finding_sql())
            .bind(tenant.as_str())
            .bind(finding.as_str())
            .bind(None::<i64>)
            .fetch_optional(tx.conn())
            .await?)
    }

    fn member_of(
        finding: &Finding,
        joined_at: DateTime<Utc>,
        reason: LinkReason,
    ) -> IncidentMember {
        IncidentMember {
            finding_id: finding.finding_id.clone(),
            title: finding.title.clone(),
            pack_id: finding.pack_id.clone(),
            finding_type: finding.finding_type.to_string(),
            severity: finding.severity,
            status: finding.status,
            likely_benign: finding.likely_benign_in_force(),
            low_priority: finding.disposition_in_force() && !finding.likely_benign_in_force(),
            classification: finding.classification,
            first_activity: finding.first_observed_at,
            last_activity: finding.last_observed_at,
            joined_at,
            reason,
        }
    }

    async fn put_member(
        tx: &mut WriteTx,
        tenant: &TenantId,
        incident_id: &str,
        m: &IncidentMember,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO incident_members (tenant_id, incident_id, finding_id, joined_at, doc) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (tenant_id, incident_id, finding_id) \
             DO UPDATE SET doc = excluded.doc",
        )
        .bind(tenant.as_str())
        .bind(incident_id)
        .bind(m.finding_id.as_str())
        .bind(ts(m.joined_at))
        .bind(to_doc(m)?)
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    async fn members_in(
        tx: &mut WriteTx,
        tenant: &TenantId,
        incident_id: &str,
    ) -> Result<Vec<IncidentMember>> {
        Self::members(tx, tenant, incident_id).await
    }

    /// The members of an incident, earliest activity first.
    pub async fn members<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        incident_id: &str,
    ) -> Result<Vec<IncidentMember>> {
        let docs: Vec<String> = sqlx::query_scalar(members_sql())
            .bind(tenant.as_str())
            .bind(incident_id)
            .bind(i64::from(MAX_INCIDENT_MEMBERS))
            .fetch_all(db.conn())
            .await?;
        let mut out: Vec<IncidentMember> = docs
            .iter()
            .map(|d| from_doc(d, "incident member"))
            .collect::<Result<_>>()?;
        out.sort_by(|a, b| {
            (a.first_activity, &a.finding_id).cmp(&(b.first_activity, &b.finding_id))
        });
        Ok(out)
    }

    async fn write_aggregate(
        tx: &mut WriteTx,
        tenant: &TenantId,
        incident_id: &str,
        created_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let now = tx.now();
        let members = Self::members_in(tx, tenant, incident_id).await?;
        let Some(first) = members.iter().map(|m| m.first_activity).min() else {
            return Ok(());
        };
        let last = members
            .iter()
            .map(|m| m.last_activity)
            .max()
            .unwrap_or(first);
        let existing: Option<String> =
            sqlx::query_scalar("SELECT doc FROM incidents WHERE tenant_id = ? AND incident_id = ?")
                .bind(tenant.as_str())
                .bind(incident_id)
                .fetch_optional(tx.conn())
                .await?;
        let existing: Option<Incident> = existing.map(|d| from_doc(&d, "incident")).transpose()?;
        let mut packs: Vec<PackId> = members.iter().map(|m| m.pack_id.clone()).collect();
        packs.sort();
        packs.dedup();
        let incident = Incident {
            incident_id: incident_id.to_owned(),
            first_activity: first,
            last_activity: last,
            severity: members
                .iter()
                .filter(|m| !m.likely_benign)
                .map(|m| m.severity)
                .max()
                .unwrap_or(Severity::Info),
            classification: Classification::join_all(members.iter().map(|m| m.classification)),
            member_count: members.len() as u32,
            packs,
            created_at: existing
                .as_ref()
                .map(|e| e.created_at)
                .or(created_at)
                .unwrap_or(now),
            updated_at: now,
        };
        if existing.as_ref().is_some_and(|e| {
            Incident {
                updated_at: e.updated_at,
                ..incident.clone()
            } == *e
        }) {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO incidents (tenant_id, incident_id, first_activity, last_activity, \
               updated_at, doc) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, incident_id) DO UPDATE SET \
               first_activity = excluded.first_activity, last_activity = excluded.last_activity, \
               updated_at = excluded.updated_at, doc = excluded.doc",
        )
        .bind(tenant.as_str())
        .bind(incident_id)
        .bind(ts(incident.first_activity))
        .bind(ts(incident.last_activity))
        .bind(ts(now))
        .bind(to_doc(&incident)?)
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    /// Links `finding` (just written) and refreshes its incident.
    pub async fn on_finding_write(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
    ) -> Result<LinkOutcome> {
        let settings = Self::settings(tx, tenant).await?;
        let mut out = LinkOutcome::default();
        if !settings.enabled {
            return Ok(out);
        }
        let now = tx.now();
        let fid = &finding.finding_id;
        let open = !finding.status.is_closed();
        let existing = Self::incident_of(tx, tenant, fid).await?;
        let keys = Self::link_keys(tx, tenant, finding).await?;
        sqlx::query("DELETE FROM incident_keys WHERE tenant_id = ? AND finding_id = ?")
            .bind(tenant.as_str())
            .bind(fid.as_str())
            .execute(tx.conn())
            .await?;
        for (kind, key) in &keys {
            sqlx::query(
                "INSERT INTO incident_keys (tenant_id, key_kind, key, finding_id, \
                   first_activity, last_activity, open) VALUES (?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant.as_str())
            .bind(kind)
            .bind(key)
            .bind(fid.as_str())
            .bind(ts(finding.first_observed_at))
            .bind(ts(finding.last_observed_at))
            .bind(i64::from(open))
            .execute(tx.conn())
            .await?;
        }
        if let Some(inc) = &existing {
            let members = Self::members_in(tx, tenant, inc).await?;
            if let Some(m) = members.iter().find(|m| &m.finding_id == fid) {
                let fresh = Self::member_of(finding, m.joined_at, m.reason.clone());
                if &fresh != m {
                    Self::put_member(tx, tenant, inc, &fresh).await?;
                }
            }
        }
        out.incident_id = existing.clone();
        if !open {
            if let Some(inc) = &existing {
                Self::write_aggregate(tx, tenant, inc, None).await?;
            }
            return Ok(out);
        }

        let window = chrono::Duration::seconds(
            i64::try_from(settings.window_seconds).unwrap_or(i64::MAX / 2000),
        );
        let lo = ts(finding.first_observed_at - window);
        let hi = ts(finding.last_observed_at + window);
        let mut candidates: BTreeMap<FindingId, (LinkKind, Vec<String>)> = BTreeMap::new();
        for (kind, key) in &keys {
            let rows: Vec<String> = sqlx::query_scalar(probe_sql())
                .bind(tenant.as_str())
                .bind(kind)
                .bind(key)
                .bind(&lo)
                .bind(&hi)
                .bind(fid.as_str())
                .bind(i64::from(LINK_PROBE_LIMIT))
                .fetch_all(tx.conn())
                .await?;
            let lk = if *kind == "entity" {
                LinkKind::SharedEntity
            } else {
                LinkKind::SharedIndicator
            };
            for other in rows {
                let Ok(other) = FindingId::new(other) else {
                    continue;
                };
                let e = candidates.entry(other).or_insert((lk, Vec::new()));
                if lk == LinkKind::SharedEntity && e.0 != LinkKind::SharedEntity {
                    *e = (lk, Vec::new());
                }
                if e.0 == lk && e.1.len() < MAX_REASON_KEYS {
                    e.1.push(key.clone());
                }
            }
        }
        if candidates.is_empty() {
            if let Some(inc) = &existing {
                Self::write_aggregate(tx, tenant, inc, None).await?;
            }
            return Ok(out);
        }
        let mut linked: BTreeMap<FindingId, Option<String>> = BTreeMap::new();
        for c in candidates.keys() {
            let inc = Self::incident_of(tx, tenant, c).await?;
            linked.insert(c.clone(), inc);
        }
        let target = existing
            .clone()
            .or_else(|| linked.values().flatten().min().cloned());
        let max = settings.max_members.clamp(2, MAX_INCIDENT_MEMBERS) as usize;
        let incident_id = match target {
            Some(t) => t,
            None => {
                let founder = candidates
                    .keys()
                    .chain(std::iter::once(fid))
                    .min()
                    .expect("one");
                out.created = true;
                incident_id_of(founder)
            }
        };
        if out.created {
            // The row must exist before its members (foreign key); the aggregate follows.
            sqlx::query(
                "INSERT INTO incidents (tenant_id, incident_id, first_activity, last_activity, \
                   updated_at, doc) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(tenant.as_str())
            .bind(&incident_id)
            .bind(ts(finding.first_observed_at))
            .bind(ts(finding.last_observed_at))
            .bind(ts(now))
            .bind(to_doc(&Incident {
                incident_id: incident_id.clone(),
                first_activity: finding.first_observed_at,
                last_activity: finding.last_observed_at,
                severity: finding.severity,
                classification: finding.classification,
                member_count: 0,
                packs: Vec::new(),
                created_at: now,
                updated_at: now,
            })?)
            .execute(tx.conn())
            .await?;
        }
        let mut count = Self::members_in(tx, tenant, &incident_id).await?.len();
        if existing.is_none() {
            if count < max {
                let through = candidates
                    .iter()
                    .find(|(c, _)| {
                        out.created || linked.get(*c).and_then(|x| x.as_ref()) == Some(&incident_id)
                    })
                    .map(|(c, (k, keys))| (c.clone(), *k, keys.clone()));
                let reason = match through {
                    Some((c, kind, keys)) => LinkReason {
                        kind,
                        keys,
                        with: Some(c),
                    },
                    None => LinkReason {
                        kind: LinkKind::Origin,
                        keys: Vec::new(),
                        with: None,
                    },
                };
                Self::put_member(
                    tx,
                    tenant,
                    &incident_id,
                    &Self::member_of(finding, now, reason),
                )
                .await?;
                count += 1;
                out.joined = true;
            } else {
                out.full = true;
            }
        }
        if out.joined || existing.is_some() {
            for (c, (kind, ckeys)) in &candidates {
                if linked.get(c).is_some_and(Option::is_some) {
                    continue;
                }
                if count >= max {
                    out.full = true;
                    break;
                }
                let Some(cf) = crate::Findings::get(tx, tenant, c).await? else {
                    continue;
                };
                if cf.status.is_closed() {
                    continue;
                }
                let reason = LinkReason {
                    kind: *kind,
                    keys: ckeys.clone(),
                    with: Some(fid.clone()),
                };
                Self::put_member(tx, tenant, &incident_id, &Self::member_of(&cf, now, reason))
                    .await?;
                count += 1;
            }
        }
        if out.created {
            let members = Self::members_in(tx, tenant, &incident_id).await?;
            if let Some(first) = members.first()
                && first.reason.kind != LinkKind::Origin
            {
                let mut m = first.clone();
                m.reason = LinkReason {
                    kind: LinkKind::Origin,
                    keys: Vec::new(),
                    with: None,
                };
                Self::put_member(tx, tenant, &incident_id, &m).await?;
            }
        }
        Self::write_aggregate(tx, tenant, &incident_id, Some(now)).await?;
        if out.joined || existing.is_some() {
            out.incident_id = Some(incident_id.clone());
        }
        if out.joined {
            let members = Self::members_in(tx, tenant, &incident_id).await?;
            let benign: BTreeSet<&FindingId> = members
                .iter()
                .filter(|m| (m.likely_benign || m.low_priority) && &m.finding_id != fid)
                .map(|m| &m.finding_id)
                .collect();
            if !benign.is_empty() {
                let mut hit: BTreeSet<FindingId> = BTreeSet::new();
                for (kind, key) in keys.iter().filter(|(k, _)| *k == "entity") {
                    let rows: Vec<String> = sqlx::query_scalar(
                        "SELECT finding_id FROM incident_keys \
                         WHERE tenant_id = ? AND key_kind = ? AND key = ? LIMIT 512",
                    )
                    .bind(tenant.as_str())
                    .bind(kind)
                    .bind(key)
                    .fetch_all(tx.conn())
                    .await?;
                    for r in rows {
                        if let Some(b) = benign.iter().find(|b| b.as_str() == r) {
                            hit.insert((*b).clone());
                        }
                    }
                }
                out.benign_on_shared_entity = hit.into_iter().collect();
            }
        }
        Ok(out)
    }

    /// The incident `finding` belongs to, if the reader may see it.
    pub async fn of_finding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        finding: &FindingId,
        max: Option<EffectiveClassification>,
    ) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(of_finding_sql())
            .bind(tenant.as_str())
            .bind(finding.as_str())
            .bind(max.map(clearance_rank))
            .fetch_optional(db.conn())
            .await?)
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        incident_id: &str,
        max: Option<EffectiveClassification>,
    ) -> Result<Option<IncidentDetail>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM incidents WHERE tenant_id = ?1 AND incident_id = ?2 \
               AND (?3 IS NULL OR classification_rank <= ?3)",
        )
        .bind(tenant.as_str())
        .bind(incident_id)
        .bind(max.map(clearance_rank))
        .fetch_optional(db.conn())
        .await?;
        let Some(doc) = doc else {
            return Ok(None);
        };
        let mut incident: Incident = from_doc(&doc, "incident")?;
        let members = Self::members(db, tenant, incident_id).await?;
        incident.member_count = members.len() as u32;
        Ok(Some(IncidentDetail { incident, members }))
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        max: Option<EffectiveClassification>,
        before: Option<&IncidentCursor>,
        limit: u32,
    ) -> Result<IncidentPage> {
        let limit = page_limit(limit);
        let docs: Vec<String> = sqlx::query_scalar(list_sql())
            .bind(tenant.as_str())
            .bind(before.map(|c| ts(c.last_activity)))
            .bind(before.map(|c| c.incident_id.as_str()))
            .bind(max.map(clearance_rank))
            .bind(i64::from(limit) + 1)
            .fetch_all(db.conn())
            .await?;
        let mut items: Vec<Incident> = docs
            .iter()
            .map(|d| from_doc(d, "incident"))
            .collect::<Result<_>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|i| IncidentCursor {
                last_activity: i.last_activity,
                incident_id: i.incident_id.clone(),
            })
        } else {
            None
        };
        Ok(IncidentPage { items, next })
    }

    pub(crate) async fn purge_entity(
        tx: &mut WriteTx,
        tenant: &TenantId,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<u64> {
        let key = format!("{entity_type}:{entity_id}");
        let n = sqlx::query(
            "DELETE FROM incidents WHERE tenant_id = ?1 AND incident_id IN ( \
               SELECT m.incident_id FROM incident_keys k JOIN incident_members m \
                 ON m.tenant_id = k.tenant_id AND m.finding_id = k.finding_id \
               WHERE k.tenant_id = ?1 AND k.key_kind = 'entity' AND k.key = ?2)",
        )
        .bind(tenant.as_str())
        .bind(&key)
        .execute(tx.conn())
        .await?
        .rows_affected();
        sqlx::query(
            "DELETE FROM incident_keys WHERE tenant_id = ? AND key_kind = 'entity' AND key = ?",
        )
        .bind(tenant.as_str())
        .bind(&key)
        .execute(tx.conn())
        .await?;
        Ok(n)
    }
}

pub(crate) fn probe_sql() -> &'static str {
    "SELECT finding_id FROM incident_keys INDEXED BY incident_keys_recent \
     WHERE tenant_id = ?1 AND key_kind = ?2 AND key = ?3 AND open = 1 \
       AND last_activity >= ?4 AND first_activity <= ?5 AND finding_id <> ?6 \
     ORDER BY last_activity DESC, finding_id LIMIT ?7"
}

pub(crate) fn of_finding_sql() -> &'static str {
    "SELECT m.incident_id FROM incident_members m INDEXED BY incident_members_by_finding \
     JOIN incidents i ON i.tenant_id = m.tenant_id AND i.incident_id = m.incident_id \
     WHERE m.tenant_id = ?1 AND m.finding_id = ?2 \
       AND (?3 IS NULL OR i.classification_rank <= ?3)"
}

pub(crate) fn members_sql() -> &'static str {
    "SELECT doc FROM incident_members WHERE tenant_id = ?1 AND incident_id = ?2 \
     ORDER BY finding_id LIMIT ?3"
}

pub(crate) fn list_sql() -> &'static str {
    "SELECT doc FROM incidents INDEXED BY incidents_by_activity \
     WHERE tenant_id = ?1 AND (?2 IS NULL OR (last_activity, incident_id) < (?2, ?3)) \
       AND (?4 IS NULL OR classification_rank <= ?4) \
     ORDER BY last_activity DESC, incident_id DESC LIMIT ?5"
}
