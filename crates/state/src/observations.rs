//! Observations: detector and correlator output, with an entity index.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::{EntityRef, TimeRange};
use sfd_contracts::{EntityType, Observation, ObservationId, SignalType, TenantId};
use sqlx::Row;

use crate::error::Result;
use crate::records::{check_tenant, from_doc, invalid, json_list, page_limit, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Largest result of [`Observations::find`].
pub const MAX_OBSERVATION_QUERY_LIMIT: usize = 10_000;

#[derive(Debug, Clone, PartialEq)]
pub struct ObservationQuery {
    pub entity: Option<EntityRef>,
    pub entity_type: Option<EntityType>,
    pub signal_types: Vec<SignalType>,
    pub window: TimeRange,
    pub limit: usize,
}

/// Keyset position in a listing ordered by window start, then observation id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationCursor {
    pub window_start: DateTime<Utc>,
    pub observation_id: ObservationId,
}

/// A page of observations, newest window first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObservationPage {
    pub items: Vec<Observation>,
    pub next: Option<ObservationCursor>,
}

/// Observation repository.
#[derive(Debug, Clone, Copy)]
pub struct Observations;

impl Observations {
    /// Stores `observation` inside `tx` with its entity index rows.
    pub async fn insert(
        tx: &mut WriteTx,
        tenant: &TenantId,
        observation: &Observation,
    ) -> Result<bool> {
        check_tenant(tenant, &observation.tenant_id)?;
        observation.validate().map_err(invalid)?;
        let doc = to_doc(observation)?;
        let window_start = ts(observation.window.start);
        let window_end = ts(observation.window.end);
        let inserted = sqlx::query(
            "INSERT INTO observations \
             (tenant_id, observation_id, detector_id, signal_type, window_start, window_end, \
              dedupe_key, created_at, doc, stored_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, observation_id) DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(observation.observation_id.as_str())
        .bind(observation.detector_id.as_str())
        .bind(observation.signal_type.as_str())
        .bind(&window_start)
        .bind(&window_end)
        .bind(observation.dedupe_key.as_str())
        .bind(ts(observation.created_at))
        .bind(&doc)
        .bind(ts(tx.now()))
        .execute(tx.conn())
        .await?
        .rows_affected()
            == 1;
        if !inserted {
            return Ok(false);
        }
        for entity in &observation.entities {
            sqlx::query(
                "INSERT INTO observation_entities \
                 (tenant_id, entity_type, entity_id, observation_id, window_start, window_end) \
                 VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            )
            .bind(tenant.as_str())
            .bind(entity.entity_type.as_str())
            .bind(entity.id.as_str())
            .bind(observation.observation_id.as_str())
            .bind(&window_start)
            .bind(&window_end)
            .execute(tx.conn())
            .await?;
        }
        Ok(true)
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &ObservationId,
    ) -> Result<Option<Observation>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM observations WHERE tenant_id = ? AND observation_id = ?",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| decode(&d, tenant)).transpose()
    }

    pub async fn find<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        query: &ObservationQuery,
    ) -> Result<Vec<Observation>> {
        let limit = query.limit.clamp(1, MAX_OBSERVATION_QUERY_LIMIT) as i64;
        let signals = json_list(query.signal_types.iter().map(|s| s.as_str()));
        let q_start = ts(query.window.start);
        let q_end = ts(query.window.end);
        let docs: Vec<String> = match &query.entity {
            Some(entity) => {
                if query
                    .entity_type
                    .as_ref()
                    .is_some_and(|t| *t != entity.entity_type)
                {
                    return Ok(Vec::new());
                }
                sqlx::query_scalar(
                    "SELECT o.doc FROM observation_entities e \
                       INDEXED BY observation_entities_by_entity_window \
                     JOIN observations o \
                       ON o.tenant_id = e.tenant_id AND o.observation_id = e.observation_id \
                     WHERE e.tenant_id = ?1 AND e.entity_type = ?2 AND e.entity_id = ?3 \
                       AND e.window_end >= ?4 AND e.window_start <= ?5 \
                       AND (MAX(e.window_start, ?4) = e.window_start OR MAX(e.window_start, ?4) < e.window_end) \
                       AND (MAX(e.window_start, ?4) = ?4 OR MAX(e.window_start, ?4) < ?5) \
                       AND (?6 = '[]' OR o.signal_type IN (SELECT value FROM json_each(?6))) \
                     ORDER BY e.window_start, e.window_end, e.observation_id LIMIT ?7",
                )
                .bind(tenant.as_str())
                .bind(entity.entity_type.as_str())
                .bind(entity.id.as_str())
                .bind(&q_start)
                .bind(&q_end)
                .bind(&signals)
                .bind(limit)
                .fetch_all(db.conn())
                .await?
            }
            None => {
                sqlx::query_scalar(
                    "SELECT o.doc FROM observations o INDEXED BY observations_by_window_end \
                     WHERE o.tenant_id = ?1 AND o.window_end >= ?2 AND o.window_start <= ?3 \
                       AND (MAX(o.window_start, ?2) = o.window_start OR MAX(o.window_start, ?2) < o.window_end) \
                       AND (MAX(o.window_start, ?2) = ?2 OR MAX(o.window_start, ?2) < ?3) \
                       AND (?4 = '[]' OR o.signal_type IN (SELECT value FROM json_each(?4))) \
                       AND (?5 IS NULL OR EXISTS ( \
                             SELECT 1 FROM observation_entities e \
                             WHERE e.tenant_id = o.tenant_id \
                               AND e.observation_id = o.observation_id \
                               AND e.entity_type = ?5)) \
                     ORDER BY o.window_start, o.window_end, o.observation_id LIMIT ?6",
                )
                .bind(tenant.as_str())
                .bind(&q_start)
                .bind(&q_end)
                .bind(&signals)
                .bind(query.entity_type.as_ref().map(|t| t.as_str()))
                .bind(limit)
                .fetch_all(db.conn())
                .await?
            }
        };
        docs.iter().map(|d| decode(d, tenant)).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn recent_for_entity_signal<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        signal: &SignalType,
        since: DateTime<Utc>,
        before: DateTime<Utc>,
        scan_cap: u32,
        limit: u32,
    ) -> Result<(Vec<Observation>, bool)> {
        let scan_cap = i64::from(scan_cap.clamp(1, MAX_OBSERVATION_QUERY_LIMIT as u32));
        let scanned: i64 = sqlx::query_scalar(recent_scan_count_sql())
            .bind(tenant.as_str())
            .bind(entity.entity_type.as_str())
            .bind(entity.id.as_str())
            .bind(ts(since))
            .bind(ts(before))
            .bind(scan_cap)
            .fetch_one(db.conn())
            .await?;
        let docs: Vec<String> = sqlx::query_scalar(recent_for_entity_signal_sql())
            .bind(tenant.as_str())
            .bind(entity.entity_type.as_str())
            .bind(entity.id.as_str())
            .bind(ts(since))
            .bind(ts(before))
            .bind(scan_cap)
            .bind(signal.as_str())
            .bind(i64::from(
                limit.clamp(1, MAX_OBSERVATION_QUERY_LIMIT as u32),
            ))
            .fetch_all(db.conn())
            .await?;
        let out = docs
            .iter()
            .map(|d| decode(d, tenant))
            .collect::<Result<Vec<_>>>()?;
        Ok((out, scanned >= scan_cap))
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        before: Option<&ObservationCursor>,
        limit: u32,
    ) -> Result<ObservationPage> {
        Self::list_ranked(db, tenant, from, to, before, limit, None).await
    }

    pub async fn list_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        before: Option<&ObservationCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<ObservationPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_ranked(db, tenant, from, to, before, limit, Some(rank)).await
    }

    async fn list_ranked<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        before: Option<&ObservationCursor>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<ObservationPage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(
            "SELECT doc FROM observations \
             WHERE tenant_id = ?1 AND window_start >= ?2 AND window_start < ?3 \
               AND (?4 IS NULL OR (window_start, observation_id) < (?4, ?5)) \
               AND (?7 IS NULL OR classification_rank <= ?7) \
             ORDER BY window_start DESC, observation_id DESC LIMIT ?6",
        )
        .bind(tenant.as_str())
        .bind(ts(from))
        .bind(ts(to))
        .bind(before.map(|c| ts(c.window_start)))
        .bind(before.map(|c| c.observation_id.as_str()))
        .bind(i64::from(limit) + 1)
        .bind(max_rank)
        .fetch_all(db.conn())
        .await?;
        page(rows, tenant, limit)
    }

    /// [`Observations::list_for_entity`] for a reader cleared up to `max`.
    pub async fn list_for_entity_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        before: Option<&ObservationCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<ObservationPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_for_entity_ranked(db, tenant, entity, before, limit, Some(rank)).await
    }

    /// Observations that reference `entity`, newest window first.
    pub async fn list_for_entity<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        before: Option<&ObservationCursor>,
        limit: u32,
    ) -> Result<ObservationPage> {
        Self::list_for_entity_ranked(db, tenant, entity, before, limit, None).await
    }

    async fn list_for_entity_ranked<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        before: Option<&ObservationCursor>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<ObservationPage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(
            "SELECT o.doc AS doc FROM observation_entities e \
             CROSS JOIN observations o ON o.tenant_id = e.tenant_id AND o.observation_id = e.observation_id \
             WHERE e.tenant_id = ?1 AND e.entity_type = ?2 AND e.entity_id = ?3 \
               AND (?4 IS NULL OR (o.window_start, o.observation_id) < (?4, ?5)) \
               AND (?7 IS NULL OR o.classification_rank <= ?7) \
             ORDER BY o.window_start DESC, o.observation_id DESC LIMIT ?6",
        )
        .bind(tenant.as_str())
        .bind(entity.entity_type.as_str())
        .bind(entity.id.as_str())
        .bind(before.map(|c| ts(c.window_start)))
        .bind(before.map(|c| c.observation_id.as_str()))
        .bind(i64::from(limit) + 1)
        .bind(max_rank)
        .fetch_all(db.conn())
        .await?;
        page(rows, tenant, limit)
    }

    pub async fn delete_older_than(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM observations WHERE rowid IN ( \
               SELECT rowid FROM observations WHERE tenant_id = ?1 AND window_end <= ?2 \
                 AND (window_end < ?2 OR window_start < window_end) LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(time::encode(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

macro_rules! recent_scan {
    () => {
        "SELECT e.observation_id, e.window_end \
         FROM observation_entities e INDEXED BY observation_entities_by_entity_window \
         WHERE e.tenant_id = ?1 AND e.entity_type = ?2 AND e.entity_id = ?3 \
           AND e.window_end > ?4 AND e.window_end <= ?5 \
         ORDER BY e.window_end DESC LIMIT ?6"
    };
}

pub(crate) fn recent_scan_count_sql() -> &'static str {
    concat!("SELECT COUNT(*) FROM (", recent_scan!(), ")")
}

pub(crate) fn recent_for_entity_signal_sql() -> &'static str {
    concat!(
        "SELECT o.doc FROM (",
        recent_scan!(),
        ") s CROSS JOIN observations o \
           ON o.tenant_id = ?1 AND o.observation_id = s.observation_id \
         WHERE o.signal_type = ?7 \
         ORDER BY s.window_end DESC, s.observation_id DESC LIMIT ?8"
    )
}

fn decode(doc: &str, tenant: &TenantId) -> Result<Observation> {
    let o: Observation = from_doc(doc, "observation")?;
    check_tenant(tenant, &o.tenant_id)?;
    Ok(o)
}

fn page(
    rows: Vec<sqlx::sqlite::SqliteRow>,
    tenant: &TenantId,
    limit: u32,
) -> Result<ObservationPage> {
    let mut items = rows
        .iter()
        .map(|r| decode(&r.try_get::<String, _>("doc")?, tenant))
        .collect::<Result<Vec<_>>>()?;
    let next = if items.len() > limit as usize {
        items.truncate(limit as usize);
        items.last().map(|o| ObservationCursor {
            window_start: o.window.start,
            observation_id: o.observation_id.clone(),
        })
    } else {
        None
    };
    Ok(ObservationPage { items, next })
}
