//! Entity profiles with alias and relationship indexes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::entity::{EntityAlias, EntityProvenance, EntityRelationship};
use sfd_contracts::{Entity, EntityId, EntityType, SourceId, TenantId};
use sqlx::Row;

use crate::error::{Result, StateError};
use crate::findings::{FindingCursor, FindingFilter, FindingPage, FindingSort, Findings};
use crate::observations::{ObservationCursor, ObservationPage, Observations};
use crate::records::{check_tenant, from_doc, invalid, page_limit, prefix_successor, to_doc, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

pub const MAX_ENTITY_OBSERVATION_REFS: usize = 100;

/// Result of [`Entities::upsert`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityUpsert {
    pub entity: Entity,
    pub created: bool,
}

/// One candidate entity for an alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasMatch {
    pub entity: EntityRef,
    pub source_id: SourceId,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// A relationship that points at an entity, with the entity it comes from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncomingRelationship {
    pub from: EntityRef,
    pub relationship: EntityRelationship,
}

/// A page of entities ordered by (type, id).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityPage {
    pub items: Vec<Entity>,
    pub next: Option<EntityRef>,
}

/// Entity repository.
#[derive(Debug, Clone, Copy)]
pub struct Entities;

impl Entities {
    pub async fn upsert(
        tx: &mut WriteTx,
        tenant: &TenantId,
        entity: &Entity,
    ) -> Result<EntityUpsert> {
        check_tenant(tenant, &entity.tenant_id)?;
        entity.validate().map_err(invalid)?;
        let key = entity.entity_ref();
        let (merged, created) = match Self::get(tx, tenant, &key).await? {
            Some(mut existing) => {
                merge(&mut existing, entity);
                (existing, false)
            }
            None => {
                let mut fresh = entity.clone();
                let n = fresh.observation_refs.len();
                if n > MAX_ENTITY_OBSERVATION_REFS {
                    fresh
                        .observation_refs
                        .drain(..n - MAX_ENTITY_OBSERVATION_REFS);
                }
                (fresh, true)
            }
        };
        store(tx, tenant, &merged).await?;
        Ok(EntityUpsert {
            entity: merged,
            created,
        })
    }

    /// Adds or widens a relationship from an existing entity inside `tx`.
    pub async fn relate(
        tx: &mut WriteTx,
        tenant: &TenantId,
        from: &EntityRef,
        relationship: EntityRelationship,
    ) -> Result<Entity> {
        let mut entity =
            Self::get(tx, tenant, from)
                .await?
                .ok_or_else(|| StateError::NotFound {
                    kind: "entity",
                    id: format!("{}:{}", from.entity_type, from.id),
                })?;
        merge_relationship(&mut entity.relationships, relationship);
        entity.validate().map_err(invalid)?;
        store(tx, tenant, &entity).await?;
        Ok(entity)
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
    ) -> Result<Option<Entity>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM entities WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?",
        )
        .bind(tenant.as_str())
        .bind(entity.entity_type.as_str())
        .bind(entity.id.as_str())
        .fetch_optional(db.conn())
        .await?;
        doc.map(|d| decode(&d, tenant)).transpose()
    }

    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity_type: Option<&EntityType>,
        id_prefix: &str,
        after: Option<&EntityRef>,
        limit: u32,
    ) -> Result<EntityPage> {
        Self::list_ranked(db, tenant, entity_type, id_prefix, after, limit, None).await
    }

    pub async fn list_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity_type: Option<&EntityType>,
        id_prefix: &str,
        after: Option<&EntityRef>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<EntityPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_ranked(db, tenant, entity_type, id_prefix, after, limit, Some(rank)).await
    }

    async fn list_ranked<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity_type: Option<&EntityType>,
        id_prefix: &str,
        after: Option<&EntityRef>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<EntityPage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(
            "SELECT doc FROM entities \
             WHERE tenant_id = ?1 AND (?2 IS NULL OR entity_type = ?2) \
               AND entity_id >= ?3 AND (?4 IS NULL OR entity_id < ?4) \
               AND (?5 IS NULL OR (entity_type, entity_id) > (?5, ?6)) \
               AND (?8 IS NULL OR classification_rank <= ?8) \
             ORDER BY entity_type, entity_id LIMIT ?7",
        )
        .bind(tenant.as_str())
        .bind(entity_type.map(|t| t.as_str()))
        .bind(id_prefix)
        .bind(prefix_successor(id_prefix))
        .bind(after.map(|a| a.entity_type.as_str()))
        .bind(after.map(|a| a.id.as_str()))
        .bind(i64::from(limit) + 1)
        .bind(max_rank)
        .fetch_all(db.conn())
        .await?;
        let mut items = rows
            .iter()
            .map(|r| decode(&r.try_get::<String, _>("doc")?, tenant))
            .collect::<Result<Vec<_>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(Entity::entity_ref)
        } else {
            None
        };
        Ok(EntityPage { items, next })
    }

    /// Every entity that carries this alias, with the source that reported it.
    pub async fn find_by_alias<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        alias_type: &EntityType,
        value: &str,
    ) -> Result<Vec<AliasMatch>> {
        let rows = sqlx::query(
            "SELECT entity_type, entity_id, source_id, first_seen, last_seen FROM entity_aliases \
             WHERE tenant_id = ? AND alias_type = ? AND alias_value = ? \
             ORDER BY entity_type, entity_id, source_id",
        )
        .bind(tenant.as_str())
        .bind(alias_type.as_str())
        .bind(value)
        .fetch_all(db.conn())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AliasMatch {
                    entity: entity_ref(r.try_get("entity_type")?, r.try_get("entity_id")?)?,
                    source_id: SourceId::new(r.try_get::<String, _>("source_id")?)
                        .map_err(|e| StateError::Corrupt(e.to_string()))?,
                    first_seen: time::decode(&r.try_get::<String, _>("first_seen")?)?,
                    last_seen: time::decode(&r.try_get::<String, _>("last_seen")?)?,
                })
            })
            .collect()
    }

    /// Relationships from other entities that point at `target`.
    pub async fn relationships_to<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        target: &EntityRef,
    ) -> Result<Vec<IncomingRelationship>> {
        let rows = sqlx::query(
            "SELECT DISTINCT from_type, from_id FROM entity_relationships \
             WHERE tenant_id = ? AND to_type = ? AND to_id = ? ORDER BY from_type, from_id",
        )
        .bind(tenant.as_str())
        .bind(target.entity_type.as_str())
        .bind(target.id.as_str())
        .fetch_all(db.conn())
        .await?;
        let mut out = Vec::new();
        for r in rows {
            let from = entity_ref(r.try_get("from_type")?, r.try_get("from_id")?)?;
            if let Some(source) = Self::get(db, tenant, &from).await? {
                for rel in source
                    .relationships
                    .into_iter()
                    .filter(|rel| rel.target == *target)
                {
                    out.push(IncomingRelationship {
                        from: from.clone(),
                        relationship: rel,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Observations that reference the entity, newest first (via the observation entity index).
    pub async fn observations<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        before: Option<&ObservationCursor>,
        limit: u32,
    ) -> Result<ObservationPage> {
        Observations::list_for_entity(db, tenant, entity, before, limit).await
    }

    pub async fn findings<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        after: Option<&FindingCursor>,
        limit: u32,
    ) -> Result<FindingPage> {
        let filter = FindingFilter {
            entity: Some(entity.clone()),
            ..FindingFilter::default()
        };
        Findings::list(db, tenant, &filter, FindingSort::UpdatedDesc, after, limit).await
    }

    pub async fn observations_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        before: Option<&ObservationCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<ObservationPage> {
        Observations::list_for_entity_cleared(db, tenant, entity, before, limit, max).await
    }

    pub async fn findings_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        entity: &EntityRef,
        after: Option<&FindingCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<FindingPage> {
        let filter = FindingFilter {
            entity: Some(entity.clone()),
            ..FindingFilter::default()
        };
        let after = after.map(crate::findings::FindingListCursor::from);
        let page = Findings::list_cleared(
            db,
            tenant,
            &filter,
            &crate::findings::FindingQueryExtras::default(),
            FindingSort::UpdatedDesc,
            after.as_ref(),
            limit,
            max,
        )
        .await?;
        Ok(FindingPage {
            items: page.items,
            next: page.next.map(|c| FindingCursor {
                at: c.at,
                finding_id: c.finding_id,
            }),
        })
    }

    pub async fn delete_not_seen_since(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM entities WHERE rowid IN ( \
               SELECT rowid FROM entities WHERE tenant_id = ? AND last_seen < ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

fn entity_ref(entity_type: String, id: String) -> Result<EntityRef> {
    Ok(EntityRef::new(
        EntityType::new(entity_type).map_err(|e| StateError::Corrupt(e.to_string()))?,
        EntityId::new(id).map_err(|e| StateError::Corrupt(e.to_string()))?,
    ))
}

fn decode(doc: &str, tenant: &TenantId) -> Result<Entity> {
    let e: Entity = from_doc(doc, "entity")?;
    check_tenant(tenant, &e.tenant_id)?;
    Ok(e)
}

async fn store(tx: &mut WriteTx, tenant: &TenantId, e: &Entity) -> Result<()> {
    let t = tenant.as_str();
    let (ty, id) = (e.entity_type.as_str(), e.id.as_str());
    sqlx::query(
        "INSERT INTO entities (tenant_id, entity_type, entity_id, first_seen, last_seen, doc, \
           stored_at) VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (tenant_id, entity_type, entity_id) DO UPDATE \
         SET first_seen = excluded.first_seen, last_seen = excluded.last_seen, doc = excluded.doc, \
           stored_at = excluded.stored_at",
    )
    .bind(t)
    .bind(ty)
    .bind(id)
    .bind(ts(e.first_seen))
    .bind(ts(e.last_seen))
    .bind(to_doc(e)?)
    .bind(ts(tx.now()))
    .execute(tx.conn())
    .await?;

    sqlx::query(
        "DELETE FROM entity_aliases WHERE tenant_id = ? AND entity_type = ? AND entity_id = ?",
    )
    .bind(t)
    .bind(ty)
    .bind(id)
    .execute(tx.conn())
    .await?;
    for a in &e.aliases {
        sqlx::query(
            "INSERT INTO entity_aliases \
             (tenant_id, alias_type, alias_value, entity_type, entity_id, source_id, first_seen, last_seen) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(t)
        .bind(a.alias_type.as_str())
        .bind(&a.value)
        .bind(ty)
        .bind(id)
        .bind(a.source_id.as_str())
        .bind(ts(a.first_seen))
        .bind(ts(a.last_seen))
        .execute(tx.conn())
        .await?;
    }
    sqlx::query(
        "DELETE FROM entity_relationships WHERE tenant_id = ? AND from_type = ? AND from_id = ?",
    )
    .bind(t)
    .bind(ty)
    .bind(id)
    .execute(tx.conn())
    .await?;
    for r in &e.relationships {
        sqlx::query(
            "INSERT INTO entity_relationships \
             (tenant_id, from_type, from_id, kind, to_type, to_id, source_id, confidence, first_seen, last_seen) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(t)
        .bind(ty)
        .bind(id)
        .bind(r.kind.as_str())
        .bind(r.target.entity_type.as_str())
        .bind(r.target.id.as_str())
        .bind(r.source_id.as_ref().map(|s| s.as_str()).unwrap_or(""))
        .bind(r.confidence)
        .bind(ts(r.first_seen))
        .bind(ts(r.last_seen))
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

fn merge(existing: &mut Entity, new: &Entity) {
    existing.first_seen = existing.first_seen.min(new.first_seen);
    existing.last_seen = existing.last_seen.max(new.last_seen);
    for (k, v) in &new.attributes {
        existing.attributes.insert(k.clone(), v.clone());
    }
    for a in &new.aliases {
        merge_alias(&mut existing.aliases, a.clone());
    }
    for r in &new.relationships {
        merge_relationship(&mut existing.relationships, r.clone());
    }
    for p in &new.provenance {
        merge_provenance(&mut existing.provenance, p.clone());
    }
    for o in &new.observation_refs {
        if !existing.observation_refs.contains(o) {
            existing.observation_refs.push(o.clone());
        }
    }
    let n = existing.observation_refs.len();
    if n > MAX_ENTITY_OBSERVATION_REFS {
        existing
            .observation_refs
            .drain(..n - MAX_ENTITY_OBSERVATION_REFS);
    }
    for b in &new.baselines {
        match existing.baselines.iter_mut().find(|x| x.name == b.name) {
            Some(slot) => *slot = b.clone(),
            None => existing.baselines.push(b.clone()),
        }
    }
    existing.classification = existing.classification.join(new.classification);
}

fn merge_alias(list: &mut Vec<EntityAlias>, a: EntityAlias) {
    match list
        .iter_mut()
        .find(|x| x.alias_type == a.alias_type && x.value == a.value && x.source_id == a.source_id)
    {
        Some(x) => {
            x.first_seen = x.first_seen.min(a.first_seen);
            x.last_seen = x.last_seen.max(a.last_seen);
        }
        None => list.push(a),
    }
}

fn merge_relationship(list: &mut Vec<EntityRelationship>, r: EntityRelationship) {
    match list
        .iter_mut()
        .find(|x| x.kind == r.kind && x.target == r.target && x.source_id == r.source_id)
    {
        Some(x) => {
            x.first_seen = x.first_seen.min(r.first_seen);
            x.last_seen = x.last_seen.max(r.last_seen);
            if r.confidence.is_some() {
                x.confidence = r.confidence;
            }
        }
        None => list.push(r),
    }
}

fn merge_provenance(list: &mut Vec<EntityProvenance>, p: EntityProvenance) {
    match list.iter_mut().find(|x| x.source_id == p.source_id) {
        Some(x) => {
            x.first_seen = x.first_seen.min(p.first_seen);
            x.last_seen = x.last_seen.max(p.last_seen);
        }
        None => list.push(p),
    }
}
