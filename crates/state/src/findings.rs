//! Findings with revision history, entity index and external references.

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sfd_contracts::common::EntityRef;
use sfd_contracts::finding::{
    AttributedRevision, ExternalRef, FindingPriority, FindingRevision, RevisionActor,
};
use sfd_contracts::{
    AnalysisState, ConfidenceLevel, DedupeKey, Finding, FindingId, FindingStatus, FindingType,
    PackId, Severity, SinkId, TenantId,
};
use sqlx::Row;

use crate::error::{Result, StateError, to_u64};
use crate::records::{
    SqlArg, SqlBuilder, check_tenant, from_doc, invalid, like_contains, opt_ts, page_limit, to_doc,
    ts,
};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Listing order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FindingSort {
    CreatedDesc,
    #[default]
    UpdatedDesc,
    SeverityDesc,
}

impl FindingSort {
    fn column(self) -> &'static str {
        match self {
            FindingSort::CreatedDesc => "created_at",
            FindingSort::UpdatedDesc | FindingSort::SeverityDesc => "updated_at",
        }
    }
}

/// `info` 0 < `low` 1 < `medium` 2 < `high` 3 < `critical` 4 (the `severity_rank` column).
pub(crate) fn severity_rank(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingQueryExtras {
    pub exclude_pack_ids: Vec<PackId>,
    pub confidence_levels: Vec<ConfidenceLevel>,
    pub dispositions: Vec<DispositionFilter>,
    pub priorities: Vec<FindingPriority>,
}

/// A finding's disposition state as a filter value; `None` is a finding without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionFilter {
    None,
    Active,
    Confirmed,
    Cleared,
}

impl DispositionFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Active => "active",
            Self::Confirmed => "confirmed",
            Self::Cleared => "cleared",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingListCursor {
    pub at: DateTime<Utc>,
    pub finding_id: FindingId,
    /// Required for `SeverityDesc`; ignored otherwise.
    pub severity: Option<Severity>,
}

impl From<&FindingCursor> for FindingListCursor {
    fn from(c: &FindingCursor) -> Self {
        Self {
            at: c.at,
            finding_id: c.finding_id.clone(),
            severity: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingListPage {
    pub items: Vec<Finding>,
    pub next: Option<FindingListCursor>,
}

/// Keyset position: the sort timestamp and finding id of the last item of a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingCursor {
    pub at: DateTime<Utc>,
    pub finding_id: FindingId,
}

/// Filters for [`Findings::list`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingFilter {
    pub statuses: Vec<FindingStatus>,
    pub severities: Vec<Severity>,
    pub pack_ids: Vec<PackId>,
    pub finding_types: Vec<FindingType>,
    pub analysis_states: Vec<AnalysisState>,
    pub entity: Option<EntityRef>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingPage {
    pub items: Vec<Finding>,
    pub next: Option<FindingCursor>,
}

/// Number of findings with one (severity, status) combination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingCount {
    pub severity: Severity,
    pub status: FindingStatus,
    pub count: u64,
}

/// Finding repository.
#[derive(Debug, Clone, Copy)]
pub struct Findings;

impl Findings {
    /// Stores a new finding (revision 1) inside `tx`, with its `Created` revision record.
    pub async fn create(tx: &mut WriteTx, tenant: &TenantId, finding: &Finding) -> Result<()> {
        Self::create_by(tx, tenant, finding, None).await
    }

    /// [`Findings::create`], recording who created the finding on its `Created` revision.
    pub async fn create_by(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding: &Finding,
        actor: Option<RevisionActor>,
    ) -> Result<()> {
        check_tenant(tenant, &finding.tenant_id)?;
        finding.validate().map_err(invalid)?;
        if finding.revision != 1 {
            return Err(StateError::InvalidRecord(format!(
                "a new finding starts at revision 1, got {}",
                finding.revision
            )));
        }
        if current_revision(tx, tenant, &finding.finding_id)
            .await?
            .is_some()
        {
            return Err(StateError::FindingExists(finding.finding_id.to_string()));
        }
        let doc = stored_doc(finding)?;
        sqlx::query(
            "INSERT INTO findings \
             (tenant_id, finding_id, revision, pack_id, finding_type, title, summary, severity, \
              status, analysis_state, dedupe_key, first_observed_at, last_observed_at, \
              created_at, updated_at, closed_at, doc, confidence_level, severity_rank) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(finding.finding_id.as_str())
        .bind(i64::from(finding.revision))
        .bind(finding.pack_id.as_str())
        .bind(finding.finding_type.as_str())
        .bind(&finding.title)
        .bind(&finding.summary)
        .bind(finding.severity.as_str())
        .bind(finding.status.as_str())
        .bind(enum_str(&finding.analysis_state)?)
        .bind(finding.dedupe_key.as_str())
        .bind(ts(finding.first_observed_at))
        .bind(ts(finding.last_observed_at))
        .bind(ts(finding.created_at))
        .bind(ts(finding.updated_at.unwrap_or(finding.created_at)))
        .bind(opt_ts(finding.closed_at))
        .bind(&doc)
        .bind(finding.confidence.level.as_str())
        .bind(severity_rank(finding.severity))
        .execute(tx.conn())
        .await
        .map_err(|e| map_active_conflict(e, &finding.dedupe_key))?;

        let created = AttributedRevision {
            revision: FindingRevision {
                finding_id: finding.finding_id.clone(),
                revision: 1,
                revised_at: finding.created_at,
                change: sfd_contracts::finding::RevisionChange::Created,
            },
            actor,
        };
        insert_revision(tx, tenant, &created, Some(&doc)).await?;
        write_entities(tx, tenant, finding).await?;
        append_feed(
            tx,
            tenant,
            finding,
            "finding.created",
            std::slice::from_ref(&created),
            None,
        )
        .await?;
        for r in &finding.external_refs {
            Self::record_external_ref(tx, tenant, &finding.finding_id, r).await?;
        }
        Ok(())
    }

    /// Replaces the finding with `finding` inside `tx`, appending `revisions`.
    pub async fn update(
        tx: &mut WriteTx,
        tenant: &TenantId,
        expected_revision: u32,
        finding: &Finding,
        revisions: &[FindingRevision],
    ) -> Result<()> {
        let attributed: Vec<AttributedRevision> = revisions
            .iter()
            .cloned()
            .map(AttributedRevision::from)
            .collect();
        Self::update_attributed(tx, tenant, expected_revision, finding, &attributed).await
    }

    pub async fn update_attributed(
        tx: &mut WriteTx,
        tenant: &TenantId,
        expected_revision: u32,
        finding: &Finding,
        revisions: &[AttributedRevision],
    ) -> Result<()> {
        check_tenant(tenant, &finding.tenant_id)?;
        finding.validate().map_err(invalid)?;
        let current = current_revision(tx, tenant, &finding.finding_id).await?;
        let previous_status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM findings WHERE tenant_id = ? AND finding_id = ?",
        )
        .bind(tenant.as_str())
        .bind(finding.finding_id.as_str())
        .fetch_optional(tx.conn())
        .await?;
        match current {
            None => {
                return Err(StateError::NotFound {
                    kind: "finding",
                    id: finding.finding_id.to_string(),
                });
            }
            Some(c) if c != expected_revision => {
                return Err(StateError::FindingRevisionConflict {
                    finding_id: finding.finding_id.to_string(),
                    expected: expected_revision,
                    actual: Some(c),
                });
            }
            Some(_) => {}
        }
        if revisions.is_empty() {
            return Err(StateError::InvalidRecord(
                "an update must append at least one revision".into(),
            ));
        }
        for (i, r) in revisions.iter().map(|a| &a.revision).enumerate() {
            let want = u64::from(expected_revision) + 1 + i as u64;
            if u64::from(r.revision) != want || r.finding_id != finding.finding_id {
                return Err(StateError::InvalidRecord(format!(
                    "revision record {i} is {} revision {}, expected {} revision {want}",
                    r.finding_id, r.revision, finding.finding_id
                )));
            }
        }
        if u64::from(finding.revision) != u64::from(expected_revision) + revisions.len() as u64 {
            return Err(StateError::InvalidRecord(format!(
                "finding revision {} does not match {} + {} revision records",
                finding.revision,
                expected_revision,
                revisions.len()
            )));
        }

        let doc = stored_doc(finding)?;
        let done = sqlx::query(
            "UPDATE findings SET revision = ?, pack_id = ?, finding_type = ?, title = ?, summary = ?, \
               severity = ?, status = ?, analysis_state = ?, dedupe_key = ?, first_observed_at = ?, \
               last_observed_at = ?, updated_at = ?, closed_at = ?, doc = ?, confidence_level = ?, \
               severity_rank = ? \
             WHERE tenant_id = ? AND finding_id = ? AND revision = ?",
        )
        .bind(i64::from(finding.revision))
        .bind(finding.pack_id.as_str())
        .bind(finding.finding_type.as_str())
        .bind(&finding.title)
        .bind(&finding.summary)
        .bind(finding.severity.as_str())
        .bind(finding.status.as_str())
        .bind(enum_str(&finding.analysis_state)?)
        .bind(finding.dedupe_key.as_str())
        .bind(ts(finding.first_observed_at))
        .bind(ts(finding.last_observed_at))
        .bind(ts(finding.updated_at.unwrap_or(finding.created_at)))
        .bind(opt_ts(finding.closed_at))
        .bind(&doc)
        .bind(finding.confidence.level.as_str())
        .bind(severity_rank(finding.severity))
        .bind(tenant.as_str())
        .bind(finding.finding_id.as_str())
        .bind(i64::from(expected_revision))
        .execute(tx.conn())
        .await
        .map_err(|e| map_active_conflict(e, &finding.dedupe_key))?;
        if done.rows_affected() != 1 {
            // Unreachable with the single writer, kept as a backstop.
            return Err(StateError::FindingRevisionConflict {
                finding_id: finding.finding_id.to_string(),
                expected: expected_revision,
                actual: current_revision(tx, tenant, &finding.finding_id).await?,
            });
        }
        let last = revisions.len() - 1;
        for (i, r) in revisions.iter().enumerate() {
            insert_revision(tx, tenant, r, (i == last).then_some(doc.as_str())).await?;
        }
        write_entities(tx, tenant, finding).await?;
        let kind = if finding.status == FindingStatus::Resolved
            && previous_status.as_deref() != Some(FindingStatus::Resolved.as_str())
        {
            "finding.resolved"
        } else {
            "finding.updated"
        };
        append_feed(
            tx,
            tenant,
            finding,
            kind,
            revisions,
            previous_status.as_deref(),
        )
        .await?;
        for r in &finding.external_refs {
            Self::record_external_ref(tx, tenant, &finding.finding_id, r).await?;
        }
        crate::cases::Cases::on_finding_update(
            tx,
            tenant,
            finding,
            previous_status.as_deref(),
            revisions,
        )
        .await?;
        Ok(())
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &FindingId,
    ) -> Result<Option<Finding>> {
        let doc: Option<String> =
            sqlx::query_scalar("SELECT doc FROM findings WHERE tenant_id = ? AND finding_id = ?")
                .bind(tenant.as_str())
                .bind(id.as_str())
                .fetch_optional(db.conn())
                .await?;
        match doc {
            Some(d) => Ok(Some(decode_with_refs(db, tenant, &d).await?)),
            None => Ok(None),
        }
    }

    pub async fn get_revision<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &FindingId,
        revision: u32,
    ) -> Result<Option<Finding>> {
        let snap: Option<Option<String>> = sqlx::query_scalar(
            "SELECT snapshot FROM finding_revisions WHERE tenant_id = ? AND finding_id = ? AND revision = ?",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .bind(i64::from(revision))
        .fetch_optional(db.conn())
        .await?;
        match snap.flatten() {
            Some(d) => Ok(Some(decode_with_refs(db, tenant, &d).await?)),
            None => Ok(None),
        }
    }

    /// Every revision record, oldest first.
    pub async fn history<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &FindingId,
    ) -> Result<Vec<FindingRevision>> {
        let records: Vec<String> = sqlx::query_scalar(
            "SELECT record FROM finding_revisions WHERE tenant_id = ? AND finding_id = ? ORDER BY revision",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_all(db.conn())
        .await?;
        records
            .iter()
            .map(|r| from_doc(r, "finding revision"))
            .collect()
    }

    /// Every revision record with the actor that made it, oldest first.
    pub async fn history_attributed<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &FindingId,
    ) -> Result<Vec<AttributedRevision>> {
        let records: Vec<String> = sqlx::query_scalar(
            "SELECT record FROM finding_revisions WHERE tenant_id = ? AND finding_id = ? ORDER BY revision",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_all(db.conn())
        .await?;
        records
            .iter()
            .map(|r| from_doc(r, "finding revision"))
            .collect()
    }

    /// The non-closed (open, acknowledged or investigating) finding with this dedupe key.
    pub async fn active_by_dedupe_key<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        dedupe_key: &DedupeKey,
    ) -> Result<Option<Finding>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM findings WHERE tenant_id = ? AND dedupe_key = ? \
               AND status IN ('open', 'acknowledged', 'investigating')",
        )
        .bind(tenant.as_str())
        .bind(dedupe_key.as_str())
        .fetch_optional(db.conn())
        .await?;
        match doc {
            Some(d) => Ok(Some(decode_with_refs(db, tenant, &d).await?)),
            None => Ok(None),
        }
    }

    pub async fn by_dedupe_key<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        dedupe_key: &DedupeKey,
        limit: u32,
    ) -> Result<Vec<Finding>> {
        let limit = limit.clamp(1, 64) as usize;
        let mut out = Vec::new();
        if let Some(f) = Self::active_by_dedupe_key(db, tenant, dedupe_key).await? {
            out.push(f);
        }
        let docs: Vec<String> = sqlx::query_scalar(closed_by_dedupe_key_sql())
            .bind(tenant.as_str())
            .bind(dedupe_key.as_str())
            .bind(limit as i64)
            .fetch_all(db.conn())
            .await?;
        for d in docs {
            out.push(decode_with_refs(db, tenant, &d).await?);
        }
        out.truncate(limit);
        Ok(out)
    }

    pub async fn latest_closed_by_dedupe_key<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        dedupe_key: &DedupeKey,
    ) -> Result<Option<Finding>> {
        let doc: Option<String> = sqlx::query_scalar(
            "SELECT doc FROM findings WHERE tenant_id = ? AND dedupe_key = ? AND closed_at IS NOT NULL \
             ORDER BY closed_at DESC, finding_id DESC LIMIT 1",
        )
        .bind(tenant.as_str())
        .bind(dedupe_key.as_str())
        .fetch_optional(db.conn())
        .await?;
        match doc {
            Some(d) => Ok(Some(decode_with_refs(db, tenant, &d).await?)),
            None => Ok(None),
        }
    }

    /// Filtered, keyset-paginated listing (see [`FindingSort`] for stability).
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &FindingFilter,
        sort: FindingSort,
        after: Option<&FindingCursor>,
        limit: u32,
    ) -> Result<FindingPage> {
        if sort == FindingSort::SeverityDesc && after.is_some() {
            return Err(StateError::InvalidRecord(
                "severity order pages with Findings::list_with and a FindingListCursor".into(),
            ));
        }
        let after = after.map(FindingListCursor::from);
        let page = Self::list_with(
            db,
            tenant,
            filter,
            &FindingQueryExtras::default(),
            sort,
            after.as_ref(),
            limit,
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

    pub async fn list_with<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &FindingFilter,
        extras: &FindingQueryExtras,
        sort: FindingSort,
        after: Option<&FindingListCursor>,
        limit: u32,
    ) -> Result<FindingListPage> {
        Self::list_inner(db, tenant, filter, extras, sort, after, limit, None).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &FindingFilter,
        extras: &FindingQueryExtras,
        sort: FindingSort,
        after: Option<&FindingListCursor>,
        limit: u32,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<FindingListPage> {
        let rank = crate::records::clearance_rank(max);
        Self::list_inner(db, tenant, filter, extras, sort, after, limit, Some(rank)).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn list_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        filter: &FindingFilter,
        extras: &FindingQueryExtras,
        sort: FindingSort,
        after: Option<&FindingListCursor>,
        limit: u32,
        max_rank: Option<i64>,
    ) -> Result<FindingListPage> {
        let limit = page_limit(limit);
        let col = sort.column();
        let q = finding_list_sql(tenant, filter, extras, sort, after, limit, max_rank)?;
        let rows = q.query().fetch_all(db.conn()).await?;
        let mut items = Vec::with_capacity(rows.len());
        let mut sort_keys = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(decode_with_refs(db, tenant, &r.try_get::<String, _>("doc")?).await?);
            sort_keys.push(r.try_get::<String, _>(col)?);
        }
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            let last = items.last().expect("limit >= 1");
            Some(FindingListCursor {
                at: time::decode(&sort_keys[limit as usize - 1])?,
                finding_id: last.finding_id.clone(),
                severity: (sort == FindingSort::SeverityDesc).then_some(last.severity),
            })
        } else {
            None
        };
        Ok(FindingListPage { items, next })
    }

    /// Finding counts by severity and status, for the overview page.
    pub async fn counts<D: Db>(db: &mut D, tenant: &TenantId) -> Result<Vec<FindingCount>> {
        Self::counts_excluding(db, tenant, &[]).await
    }

    /// [`Findings::counts`] leaving out findings of `exclude_pack_ids` (e.g. `sfd-test`).
    pub async fn counts_excluding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        exclude_pack_ids: &[PackId],
    ) -> Result<Vec<FindingCount>> {
        Self::counts_inner(db, tenant, exclude_pack_ids, None).await
    }

    /// [`Findings::counts_excluding`] counting only findings a reader cleared up to `max` may see.
    pub async fn counts_cleared<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        exclude_pack_ids: &[PackId],
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<Vec<FindingCount>> {
        let rank = crate::records::clearance_rank(max);
        Self::counts_inner(db, tenant, exclude_pack_ids, Some(rank)).await
    }

    async fn counts_inner<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        exclude_pack_ids: &[PackId],
        max_rank: Option<i64>,
    ) -> Result<Vec<FindingCount>> {
        let mut q = SqlBuilder::new(
            "SELECT severity, status, COUNT(*) AS n FROM findings WHERE tenant_id = ?",
        );
        q.push("", [SqlArg::Text(tenant.as_str().to_owned())]);
        if let Some(r) = max_rank {
            q.push(" AND classification_rank <= ?", [SqlArg::Int(r)]);
        }
        q.and_in(
            "pack_id",
            exclude_pack_ids.iter().map(|p| p.to_string()).collect(),
            true,
        );
        q.push(" GROUP BY severity, status ORDER BY severity, status", []);
        let rows = q.query().fetch_all(db.conn()).await?;
        rows.iter()
            .map(|r| {
                Ok(FindingCount {
                    severity: parse_enum(&r.try_get::<String, _>("severity")?)?,
                    status: parse_enum(&r.try_get::<String, _>("status")?)?,
                    count: to_u64(r.try_get("n")?, "count")?,
                })
            })
            .collect()
    }

    pub async fn record_external_ref(
        tx: &mut WriteTx,
        tenant: &TenantId,
        finding_id: &FindingId,
        external: &ExternalRef,
    ) -> Result<()> {
        if current_revision(tx, tenant, finding_id).await?.is_none() {
            return Err(StateError::NotFound {
                kind: "finding",
                id: finding_id.to_string(),
            });
        }
        let done = sqlx::query(
            "INSERT INTO finding_external_refs \
             (tenant_id, sink_id, external_id, finding_id, url, delivered_revision, delivered_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, sink_id, external_id) DO UPDATE SET \
               url = COALESCE(excluded.url, url), \
               delivered_at = CASE WHEN excluded.delivered_revision >= delivered_revision \
                                   THEN COALESCE(excluded.delivered_at, delivered_at) ELSE delivered_at END, \
               delivered_revision = MAX(delivered_revision, excluded.delivered_revision) \
             WHERE finding_id = excluded.finding_id",
        )
        .bind(tenant.as_str())
        .bind(external.sink_id.as_str())
        .bind(&external.external_id)
        .bind(finding_id.as_str())
        .bind(&external.url)
        .bind(i64::from(external.delivered_revision))
        .bind(opt_ts(external.delivered_at))
        .execute(tx.conn())
        .await?;
        if done.rows_affected() == 0 {
            return Err(StateError::InvalidRecord(format!(
                "external object {}/{} is already mapped to another finding",
                external.sink_id, external.external_id
            )));
        }
        Ok(())
    }

    /// External references of a finding, ordered by sink then external id.
    pub async fn external_refs<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &FindingId,
    ) -> Result<Vec<ExternalRef>> {
        let rows = sqlx::query(
            "SELECT sink_id, external_id, url, delivered_revision, delivered_at FROM finding_external_refs \
             WHERE tenant_id = ? AND finding_id = ? ORDER BY sink_id, external_id",
        )
        .bind(tenant.as_str())
        .bind(id.as_str())
        .fetch_all(db.conn())
        .await?;
        rows.iter()
            .map(|r| {
                Ok(ExternalRef {
                    sink_id: SinkId::new(r.try_get::<String, _>("sink_id")?)
                        .map_err(|e| StateError::Corrupt(e.to_string()))?,
                    external_id: r.try_get("external_id")?,
                    url: r.try_get("url")?,
                    delivered_revision: u32::try_from(r.try_get::<i64, _>("delivered_revision")?)
                        .map_err(|_| {
                        StateError::Corrupt("delivered_revision out of range".into())
                    })?,
                    delivered_at: crate::records::parse_opt_ts(r.try_get("delivered_at")?)?,
                })
            })
            .collect()
    }

    /// The finding an external object belongs to (reconciliation and loop prevention, 8.2).
    pub async fn find_by_external_ref<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        sink_id: &SinkId,
        external_id: &str,
    ) -> Result<Option<FindingId>> {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT finding_id FROM finding_external_refs WHERE tenant_id = ? AND sink_id = ? AND external_id = ?",
        )
        .bind(tenant.as_str())
        .bind(sink_id.as_str())
        .bind(external_id)
        .fetch_optional(db.conn())
        .await?;
        id.map(|i| FindingId::new(i).map_err(|e| StateError::Corrupt(e.to_string())))
            .transpose()
    }

    pub async fn delete_closed_before(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM findings WHERE rowid IN ( \
               SELECT rowid FROM findings WHERE tenant_id = ? AND closed_at IS NOT NULL \
                 AND closed_at < ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

async fn append_feed(
    tx: &mut WriteTx,
    tenant: &TenantId,
    finding: &Finding,
    kind: &str,
    revisions: &[AttributedRevision],
    previous_status: Option<&str>,
) -> Result<()> {
    let changes: Vec<serde_json::Value> = revisions
        .iter()
        .map(|r| {
            let change = serde_json::to_value(&r.revision.change).unwrap_or_default();
            let actor = r
                .actor
                .as_ref()
                .and_then(|a| serde_json::to_value(a).ok())
                .and_then(|v| v.get("kind").cloned());
            serde_json::json!({
                "revision": r.revision.revision,
                "change": change.get("kind").cloned().unwrap_or_default(),
                "actor": actor,
            })
        })
        .collect();
    let mut detail = serde_json::json!({
        "changes": changes,
        "analysis_state": enum_str(&finding.analysis_state)?,
        "finding_type": finding.finding_type.as_str(),
    });
    if let Some(prev) = previous_status {
        detail["previous_status"] = serde_json::Value::String(prev.to_owned());
    }
    crate::change_feed::ChangeFeed::append_classified(
        tx,
        tenant,
        &crate::change_feed::NewChange {
            kind: kind.to_owned(),
            subject_type: "finding".to_owned(),
            subject_id: finding.finding_id.to_string(),
            revision: Some(finding.revision),
            pack_id: Some(finding.pack_id.clone()),
            severity: Some(finding.severity),
            status: Some(finding.status.as_str().to_owned()),
            entities: finding.entities.clone(),
            min_role: crate::auth::Role::Viewer,
            detail,
        },
        finding.classification,
    )
    .await?;
    Ok(())
}

/// The listing query: only the filters present become predicates (fixed fragments, values bound).
pub(crate) fn finding_list_sql(
    tenant: &TenantId,
    filter: &FindingFilter,
    extras: &FindingQueryExtras,
    sort: FindingSort,
    after: Option<&FindingListCursor>,
    limit: u32,
    max_rank: Option<i64>,
) -> Result<SqlBuilder> {
    let col = sort.column();
    // `col` is one of two fixed column names, never caller input.
    let mut q = match &filter.entity {
        Some(e) => {
            let mut q = SqlBuilder::new(&format!(
                "SELECT f.doc AS doc, f.{col} AS {col} FROM finding_entities fe CROSS JOIN findings f \
                 ON f.tenant_id = fe.tenant_id AND f.finding_id = fe.finding_id \
                 WHERE fe.tenant_id = ? AND fe.entity_type = ? AND fe.entity_id = ? AND f.tenant_id = ?"
            ));
            q.push(
                "",
                [
                    SqlArg::Text(tenant.as_str().to_owned()),
                    SqlArg::Text(e.entity_type.to_string()),
                    SqlArg::Text(e.id.to_string()),
                    SqlArg::Text(tenant.as_str().to_owned()),
                ],
            );
            q
        }
        None => {
            let mut q = SqlBuilder::new(&format!(
                "SELECT f.doc AS doc, f.{col} AS {col} FROM findings f WHERE f.tenant_id = ?"
            ));
            q.push("", [SqlArg::Text(tenant.as_str().to_owned())]);
            q
        }
    };
    // Exactly the active set: written as literals so the partial indexes over active findings
    // (`findings_active_by_*`, which a bound parameter cannot match) serve the inbox.
    let mut statuses: Vec<&str> = filter.statuses.iter().map(|s| s.as_str()).collect();
    statuses.sort_unstable();
    statuses.dedup();
    if statuses == ["acknowledged", "investigating", "open"] {
        q.push(
            " AND f.status IN ('open', 'acknowledged', 'investigating')",
            [],
        );
    } else {
        q.and_in(
            "f.status",
            filter
                .statuses
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            false,
        );
    }
    q.and_in(
        "f.severity",
        filter
            .severities
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect(),
        false,
    );
    q.and_in(
        "f.pack_id",
        filter.pack_ids.iter().map(|p| p.to_string()).collect(),
        false,
    );
    q.and_in(
        "f.pack_id",
        extras
            .exclude_pack_ids
            .iter()
            .map(|p| p.to_string())
            .collect(),
        true,
    );
    q.and_in(
        "f.finding_type",
        filter.finding_types.iter().map(|t| t.to_string()).collect(),
        false,
    );
    q.and_in(
        "f.analysis_state",
        filter
            .analysis_states
            .iter()
            .map(enum_str)
            .collect::<Result<Vec<_>>>()?,
        false,
    );
    q.and_in(
        "f.confidence_level",
        extras
            .confidence_levels
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect(),
        false,
    );
    q.and_in(
        "f.disposition_state",
        extras
            .dispositions
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect(),
        false,
    );
    q.and_in(
        "f.priority",
        extras
            .priorities
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        false,
    );
    if let Some(from) = filter.from {
        q.push(&format!(" AND f.{col} >= ?"), [SqlArg::Text(ts(from))]);
    }
    if let Some(to) = filter.to {
        q.push(&format!(" AND f.{col} < ?"), [SqlArg::Text(ts(to))]);
    }
    if let Some(text) = &filter.text {
        let pattern = like_contains(text);
        q.push(
            " AND (f.title LIKE ? ESCAPE '\\' OR f.summary LIKE ? ESCAPE '\\')",
            [SqlArg::Text(pattern.clone()), SqlArg::Text(pattern)],
        );
    }
    if let Some(r) = max_rank {
        q.push(" AND f.classification_rank <= ?", [SqlArg::Int(r)]);
    }
    match (sort, after) {
        (FindingSort::SeverityDesc, Some(c)) => {
            let severity = c.severity.ok_or_else(|| {
                StateError::InvalidRecord("a severity-order cursor needs its severity".into())
            })?;
            q.push(
                " AND (f.severity_rank, f.updated_at, f.finding_id) < (?, ?, ?)",
                [
                    SqlArg::Int(severity_rank(severity)),
                    SqlArg::Text(ts(c.at)),
                    SqlArg::Text(c.finding_id.to_string()),
                ],
            );
        }
        (_, Some(c)) => q.push(
            &format!(" AND (f.{col}, f.finding_id) < (?, ?)"),
            [
                SqlArg::Text(ts(c.at)),
                SqlArg::Text(c.finding_id.to_string()),
            ],
        ),
        (_, None) => {}
    }
    let order = match sort {
        FindingSort::SeverityDesc => {
            " ORDER BY f.severity_rank DESC, f.updated_at DESC, f.finding_id DESC"
        }
        FindingSort::CreatedDesc => " ORDER BY f.created_at DESC, f.finding_id DESC",
        FindingSort::UpdatedDesc => " ORDER BY f.updated_at DESC, f.finding_id DESC",
    };
    q.push(order, []);
    q.push(" LIMIT ?", [SqlArg::Int(i64::from(limit) + 1)]);
    Ok(q)
}

async fn current_revision(
    tx: &mut WriteTx,
    tenant: &TenantId,
    id: &FindingId,
) -> Result<Option<u32>> {
    let rev: Option<i64> =
        sqlx::query_scalar("SELECT revision FROM findings WHERE tenant_id = ? AND finding_id = ?")
            .bind(tenant.as_str())
            .bind(id.as_str())
            .fetch_optional(tx.conn())
            .await?;
    rev.map(|r| u32::try_from(r).map_err(|_| StateError::Corrupt("revision out of range".into())))
        .transpose()
}

async fn insert_revision(
    tx: &mut WriteTx,
    tenant: &TenantId,
    attributed: &AttributedRevision,
    snapshot: Option<&str>,
) -> Result<()> {
    let r = &attributed.revision;
    sqlx::query(
        "INSERT INTO finding_revisions (tenant_id, finding_id, revision, revised_at, record, snapshot) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(tenant.as_str())
    .bind(r.finding_id.as_str())
    .bind(i64::from(r.revision))
    .bind(ts(r.revised_at))
    .bind(to_doc(attributed)?)
    .bind(snapshot)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn write_entities(tx: &mut WriteTx, tenant: &TenantId, f: &Finding) -> Result<()> {
    sqlx::query("DELETE FROM finding_entities WHERE tenant_id = ? AND finding_id = ?")
        .bind(tenant.as_str())
        .bind(f.finding_id.as_str())
        .execute(tx.conn())
        .await?;
    for e in &f.entities {
        sqlx::query(
            "INSERT INTO finding_entities (tenant_id, entity_type, entity_id, finding_id) \
             VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(e.entity_type.as_str())
        .bind(e.id.as_str())
        .bind(f.finding_id.as_str())
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

fn stored_doc(f: &Finding) -> Result<String> {
    let mut copy = f.clone();
    copy.external_refs.clear();
    to_doc(&copy)
}

async fn decode_with_refs<D: Db>(db: &mut D, tenant: &TenantId, doc: &str) -> Result<Finding> {
    let mut f: Finding = from_doc(doc, "finding")?;
    check_tenant(tenant, &f.tenant_id)?;
    f.external_refs = Findings::external_refs(db, tenant, &f.finding_id).await?;
    Ok(f)
}

fn map_active_conflict(e: sqlx::Error, key: &DedupeKey) -> StateError {
    match &e {
        sqlx::Error::Database(db)
            if db.is_unique_violation() && db.message().contains("dedupe_key") =>
        {
            StateError::ActiveFindingExists {
                dedupe_key: key.to_string(),
            }
        }
        _ => StateError::Database(e),
    }
}

/// The serde name of a unit enum variant (e.g. `not_requested`).
pub(crate) fn enum_str<T: Serialize>(v: &T) -> Result<String> {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        _ => Err(StateError::InvalidRecord(
            "expected a unit enum value".into(),
        )),
    }
}

fn parse_enum<T: DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(s.to_owned()))
        .map_err(|e| StateError::Corrupt(format!("unknown stored value {s:?}: {e}")))
}

pub(crate) fn closed_by_dedupe_key_sql() -> &'static str {
    "SELECT doc FROM findings INDEXED BY findings_by_dedupe_closed \
     WHERE tenant_id = ?1 AND dedupe_key = ?2 AND closed_at IS NOT NULL \
     ORDER BY closed_at DESC, finding_id DESC LIMIT ?3"
}
