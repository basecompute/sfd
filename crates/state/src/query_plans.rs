//! Query-plan checks for the dashboard's common listings (findings inbox and investigations): each
//! must read through an index, not scan the table.

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use sfd_contracts::common::EntityRef;
use sfd_contracts::{
    EntityId, EntityType, FindingId, FindingStatus, InvestigationStatus, ManualClock, PackId,
    Severity, SharedClock, TenantId,
};
use sqlx::Row;

use crate::findings::{FindingFilter, FindingQueryExtras, FindingSort, finding_list_sql};
use crate::investigations::{InvestigationFilter, investigation_list_sql};
use crate::records::SqlBuilder;
use crate::store::sealed::Sealed;
use crate::{ReadConn, Store};

async fn plan(r: &mut ReadConn, q: SqlBuilder) -> Vec<String> {
    let rows = q.explain().fetch_all(r.conn()).await.unwrap();
    rows.iter().map(|r| r.get::<String, _>("detail")).collect()
}

fn assert_indexed(label: &str, alias: &str, plan: &[String]) {
    println!("AFTER  {label}: {plan:?}");
    assert!(
        plan.iter()
            .any(|l| l.contains("USING INDEX") || l.contains("USING COVERING INDEX")),
        "{label}: {plan:?}"
    );
    let bare_scan = format!("SCAN {alias}");
    assert!(
        !plan.iter().any(|l| l.trim() == bare_scan),
        "{label} scans the whole table: {plan:?}"
    );
}

async fn old_findings_plan(
    r: &mut ReadConn,
    statuses: &str,
    packs: &str,
    entity: Option<(&str, &str)>,
) -> Vec<String> {
    let sql = "EXPLAIN QUERY PLAN SELECT doc, updated_at AS sort_at FROM findings f \
         WHERE f.tenant_id = ?1 \
           AND (?2 = '[]' OR f.status IN (SELECT value FROM json_each(?2))) \
           AND (?3 = '[]' OR f.severity IN (SELECT value FROM json_each(?3))) \
           AND (?4 = '[]' OR f.pack_id IN (SELECT value FROM json_each(?4))) \
           AND (?5 = '[]' OR f.finding_type IN (SELECT value FROM json_each(?5))) \
           AND (?6 = '[]' OR f.analysis_state IN (SELECT value FROM json_each(?6))) \
           AND (?7 IS NULL OR EXISTS (SELECT 1 FROM finding_entities e \
                 WHERE e.tenant_id = f.tenant_id AND e.finding_id = f.finding_id \
                   AND e.entity_type = ?7 AND e.entity_id = ?8)) \
           AND (?9 IS NULL OR f.updated_at >= ?9) AND (?10 IS NULL OR f.updated_at < ?10) \
           AND (?11 IS NULL OR f.title LIKE ?11 ESCAPE '\\' OR f.summary LIKE ?11 ESCAPE '\\') \
           AND (?12 IS NULL OR (f.updated_at, f.finding_id) < (?12, ?13)) \
         ORDER BY f.updated_at DESC, f.finding_id DESC LIMIT ?14";
    let rows = sqlx::query(sql)
        .bind("acme")
        .bind(statuses)
        .bind("[]")
        .bind(packs)
        .bind("[]")
        .bind("[]")
        .bind(entity.map(|e| e.0))
        .bind(entity.map(|e| e.1))
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(51_i64)
        .fetch_all(r.conn())
        .await
        .unwrap();
    rows.iter().map(|r| r.get::<String, _>("detail")).collect()
}

#[tokio::test]
async fn common_listings_read_through_indexes() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let t = TenantId::new("acme").unwrap();
    let mut r = store.read().await.unwrap();
    let active = vec![
        FindingStatus::Open,
        FindingStatus::Acknowledged,
        FindingStatus::Investigating,
    ];
    let entity = EntityRef::new(
        EntityType::new("host").unwrap(),
        EntityId::new("h1").unwrap(),
    );
    let none = FindingQueryExtras::default();
    let synthetic = FindingQueryExtras {
        exclude_pack_ids: vec![PackId::new("sfd-test").unwrap()],
        ..Default::default()
    };

    let benign = FindingQueryExtras {
        dispositions: vec![crate::findings::DispositionFilter::Active],
        ..Default::default()
    };
    let low = FindingQueryExtras {
        priorities: vec![sfd_contracts::finding::FindingPriority::Low],
        ..Default::default()
    };
    let finding_cases: Vec<(&str, FindingFilter, &FindingQueryExtras, FindingSort)> = vec![
        (
            "by disposition",
            FindingFilter::default(),
            &benign,
            FindingSort::UpdatedDesc,
        ),
        (
            "by priority",
            FindingFilter::default(),
            &low,
            FindingSort::UpdatedDesc,
        ),
        (
            "inbox (active, newest updated)",
            FindingFilter {
                statuses: active.clone(),
                ..Default::default()
            },
            &synthetic,
            FindingSort::UpdatedDesc,
        ),
        (
            "inbox by severity order",
            FindingFilter {
                statuses: active.clone(),
                ..Default::default()
            },
            &synthetic,
            FindingSort::SeverityDesc,
        ),
        (
            "by pack",
            FindingFilter {
                pack_ids: vec![PackId::new("net").unwrap()],
                ..Default::default()
            },
            &none,
            FindingSort::UpdatedDesc,
        ),
        (
            "by entity",
            FindingFilter {
                entity: Some(entity.clone()),
                ..Default::default()
            },
            &none,
            FindingSort::UpdatedDesc,
        ),
        (
            "by severity",
            FindingFilter {
                severities: vec![Severity::High, Severity::Critical],
                ..Default::default()
            },
            &none,
            FindingSort::UpdatedDesc,
        ),
    ];
    for (label, filter, extras, sort) in finding_cases {
        let q = finding_list_sql(&t, &filter, extras, sort, None, 50, None).unwrap();
        let p = plan(&mut r, q).await;
        assert_indexed(label, "f", &p);
        if label == "by disposition" || label == "by priority" {
            let index = format!("findings_{}_updated", label.replace(' ', "_"));
            assert!(p.iter().any(|l| l.contains(&index)), "{label}: {p:?}");
        }
        if label == "by entity" {
            assert!(
                p[0].starts_with("SEARCH fe USING"),
                "entity index drives: {p:?}"
            );
        }
    }
    println!(
        "BEFORE inbox (active, newest updated): {:?}",
        old_findings_plan(
            &mut r,
            r#"["open","acknowledged","investigating"]"#,
            "[]",
            None
        )
        .await
    );
    println!(
        "BEFORE by pack: {:?}",
        old_findings_plan(&mut r, "[]", r#"["net"]"#, None).await
    );
    println!(
        "BEFORE by entity: {:?}",
        old_findings_plan(&mut r, "[]", "[]", Some(("host", "h1"))).await
    );

    let inv_cases: Vec<(&str, InvestigationFilter)> = vec![
        (
            "investigations by status",
            InvestigationFilter {
                statuses: vec![
                    InvestigationStatus::Queued,
                    InvestigationStatus::Running,
                    InvestigationStatus::Waiting,
                ],
                ..Default::default()
            },
        ),
        (
            "investigations by finding",
            InvestigationFilter {
                finding_id: Some(FindingId::new("fnd_x").unwrap()),
                ..Default::default()
            },
        ),
        (
            "investigations by entity",
            InvestigationFilter {
                entity: Some(entity),
                ..Default::default()
            },
        ),
    ];
    for (label, filter) in inv_cases {
        let q = investigation_list_sql(&t, &filter, None, 50, None).unwrap();
        let p = plan(&mut r, q).await;
        assert_indexed(label, "i", &p);
        if label != "investigations by status" {
            assert!(
                p[0].starts_with("SEARCH x USING"),
                "index table drives: {p:?}"
            );
        }
    }
    let old_inv = "EXPLAIN QUERY PLAN SELECT doc FROM investigations i WHERE i.tenant_id = ?1 \
           AND (?2 = '[]' OR i.status IN (SELECT value FROM json_each(?2))) \
           AND (?3 IS NULL OR EXISTS (SELECT 1 FROM investigation_findings x WHERE x.tenant_id = i.tenant_id \
                 AND x.investigation_id = i.investigation_id AND x.finding_id = ?3)) \
         ORDER BY i.created_at DESC, i.investigation_id DESC LIMIT 51";
    for (label, statuses, finding) in [
        (
            "investigations by status",
            r#"["queued","running","waiting"]"#,
            None,
        ),
        ("investigations by finding", "[]", Some("fnd_x")),
    ] {
        let rows = sqlx::query(old_inv)
            .bind("acme")
            .bind(statuses)
            .bind(finding)
            .fetch_all(r.conn())
            .await
            .unwrap();
        let p: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("BEFORE {label}: {p:?}");
    }
}

#[tokio::test]
async fn optimize_writes_statistics_and_the_inbox_uses_the_partial_index() {
    use sqlx::Connection;
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("state.db"), clock)
        .await
        .unwrap();
    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3003) \
         INSERT INTO findings (tenant_id, finding_id, revision, pack_id, finding_type, title, summary, \
           severity, status, analysis_state, dedupe_key, first_observed_at, last_observed_at, created_at, \
           updated_at, closed_at, doc, confidence_level, severity_rank) \
         SELECT 'acme', 'fnd_' || i, 1, 'net', 'a.b', 't', 's', 'high', \
           CASE WHEN i % 1000 = 0 THEN 'open' ELSE 'resolved' END, 'complete', 'k' || i, \
           '2026-12-01T00:00:00.000000000Z', '2026-12-01T00:00:00.000000000Z', \
           printf('2026-12-01T00:%02d:%02d.000000000Z', (i / 60) % 60, i % 60), \
           printf('2026-12-01T01:%02d:%02d.000000000Z', (i / 60) % 60, i % 60), \
           CASE WHEN i % 1000 = 0 THEN NULL ELSE '2026-12-01T02:00:00.000000000Z' END, '{}', 'medium', 3 \
         FROM n",
    )
    .execute(&mut raw)
    .await
    .unwrap();
    raw.close().await.unwrap();

    let t = TenantId::new("acme").unwrap();
    let inbox = FindingFilter {
        statuses: vec![
            FindingStatus::Open,
            FindingStatus::Acknowledged,
            FindingStatus::Investigating,
        ],
        ..Default::default()
    };
    let other = FindingFilter {
        statuses: vec![FindingStatus::Open, FindingStatus::Acknowledged],
        ..Default::default()
    };
    let none = FindingQueryExtras::default();
    let q = |f: &FindingFilter, sort| finding_list_sql(&t, f, &none, sort, None, 50, None).unwrap();

    let mut r = store.read().await.unwrap();
    let stats_before: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'sqlite_stat1'")
            .fetch_one(r.conn())
            .await
            .unwrap();
    let inbox_before = plan(&mut r, q(&inbox, FindingSort::UpdatedDesc)).await;
    let rank_before = plan(&mut r, q(&inbox, FindingSort::SeverityDesc)).await;
    let other_before = plan(&mut r, q(&other, FindingSort::UpdatedDesc)).await;
    drop(r);
    println!(
        "BEFORE optimize: inbox {inbox_before:?} severity {rank_before:?} other {other_before:?}"
    );

    let report = store
        .optimize(std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert!(report.completed);
    let mut r = store.read().await.unwrap();
    let stat_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_stat1 WHERE tbl = 'findings'")
            .fetch_one(r.conn())
            .await
            .unwrap();
    let inbox_after = plan(&mut r, q(&inbox, FindingSort::UpdatedDesc)).await;
    let rank_after = plan(&mut r, q(&inbox, FindingSort::SeverityDesc)).await;
    let other_after = plan(&mut r, q(&other, FindingSort::UpdatedDesc)).await;
    println!("AFTER optimize: inbox {inbox_after:?} severity {rank_after:?} other {other_after:?}");

    assert_eq!(stats_before, 0, "no statistics before");
    assert!(stat_rows > 0, "optimize wrote statistics");
    for p in [&inbox_before, &inbox_after] {
        assert!(
            p.iter().any(|l| l.contains("findings_active_by_updated")),
            "{p:?}"
        );
    }
    for p in [&rank_before, &rank_after] {
        assert!(
            p.iter().any(|l| l.contains("findings_active_by_rank")),
            "{p:?}"
        );
    }
    // An arbitrary status subset keeps its plan: averages cannot show the skew.
    assert_eq!(other_before, other_after);
}

#[tokio::test]
async fn clearance_filters_keep_the_same_index_plans() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let t = TenantId::new("acme").unwrap();
    let mut r = store.read().await.unwrap();
    let entity = EntityRef::new(
        EntityType::new("host").unwrap(),
        EntityId::new("db-prod-7").unwrap(),
    );
    let none = FindingQueryExtras::default();
    let cases = [
        (
            "findings by text",
            FindingFilter {
                text: Some("db-prod-7".into()),
                ..Default::default()
            },
        ),
        (
            "findings by entity",
            FindingFilter {
                entity: Some(entity.clone()),
                ..Default::default()
            },
        ),
        ("findings, no filter", FindingFilter::default()),
    ];
    for (label, filter) in cases {
        let open = plan(
            &mut r,
            finding_list_sql(&t, &filter, &none, FindingSort::UpdatedDesc, None, 50, None).unwrap(),
        )
        .await;
        let cleared = plan(
            &mut r,
            finding_list_sql(
                &t,
                &filter,
                &none,
                FindingSort::UpdatedDesc,
                None,
                50,
                Some(1),
            )
            .unwrap(),
        )
        .await;
        println!("A1 {label}: without clearance {open:?}\n   with clearance    {cleared:?}");
        assert_eq!(open, cleared, "{label}");
        assert_indexed(label, "f", &cleared);
    }
    let inv = InvestigationFilter {
        entity: Some(entity),
        ..Default::default()
    };
    let open = plan(
        &mut r,
        investigation_list_sql(&t, &inv, None, 50, None).unwrap(),
    )
    .await;
    let cleared = plan(
        &mut r,
        investigation_list_sql(&t, &inv, None, 50, Some(1)).unwrap(),
    )
    .await;
    println!("A1 investigations by entity: {open:?} / {cleared:?}");
    assert_eq!(open[..2], cleared[..2]);
    assert!(cleared[0].starts_with("SEARCH x USING"), "{cleared:?}");
    assert!(
        cleared.iter().any(|l| l.starts_with("SEARCH y USING"))
            && cleared.iter().any(|l| l.starts_with("SEARCH g USING")),
        "{cleared:?}"
    );
    for (label, sql) in [
        (
            "observations by window",
            "EXPLAIN QUERY PLAN SELECT doc FROM observations WHERE tenant_id = 'acme' \
             AND window_start >= '0' AND window_start < '9' AND classification_rank <= 1 \
             ORDER BY window_start DESC, observation_id DESC LIMIT 51",
        ),
        (
            "observations by entity",
            "EXPLAIN QUERY PLAN SELECT o.doc FROM observation_entities e CROSS JOIN observations o \
             ON o.tenant_id = e.tenant_id AND o.observation_id = e.observation_id \
             WHERE e.tenant_id = 'acme' AND e.entity_type = 'host' AND e.entity_id = 'x' \
               AND o.classification_rank <= 1 \
             ORDER BY o.window_start DESC, o.observation_id DESC LIMIT 51",
        ),
        (
            "entities by id prefix",
            "EXPLAIN QUERY PLAN SELECT doc FROM entities WHERE tenant_id = 'acme' \
             AND entity_id >= 'db' AND entity_id < 'dc' AND classification_rank <= 1 \
             ORDER BY entity_type, entity_id LIMIT 51",
        ),
    ] {
        let rows = sqlx::query(sql).fetch_all(r.conn()).await.unwrap();
        let p: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("A1 {label}: {p:?}");
        assert!(
            p.iter().any(|l| l.contains("INDEX")),
            "{label} reads through an index: {p:?}"
        );
    }
}

#[tokio::test]
async fn findings_opened_cleared_keeps_its_index() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let mut plans = Vec::new();
    for rank in [None, Some(1_i64)] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::overview::OPENED_SQL
        )))
        .bind("acme")
        .bind("2026-12-01T00:00:00.000000Z")
        .bind("2026-12-02T00:00:00.000000Z")
        .bind(0_i64)
        .bind(3600_i64)
        .bind(None::<String>)
        .bind("[]")
        .bind(rank)
        .fetch_all(r.conn())
        .await
        .unwrap();
        let p: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("findings opened, clearance {rank:?}: {p:?}");
        plans.push(p);
    }
    assert_eq!(plans[0], plans[1]);
    assert!(
        plans[1].iter().any(|l| l.contains("findings_by_created")),
        "{:?}",
        plans[1]
    );
}

#[tokio::test]
async fn outbox_list_cleared_keeps_its_index() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let mut plans = Vec::new();
    for rank in [None, Some(1_i64)] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::outbox::list_sql()
        )))
        .bind("acme")
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(Some(100_i64))
        .bind(51_i64)
        .bind(rank)
        .fetch_all(r.conn())
        .await
        .unwrap();
        let p: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("outbox list, clearance {rank:?}: {p:?}");
        plans.push(p);
    }
    assert_eq!(plans[0][0], plans[1][0], "same driving index");
    assert!(plans[1][0].contains("outbox_by_seq"), "{:?}", plans[1]);
    assert!(
        plans[1]
            .iter()
            .any(|l| l.contains("SEARCH f USING INDEX sqlite_autoindex_findings_1")),
        "{:?}",
        plans[1]
    );
}

#[tokio::test]
async fn pending_approvals_cleared_keeps_its_index() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let mut plans = Vec::new();
    for rank in [None, Some(1_i64)] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::escalations::pending_sql()
        )))
        .bind("acme")
        .bind("[]")
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(51_i64)
        .bind(rank)
        .fetch_all(r.conn())
        .await
        .unwrap();
        let p: Vec<String> = rows.iter().map(|r| r.get::<String, _>("detail")).collect();
        println!("pending approvals, clearance {rank:?}: {p:?}");
        plans.push(p);
    }
    assert_eq!(plans[0][0], plans[1][0], "same driving index");
    assert!(
        plans[1][0].contains("escalations_pending_approval"),
        "{:?}",
        plans[1]
    );
}

#[tokio::test]
async fn recurrence_and_change_record_queries_read_through_indexes() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let details = |rows: Vec<sqlx::sqlite::SqliteRow>| -> Vec<String> {
        rows.iter().map(|r| r.get::<String, _>("detail")).collect()
    };

    let p = details(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::observations::recent_for_entity_signal_sql()
        )))
        .bind("acme")
        .bind("host")
        .bind("h1")
        .bind("2026-11-01T00:00:00.000000Z")
        .bind("2026-12-01T00:00:00.000000Z")
        .bind(2000_i64)
        .bind("net.volume")
        .bind(512_i64)
        .fetch_all(r.conn())
        .await
        .unwrap(),
    );
    println!("recurrence history: {p:?}");
    assert!(
        p.iter()
            .any(|l| l.contains("observation_entities_by_entity_window")),
        "{p:?}"
    );
    assert!(
        p.iter()
            .any(|l| l.contains("SEARCH o USING") && l.contains("observation_id=?")),
        "observations are fetched by primary key: {p:?}"
    );
    assert!(!p.iter().any(|l| l.trim().starts_with("SCAN o")), "{p:?}");

    let p = details(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::observations::recent_scan_count_sql()
        )))
        .bind("acme")
        .bind("host")
        .bind("h1")
        .bind("2026-11-01T00:00:00.000000Z")
        .bind("2026-12-01T00:00:00.000000Z")
        .bind(2000_i64)
        .fetch_all(r.conn())
        .await
        .unwrap(),
    );
    println!("recurrence scan count: {p:?}");
    assert!(
        p.iter()
            .any(|l| l.contains("observation_entities_by_entity_window")),
        "{p:?}"
    );

    let mut plans = Vec::new();
    for rank in [None, Some(1_i64)] {
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::change_records::for_entity_sql()
            )))
            .bind("acme")
            .bind("host")
            .bind("h1")
            .bind("2026-11-30T00:00:00.000000Z")
            .bind("2026-12-01T00:00:00.000000Z")
            .bind(rank)
            .bind(18_i64)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        println!("change records for an entity, clearance {rank:?}: {p:?}");
        assert!(
            p.iter()
                .any(|l| l.contains("change_record_targets_by_type_end")),
            "{p:?}"
        );
        assert!(!p.iter().any(|l| l.trim().starts_with("SCAN r")), "{p:?}");
        plans.push(p);
    }
    assert_eq!(plans[0], plans[1]);

    let mut plans = Vec::new();
    for rank in [None, Some(1_i64)] {
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::change_records::list_sql()
            )))
            .bind("acme")
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(rank)
            .bind(51_i64)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        println!("change record listing, clearance {rank:?}: {p:?}");
        assert!(
            p.iter().any(|l| l.contains("change_records_by_end")),
            "{p:?}"
        );
        plans.push(p);
    }
    assert_eq!(plans[0], plans[1]);

    let p = details(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::findings::closed_by_dedupe_key_sql()
        )))
        .bind("acme")
        .bind("net|k")
        .bind(8_i64)
        .fetch_all(r.conn())
        .await
        .unwrap(),
    );
    println!("closed incarnations by dedupe key: {p:?}");
    assert!(
        p.iter().any(|l| l.contains("findings_by_dedupe_closed")),
        "{p:?}"
    );
}

#[tokio::test]
async fn knowledge_fact_and_case_queries_read_through_indexes() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let details = |rows: Vec<sqlx::sqlite::SqliteRow>| -> Vec<String> {
        rows.iter().map(|r| r.get::<String, _>("detail")).collect()
    };
    let no_scan = |label: &str, p: &[String]| {
        println!("{label}: {p:?}");
        assert!(
            !p.iter().any(|l| l.trim().starts_with("SCAN")
                && !l.contains("json_each")
                && !l.contains("USING")),
            "{label} scans a table: {p:?}"
        );
    };
    for rank in [None, Some(1_i64)] {
        for sources in [None, Some("[\"kev\"]")] {
            let p = details(
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "EXPLAIN QUERY PLAN {}",
                    crate::knowledge::lookup_sql()
                )))
                .bind("acme")
                .bind("kev")
                .bind("CVE-2024-3400")
                .bind(sources)
                .bind(rank)
                .bind(8_i64)
                .fetch_all(r.conn())
                .await
                .unwrap(),
            );
            no_scan("knowledge lookup", &p);
            assert!(
                p.iter()
                    .any(|l| l.contains("sqlite_autoindex_knowledge_index_1")
                        || l.contains("PRIMARY KEY")),
                "{p:?}"
            );
        }
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::knowledge::facts_for_entity_sql()
            )))
            .bind("acme")
            .bind("host")
            .bind("backup-01")
            .bind("2026-12-01T00:00:00.000000Z")
            .bind(rank)
            .bind(8_i64)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        no_scan("facts for an entity", &p);
        assert!(
            p.iter().any(|l| l.contains("environment_facts_by_scope")),
            "{p:?}"
        );
        for (sql, index, status) in [
            (
                crate::knowledge::facts_list_by_status_sql(),
                "environment_facts_by_status",
                Some("proposed"),
            ),
            (
                crate::knowledge::facts_list_sql(),
                "environment_facts_by_created",
                None,
            ),
        ] {
            let p = details(
                sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                    .bind("acme")
                    .bind(status)
                    .bind(None::<String>)
                    .bind(None::<String>)
                    .bind(rank)
                    .bind(51_i64)
                    .fetch_all(r.conn())
                    .await
                    .unwrap(),
            );
            no_scan("fact listing", &p);
            assert!(p.iter().any(|l| l.contains(index)), "{p:?}");
        }
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::cases::list_sql()
            )))
            .bind("acme")
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(rank)
            .bind(51_i64)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        no_scan("case listing", &p);
        assert!(p.iter().any(|l| l.contains("cases_by_updated")), "{p:?}");
        for packs in [None, Some("[\"network-security\"]")] {
            let p = details(
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "EXPLAIN QUERY PLAN {}",
                    crate::cases::similar_probe_sql()
                )))
                .bind("acme")
                .bind("entity")
                .bind("host:backup-01")
                .bind(rank)
                .bind(packs)
                .bind(32_i64)
                .fetch_all(r.conn())
                .await
                .unwrap(),
            );
            no_scan("similar-case probe", &p);
            assert!(
                p.iter()
                    .any(|l| l.contains("USING COVERING INDEX case_keys_recent")),
                "{p:?}"
            );
            assert!(
                !p.iter().any(|l| l.contains("TEMP B-TREE")),
                "the probe is ordered by its index: {p:?}"
            );
        }
    }
}

#[tokio::test]
async fn incident_queries_read_through_indexes() {
    let clock: SharedClock = Arc::new(ManualClock::new(
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
    ));
    let store = Store::open_temporary(clock).await.unwrap();
    let mut r = store.read().await.unwrap();
    let details = |rows: Vec<sqlx::sqlite::SqliteRow>| -> Vec<String> {
        rows.iter().map(|r| r.get::<String, _>("detail")).collect()
    };
    let no_scan = |label: &str, p: &[String]| {
        println!("{label}: {p:?}");
        assert!(
            !p.iter()
                .any(|l| l.trim().starts_with("SCAN") && !l.contains("USING")),
            "{label} scans a table: {p:?}"
        );
    };
    let p = details(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::incidents::probe_sql()
        )))
        .bind("acme")
        .bind("entity")
        .bind("host:db-01")
        .bind("2026-11-30T00:00:00.000000Z")
        .bind("2026-12-02T00:00:00.000000Z")
        .bind("fnd_a")
        .bind(8_i64)
        .fetch_all(r.conn())
        .await
        .unwrap(),
    );
    no_scan("link probe", &p);
    assert!(
        p.iter()
            .any(|l| l.contains("USING COVERING INDEX incident_keys_recent")),
        "{p:?}"
    );
    assert!(
        !p.iter().any(|l| l.contains("TEMP B-TREE")),
        "the probe is ordered by its index: {p:?}"
    );
    for rank in [None, Some(1_i64)] {
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::incidents::of_finding_sql()
            )))
            .bind("acme")
            .bind("fnd_a")
            .bind(rank)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        no_scan("incident of a finding", &p);
        assert!(
            p.iter().any(|l| l.contains("incident_members_by_finding")),
            "{p:?}"
        );
        let p = details(
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                crate::incidents::list_sql()
            )))
            .bind("acme")
            .bind(None::<String>)
            .bind(None::<String>)
            .bind(rank)
            .bind(51_i64)
            .fetch_all(r.conn())
            .await
            .unwrap(),
        );
        no_scan("incident listing", &p);
        assert!(
            p.iter().any(|l| l.contains("incidents_by_activity")),
            "{p:?}"
        );
        assert!(!p.iter().any(|l| l.contains("TEMP B-TREE")), "{p:?}");
    }
    let p = details(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            crate::incidents::members_sql()
        )))
        .bind("acme")
        .bind("inc_a")
        .bind(256_i64)
        .fetch_all(r.conn())
        .await
        .unwrap(),
    );
    no_scan("incident members", &p);
    assert!(p.iter().any(|l| l.contains("PRIMARY KEY")), "{p:?}");
}
