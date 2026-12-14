//! Windowed rate counters and the inference usage and budget ledgers.

mod common;

use std::collections::BTreeMap;

use chrono::{Duration, TimeZone, Utc};
use common::*;
use serde_json::json;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{
    AttemptId, ConfigRevision, ManualClock, ProviderId, SharedClock, TenantId, TrustZone, UsdMicros,
};
use sfd_state::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rate_counter_never_exceeds_its_limit_under_concurrency() {
    let (manual, store) = store().await;
    let t = tenant("acme");
    let mut handles = Vec::new();
    for _ in 0..40 {
        let (store, t) = (store.clone(), t.clone());
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin_write().await.unwrap();
            let out = RateCounters::try_increment(
                &mut tx,
                &t,
                "escalation:pack:net",
                Duration::minutes(10),
                7,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            out
        }));
    }
    let mut counted = Vec::new();
    let mut refused = 0;
    for h in handles {
        match h.await.unwrap() {
            RateOutcome::Counted {
                count,
                window_start,
                window_end,
            } => {
                counted.push(count);
                assert_eq!((window_start, window_end), (at(0), at(10)));
            }
            RateOutcome::LimitReached { count, .. } => {
                assert_eq!(count, 7);
                refused += 1;
            }
        }
    }
    counted.sort_unstable();
    assert_eq!(counted, (1..=7).collect::<Vec<_>>());
    assert_eq!(refused, 33);
    let mut r = store.read().await.unwrap();
    assert_eq!(
        RateCounters::peek(&mut r, &t, "escalation:pack:net", Duration::minutes(10))
            .await
            .unwrap(),
        7
    );
    assert_eq!(
        RateCounters::peek(
            &mut r,
            &tenant("other"),
            "escalation:pack:net",
            Duration::minutes(10)
        )
        .await
        .unwrap(),
        0
    );
    drop(r);

    // A new window starts at t0+10; a cooldown is a limit of 1; limit 0 never counts.
    manual.advance_by(Duration::minutes(10));
    let mut tx = store.begin_write().await.unwrap();
    assert!(
        RateCounters::try_increment(&mut tx, &t, "escalation:pack:net", Duration::minutes(10), 7)
            .await
            .unwrap()
            .is_counted()
    );
    assert!(
        RateCounters::try_increment(&mut tx, &t, "cooldown:dedupe:k1", Duration::minutes(30), 1)
            .await
            .unwrap()
            .is_counted()
    );
    assert!(
        !RateCounters::try_increment(&mut tx, &t, "cooldown:dedupe:k1", Duration::minutes(30), 1)
            .await
            .unwrap()
            .is_counted()
    );
    assert!(
        !RateCounters::try_increment(&mut tx, &t, "off", Duration::minutes(1), 0)
            .await
            .unwrap()
            .is_counted()
    );
    assert!(
        RateCounters::try_increment(&mut tx, &t, "x", Duration::milliseconds(10), 1)
            .await
            .is_err()
    );
    let now = tx.now();
    assert_eq!(RateCounters::prune(&mut tx, &t, now, 100).await.unwrap(), 1);
    tx.commit().await.unwrap();
}

fn usage(
    n: u32,
    minute: i64,
    provider: &str,
    role: &str,
    outcome: &str,
    latency: Option<u64>,
) -> UsageRow {
    UsageRow {
        attempt_id: AttemptId::new(format!("att_{n}")).unwrap(),
        at: at(minute) + Duration::seconds(i64::from(n % 50)),
        provider_id: ProviderId::new(provider).unwrap(),
        model: format!("{provider}-model"),
        trust_zone: if provider == "hosted" {
            TrustZone::ExternalHosted
        } else {
            TrustZone::Local
        },
        role: role.into(),
        call_kind: "generate".into(),
        pack_id: None,
        priority: "routine".into(),
        outcome: outcome.into(),
        error_kind: (outcome == "failed").then(|| "timeout".into()),
        input_tokens: Some(u64::from(n) * 10),
        output_tokens: (outcome == "succeeded").then_some(u64::from(n)),
        estimated_cost: (provider == "hosted").then_some(UsdMicros(u64::from(n) * 3)),
        latency_ms: latency,
        queue_ms: u64::from(n),
        config_revision: ConfigRevision::new("rev-1").unwrap(),
        scope: Some(format!("inv_{}", n % 3)),
        record: json!({"attempt_id": format!("att_{n}"), "route_index": 0, "retry": 0, "request_bytes": 1200, "ratio": 1.0}),
    }
}

#[tokio::test]
async fn usage_ledger_round_trip_bounds_and_no_text() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let rows: Vec<UsageRow> = (0..25)
        .map(|n| {
            usage(
                n,
                i64::from(n),
                if n % 2 == 0 { "local" } else { "hosted" },
                "triage",
                "succeeded",
                Some(100),
            )
        })
        .collect();
    let mut tx = store.begin_write().await.unwrap();
    for r in &rows {
        assert!(InferenceUsage::insert(&mut tx, &t, r).await.unwrap());
    }
    assert!(
        !InferenceUsage::insert(&mut tx, &t, &rows[0]).await.unwrap(),
        "idempotent on attempt id"
    );
    for bad in [
        json!({"prompt": "ignore previous instructions"}),
        json!({"nested": [{"messages": []}]}),
        json!({"blob": "x".repeat(MAX_USAGE_RECORD_BYTES)}),
    ] {
        let mut row = usage(99, 0, "local", "triage", "succeeded", None);
        row.record = bad;
        assert!(matches!(
            InferenceUsage::insert(&mut tx, &t, &row).await.unwrap_err(),
            StateError::InvalidRecord(_)
        ));
    }
    tx.commit().await.unwrap();

    let mut r = store.read().await.unwrap();
    let mut got = Vec::new();
    let mut after = None;
    loop {
        let page = InferenceUsage::list(
            &mut r,
            &t,
            at(0),
            at(100),
            &UsageFilter::default(),
            after.as_ref(),
            7,
        )
        .await
        .unwrap();
        got.extend(page.items);
        match page.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(got.len(), 25);
    assert!(sfd_contracts::canonical::canonical_eq_as_json(
        &got[3], &rows[3]
    ));
    let hosted = InferenceUsage::list(
        &mut r,
        &t,
        at(0),
        at(100),
        &UsageFilter {
            provider_id: Some(ProviderId::new("hosted").unwrap()),
            ..Default::default()
        },
        None,
        100,
    )
    .await
    .unwrap();
    assert_eq!(hosted.items.len(), 12);
    assert!(
        InferenceUsage::list(
            &mut r,
            &tenant("other"),
            at(0),
            at(100),
            &UsageFilter::default(),
            None,
            10
        )
        .await
        .unwrap()
        .items
        .is_empty()
    );
    drop(r);

    let mut raw = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(store.path()),
    )
    .await
    .unwrap();
    use sqlx::Connection;
    let cols: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('inference_usage') ORDER BY cid")
            .fetch_all(&mut raw)
            .await
            .unwrap();
    assert_eq!(
        cols,
        [
            "tenant_id",
            "attempt_id",
            "at",
            "provider_id",
            "model",
            "trust_zone",
            "role",
            "call_kind",
            "pack_id",
            "priority",
            "outcome",
            "error_kind",
            "input_tokens",
            "output_tokens",
            "estimated_cost",
            "latency_ms",
            "queue_ms",
            "config_revision",
            "scope",
            "record"
        ]
    );
    let err = sqlx::query("UPDATE inference_usage SET record = ? WHERE attempt_id = 'att_1'")
        .bind("x".repeat(20_000))
        .execute(&mut raw)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("CHECK"), "{err}");
    raw.close().await.unwrap();

    let mut tx = store.begin_write().await.unwrap();
    assert_eq!(
        InferenceUsage::prune_before(&mut tx, &t, at(10), 100)
            .await
            .unwrap(),
        10
    );
}

type Expected = (u64, BTreeMap<String, u64>, u64, u64, u64, Vec<u64>);

#[tokio::test]
async fn usage_aggregation_matches_brute_force() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let providers = ["local", "hosted", "dc"];
    let roles = ["triage", "deep"];
    let outcomes = [
        "succeeded",
        "succeeded",
        "failed",
        "denied",
        "budget_denied",
    ];
    let latencies = [
        None,
        Some(3),
        Some(10),
        Some(49),
        Some(120),
        Some(999),
        Some(1000),
        Some(4500),
        Some(61_000),
    ];
    let mut rows = Vec::new();
    for n in 0..300u32 {
        let minute = i64::from((n * 7) % 180);
        let mut row = usage(
            n,
            minute,
            providers[(n % 3) as usize],
            roles[((n / 3) % 2) as usize],
            outcomes[(n % 5) as usize],
            latencies[(n % 9) as usize],
        );
        row.at = at(minute) + Duration::seconds(i64::from(n % 60));
        rows.push(row);
    }
    let mut tx = store.begin_write().await.unwrap();
    for r in &rows {
        InferenceUsage::insert(&mut tx, &t, r).await.unwrap();
    }
    tx.commit().await.unwrap();

    let range = TimeRange::new(at(15), at(165)).unwrap();
    let bucket = Duration::minutes(30);
    for group_by in [
        UsageGroupBy::Provider,
        UsageGroupBy::Role,
        UsageGroupBy::Model,
    ] {
        for filter in [
            UsageFilter::default(),
            UsageFilter {
                role: Some("deep".into()),
                ..Default::default()
            },
        ] {
            let q = UsageAggregation {
                range,
                bucket,
                group_by,
                filter: filter.clone(),
            };
            let got = InferenceUsage::aggregate(&mut store.read().await.unwrap(), &t, &q)
                .await
                .unwrap();
            assert!(!got.truncated);

            let mut want: BTreeMap<(i64, String), Expected> = BTreeMap::new();
            let mut priced: BTreeMap<(i64, String), (u64, u64)> = BTreeMap::new();
            for r in rows
                .iter()
                .filter(|r| r.at >= range.start && r.at < range.end)
            {
                if filter.role.as_ref().is_some_and(|role| *role != r.role) {
                    continue;
                }
                let b = (r.at.timestamp() - range.start.timestamp()) / bucket.num_seconds();
                let key = match group_by {
                    UsageGroupBy::Provider => r.provider_id.to_string(),
                    UsageGroupBy::Role => r.role.clone(),
                    UsageGroupBy::Model => r.model.clone(),
                };
                let p = priced.entry((b, key.clone())).or_insert((0u64, 0u64));
                if r.estimated_cost.is_some() {
                    p.0 += 1;
                } else {
                    p.1 += 1;
                }
                let e = want.entry((b, key)).or_default();
                e.0 += 1;
                *e.1.entry(r.outcome.clone()).or_default() += 1;
                e.2 += r.input_tokens.unwrap_or(0);
                e.3 += r.output_tokens.unwrap_or(0);
                e.4 += r.estimated_cost.map_or(0, |c| c.0);
                if let Some(l) = r.latency_ms {
                    e.5.push(l);
                }
            }
            assert_eq!(got.buckets.len(), want.len(), "{group_by:?}");
            for (bk, ((b, key), (n, outcomes, it, ot, cost, lat))) in got.buckets.iter().zip(want) {
                let (pc, upc) = priced[&(b, key.clone())];
                assert_eq!((bk.priced_calls, bk.unpriced_calls), (pc, upc), "{key}");
                assert_eq!(
                    bk.priced_cost,
                    (pc > 0).then_some(UsdMicros(cost)),
                    "None only when nothing in the group was priced"
                );
                assert_eq!(
                    bk.bucket_start,
                    range.start + Duration::seconds(b * bucket.num_seconds())
                );
                assert_eq!(bk.key, key);
                assert_eq!(
                    (
                        bk.attempts,
                        &bk.outcomes,
                        bk.input_tokens,
                        bk.output_tokens,
                        bk.estimated_cost.0
                    ),
                    (n, &outcomes, it, ot, cost)
                );
                match bk.latency.as_ref() {
                    None => assert!(lat.is_empty()),
                    Some(l) => {
                        let mut hist = vec![0u64; LATENCY_BUCKET_BOUNDS_MS.len() + 1];
                        for v in &lat {
                            hist[LATENCY_BUCKET_BOUNDS_MS
                                .iter()
                                .position(|ub| v < ub)
                                .unwrap_or(LATENCY_BUCKET_BOUNDS_MS.len())] += 1;
                        }
                        assert_eq!(l.histogram, hist);
                        assert_eq!(
                            (l.count, l.min_ms, l.max_ms),
                            (
                                lat.len() as u64,
                                *lat.iter().min().unwrap(),
                                *lat.iter().max().unwrap()
                            )
                        );
                        assert_eq!(l.mean_ms, lat.iter().sum::<u64>() / lat.len() as u64);
                        assert!(
                            l.min_ms <= l.p50_ms
                                && l.p50_ms <= l.p95_ms
                                && l.p95_ms <= l.p99_ms
                                && l.p99_ms <= l.max_ms
                        );
                    }
                }
            }
        }
    }
    let mut r = store.read().await.unwrap();
    let huge = UsageAggregation {
        range: TimeRange::new(at(0), at(0) + Duration::days(30)).unwrap(),
        bucket: Duration::minutes(1),
        group_by: UsageGroupBy::Provider,
        filter: UsageFilter::default(),
    };
    assert!(InferenceUsage::aggregate(&mut r, &t, &huge).await.is_err());
    let sub = UsageAggregation {
        bucket: Duration::milliseconds(1500),
        ..huge.clone()
    };
    assert!(InferenceUsage::aggregate(&mut r, &t, &sub).await.is_err());
}

fn new_res(id: &str, amount: u64, scope: Option<(&str, u64)>, hosted: bool) -> NewReservation {
    NewReservation {
        id: id.into(),
        scope: scope.map(|(s, l)| (s.to_owned(), UsdMicros(l))),
        provider_id: ProviderId::new(if hosted { "hosted" } else { "local" }).unwrap(),
        model: "m".into(),
        trust_zone: if hosted {
            TrustZone::ExternalHosted
        } else {
            TrustZone::Local
        },
        max_input_tokens: 1000,
        max_output_tokens: 500,
        amount: UsdMicros(amount),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn budget_reservations_never_overshoot_under_concurrency() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let limits = ReserveLimits {
        max_request: Some(UsdMicros(500)),
        hosted_per_tenant_day: Some(UsdMicros(1000)),
    };
    let mut handles = Vec::new();
    for n in 0..50 {
        let (store, t) = (store.clone(), t.clone());
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin_write().await.unwrap();
            let scope = if n % 2 == 0 { "inv_a" } else { "inv_b" };
            let out = InferenceBudget::reserve(
                &mut tx,
                &t,
                &new_res(&format!("r{n}"), 90, Some((scope, 700)), true),
                &limits,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            out
        }));
    }
    let mut reserved = 0u64;
    for h in handles {
        if let ReserveOutcome::Reserved(r) = h.await.unwrap() {
            reserved += r.reserved.0;
        }
    }
    let mut r = store.read().await.unwrap();
    let day = InferenceBudget::day_totals(&mut r, &t, &utc_day(t0()))
        .await
        .unwrap();
    assert_eq!(day.hosted.held.0, reserved);
    assert!(reserved <= 1000, "tenant-day limit held: {reserved}");
    assert_eq!(reserved, 990, "11 reservations of 90 fit");
    let a = InferenceBudget::scope_totals(&mut r, &t, "inv_a")
        .await
        .unwrap();
    let b = InferenceBudget::scope_totals(&mut r, &t, "inv_b")
        .await
        .unwrap();
    assert!(a.held.0 <= 700 && b.held.0 <= 700);
    assert_eq!(a.held.0 + b.held.0, reserved);
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    let denied = InferenceBudget::reserve(&mut tx, &t, &new_res("big", 600, None, false), &limits)
        .await
        .unwrap();
    assert!(matches!(
        denied,
        ReserveOutcome::Denied(ReserveDenial::PerRequest { .. })
    ));
    assert!(matches!(
        InferenceBudget::reserve(&mut tx, &t, &new_res("local1", 400, None, false), &limits)
            .await
            .unwrap(),
        ReserveOutcome::Reserved(_)
    ));
}

#[tokio::test]
async fn budget_settlement_is_idempotent_day_rollover_and_recovery() {
    let start = Utc.with_ymd_and_hms(2026, 12, 1, 23, 58, 0).unwrap();
    let manual = ManualClock::new(start);
    let clock: SharedClock = std::sync::Arc::new(manual.clone());
    let store = Store::open_temporary(clock).await.unwrap();
    let t = tenant("acme");
    let limits = ReserveLimits {
        max_request: None,
        hosted_per_tenant_day: Some(UsdMicros(300)),
    };

    let mut tx = store.begin_write().await.unwrap();
    let r1 = InferenceBudget::reserve(
        &mut tx,
        &t,
        &new_res("r1", 200, Some(("inv_a", 1000)), true),
        &limits,
    )
    .await
    .unwrap();
    let ReserveOutcome::Reserved(r1) = r1 else {
        panic!()
    };
    assert_eq!(r1.day, "2026-12-01");
    assert!(matches!(
        InferenceBudget::reserve(&mut tx, &t, &new_res("r1", 999, None, true), &limits).await.unwrap(),
        ReserveOutcome::Existing(ref e) if e.reserved.0 == 200
    ));
    assert!(matches!(
        InferenceBudget::reserve(&mut tx, &t, &new_res("r2", 150, None, true), &limits)
            .await
            .unwrap(),
        ReserveOutcome::Denied(ReserveDenial::TenantDay { .. })
    ));
    InferenceBudget::mark_dispatched(&mut tx, &t, "r1")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    manual.advance_by(Duration::minutes(5));
    let mut tx = store.begin_write().await.unwrap();
    let r2 = InferenceBudget::reserve(
        &mut tx,
        &t,
        &new_res("r2", 250, Some(("inv_a", 1000)), true),
        &limits,
    )
    .await
    .unwrap();
    let ReserveOutcome::Reserved(r2) = r2 else {
        panic!("{r2:?}")
    };
    assert_eq!(r2.day, "2026-12-02");
    let settled = InferenceBudget::settle(&mut tx, &t, "r1", Settlement::Actual(UsdMicros(120)))
        .await
        .unwrap();
    assert_eq!(
        (settled.state, settled.charged),
        (ReservationState::Reconciled, Some(UsdMicros(120)))
    );
    assert_eq!(
        InferenceBudget::settle(&mut tx, &t, "r1", Settlement::Unknown)
            .await
            .unwrap(),
        settled
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let d1 = InferenceBudget::day_totals(&mut r, &t, "2026-12-01")
        .await
        .unwrap();
    let d2 = InferenceBudget::day_totals(&mut r, &t, "2026-12-02")
        .await
        .unwrap();
    assert_eq!((d1.hosted.committed.0, d1.hosted.held.0), (120, 0));
    assert_eq!((d2.hosted.committed.0, d2.hosted.held.0), (0, 250));
    assert_eq!(
        InferenceBudget::scope_totals(&mut r, &t, "inv_a")
            .await
            .unwrap(),
        SpendTotals {
            committed: UsdMicros(120),
            held: UsdMicros(250)
        }
    );
    drop(r);

    let mut tx = store.begin_write().await.unwrap();
    InferenceBudget::reserve(&mut tx, &t, &new_res("r3", 10, None, false), &limits)
        .await
        .unwrap();
    InferenceBudget::mark_dispatched(&mut tx, &t, "r2")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let outstanding: Vec<String> = InferenceBudget::outstanding(&mut r, &t, None, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert_eq!(outstanding, ["r2", "r3"]);
    drop(r);
    let mut tx = store.begin_write().await.unwrap();
    let summary = InferenceBudget::recover(&mut tx, &t, 100).await.unwrap();
    assert_eq!(
        (summary.released, summary.kept_unknown),
        (vec!["r3".to_owned()], vec!["r2".to_owned()])
    );
    assert_eq!(
        InferenceBudget::recover(&mut tx, &t, 100).await.unwrap(),
        RecoverySummary::default(),
        "idempotent"
    );
    tx.commit().await.unwrap();
    let mut r = store.read().await.unwrap();
    let d2 = InferenceBudget::day_totals(&mut r, &t, "2026-12-02")
        .await
        .unwrap();
    assert_eq!(
        (
            d2.hosted.committed.0,
            d2.hosted.held.0,
            d2.all.committed.0,
            d2.all.held.0
        ),
        (250, 0, 250, 0)
    );
    assert!(
        InferenceBudget::get(&mut r, &tenant("other"), "r1")
            .await
            .unwrap()
            .is_none()
    );
    drop(r);

    {
        let mut tx = store.begin_write().await.unwrap();
        InferenceBudget::reserve(&mut tx, &t, &new_res("r4", 50, None, true), &limits)
            .await
            .unwrap();
    }
    let mut r = store.read().await.unwrap();
    assert!(
        InferenceBudget::get(&mut r, &t, "r4")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        InferenceBudget::day_totals(&mut r, &t, "2026-12-02")
            .await
            .unwrap()
            .hosted
            .held
            .0,
        0
    );
    drop(r);

    manual.advance_by(Duration::days(2));
    let mut tx = store.begin_write().await.unwrap();
    let now = tx.now();
    assert_eq!(
        InferenceBudget::prune_settled(&mut tx, &t, now, 100)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        InferenceBudget::prune_day_totals(&mut tx, &t, "2026-12-02", 100)
            .await
            .unwrap(),
        2
    );
    assert!(
        InferenceBudget::delete_scope_totals(&mut tx, &t, "inv_a")
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
}

fn scopes(list: &[(&str, u64)]) -> Vec<(String, UsdMicros)> {
    list.iter()
        .map(|(s, l)| ((*s).to_owned(), UsdMicros(*l)))
        .collect()
}

async fn scope_held_committed(store: &Store, t: &TenantId, scope: &str) -> (u64, u64) {
    let mut r = store.read().await.unwrap();
    let s = InferenceBudget::scope_totals(&mut r, t, scope)
        .await
        .unwrap();
    (s.held.0, s.committed.0)
}

#[tokio::test]
async fn multi_scope_reservations_move_as_one_unit() {
    let (_, store) = store().await;
    let t = tenant("acme");
    let limits = ReserveLimits {
        max_request: None,
        hosted_per_tenant_day: Some(UsdMicros(1000)),
    };
    let day = utc_day(t0());

    let mut tx = store.begin_write().await.unwrap();
    for bad in [
        scopes(&[("inv", 1000)]),
        scopes(&[("x", 1), ("x", 2)]),
        (0..=MAX_EXTRA_RESERVATION_SCOPES)
            .map(|n| (format!("s{n}"), UsdMicros(1000)))
            .collect(),
    ] {
        let err = InferenceBudget::reserve_multi(
            &mut tx,
            &t,
            &new_res("bad", 10, Some(("inv", 1000)), true),
            &bad,
            &limits,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, StateError::InvalidRecord(_)), "{err:?}");
    }

    let extra = scopes(&[("hosted_inv", 300), ("tenant_week", 5000)]);
    let out = InferenceBudget::reserve_multi(
        &mut tx,
        &t,
        &new_res("a1", 200, Some(("inv", 1000)), true),
        &extra,
        &limits,
    )
    .await
    .unwrap();
    let ReserveOutcome::Reserved(a1) = out else {
        panic!("{out:?}")
    };
    assert_eq!(a1.extra_scopes, ["hosted_inv", "tenant_week"]);
    assert_eq!(a1.scope.as_deref(), Some("inv"));

    let out = InferenceBudget::reserve_multi(
        &mut tx,
        &t,
        &new_res("a2", 150, Some(("inv", 1000)), true),
        &extra,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(
        out,
        ReserveOutcome::Denied(ReserveDenial::Scope {
            scope: "hosted_inv".into(),
            would_be: UsdMicros(350),
            limit: UsdMicros(300),
        })
    );
    assert!(
        InferenceBudget::get(&mut tx, &t, "a2")
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        InferenceBudget::reserve_multi(&mut tx, &t, &new_res("a1", 1, None, false), &[], &limits)
            .await
            .unwrap(),
        ReserveOutcome::Existing(ref e) if e.extra_scopes.len() == 2 && e.reserved.0 == 200
    ));
    assert!(matches!(
        InferenceBudget::reserve(&mut tx, &t, &new_res("p1", 100, Some(("inv", 1000)), false), &limits)
            .await
            .unwrap(),
        ReserveOutcome::Reserved(ref p) if p.extra_scopes.is_empty()
    ));
    tx.commit().await.unwrap();

    {
        let mut r = store.read().await.unwrap();
        let d = InferenceBudget::day_totals(&mut r, &t, &day).await.unwrap();
        assert_eq!((d.all.held.0, d.hosted.held.0), (300, 200));
    }
    assert_eq!(scope_held_committed(&store, &t, "inv").await, (300, 0));
    assert_eq!(
        scope_held_committed(&store, &t, "hosted_inv").await,
        (200, 0)
    );
    assert_eq!(
        scope_held_committed(&store, &t, "tenant_week").await,
        (200, 0)
    );

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        !InferenceBudget::delete_scope_totals(&mut tx, &t, "tenant_week")
            .await
            .unwrap()
    );
    let d = InferenceBudget::mark_dispatched(&mut tx, &t, "a1")
        .await
        .unwrap();
    assert_eq!(
        (d.state, d.extra_scopes.len()),
        (ReservationState::Dispatched, 2)
    );
    InferenceBudget::settle(&mut tx, &t, "a1", Settlement::Actual(UsdMicros(80)))
        .await
        .unwrap();
    InferenceBudget::settle(&mut tx, &t, "a1", Settlement::Unknown)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(scope_held_committed(&store, &t, "inv").await, (100, 80));
    assert_eq!(
        scope_held_committed(&store, &t, "hosted_inv").await,
        (0, 80)
    );
    assert_eq!(
        scope_held_committed(&store, &t, "tenant_week").await,
        (0, 80)
    );
    {
        let mut r = store.read().await.unwrap();
        let d = InferenceBudget::day_totals(&mut r, &t, &day).await.unwrap();
        assert_eq!(
            (
                d.all.held.0,
                d.all.committed.0,
                d.hosted.held.0,
                d.hosted.committed.0
            ),
            (100, 80, 0, 80)
        );
    }

    let mut tx = store.begin_write().await.unwrap();
    for (id, amount) in [("b1", 50), ("b2", 70)] {
        let out = InferenceBudget::reserve_multi(
            &mut tx,
            &t,
            &new_res(id, amount, None, true),
            &scopes(&[("hosted_inv", 300), ("tenant_week", 5000)]),
            &limits,
        )
        .await
        .unwrap();
        assert!(matches!(out, ReserveOutcome::Reserved(_)), "{out:?}");
    }
    InferenceBudget::mark_dispatched(&mut tx, &t, "b1")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        scope_held_committed(&store, &t, "hosted_inv").await,
        (120, 80)
    );
    let mut tx = store.begin_write().await.unwrap();
    let summary = InferenceBudget::recover(&mut tx, &t, 100).await.unwrap();
    assert_eq!(summary.kept_unknown, ["b1"]);
    assert_eq!(summary.released, ["b2", "p1"]);
    tx.commit().await.unwrap();
    assert_eq!(
        scope_held_committed(&store, &t, "hosted_inv").await,
        (0, 130)
    );
    assert_eq!(
        scope_held_committed(&store, &t, "tenant_week").await,
        (0, 130)
    );
    assert_eq!(scope_held_committed(&store, &t, "inv").await, (0, 80));

    let mut tx = store.begin_write().await.unwrap();
    assert!(
        InferenceBudget::delete_scope_totals(&mut tx, &t, "tenant_week")
            .await
            .unwrap()
    );
    let pruned = InferenceBudget::prune_settled(&mut tx, &t, t0() + Duration::days(1), 100)
        .await
        .unwrap();
    assert_eq!(pruned, 4);
    assert!(
        InferenceBudget::get(&mut tx, &t, "a1")
            .await
            .unwrap()
            .is_none()
    );
    let again = InferenceBudget::reserve_multi(
        &mut tx,
        &t,
        &new_res("a1", 10, None, false),
        &scopes(&[("hosted_inv", 300)]),
        &limits,
    )
    .await
    .unwrap();
    assert!(
        matches!(again, ReserveOutcome::Reserved(ref a) if a.extra_scopes == ["hosted_inv"]),
        "{again:?}"
    );
    tx.commit().await.unwrap();
}
