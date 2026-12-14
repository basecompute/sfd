//! `/v1/overview` and `/v1/coverage`.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{FindingStatus, PackId, Severity};
use sfd_state::{FindingFilter, FindingQueryExtras, FindingSort, Findings, Overview};

use crate::control::{CoverageStatus, CoverageView};
use crate::dto::{
    CoverageGap, CoverageResponse, DeliveryHealth, OutputBacklog, OverviewParams, OverviewResponse,
    PackCoverageSummary, RuntimeSummary, SeverityCounts, SourceFreshness, StatusCount,
    TimeBucketView,
};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{control, control_infallible};
use crate::middleware::json_response;
use crate::state::AppState;

const MAX_RANGE_DAYS: i64 = 90;
const PACK_SCAN_PAGES: usize = 10;

fn add(c: &mut SeverityCounts, s: Severity, n: u64) {
    match s {
        Severity::Info => c.info += n,
        Severity::Low => c.low += n,
        Severity::Medium => c.medium += n,
        Severity::High => c.high += n,
        Severity::Critical => c.critical += n,
    }
}

fn is_open(s: FindingStatus) -> bool {
    matches!(
        s,
        FindingStatus::Open | FindingStatus::Acknowledged | FindingStatus::Investigating
    )
}

pub async fn get(
    State(state): State<AppState>,
    axum::Extension(principal): axum::Extension<std::sync::Arc<crate::auth::Principal>>,
    Query(q): Query<OverviewParams>,
) -> ApiResult<Response> {
    let now = state.now();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or(to - chrono::Duration::hours(24));
    if from >= to {
        return Err(ApiError::invalid_field("from", "from must be before to"));
    }
    if to - from > chrono::Duration::days(MAX_RANGE_DAYS) {
        return Err(ApiError::invalid_field(
            "from",
            "the range is at most 90 days",
        ));
    }
    let span = (to - from).num_seconds().max(1);
    let bucket = match q.bucket_seconds {
        Some(b) if !(60..=86_400).contains(&b) => {
            return Err(ApiError::invalid_field(
                "bucket_seconds",
                "bucket_seconds must be 60-86400",
            ));
        }
        Some(b) => i64::from(b),
        None => (((span + 47) / 48 + 59) / 60 * 60).max(60),
    };
    if (span + bucket - 1) / bucket > sfd_state::MAX_OVERVIEW_BUCKETS {
        return Err(ApiError::invalid_field(
            "bucket_seconds",
            "at most 500 buckets",
        ));
    }
    let pack = q
        .pack
        .as_deref()
        .map(|p| PackId::new(p).map_err(|_| ApiError::invalid_field("pack", "invalid pack id")))
        .transpose()?;

    let range =
        TimeRange::new(from, to).map_err(|_| ApiError::invalid_field("from", "invalid range"))?;
    // Synthetic test findings never count, unless the overview is asked for their pack.
    let synthetic_pack =
        PackId::new(sfd_findings::SYNTHETIC_PACK_ID).map_err(ApiError::internal)?;
    let exclude: Vec<PackId> = if pack.as_ref() == Some(&synthetic_pack) {
        Vec::new()
    } else {
        vec![synthetic_pack]
    };
    // Counts, the histogram and recent findings cover only findings the caller may read: a withheld
    // finding must not show up even as a number.
    let max = principal.clearance(&state).effective();
    let (status_counts, truncated, buckets, recent, failures) = {
        let mut db = state.store.read().await?;
        let (counts, truncated) = match &pack {
            None => (
                Overview::finding_counts_cleared(&mut db, state.tenant(), &exclude, max).await?,
                false,
            ),
            Some(p) => {
                let mut map = std::collections::BTreeMap::<
                    (String, String),
                    (Severity, FindingStatus, u64),
                >::new();
                let filter = FindingFilter {
                    pack_ids: vec![p.clone()],
                    ..FindingFilter::default()
                };
                let mut after = None;
                let mut truncated = true;
                for _ in 0..PACK_SCAN_PAGES {
                    let page = Findings::list_cleared(
                        &mut db,
                        state.tenant(),
                        &filter,
                        &FindingQueryExtras::default(),
                        FindingSort::CreatedDesc,
                        after.as_ref(),
                        1000,
                        max,
                    )
                    .await?;
                    for f in &page.items {
                        let e = map
                            .entry((f.severity.as_str().to_owned(), f.status.as_str().to_owned()))
                            .or_insert((f.severity, f.status, 0));
                        e.2 += 1;
                    }
                    match page.next {
                        Some(n) => after = Some(n),
                        None => {
                            truncated = false;
                            break;
                        }
                    }
                }
                (
                    map.into_values()
                        .map(|(severity, status, count)| sfd_state::FindingCount {
                            severity,
                            status,
                            count,
                        })
                        .collect(),
                    truncated,
                )
            }
        };
        let buckets = Overview::findings_opened_cleared(
            &mut db,
            state.tenant(),
            range,
            chrono::Duration::seconds(bucket),
            pack.as_ref(),
            &exclude,
            max,
        )
        .await?;
        let recent = match &pack {
            None => {
                Overview::recent_findings_cleared(&mut db, state.tenant(), 10, &exclude, max)
                    .await?
            }
            Some(p) => {
                let filter = FindingFilter {
                    pack_ids: vec![p.clone()],
                    ..FindingFilter::default()
                };
                Findings::list_cleared(
                    &mut db,
                    state.tenant(),
                    &filter,
                    &FindingQueryExtras::default(),
                    FindingSort::CreatedDesc,
                    None,
                    10,
                    max,
                )
                .await?
                .items
            }
        };
        let failures = Overview::delivery_failures_cleared(&mut db, state.tenant(), max).await?;
        (counts, truncated, buckets, recent, failures)
    };
    let mut open = SeverityCounts::default();
    for c in &status_counts {
        if is_open(c.status) {
            add(&mut open, c.severity, c.count);
        }
    }

    let health = control_infallible(&state, state.control.health()).await?;
    let sources = control(&state, state.control.sources())
        .await
        .unwrap_or_default();
    let packs = control(&state, state.control.packs())
        .await
        .unwrap_or_default();
    let coverage = control(&state, state.control.coverage())
        .await
        .unwrap_or(None);

    let (investigations, inference_runtime) = analysis_summary(&state, &principal, from, to).await;
    let stale_after = coverage
        .as_ref()
        .map(|c| c.stale_after_seconds)
        .unwrap_or(900);
    let sources = sources
        .into_iter()
        .map(|s| SourceFreshness {
            stale: s.enabled
                && s.last_event_at
                    .is_none_or(|t| (now - t).num_seconds() > stale_after),
            id: s.id,
            source_type: s.source_type,
            mode: s.mode,
            state: s.state,
            last_event_at: s.last_event_at,
            lag_seconds: s.lag_seconds,
            events_per_second: s.events_per_second,
            failing: s.failing,
            idle: s.idle,
            idle_since: s.idle_since,
        })
        .collect();

    let mut runtime_problems: Vec<String> = health
        .problems
        .iter()
        .map(|p| crate::handlers::bound_text(&crate::redact::redact_text_urls(p)))
        .collect();
    let mut runtime_details = crate::handlers::health::bound_problems(&health.problem_details);
    if principal.effective_role() != sfd_state::Role::Administrator {
        crate::handlers::health::restrict_worker_text(
            &mut runtime_problems,
            &mut runtime_details,
            &mut [],
        );
    }
    Ok(json_response(
        StatusCode::OK,
        &OverviewResponse {
            from,
            to,
            bucket_seconds: u32::try_from(bucket).unwrap_or(u32::MAX),
            pack: pack.map(|p| p.to_string()),
            generated_at: now,
            open_by_severity: open,
            status_counts: status_counts
                .into_iter()
                .map(|c| StatusCount {
                    severity: c.severity,
                    status: c.status,
                    count: c.count,
                })
                .collect(),
            counts_truncated: truncated,
            findings_over_time: buckets
                .into_iter()
                .map(|b| TimeBucketView {
                    start: b.start,
                    end: b.end,
                    counts: SeverityCounts {
                        info: b.counts.info,
                        low: b.counts.low,
                        medium: b.counts.medium,
                        high: b.counts.high,
                        critical: b.counts.critical,
                    },
                })
                .collect(),
            recent_findings: recent
                .iter()
                .map(crate::handlers::findings::finding_json)
                .collect(),
            sources,
            coverage_gaps: coverage.as_ref().map(gaps).unwrap_or_default(),
            coverage_as_of: coverage.as_ref().map(|c| c.as_of),
            packs: packs
                .into_iter()
                .map(|p| PackCoverageSummary {
                    id: p.id,
                    enabled: p.enabled,
                    coverage: p.coverage,
                })
                .collect(),
            delivery: DeliveryHealth {
                dead_total: failures.dead_total,
                pending_total: failures.pending_total,
                oldest_pending_age_seconds: failures.oldest_pending_age.map(|d| d.num_seconds()),
                outputs: failures
                    .sinks
                    .into_iter()
                    .map(|s| OutputBacklog {
                        output_id: s.sink_id.to_string(),
                        pending: s.pending,
                        leased: s.leased,
                        dead: s.dead,
                        delivered: s.delivered,
                        oldest_pending_age_seconds: s.oldest_pending_age.map(|d| d.num_seconds()),
                    })
                    .collect(),
            },
            runtime: RuntimeSummary {
                status: health.status,
                problems: runtime_problems,
                problem_details: runtime_details,
                config_revision: health.config_revision,
                taken_at: health.taken_at,
            },
            inference: health.inference,
            investigations,
            inference_runtime,
        },
    ))
}

fn gaps(c: &CoverageView) -> Vec<CoverageGap> {
    let mut out: Vec<CoverageGap> = c
        .plugins
        .iter()
        .filter(|p| !matches!(p.status, CoverageStatus::Full))
        .map(|p| CoverageGap {
            kind: p.kind.clone(),
            id: p.id.clone(),
            pack_id: p.pack_id.clone(),
            status: p.status,
            kinds: p
                .missing_required
                .iter()
                .chain(&p.stale_required)
                .chain(&p.missing_optional)
                .cloned()
                .collect(),
        })
        .collect();
    for g in &c.install_gaps {
        out.push(CoverageGap {
            kind: "install".into(),
            id: g.kind.clone(),
            pack_id: Some(g.pack_id.clone()),
            status: if g.required {
                CoverageStatus::Blind
            } else {
                CoverageStatus::Degraded
            },
            kinds: vec![g.kind.clone()],
        });
    }
    out
}

pub async fn coverage(State(state): State<AppState>) -> ApiResult<Response> {
    let coverage = control(&state, state.control.coverage()).await?;
    Ok(json_response(
        StatusCode::OK,
        &CoverageResponse { coverage },
    ))
}

async fn analysis_summary(
    state: &AppState,
    principal: &crate::auth::Principal,
    from: chrono::DateTime<chrono::Utc>,
    to: chrono::DateTime<chrono::Utc>,
) -> (
    Option<crate::dto_analysis::InvestigationOverview>,
    Option<crate::analysis::InferenceRuntime>,
) {
    let Some(plane) = state.analysis() else {
        return (None, None);
    };
    let operator = principal
        .effective_role()
        .satisfies(sfd_state::Role::Operator);
    let max = principal.clearance(state).effective();
    let investigations = match (plane.investigations_available(), TimeRange::new(from, to)) {
        (true, Ok(range)) => {
            let full = if operator || max == sfd_contracts::EffectiveClassification::Restricted {
                control(state, plane.investigation_metrics(range))
                    .await
                    .ok()
            } else {
                None
            };
            let spend = |m: &Option<sfd_investigation::ops::MetricsSnapshot>| {
                m.as_ref().filter(|_| operator).map(|m| {
                    (
                        m.hosted_spend_today_usd_micros,
                        m.hosted_limit_today_usd_micros,
                    )
                })
            };
            if max == sfd_contracts::EffectiveClassification::Restricted {
                full.as_ref()
                    .map(|m| crate::dto_analysis::InvestigationOverview {
                        by_status: m.by_status.clone(),
                        running: m.running,
                        waiting_by_reason: m.waiting_by_reason.clone(),
                        queue: serde_json::to_value(&m.queue).unwrap_or_default(),
                        truncated: false,
                        pending_approvals: operator.then_some(m.escalation_store.pending_approvals),
                        hosted_spend_today_usd_micros: spend(&full).map(|s| s.0),
                        hosted_limit_today_usd_micros: spend(&full).map(|s| s.1),
                    })
            } else {
                // Counts by status from the store's cleared query; waits and the queue from the
                // runtime's cleared metrics (empty while it cannot provide them).
                let by_status = match state.store.read().await {
                    Ok(mut db) => sfd_state::Overview::investigation_counts_cleared(
                        &mut db,
                        state.tenant(),
                        max,
                    )
                    .await
                    .ok(),
                    Err(_) => None,
                };
                let cleared = control(state, plane.investigation_metrics_cleared(range, max))
                    .await
                    .ok();
                by_status.map(|counts| {
                    let by_status: std::collections::BTreeMap<String, u64> = counts
                        .into_iter()
                        .map(|(s, n)| (s.as_str().to_owned(), n))
                        .collect();
                    let waiting_by_reason = cleared
                        .as_ref()
                        .map(|c| c.waiting_by_reason.clone())
                        .unwrap_or_default();
                    crate::dto_analysis::InvestigationOverview {
                        pending_approvals: operator.then(|| {
                            waiting_by_reason
                                .get("approval_required")
                                .copied()
                                .unwrap_or(0)
                        }),
                        running: by_status.get("running").copied().unwrap_or(0),
                        by_status,
                        waiting_by_reason,
                        queue: cleared
                            .as_ref()
                            .map(|c| serde_json::to_value(&c.queue).unwrap_or_default())
                            .unwrap_or_else(|| serde_json::json!({})),
                        truncated: cleared.as_ref().is_some_and(|c| c.truncated),
                        hosted_spend_today_usd_micros: spend(&full).map(|s| s.0),
                        hosted_limit_today_usd_micros: spend(&full).map(|s| s.1),
                    }
                })
            }
        }
        _ => None,
    };
    let runtime = if operator && plane.inference_available() {
        control(state, plane.inference_runtime()).await.ok()
    } else {
        None
    };
    (investigations, runtime)
}
