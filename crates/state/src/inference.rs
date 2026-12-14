//! Inference usage and budget ledgers (spec 9.4 usage records, 9.5 budgets), replacing the
//! inference crate's key-value ledgers with real tables.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::common::TimeRange;
use sfd_contracts::{
    AttemptId, ConfigRevision, PackId, ProviderId, TenantId, TrustZone, UsdMicros,
};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::auth::{check_opt_text, check_text};
use crate::error::{Result, StateError, to_i64, to_u64};
use crate::findings::enum_str;
use crate::records::{page_limit, ts};
use crate::store::sealed::Sealed;
use crate::store::{Db, WriteTx};
use crate::time;

/// Largest accepted usage record JSON, in bytes.
pub const MAX_USAGE_RECORD_BYTES: usize = 16 * 1024;

/// Keys that would indicate prompt or completion text; refused at any depth of a usage record.
pub const FORBIDDEN_USAGE_KEYS: &[&str] = &[
    "prompt",
    "prompts",
    "completion",
    "completions",
    "messages",
    "content",
    "text",
    "input_text",
    "output_text",
    "response_text",
    "system_prompt",
];

/// Upper bounds (exclusive, ms) of the latency histogram bins; a last bin holds the rest.
pub const LATENCY_BUCKET_BOUNDS_MS: [u64; 11] = [
    10, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 30_000, 60_000,
];

/// Most (bucket, group) rows [`InferenceUsage::aggregate`] returns.
pub const MAX_USAGE_GROUPS: usize = 5000;

/// One usage row, as the inference crate writes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    pub attempt_id: AttemptId,
    pub at: DateTime<Utc>,
    pub provider_id: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    pub role: String,
    pub call_kind: String,
    pub pack_id: Option<PackId>,
    pub priority: String,
    pub outcome: String,
    pub error_kind: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub estimated_cost: Option<UsdMicros>,
    pub latency_ms: Option<u64>,
    pub queue_ms: u64,
    pub config_revision: ConfigRevision,
    pub scope: Option<String>,
    pub record: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageFilter {
    pub provider_id: Option<ProviderId>,
    pub model: Option<String>,
    pub role: Option<String>,
    pub scope: Option<String>,
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageCursor {
    pub at: DateTime<Utc>,
    pub attempt_id: AttemptId,
}

/// Oldest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsagePage {
    pub items: Vec<UsageRow>,
    pub next: Option<UsageCursor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageGroupBy {
    Provider,
    Role,
    Model,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageAggregation {
    pub range: TimeRange,
    pub bucket: Duration,
    pub group_by: UsageGroupBy,
    pub filter: UsageFilter,
}

/// Latency summary for one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: u64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub mean_ms: u64,
    pub histogram: Vec<u64>,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBucket {
    pub bucket_start: DateTime<Utc>,
    pub bucket_end: DateTime<Utc>,
    pub key: String,
    pub attempts: u64,
    pub outcomes: BTreeMap<String, u64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost: UsdMicros,
    pub latency: Option<LatencyStats>,
    pub priced_cost: Option<UsdMicros>,
    pub priced_calls: u64,
    pub unpriced_calls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummary {
    pub buckets: Vec<UsageBucket>,
    pub truncated: bool,
}

/// Usage ledger.
#[derive(Debug, Clone, Copy)]
pub struct InferenceUsage;

fn check_record(v: &Value) -> Result<String> {
    fn walk(v: &Value) -> Option<&str> {
        match v {
            Value::Object(m) => m.iter().find_map(|(k, v)| {
                if FORBIDDEN_USAGE_KEYS.contains(&k.as_str()) {
                    Some(k.as_str())
                } else {
                    walk(v)
                }
            }),
            Value::Array(a) => a.iter().find_map(walk),
            _ => None,
        }
    }
    if let Some(k) = walk(v) {
        return Err(StateError::InvalidRecord(format!(
            "usage record must not contain prompt or completion text (key {k:?})"
        )));
    }
    let text = sfd_contracts::canonical::canonical_json(v);
    if text.len() > MAX_USAGE_RECORD_BYTES {
        return Err(StateError::InvalidRecord(format!(
            "usage record is {} bytes; at most {MAX_USAGE_RECORD_BYTES}",
            text.len()
        )));
    }
    Ok(text)
}

impl InferenceUsage {
    /// Inserts a usage row inside `tx`.
    pub async fn insert(tx: &mut WriteTx, tenant: &TenantId, row: &UsageRow) -> Result<bool> {
        for (what, v, max) in [
            ("model", row.model.as_str(), 256),
            ("role", row.role.as_str(), 64),
            ("call_kind", row.call_kind.as_str(), 32),
            ("priority", row.priority.as_str(), 32),
            ("outcome", row.outcome.as_str(), 64),
        ] {
            check_text(what, v, max)?;
        }
        check_opt_text("error_kind", row.error_kind.as_deref(), 64, false)?;
        check_opt_text("scope", row.scope.as_deref(), 256, false)?;
        let record = check_record(&row.record)?;
        let opt = |v: Option<u64>| v.map(|v| to_i64(v, "usage figure")).transpose();
        let done = sqlx::query(
            "INSERT INTO inference_usage (tenant_id, attempt_id, at, provider_id, model, trust_zone, role, \
               call_kind, pack_id, priority, outcome, error_kind, input_tokens, output_tokens, estimated_cost, \
               latency_ms, queue_ms, config_revision, scope, record) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (tenant_id, attempt_id) DO NOTHING",
        )
        .bind(tenant.as_str())
        .bind(row.attempt_id.as_str())
        .bind(ts(row.at))
        .bind(row.provider_id.as_str())
        .bind(&row.model)
        .bind(enum_str(&row.trust_zone)?)
        .bind(&row.role)
        .bind(&row.call_kind)
        .bind(row.pack_id.as_ref().map(|p| p.as_str()))
        .bind(&row.priority)
        .bind(&row.outcome)
        .bind(&row.error_kind)
        .bind(opt(row.input_tokens)?)
        .bind(opt(row.output_tokens)?)
        .bind(opt(row.estimated_cost.map(|c| c.0))?)
        .bind(opt(row.latency_ms)?)
        .bind(to_i64(row.queue_ms, "queue_ms")?)
        .bind(row.config_revision.as_str())
        .bind(&row.scope)
        .bind(record)
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Rows in `[from, to)` matching `filter`, oldest first, keyset-paginated by (at, id).
    pub async fn list<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        filter: &UsageFilter,
        after: Option<&UsageCursor>,
        limit: u32,
    ) -> Result<UsagePage> {
        let limit = page_limit(limit);
        let rows = sqlx::query(
            "SELECT * FROM inference_usage WHERE tenant_id = ?1 AND at >= ?2 AND at < ?3 \
               AND (?4 IS NULL OR provider_id = ?4) AND (?5 IS NULL OR model = ?5) \
               AND (?6 IS NULL OR role = ?6) AND (?7 IS NULL OR scope = ?7) AND (?8 IS NULL OR outcome = ?8) \
               AND (?9 IS NULL OR (at, attempt_id) > (?9, ?10)) \
             ORDER BY at, attempt_id LIMIT ?11",
        )
        .bind(tenant.as_str())
        .bind(ts(from))
        .bind(ts(to))
        .bind(filter.provider_id.as_ref().map(|p| p.as_str()))
        .bind(&filter.model)
        .bind(&filter.role)
        .bind(&filter.scope)
        .bind(&filter.outcome)
        .bind(after.map(|c| ts(c.at)))
        .bind(after.map(|c| c.attempt_id.as_str()))
        .bind(i64::from(limit) + 1)
        .fetch_all(db.conn())
        .await?;
        let mut items = rows.iter().map(decode_usage).collect::<Result<Vec<_>>>()?;
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items.last().map(|r| UsageCursor {
                at: r.at,
                attempt_id: r.attempt_id.clone(),
            })
        } else {
            None
        };
        Ok(UsagePage { items, next })
    }

    /// Server-side aggregation for `GET /v1/inference/usage` (see the module docs).
    pub async fn aggregate<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        q: &UsageAggregation,
    ) -> Result<UsageSummary> {
        let bucket_secs = q.bucket.num_seconds();
        if bucket_secs < 1 || q.bucket != Duration::seconds(bucket_secs) {
            return Err(StateError::InvalidRecord(
                "bucket must be a whole number of seconds, at least 1".into(),
            ));
        }
        let span = (q.range.end - q.range.start).num_seconds();
        let n_buckets = ((span + bucket_secs - 1) / bucket_secs).max(1);
        if n_buckets > crate::overview::MAX_OVERVIEW_BUCKETS {
            return Err(StateError::InvalidRecord(format!(
                "{n_buckets} buckets requested; at most {}",
                crate::overview::MAX_OVERVIEW_BUCKETS
            )));
        }
        let key = match q.group_by {
            UsageGroupBy::Provider => "provider_id",
            UsageGroupBy::Role => "role",
            UsageGroupBy::Model => "model",
        };
        let mut hist = String::new();
        let mut lower = 0u64;
        for (i, upper) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            hist.push_str(&format!(
                ", COALESCE(SUM(latency_ms >= {lower} AND latency_ms < {upper}), 0) AS h{i}"
            ));
            lower = *upper;
        }
        hist.push_str(&format!(
            ", COALESCE(SUM(latency_ms >= {lower}), 0) AS h{}",
            LATENCY_BUCKET_BOUNDS_MS.len()
        ));
        let filters = "tenant_id = ?1 AND at >= ?2 AND at < ?3 AND (?4 IS NULL OR provider_id = ?4) \
            AND (?5 IS NULL OR model = ?5) AND (?6 IS NULL OR role = ?6) AND (?7 IS NULL OR scope = ?7) \
            AND (?8 IS NULL OR outcome = ?8)";
        let sql = format!(
            "SELECT (unixepoch(at) - ?9) / ?10 AS b, {key} AS k, COUNT(*) AS n, \
               COALESCE(SUM(input_tokens), 0) AS it, COALESCE(SUM(output_tokens), 0) AS ot, \
               COALESCE(SUM(estimated_cost), 0) AS cost, COUNT(estimated_cost) AS pc, \
               COALESCE(SUM(estimated_cost IS NULL), 0) AS upc, COUNT(latency_ms) AS lc, MIN(latency_ms) AS lmin, \
               MAX(latency_ms) AS lmax, COALESCE(SUM(latency_ms), 0) AS lsum{hist} \
             FROM inference_usage WHERE {filters} GROUP BY b, k ORDER BY b, k LIMIT ?11"
        );
        let bind = |sql: String| {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(tenant.as_str())
                .bind(ts(q.range.start))
                .bind(ts(q.range.end))
                .bind(q.filter.provider_id.as_ref().map(|p| p.as_str().to_owned()))
                .bind(q.filter.model.clone())
                .bind(q.filter.role.clone())
                .bind(q.filter.scope.clone())
                .bind(q.filter.outcome.clone())
                .bind(q.range.start.timestamp())
                .bind(bucket_secs)
        };
        let rows = bind(sql)
            .bind(MAX_USAGE_GROUPS as i64 + 1)
            .fetch_all(db.conn())
            .await?;
        let truncated = rows.len() > MAX_USAGE_GROUPS;
        let mut buckets = Vec::new();
        for r in rows.iter().take(MAX_USAGE_GROUPS) {
            let b: i64 = r.try_get("b")?;
            let start = q.range.start + Duration::seconds(b * bucket_secs);
            let lc = to_u64(r.try_get("lc")?, "count")?;
            let latency = if lc == 0 {
                None
            } else {
                let histogram = (0..=LATENCY_BUCKET_BOUNDS_MS.len())
                    .map(|i| to_u64(r.try_get(format!("h{i}").as_str())?, "count"))
                    .collect::<Result<Vec<_>>>()?;
                let min = to_u64(r.try_get::<i64, _>("lmin")?, "latency")?;
                let max = to_u64(r.try_get::<i64, _>("lmax")?, "latency")?;
                let pct = |q: f64| approx_percentile(&histogram, lc, q, min, max);
                Some(LatencyStats {
                    count: lc,
                    min_ms: min,
                    max_ms: max,
                    mean_ms: to_u64(r.try_get("lsum")?, "latency")? / lc,
                    p50_ms: pct(0.50),
                    p95_ms: pct(0.95),
                    p99_ms: pct(0.99),
                    histogram,
                })
            };
            buckets.push(UsageBucket {
                bucket_start: start,
                bucket_end: (start + q.bucket).min(q.range.end).max(start),
                key: r.try_get("k")?,
                attempts: to_u64(r.try_get("n")?, "count")?,
                outcomes: BTreeMap::new(),
                input_tokens: to_u64(r.try_get("it")?, "tokens")?,
                output_tokens: to_u64(r.try_get("ot")?, "tokens")?,
                estimated_cost: UsdMicros(to_u64(r.try_get("cost")?, "cost")?),
                priced_cost: {
                    let pc = to_u64(r.try_get("pc")?, "count")?;
                    (pc > 0)
                        .then(|| -> Result<UsdMicros> {
                            Ok(UsdMicros(to_u64(r.try_get("cost")?, "cost")?))
                        })
                        .transpose()?
                },
                priced_calls: to_u64(r.try_get("pc")?, "count")?,
                unpriced_calls: to_u64(r.try_get("upc")?, "count")?,
                latency,
            });
        }
        let sql = format!(
            "SELECT (unixepoch(at) - ?9) / ?10 AS b, {key} AS k, outcome, COUNT(*) AS n \
             FROM inference_usage WHERE {filters} GROUP BY b, k, outcome ORDER BY b, k, outcome LIMIT ?11"
        );
        let rows = bind(sql)
            .bind((MAX_USAGE_GROUPS * 8) as i64)
            .fetch_all(db.conn())
            .await?;
        for r in rows {
            let start = q.range.start + Duration::seconds(r.try_get::<i64, _>("b")? * bucket_secs);
            let k: String = r.try_get("k")?;
            if let Some(slot) = buckets
                .iter_mut()
                .find(|x| x.bucket_start == start && x.key == k)
            {
                slot.outcomes
                    .insert(r.try_get("outcome")?, to_u64(r.try_get("n")?, "count")?);
            }
        }
        Ok(UsageSummary { buckets, truncated })
    }

    /// Retention: deletes up to `limit` rows recorded before `cutoff`.
    pub async fn prune_before(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM inference_usage WHERE rowid IN ( \
               SELECT rowid FROM inference_usage WHERE tenant_id = ? AND at < ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }
}

fn approx_percentile(histogram: &[u64], count: u64, q: f64, min: u64, max: u64) -> u64 {
    let rank = ((count as f64) * q).ceil().max(1.0) as u64;
    let mut seen = 0;
    for (i, n) in histogram.iter().enumerate() {
        seen += n;
        if seen >= rank {
            let upper = LATENCY_BUCKET_BOUNDS_MS.get(i).copied().unwrap_or(max);
            return upper.clamp(min, max);
        }
    }
    max
}

fn decode_usage(r: &SqliteRow) -> Result<UsageRow> {
    let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
    let opt = |name: &str| -> Result<Option<u64>> {
        r.try_get::<Option<i64>, _>(name)?
            .map(|v| to_u64(v, "usage figure"))
            .transpose()
    };
    Ok(UsageRow {
        attempt_id: AttemptId::new(r.try_get::<String, _>("attempt_id")?).map_err(corrupt)?,
        at: time::decode(&r.try_get::<String, _>("at")?)?,
        provider_id: ProviderId::new(r.try_get::<String, _>("provider_id")?).map_err(corrupt)?,
        model: r.try_get("model")?,
        trust_zone: serde_json::from_value(Value::String(r.try_get("trust_zone")?))
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        role: r.try_get("role")?,
        call_kind: r.try_get("call_kind")?,
        pack_id: r
            .try_get::<Option<String>, _>("pack_id")?
            .map(PackId::new)
            .transpose()
            .map_err(corrupt)?,
        priority: r.try_get("priority")?,
        outcome: r.try_get("outcome")?,
        error_kind: r.try_get("error_kind")?,
        input_tokens: opt("input_tokens")?,
        output_tokens: opt("output_tokens")?,
        estimated_cost: opt("estimated_cost")?.map(UsdMicros),
        latency_ms: opt("latency_ms")?,
        queue_ms: to_u64(r.try_get("queue_ms")?, "queue_ms")?,
        config_revision: ConfigRevision::new(r.try_get::<String, _>("config_revision")?)
            .map_err(corrupt)?,
        scope: r.try_get("scope")?,
        record: serde_json::from_str(&r.try_get::<String, _>("record")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Held,
    Dispatched,
    Reconciled,
    KeptUnknown,
    Released,
}

impl ReservationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Dispatched => "dispatched",
            Self::Reconciled => "reconciled",
            Self::KeptUnknown => "kept_unknown",
            Self::Released => "released",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Reconciled | Self::KeptUnknown | Self::Released)
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "held" => Self::Held,
            "dispatched" => Self::Dispatched,
            "reconciled" => Self::Reconciled,
            "kept_unknown" => Self::KeptUnknown,
            "released" => Self::Released,
            other => {
                return Err(StateError::Corrupt(format!(
                    "unknown reservation state {other:?}"
                )));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub id: String,
    pub tenant_id: TenantId,
    pub scope: Option<String>,
    pub extra_scopes: Vec<String>,
    pub day: String,
    pub provider_id: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    pub hosted: bool,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub reserved: UsdMicros,
    pub charged: Option<UsdMicros>,
    pub state: ReservationState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReservation {
    pub id: String,
    pub scope: Option<(String, UsdMicros)>,
    pub provider_id: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub amount: UsdMicros,
}

/// Most additional scopes [`InferenceBudget::reserve_multi`] accepts per reservation.
pub const MAX_EXTRA_RESERVATION_SCOPES: usize = 16;

const RESERVATION_COLUMNS: &str = "r.*, (SELECT json_group_array(scope) FROM ( \
       SELECT s.scope FROM inference_budget_reservation_scopes s \
       WHERE s.tenant_id = r.tenant_id AND s.reservation_id = r.reservation_id ORDER BY s.scope)) AS extra_scopes";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReserveLimits {
    pub max_request: Option<UsdMicros>,
    pub hosted_per_tenant_day: Option<UsdMicros>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReserveDenial {
    PerRequest {
        cost: UsdMicros,
        limit: UsdMicros,
    },
    TenantDay {
        day: String,
        would_be: UsdMicros,
        limit: UsdMicros,
    },
    Scope {
        scope: String,
        would_be: UsdMicros,
        limit: UsdMicros,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReserveOutcome {
    Reserved(Reservation),
    Existing(Reservation),
    Denied(ReserveDenial),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    Actual(UsdMicros),
    Unknown,
    /// Never processed: nothing is charged.
    NotCharged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpendTotals {
    pub committed: UsdMicros,
    pub held: UsdMicros,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DayTotals {
    pub all: SpendTotals,
    pub hosted: SpendTotals,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySummary {
    pub released: Vec<String>,
    pub kept_unknown: Vec<String>,
}

/// Budget ledger.
#[derive(Debug, Clone, Copy)]
pub struct InferenceBudget;

/// `YYYY-MM-DD` (UTC).
pub fn utc_day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

impl InferenceBudget {
    /// Reserves the worst case inside `tx` if every limit allows it (see the module docs).
    pub async fn reserve(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewReservation,
        limits: &ReserveLimits,
    ) -> Result<ReserveOutcome> {
        Self::reserve_multi(tx, tenant, new, &[], limits).await
    }

    pub async fn reserve_multi(
        tx: &mut WriteTx,
        tenant: &TenantId,
        new: &NewReservation,
        extra_scopes: &[(String, UsdMicros)],
        limits: &ReserveLimits,
    ) -> Result<ReserveOutcome> {
        check_text("reservation id", &new.id, 128)?;
        check_text("model", &new.model, 256)?;
        if let Some((scope, _)) = &new.scope {
            check_text("scope", scope, 256)?;
        }
        if extra_scopes.len() > MAX_EXTRA_RESERVATION_SCOPES {
            return Err(StateError::InvalidRecord(format!(
                "at most {MAX_EXTRA_RESERVATION_SCOPES} additional scopes per reservation"
            )));
        }
        let mut seen: std::collections::BTreeSet<&str> =
            new.scope.iter().map(|(s, _)| s.as_str()).collect();
        for (scope, _) in extra_scopes {
            check_text("scope", scope, 256)?;
            if !seen.insert(scope) {
                return Err(StateError::InvalidRecord(format!(
                    "scope {scope:?} listed more than once"
                )));
            }
        }
        if let Some(existing) = Self::get(tx, tenant, &new.id).await? {
            return Ok(ReserveOutcome::Existing(existing));
        }
        let amount = new.amount;
        if let Some(limit) = limits.max_request
            && amount > limit
        {
            return Ok(ReserveOutcome::Denied(ReserveDenial::PerRequest {
                cost: amount,
                limit,
            }));
        }
        let now = tx.now();
        let day = utc_day(now);
        let hosted = new.trust_zone == TrustZone::ExternalHosted;
        if hosted && let Some(limit) = limits.hosted_per_tenant_day {
            let t = totals(tx.conn(), tenant, "day_hosted", &day).await?;
            let would_be = t.committed.saturating_add(t.held).saturating_add(amount);
            if would_be > limit {
                return Ok(ReserveOutcome::Denied(ReserveDenial::TenantDay {
                    day,
                    would_be,
                    limit,
                }));
            }
        }
        for (scope, limit) in new.scope.iter().chain(extra_scopes) {
            let t = totals(tx.conn(), tenant, "scope", scope).await?;
            let would_be = t.committed.saturating_add(t.held).saturating_add(amount);
            if would_be > *limit {
                return Ok(ReserveOutcome::Denied(ReserveDenial::Scope {
                    scope: scope.clone(),
                    would_be,
                    limit: *limit,
                }));
            }
        }
        sqlx::query(
            "INSERT INTO inference_budget_reservations (tenant_id, reservation_id, scope, day, provider_id, model, \
               trust_zone, hosted, max_input_tokens, max_output_tokens, reserved, state, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'held', ?, ?)",
        )
        .bind(tenant.as_str())
        .bind(&new.id)
        .bind(new.scope.as_ref().map(|(s, _)| s.as_str()))
        .bind(&day)
        .bind(new.provider_id.as_str())
        .bind(&new.model)
        .bind(enum_str(&new.trust_zone)?)
        .bind(i64::from(hosted))
        .bind(to_i64(new.max_input_tokens, "tokens")?)
        .bind(to_i64(new.max_output_tokens, "tokens")?)
        .bind(to_i64(amount.0, "amount")?)
        .bind(ts(now))
        .bind(ts(now))
        .execute(tx.conn())
        .await?;
        let a = to_i64(amount.0, "amount")?;
        adjust(tx, tenant, "day", &day, a, 0).await?;
        if hosted {
            adjust(tx, tenant, "day_hosted", &day, a, 0).await?;
        }
        for (scope, _) in new.scope.iter().chain(extra_scopes) {
            adjust(tx, tenant, "scope", scope, a, 0).await?;
        }
        for (scope, _) in extra_scopes {
            sqlx::query(
                "INSERT INTO inference_budget_reservation_scopes (tenant_id, reservation_id, scope) \
                 VALUES (?, ?, ?)",
            )
            .bind(tenant.as_str())
            .bind(&new.id)
            .bind(scope)
            .execute(tx.conn())
            .await?;
        }
        Ok(ReserveOutcome::Reserved(
            Self::require(tx, tenant, &new.id).await?,
        ))
    }

    /// Records that the request is about to be sent (persist before sending).
    pub async fn mark_dispatched(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Reservation> {
        let now = tx.now();
        let rec = Self::require(tx, tenant, id).await?;
        if rec.state == ReservationState::Held {
            sqlx::query(
                "UPDATE inference_budget_reservations SET state = 'dispatched', updated_at = ? \
                 WHERE tenant_id = ? AND reservation_id = ?",
            )
            .bind(ts(now))
            .bind(tenant.as_str())
            .bind(id)
            .execute(tx.conn())
            .await?;
        }
        Self::require(tx, tenant, id).await
    }

    pub async fn settle(
        tx: &mut WriteTx,
        tenant: &TenantId,
        id: &str,
        settlement: Settlement,
    ) -> Result<Reservation> {
        let rec = Self::require(tx, tenant, id).await?;
        if rec.state.is_terminal() {
            return Ok(rec);
        }
        let (state, charged) = match settlement {
            Settlement::Actual(c) => (ReservationState::Reconciled, c),
            Settlement::Unknown => (ReservationState::KeptUnknown, rec.reserved),
            Settlement::NotCharged => (ReservationState::Released, UsdMicros::ZERO),
        };
        let now = tx.now();
        sqlx::query(
            "UPDATE inference_budget_reservations SET state = ?, charged = ?, updated_at = ? \
             WHERE tenant_id = ? AND reservation_id = ?",
        )
        .bind(state.as_str())
        .bind(to_i64(charged.0, "charged")?)
        .bind(ts(now))
        .bind(tenant.as_str())
        .bind(id)
        .execute(tx.conn())
        .await?;
        let (held, committed) = (
            -to_i64(rec.reserved.0, "amount")?,
            to_i64(charged.0, "charged")?,
        );
        adjust(tx, tenant, "day", &rec.day, held, committed).await?;
        if rec.hosted {
            adjust(tx, tenant, "day_hosted", &rec.day, held, committed).await?;
        }
        for scope in rec.scope.iter().chain(&rec.extra_scopes) {
            adjust(tx, tenant, "scope", scope, held, committed).await?;
        }
        Self::require(tx, tenant, id).await
    }

    pub async fn recover(
        tx: &mut WriteTx,
        tenant: &TenantId,
        limit: u32,
    ) -> Result<RecoverySummary> {
        let mut summary = RecoverySummary::default();
        for rec in Self::outstanding(tx, tenant, None, limit).await? {
            match rec.state {
                ReservationState::Held => {
                    Self::settle(tx, tenant, &rec.id, Settlement::NotCharged).await?;
                    summary.released.push(rec.id);
                }
                _ => {
                    Self::settle(tx, tenant, &rec.id, Settlement::Unknown).await?;
                    summary.kept_unknown.push(rec.id);
                }
            }
        }
        Ok(summary)
    }

    /// Held and dispatched reservations, oldest first, after the reservation id `after`.
    pub async fn outstanding<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Reservation>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RESERVATION_COLUMNS} FROM inference_budget_reservations r \
             WHERE r.tenant_id = ?1 AND r.state IN ('held', 'dispatched') \
               AND (?2 IS NULL OR r.reservation_id > ?2) ORDER BY r.reservation_id LIMIT ?3"
        )))
        .bind(tenant.as_str())
        .bind(after)
        .bind(i64::from(page_limit(limit)))
        .fetch_all(db.conn())
        .await?;
        rows.iter().map(decode_reservation).collect()
    }

    pub async fn get<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<Reservation>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RESERVATION_COLUMNS} FROM inference_budget_reservations r \
             WHERE r.tenant_id = ? AND r.reservation_id = ?"
        )))
        .bind(tenant.as_str())
        .bind(id)
        .fetch_optional(db.conn())
        .await?;
        row.as_ref().map(decode_reservation).transpose()
    }

    pub async fn day_totals<D: Db>(db: &mut D, tenant: &TenantId, day: &str) -> Result<DayTotals> {
        Ok(DayTotals {
            all: totals(db.conn(), tenant, "day", day).await?,
            hosted: totals(db.conn(), tenant, "day_hosted", day).await?,
        })
    }

    pub async fn scope_totals<D: Db>(
        db: &mut D,
        tenant: &TenantId,
        scope: &str,
    ) -> Result<SpendTotals> {
        totals(db.conn(), tenant, "scope", scope).await
    }

    /// Retention: deletes up to `limit` settled reservations last changed before `cutoff`.
    pub async fn prune_settled(
        tx: &mut WriteTx,
        tenant: &TenantId,
        cutoff: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM inference_budget_reservations WHERE rowid IN ( \
               SELECT rowid FROM inference_budget_reservations WHERE tenant_id = ? \
                 AND state IN ('reconciled', 'kept_unknown', 'released') AND updated_at < ? LIMIT ?)",
        )
        .bind(tenant.as_str())
        .bind(ts(cutoff))
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn prune_day_totals(
        tx: &mut WriteTx,
        tenant: &TenantId,
        before_day: &str,
        limit: u32,
    ) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM inference_budget_totals WHERE tenant_id = ?1 AND (kind, total_key) IN ( \
               SELECT kind, total_key FROM inference_budget_totals WHERE tenant_id = ?1 \
                 AND kind IN ('day', 'day_hosted') AND total_key < ?2 AND held = 0 LIMIT ?3)",
        )
        .bind(tenant.as_str())
        .bind(before_day)
        .bind(i64::from(limit))
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected())
    }

    /// Deletes a scope's totals once nothing is held in it (e.g. its investigation finished).
    pub async fn delete_scope_totals(
        tx: &mut WriteTx,
        tenant: &TenantId,
        scope: &str,
    ) -> Result<bool> {
        let busy: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM inference_budget_reservations WHERE tenant_id = ?1 AND scope = ?2 \
               AND state IN ('held', 'dispatched') \
             UNION ALL \
             SELECT 1 FROM inference_budget_reservation_scopes s \
               JOIN inference_budget_reservations r \
                 ON r.tenant_id = s.tenant_id AND r.reservation_id = s.reservation_id \
             WHERE s.tenant_id = ?1 AND s.scope = ?2 AND r.state IN ('held', 'dispatched') \
             LIMIT 1",
        )
        .bind(tenant.as_str())
        .bind(scope)
        .fetch_optional(tx.conn())
        .await?;
        if busy.is_some() {
            return Ok(false);
        }
        sqlx::query("DELETE FROM inference_budget_totals WHERE tenant_id = ? AND kind = 'scope' AND total_key = ?")
            .bind(tenant.as_str())
            .bind(scope)
            .execute(tx.conn())
            .await?;
        Ok(true)
    }

    async fn require(tx: &mut WriteTx, tenant: &TenantId, id: &str) -> Result<Reservation> {
        Self::get(tx, tenant, id)
            .await?
            .ok_or_else(|| StateError::NotFound {
                kind: "reservation",
                id: id.to_owned(),
            })
    }
}

async fn totals(
    conn: &mut sqlx::SqliteConnection,
    tenant: &TenantId,
    kind: &str,
    key: &str,
) -> Result<SpendTotals> {
    let row = sqlx::query(
        "SELECT committed, held FROM inference_budget_totals WHERE tenant_id = ? AND kind = ? AND total_key = ?",
    )
    .bind(tenant.as_str())
    .bind(kind)
    .bind(key)
    .fetch_optional(conn)
    .await?;
    match row {
        None => Ok(SpendTotals::default()),
        Some(r) => Ok(SpendTotals {
            committed: UsdMicros(to_u64(r.try_get("committed")?, "committed")?),
            held: UsdMicros(to_u64(r.try_get("held")?, "held")?),
        }),
    }
}

/// Adds `held` and `committed` (either may be negative for held) to a total, never below zero.
async fn adjust(
    tx: &mut WriteTx,
    tenant: &TenantId,
    kind: &str,
    key: &str,
    held: i64,
    committed: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO inference_budget_totals (tenant_id, kind, total_key, committed, held) \
         VALUES (?1, ?2, ?3, MAX(?5, 0), MAX(?4, 0)) \
         ON CONFLICT (tenant_id, kind, total_key) DO UPDATE \
         SET held = MAX(held + ?4, 0), committed = MAX(committed + ?5, 0)",
    )
    .bind(tenant.as_str())
    .bind(kind)
    .bind(key)
    .bind(held)
    .bind(committed)
    .execute(tx.conn())
    .await?;
    Ok(())
}

fn decode_reservation(r: &SqliteRow) -> Result<Reservation> {
    let corrupt = |e: sfd_contracts::InvalidId| StateError::Corrupt(e.to_string());
    Ok(Reservation {
        id: r.try_get("reservation_id")?,
        tenant_id: TenantId::new(r.try_get::<String, _>("tenant_id")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        scope: r.try_get("scope")?,
        extra_scopes: serde_json::from_str(&r.try_get::<String, _>("extra_scopes")?)
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        day: r.try_get("day")?,
        provider_id: ProviderId::new(r.try_get::<String, _>("provider_id")?).map_err(corrupt)?,
        model: r.try_get("model")?,
        trust_zone: serde_json::from_value(Value::String(r.try_get("trust_zone")?))
            .map_err(|e| StateError::Corrupt(e.to_string()))?,
        hosted: r.try_get::<i64, _>("hosted")? != 0,
        max_input_tokens: to_u64(r.try_get("max_input_tokens")?, "tokens")?,
        max_output_tokens: to_u64(r.try_get("max_output_tokens")?, "tokens")?,
        reserved: UsdMicros(to_u64(r.try_get("reserved")?, "reserved")?),
        charged: r
            .try_get::<Option<i64>, _>("charged")?
            .map(|c| to_u64(c, "charged").map(UsdMicros))
            .transpose()?,
        state: ReservationState::parse(&r.try_get::<String, _>("state")?)?,
        created_at: time::decode(&r.try_get::<String, _>("created_at")?)?,
        updated_at: time::decode(&r.try_get::<String, _>("updated_at")?)?,
    })
}
