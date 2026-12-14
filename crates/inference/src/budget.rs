//! Budgets: price table, prompt-token estimation, durable worst-case reservations with
//! idempotent reconciliation, and local rate limits.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::{ProviderId, TenantId, TrustZone, UsdMicros};
use sfd_state::{StateError, Store};
use std::sync::Mutex;
use std::time::Duration;

use crate::config::{EstimatorConfig, PriceConfig};

/// Monotonic time for latency and rate limiting.
pub trait Monotonic: Send + Sync + 'static {
    fn now(&self) -> Duration;
}

#[derive(Debug, Clone, Copy)]
pub struct TokioMonotonic {
    start: tokio::time::Instant,
}

impl TokioMonotonic {
    pub fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
        }
    }
}

impl Default for TokioMonotonic {
    fn default() -> Self {
        Self::new()
    }
}

impl Monotonic for TokioMonotonic {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Price {
    pub input_pico_per_token: u64,
    pub output_pico_per_token: u64,
}

impl Price {
    pub fn from_config(p: &PriceConfig) -> Self {
        let pico = |usd_per_mtok: f64| (usd_per_mtok * 1e6).round().max(0.0) as u64;
        Self {
            input_pico_per_token: pico(p.input_usd_per_mtok),
            output_pico_per_token: pico(p.output_usd_per_mtok),
        }
    }

    /// Cost in micro-USD, rounded up.
    pub fn cost(&self, input_tokens: u64, output_tokens: u64) -> UsdMicros {
        let pico = u128::from(input_tokens) * u128::from(self.input_pico_per_token)
            + u128::from(output_tokens) * u128::from(self.output_pico_per_token);
        let micros = pico.div_ceil(1_000_000);
        UsdMicros(u64::try_from(micros).unwrap_or(u64::MAX))
    }
}

/// USD to micro-USD, rounded down (limits are never loosened by rounding).
pub fn usd_to_micros(usd: f64) -> UsdMicros {
    UsdMicros((usd * 1e6).floor().max(0.0) as u64)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenEstimator {
    cfg: EstimatorConfig,
}

impl TokenEstimator {
    pub fn new(cfg: EstimatorConfig) -> Self {
        Self { cfg }
    }

    fn estimate(&self, bytes: usize, messages: usize, bytes_per_token: f64) -> u64 {
        let body = ((bytes as f64) / bytes_per_token.max(1.0)).ceil() as u64;
        body.saturating_add(self.cfg.per_message_tokens.saturating_mul(messages as u64))
            .saturating_add(self.cfg.fixed_tokens)
    }

    /// Chat-template overhead for `messages` messages (added to an exact token count).
    pub fn overhead_tokens(&self, messages: usize) -> u64 {
        self.cfg
            .per_message_tokens
            .saturating_mul(messages as u64)
            .saturating_add(self.cfg.fixed_tokens)
    }

    /// Conservative prompt-token estimate for reservations.
    pub fn budget_prompt_tokens(&self, bytes: usize, messages: usize) -> u64 {
        self.estimate(bytes, messages, self.cfg.budget_bytes_per_token)
    }

    /// Prompt-token estimate for the context-window check.
    pub fn context_prompt_tokens(&self, bytes: usize, messages: usize) -> u64 {
        self.estimate(bytes, messages, self.cfg.context_bytes_per_token)
    }
}

/// Administrator limits that apply to every call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetLimits {
    pub max_request: Option<UsdMicros>,
    pub hosted_per_tenant_day: Option<UsdMicros>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeBudget {
    pub id: String,
    pub limit: UsdMicros,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZonedScopeBudget {
    pub scope: ScopeBudget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zones: Option<Vec<TrustZone>>,
}

impl ZonedScopeBudget {
    /// A scope charged by every route.
    pub fn all(scope: ScopeBudget) -> Self {
        Self { scope, zones: None }
    }

    /// A scope charged only by routes in `zones`.
    pub fn only(scope: ScopeBudget, zones: impl IntoIterator<Item = TrustZone>) -> Self {
        Self {
            scope,
            zones: Some(zones.into_iter().collect()),
        }
    }

    pub fn applies_to(&self, zone: TrustZone) -> bool {
        self.zones.as_ref().is_none_or(|z| z.contains(&zone))
    }
}

/// Most additional scopes one reservation may carry.
pub const MAX_EXTRA_SCOPES: usize = sfd_state::MAX_EXTRA_RESERVATION_SCOPES;

/// Why a reservation was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BudgetDenial {
    #[error("worst-case cost {cost:?} exceeds the per-request limit {limit:?}")]
    PerRequest { cost: UsdMicros, limit: UsdMicros },
    #[error(
        "tenant hosted spend for {day} would reach {would_be:?}, above the daily limit {limit:?}"
    )]
    TenantDay {
        day: String,
        would_be: UsdMicros,
        limit: UsdMicros,
    },
    #[error("scope {scope} spend would reach {would_be:?}, above its limit {limit:?}")]
    Scope {
        scope: String,
        would_be: UsdMicros,
        limit: UsdMicros,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum BudgetError {
    #[error(transparent)]
    Denied(BudgetDenial),
    #[error("budget ledger: {0}")]
    State(#[from] StateError),
    #[error("budget ledger record is corrupt: {0}")]
    Corrupt(String),
    #[error("reservation {0} not found")]
    NotFound(String),
    #[error("{count} distinct budget scopes on one call; at most {max}")]
    TooManyScopes { count: usize, max: usize },
}

pub use sfd_state::ReservationState;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRecord {
    pub id: String,
    pub tenant: TenantId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_scopes: Vec<String>,
    pub provider: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    pub hosted: bool,
    pub day: String,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub reserved: UsdMicros,
    pub state: ReservationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged: Option<UsdMicros>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<sfd_state::Reservation> for ReservationRecord {
    fn from(r: sfd_state::Reservation) -> Self {
        Self {
            id: r.id,
            tenant: r.tenant_id,
            scope: r.scope,
            extra_scopes: r.extra_scopes,
            provider: r.provider_id,
            model: r.model,
            trust_zone: r.trust_zone,
            hosted: r.hosted,
            day: r.day,
            max_input_tokens: r.max_input_tokens,
            max_output_tokens: r.max_output_tokens,
            reserved: r.reserved,
            state: r.state,
            charged: r.charged,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpendTotals {
    pub committed: u64,
    pub held: u64,
}

impl From<sfd_state::SpendTotals> for SpendTotals {
    fn from(t: sfd_state::SpendTotals) -> Self {
        Self {
            committed: t.committed.0,
            held: t.held.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DayTotals {
    pub all: SpendTotals,
    pub hosted: SpendTotals,
}

/// What a reservation should be reserved for.
#[derive(Debug, Clone)]
pub struct ReserveSpec {
    pub id: String,
    pub scope: Option<ScopeBudget>,
    pub extra_scopes: Vec<ScopeBudget>,
    pub provider: ProviderId,
    pub model: String,
    pub trust_zone: TrustZone,
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub amount: UsdMicros,
}

/// How an attempt settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    Actual(UsdMicros),
    Unknown,
    /// Never processed: nothing is charged.
    NotCharged,
}

impl From<Settlement> for sfd_state::Settlement {
    fn from(s: Settlement) -> Self {
        match s {
            Settlement::Actual(c) => sfd_state::Settlement::Actual(c),
            Settlement::Unknown => sfd_state::Settlement::Unknown,
            Settlement::NotCharged => sfd_state::Settlement::NotCharged,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverySummary {
    pub released: Vec<String>,
    pub kept_unknown: Vec<String>,
}

fn denial(d: sfd_state::ReserveDenial) -> BudgetDenial {
    match d {
        sfd_state::ReserveDenial::PerRequest { cost, limit } => {
            BudgetDenial::PerRequest { cost, limit }
        }
        sfd_state::ReserveDenial::TenantDay {
            day,
            would_be,
            limit,
        } => BudgetDenial::TenantDay {
            day,
            would_be,
            limit,
        },
        sfd_state::ReserveDenial::Scope {
            scope,
            would_be,
            limit,
        } => BudgetDenial::Scope {
            scope,
            would_be,
            limit,
        },
    }
}

#[derive(Debug, Clone)]
pub struct BudgetLedger {
    store: Store,
}

/// `YYYY-MM-DD` (UTC) of an instant.
pub fn utc_day(t: DateTime<Utc>) -> String {
    sfd_state::utc_day(t)
}

impl BudgetLedger {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub async fn reserve(
        &self,
        tenant: &TenantId,
        spec: ReserveSpec,
        limits: BudgetLimits,
    ) -> Result<ReservationRecord, BudgetError> {
        let mut scopes: Vec<(String, UsdMicros)> = Vec::new();
        for sc in spec.scope.iter().chain(spec.extra_scopes.iter()) {
            match scopes.iter_mut().find(|(id, _)| *id == sc.id) {
                Some(existing) => existing.1 = existing.1.min(sc.limit),
                None => scopes.push((sc.id.clone(), sc.limit)),
            }
        }
        let mut scopes = scopes.into_iter();
        let main = scopes.next();
        let extras: Vec<(String, UsdMicros)> = scopes.collect();
        if extras.len() > MAX_EXTRA_SCOPES {
            return Err(BudgetError::TooManyScopes {
                count: extras.len() + 1,
                max: MAX_EXTRA_SCOPES + 1,
            });
        }
        let new = sfd_state::NewReservation {
            id: spec.id,
            scope: main,
            provider_id: spec.provider,
            model: spec.model,
            trust_zone: spec.trust_zone,
            max_input_tokens: spec.max_input_tokens,
            max_output_tokens: spec.max_output_tokens,
            amount: spec.amount,
        };
        let lim = sfd_state::ReserveLimits {
            max_request: limits.max_request,
            hosted_per_tenant_day: limits.hosted_per_tenant_day,
        };
        let mut tx = self.store.begin_write_as("inference.budget").await?;
        match sfd_state::InferenceBudget::reserve_multi(&mut tx, tenant, &new, &extras, &lim)
            .await?
        {
            sfd_state::ReserveOutcome::Reserved(r) | sfd_state::ReserveOutcome::Existing(r) => {
                tx.commit().await?;
                Ok(r.into())
            }
            sfd_state::ReserveOutcome::Denied(d) => {
                tx.rollback().await?;
                Err(BudgetError::Denied(denial(d)))
            }
        }
    }

    /// Records that the request is about to be sent.
    pub async fn mark_dispatched(&self, tenant: &TenantId, id: &str) -> Result<(), BudgetError> {
        let mut tx = self.store.begin_write_as("inference.budget").await?;
        sfd_state::InferenceBudget::mark_dispatched(&mut tx, tenant, id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Settles a reservation (all its scopes) against its own day.
    pub async fn reconcile(
        &self,
        tenant: &TenantId,
        id: &str,
        settlement: Settlement,
    ) -> Result<ReservationRecord, BudgetError> {
        let mut tx = self.store.begin_write_as("inference.budget").await?;
        let r = sfd_state::InferenceBudget::settle(&mut tx, tenant, id, settlement.into()).await?;
        tx.commit().await?;
        Ok(r.into())
    }

    /// Startup recovery: `held` reservations are released, `dispatched` ones charged in full.
    pub async fn recover(&self, tenant: &TenantId) -> Result<RecoverySummary, BudgetError> {
        const BATCH: u32 = 200;
        let mut summary = RecoverySummary::default();
        loop {
            let mut tx = self.store.begin_write_as("inference.budget").await?;
            let s = sfd_state::InferenceBudget::recover(&mut tx, tenant, BATCH).await?;
            tx.commit().await?;
            let n = s.released.len() + s.kept_unknown.len();
            summary.released.extend(s.released);
            summary.kept_unknown.extend(s.kept_unknown);
            if n < BATCH as usize {
                return Ok(summary);
            }
        }
    }

    /// Reservations not yet settled (held or dispatched).
    pub async fn outstanding(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<ReservationRecord>, BudgetError> {
        let mut out = Vec::new();
        let mut conn = self.store.read().await?;
        let mut after: Option<String> = None;
        loop {
            let page =
                sfd_state::InferenceBudget::outstanding(&mut conn, tenant, after.as_deref(), 500)
                    .await?;
            let n = page.len();
            after = page.last().map(|r| r.id.clone());
            out.extend(page.into_iter().map(ReservationRecord::from));
            if n < 500 {
                return Ok(out);
            }
        }
    }

    pub async fn reservation(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<ReservationRecord>, BudgetError> {
        let mut conn = self.store.read().await?;
        Ok(sfd_state::InferenceBudget::get(&mut conn, tenant, id)
            .await?
            .map(Into::into))
    }

    pub async fn day_totals(&self, tenant: &TenantId, day: &str) -> Result<DayTotals, BudgetError> {
        let mut conn = self.store.read().await?;
        let t = sfd_state::InferenceBudget::day_totals(&mut conn, tenant, day).await?;
        Ok(DayTotals {
            all: t.all.into(),
            hosted: t.hosted.into(),
        })
    }

    pub async fn scope_totals(
        &self,
        tenant: &TenantId,
        scope: &str,
    ) -> Result<SpendTotals, BudgetError> {
        let mut conn = self.store.read().await?;
        Ok(
            sfd_state::InferenceBudget::scope_totals(&mut conn, tenant, scope)
                .await?
                .into(),
        )
    }
}

/// A token bucket over injectable monotonic time.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    state: Mutex<(f64, Duration)>,
}

impl TokenBucket {
    pub fn new(rate_per_second: f64, now: Duration) -> Self {
        let burst = rate_per_second.ceil().max(1.0);
        Self {
            rate: rate_per_second,
            burst,
            state: Mutex::new((burst, now)),
        }
    }

    /// Takes one token if available.
    pub fn try_take(&self, now: Duration) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let elapsed = now.saturating_sub(s.1).as_secs_f64();
        s.0 = (s.0 + elapsed * self.rate).min(self.burst);
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// Returns a token taken by `try_take` that was not used.
    pub fn give_back(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.0 = (s.0 + 1.0).min(self.burst);
    }
}
