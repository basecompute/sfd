//! API audit records.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sfd_state::{AuditLog, NewAuditRecord};

use crate::limits::{Limiter, MonotonicClock, Rate};
use crate::middleware::RequestCtx;
use crate::state::AppState;

/// Most denial records written per minute.
pub const DENIAL_BUDGET_PER_MINUTE: u32 = 30;
const DEDUPE_WINDOW: Duration = Duration::from_secs(60);

/// Appends one audit record in its own transaction.
pub async fn append(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    detail: Value,
) -> sfd_state::Result<()> {
    let mut tx = state.store.begin_write_as("api.audit").await?;
    AuditLog::append(
        &mut tx,
        state.tenant(),
        NewAuditRecord::new(bound(actor, 128), action, bound(target, 512), detail),
    )
    .await?;
    tx.commit().await
}

fn bound(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).collect();
    if out.len() > max {
        let mut cut = max;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// Rate-bounded denial auditing.
pub struct DenialAuditor {
    budget: Limiter,
    recent: Mutex<HashMap<String, Duration>>,
    suppressed: Mutex<u64>,
    clock: Arc<dyn MonotonicClock>,
}

impl DenialAuditor {
    pub fn new(clock: Arc<dyn MonotonicClock>) -> Self {
        Self {
            budget: Limiter::new(
                Rate::new(DENIAL_BUDGET_PER_MINUTE, DENIAL_BUDGET_PER_MINUTE),
                16,
            ),
            recent: Mutex::new(HashMap::new()),
            suppressed: Mutex::new(0),
            clock,
        }
    }

    fn admit(
        &self,
        actor: Option<String>,
        ctx: Option<&RequestCtx>,
        operation: &str,
        reason: &str,
    ) -> Option<(String, Value)> {
        let now = self.clock.now();
        let who = actor.clone().unwrap_or_else(|| {
            format!(
                "ip:{}",
                ctx.map(|c| c.client_ip.to_string()).unwrap_or_default()
            )
        });
        let key = format!("{who}|{operation}|{reason}");
        {
            let mut recent = self.recent.lock().expect("denials");
            if recent.len() > 10_000 {
                recent.retain(|_, t| now.saturating_sub(*t) < DEDUPE_WINDOW);
            }
            if let Some(t) = recent.get(&key)
                && now.saturating_sub(*t) < DEDUPE_WINDOW
            {
                *self.suppressed.lock().expect("denials") += 1;
                return None;
            }
            if !self.budget.check("all", now).allowed {
                *self.suppressed.lock().expect("denials") += 1;
                return None;
            }
            recent.insert(key, now);
        }
        let suppressed = std::mem::take(&mut *self.suppressed.lock().expect("denials"));
        Some((
            who,
            json!({
                "operation": operation,
                "reason": reason,
                "request_id": ctx.map(|c| c.request_id.clone()),
                "client_ip": ctx.map(|c| c.client_ip.to_string()),
                "suppressed": suppressed,
            }),
        ))
    }

    /// Whether a refused-login audit record fits the denial budget (shared with denials).
    pub fn admit_login(&self, now: std::time::Duration) -> bool {
        let ok = self.budget.check("all", now).allowed;
        if !ok {
            *self.suppressed.lock().expect("denials") += 1;
        }
        ok
    }

    /// Records a denied request (spawned; never blocks or fails the response).
    pub fn record(
        &self,
        state: &AppState,
        actor: Option<String>,
        ctx: Option<&RequestCtx>,
        operation: &str,
        reason: &str,
    ) {
        if let Some((who, detail)) = self.admit(actor, ctx, operation, reason) {
            let state = state.clone();
            let operation = operation.to_owned();
            state.metrics.denied();
            tokio::spawn(async move {
                if let Err(e) = append(
                    &state,
                    &who,
                    "api.denied",
                    &format!("api/{operation}"),
                    detail,
                )
                .await
                {
                    tracing::error!(target: "sfd_api", error = %e, "denial audit failed");
                }
            });
        } else {
            state.metrics.denied();
        }
    }
}
