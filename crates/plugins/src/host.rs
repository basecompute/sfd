//! Host-side seams between pipeline stages.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sfd_contracts::{Clock, Observation, TenantId};
use sfd_state::WriteTx;

use crate::PluginError;

#[non_exhaustive]
pub struct ObservationContext<'a> {
    pub tenant: &'a TenantId,
    pub clock: &'a dyn Clock,
    pub low_watermark: Option<DateTime<Utc>>,
}

impl<'a> ObservationContext<'a> {
    pub fn new(tenant: &'a TenantId, clock: &'a dyn Clock) -> Self {
        Self {
            tenant,
            clock,
            low_watermark: None,
        }
    }

    pub fn with_low_watermark(mut self, low_watermark: Option<DateTime<Utc>>) -> Self {
        self.low_watermark = low_watermark;
        self
    }
}

#[async_trait]
pub trait ObservationConsumer: Send + Sync + 'static {
    fn name(&self) -> &str;

    async fn consume(
        &self,
        ctx: &ObservationContext<'_>,
        observations: &[Observation],
        tx: &mut WriteTx,
    ) -> Result<(), PluginError>;
}
