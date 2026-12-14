//! Source health and lag (spec 7: health checks; spec 13.3: health reporting for data gaps and
//! connector failures).

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::Serialize;

/// Coarse state of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    #[default]
    Starting,
    Running,
    Degraded,
    Stopped,
}

/// A point-in-time copy of a source's health.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct HealthSnapshot {
    pub state: SourceState,
    pub last_error: Option<String>,
    pub lag: BTreeMap<String, u64>,
    pub connections: u64,
    pub endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<crate::capture::CaptureHealth>,
}

/// Shared, updatable health of one source.
#[derive(Debug, Default)]
pub struct SourceHealth {
    inner: Mutex<HealthSnapshot>,
    capture: Mutex<Option<std::sync::Arc<crate::capture::CaptureStats>>>,
}

impl SourceHealth {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> HealthSnapshot {
        let mut s = self.lock().clone();
        if let Some(c) = self
            .capture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            s.capture = Some(c.snapshot());
        }
        s
    }

    pub(crate) fn set_capture(&self, stats: std::sync::Arc<crate::capture::CaptureStats>) {
        *self.capture.lock().unwrap_or_else(|e| e.into_inner()) = Some(stats);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HealthSnapshot> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn running(&self) {
        let mut h = self.lock();
        h.state = SourceState::Running;
        h.last_error = None;
    }

    pub(crate) fn degraded(&self, error: impl Into<String>) {
        let mut h = self.lock();
        h.state = SourceState::Degraded;
        h.last_error = Some(error.into());
    }

    pub(crate) fn stopped(&self) {
        self.lock().state = SourceState::Stopped;
    }

    pub(crate) fn set_lag(&self, partition: &str, lag: u64) {
        self.lock().lag.insert(partition.to_owned(), lag);
    }

    pub(crate) fn add_connections(&self, delta: i64) {
        let mut h = self.lock();
        h.connections = h.connections.saturating_add_signed(delta);
    }

    pub(crate) fn add_endpoint(&self, endpoint: String) {
        let mut h = self.lock();
        if !h.endpoints.contains(&endpoint) {
            h.endpoints.push(endpoint);
        }
    }
}
