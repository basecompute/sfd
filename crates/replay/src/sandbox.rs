//! The replay sandbox: a private directory, state store, in-process stream and manual clock.

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sfd_contracts::{Clock, ManualClock, SharedClock};
use sfd_state::{Durability, Store, StoreOptions};
use sfd_stream::InProcessStream;

use crate::error::ReplayError;

/// See the module docs.
pub struct ReplaySandbox {
    store: Store,
    stream: InProcessStream,
    clock: ManualClock,
    dir: tempfile::TempDir,
}

impl std::fmt::Debug for ReplaySandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplaySandbox")
            .field("dir", &self.dir.path())
            .field("now", &self.clock.now())
            .finish_non_exhaustive()
    }
}

impl ReplaySandbox {
    pub(crate) async fn create(
        parent: Option<&Path>,
        start: DateTime<Utc>,
    ) -> Result<Self, ReplayError> {
        let builder = {
            let mut b = tempfile::Builder::new();
            b.prefix("sfd-replay-");
            b
        };
        let dir = match parent {
            Some(p) => builder.tempdir_in(p),
            None => builder.tempdir(),
        }
        .map_err(|e| ReplayError::Sandbox(format!("cannot create sandbox directory: {e}")))?;
        let clock = ManualClock::new(start);
        let shared: SharedClock = Arc::new(clock.clone());
        let options = StoreOptions {
            durability: Durability::Normal,
            ..StoreOptions::default()
        };
        let store = Store::open_with(dir.path().join("state.db"), shared.clone(), options).await?;
        let stream = InProcessStream::new(shared);
        Ok(Self {
            store,
            stream,
            clock,
            dir,
        })
    }

    /// The sandbox directory (removed when the sandbox is closed or dropped).
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The sandbox's own state store, for reading results (digests, recorder output).
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The virtual clock's current reading.
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    pub(crate) fn clock(&self) -> &ManualClock {
        &self.clock
    }

    /// The sandbox's virtual clock, read-only (only the replay moves it).
    pub fn shared_clock(&self) -> SharedClock {
        Arc::new(self.clock.clone())
    }

    pub(crate) fn stream(&self) -> &InProcessStream {
        &self.stream
    }

    /// Closes the store, then removes the directory.
    pub async fn close(self) -> Result<(), ReplayError> {
        self.close_keeping(None).await
    }

    /// As [`close`](Self::close), first copying the closed state store to `keep`.
    pub async fn close_keeping(self, keep: Option<&Path>) -> Result<(), ReplayError> {
        let Self { store, dir, .. } = self;
        store.close().await;
        drop(store);
        if let Some(dest) = keep {
            for suffix in ["", "-wal"] {
                let from = dir.path().join(format!("state.db{suffix}"));
                if !from.exists() {
                    continue;
                }
                let mut to = dest.as_os_str().to_owned();
                to.push(suffix);
                std::fs::copy(&from, &to).map_err(|e| {
                    ReplayError::Sandbox(format!("cannot keep the state store: {e}"))
                })?;
            }
        }
        dir.close()
            .map_err(|e| ReplayError::Sandbox(format!("cannot remove sandbox directory: {e}")))
    }
}
