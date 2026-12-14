//! Delivery-attempt bookkeeping for [`crate::JetStreamStream`].

use std::collections::BTreeMap;
use std::time::Duration;

use async_nats::jetstream::{self, kv, stream::StorageType};
use futures::StreamExt;

use crate::error::StreamError;
use crate::names::{ConsumerName, StreamAddress};

const MAX_TRACKED: usize = 100_000;

#[derive(Debug, Clone)]
pub(crate) struct Marker {
    pub from: u64,
    pub to: u64,
    pub key: String,
}

#[derive(Debug, Default)]
pub(crate) struct Memo {
    pub hwm: BTreeMap<u64, u32>,
    pub recorded: BTreeMap<u64, u32>,
    pub markers: Vec<Marker>,
}

impl Memo {
    /// The count to report for a new delivery of `seq` whose broker count is `broker`.
    pub fn count(&mut self, seq: u64, broker: u32) -> u32 {
        let covered = self
            .markers
            .iter()
            .filter(|m| m.from <= seq && seq <= m.to)
            .count() as u32;
        let mut count = broker.saturating_add(covered);
        if let Some(r) = self.recorded.get(&seq) {
            count = count.max(r.saturating_add(1));
        }
        if let Some(h) = self.hwm.get(&seq) {
            count = count.max(h.saturating_add(1));
        }
        self.hwm.insert(seq, count);
        while self.hwm.len() > MAX_TRACKED {
            self.hwm.pop_first();
        }
        count
    }

    pub fn settled(&mut self, seq: u64) -> bool {
        self.hwm.remove(&seq);
        self.recorded.remove(&seq).is_some()
    }

    pub fn prune(&mut self, ledger: &Ledger, floor: u64, first: u64) -> Vec<String> {
        let gone = |seq: u64| seq <= floor || seq < first;
        self.hwm.retain(|seq, _| !gone(*seq));
        let mut keys = Vec::new();
        self.recorded.retain(|seq, _| {
            if gone(*seq) {
                keys.push(ledger.entry_key(*seq));
                false
            } else {
                true
            }
        });
        self.markers.retain(|m| {
            if gone(m.to) {
                keys.push(m.key.clone());
                false
            } else {
                true
            }
        });
        keys
    }
}

#[derive(Clone)]
pub(crate) struct Ledger {
    kv: kv::Store,
    consumer: String,
}

fn ledger_err(e: impl std::fmt::Display) -> StreamError {
    StreamError::Transport(format!("delivery-attempt ledger: {e}"))
}

impl Ledger {
    pub fn bucket_name(address: &StreamAddress) -> String {
        format!(
            "SFD_ATT_{}_K_{}",
            address.tenant.as_str(),
            address.kind.as_str()
        )
    }

    pub async fn open(
        context: &jetstream::Context,
        address: &StreamAddress,
        consumer: &ConsumerName,
        max_age: Duration,
        storage: StorageType,
        replicas: usize,
    ) -> Result<Self, StreamError> {
        let bucket = Self::bucket_name(address);
        let kv = match context.get_key_value(bucket.clone()).await {
            Ok(kv) => kv,
            Err(_) => {
                let config = kv::Config {
                    bucket: bucket.clone(),
                    description: format!("SFD delivery-attempt ledger for {address}"),
                    history: 1,
                    max_age,
                    storage,
                    num_replicas: replicas,
                    ..Default::default()
                };
                match context.create_key_value(config).await {
                    Ok(kv) => kv,
                    // Lost a creation race: it exists now.
                    Err(_) => context.get_key_value(bucket).await.map_err(ledger_err)?,
                }
            }
        };
        Ok(Self {
            kv,
            consumer: consumer.as_str().to_owned(),
        })
    }

    pub fn entry_key(&self, seq: u64) -> String {
        format!("{}.e.{seq}", self.consumer)
    }

    /// Reads this consumer's records and markers.
    pub async fn load(&self) -> Result<(BTreeMap<u64, u32>, Vec<Marker>), StreamError> {
        let mut recorded = BTreeMap::new();
        let mut markers = Vec::new();
        let entry_prefix = format!("{}.e.", self.consumer);
        let marker_prefix = format!("{}.m.", self.consumer);
        let mut keys = self.kv.keys().await.map_err(ledger_err)?;
        let mut own = Vec::new();
        while let Some(key) = keys.next().await {
            let key = key.map_err(ledger_err)?;
            if key.starts_with(&entry_prefix) || key.starts_with(&marker_prefix) {
                own.push(key);
            }
        }
        for key in own {
            if let Some(seq) = key.strip_prefix(&entry_prefix) {
                let (Ok(seq), Some(value)) = (
                    seq.parse::<u64>(),
                    self.kv.get(key.clone()).await.map_err(ledger_err)?,
                ) else {
                    continue;
                };
                if let Some(count) = std::str::from_utf8(&value)
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                {
                    recorded.insert(seq, count);
                }
            } else if let Some(rest) = key.strip_prefix(&marker_prefix) {
                let mut parts = rest.split('.');
                if let (Some(Ok(to)), Some(Ok(from))) = (
                    parts.next().map(str::parse::<u64>),
                    parts.next().map(str::parse::<u64>),
                ) {
                    markers.push(Marker { from, to, key });
                }
            }
        }
        Ok((recorded, markers))
    }

    pub async fn record(&self, seq: u64, count: u32) -> Result<(), StreamError> {
        self.kv
            .put(self.entry_key(seq), count.to_string().into())
            .await
            .map(|_| ())
            .map_err(ledger_err)
    }

    pub async fn add_marker(&self, from: u64, to: u64) -> Result<Marker, StreamError> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let key = format!("{}.m.{to}.{from}.{nonce}", self.consumer);
        self.kv
            .put(key.clone(), bytes::Bytes::new())
            .await
            .map_err(ledger_err)?;
        Ok(Marker { from, to, key })
    }

    /// Best effort: a leftover key only costs a little space until pruned.
    pub async fn remove(&self, keys: Vec<String>) {
        for key in keys {
            if let Err(e) = self.kv.purge(&key).await {
                tracing::debug!(key, error = %e, "could not prune ledger key");
            }
        }
    }
}
