//! A fake Kafka cluster for tests: krafka's wire-protocol `FakeBroker` (pure Rust, in process, TCP
//! on `127.0.0.1:0`), wrapped so no krafka type appears in the API.

use std::net::SocketAddr;

use krafka::testing::FakeBroker;

use crate::kafka::KafkaMessage;

/// A record to produce.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestRecord {
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub headers: Vec<(String, Option<Vec<u8>>)>,
    pub timestamp_ms: Option<i64>,
}

impl TestRecord {
    pub fn value(value: impl Into<Vec<u8>>) -> Self {
        Self {
            value: Some(value.into()),
            ..Self::default()
        }
    }

    /// The JSON text of `v` as the value.
    pub fn json(v: &serde_json::Value) -> Self {
        Self::value(v.to_string())
    }

    pub fn tombstone() -> Self {
        Self::default()
    }

    pub fn key(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.key = Some(key.into());
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.headers.push((name.into(), Some(value.into())));
        self
    }

    pub fn null_header(mut self, name: impl Into<String>) -> Self {
        self.headers.push((name.into(), None));
        self
    }

    pub fn timestamp_ms(mut self, ms: i64) -> Self {
        self.timestamp_ms = Some(ms);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub headers: Vec<(String, Option<Vec<u8>>)>,
    pub timestamp_ms: i64,
}

impl StoredRecord {
    /// The record as the Kafka source receives it.
    pub fn message(&self) -> KafkaMessage<'_> {
        KafkaMessage {
            topic: &self.topic,
            partition: self.partition,
            offset: self.offset,
            key: self.key.as_deref(),
            value: self.value.as_deref(),
            headers: &self.headers,
            timestamp_ms: self.timestamp_ms,
        }
    }
}

/// An in-process fake Kafka cluster.
pub struct TestKafka {
    broker: FakeBroker,
}

impl TestKafka {
    /// One broker (node 0) on a loopback port.
    pub async fn start() -> Result<Self, String> {
        Self::start_cluster(1).await
    }

    /// `nodes` brokers (node ids `0..nodes`), each on its own loopback port.
    pub async fn start_cluster(nodes: usize) -> Result<Self, String> {
        let broker = if nodes == 1 {
            FakeBroker::start().await
        } else {
            FakeBroker::start_cluster(nodes).await
        }
        .map_err(|e| e.to_string())?;
        Ok(Self { broker })
    }

    /// The bootstrap list, `host:port[,host:port...]`.
    pub fn bootstrap(&self) -> String {
        self.broker.bootstrap_servers()
    }

    /// Where node `node` listens.
    pub fn broker_addr(&self, node: i32) -> Option<SocketAddr> {
        self.broker.broker_addr(node)
    }

    /// Creates a topic (false if it exists).
    pub fn create_topic(&self, name: &str, partitions: i32) -> bool {
        self.broker.create_topic(name, partitions)
    }

    /// Adds partitions to a topic; returns the new count of partitions added.
    pub fn add_partitions(&self, topic: &str, partitions: i32) -> usize {
        self.broker.add_partitions(topic, partitions)
    }

    /// Makes `node` the leader of a partition.
    pub fn set_leader(&self, topic: &str, partition: i32, node: i32) -> bool {
        self.broker.set_leader(topic, partition, node)
    }

    /// Produces records to one partition, in order, returning their offsets.
    pub async fn produce(
        &self,
        topic: &str,
        partition: i32,
        records: &[TestRecord],
    ) -> Result<Vec<i64>, String> {
        let e = |e: krafka::error::KrafkaError| e.to_string();
        let kafka = krafka::Kafka::builder(self.bootstrap())
            .connect()
            .await
            .map_err(e)?;
        let producer = kafka.producer().build().await.map_err(e)?;
        let mut offsets = Vec::with_capacity(records.len());
        for r in records {
            let mut rec = krafka::producer::Record::new(topic, r.value.clone().unwrap_or_default())
                .partition(partition);
            if r.value.is_none() {
                rec = rec.without_value();
            }
            if let Some(k) = &r.key {
                rec = rec.key(k.clone());
            }
            if let Some(ts) = r.timestamp_ms {
                rec = rec.timestamp(ts);
            }
            for (name, value) in &r.headers {
                rec = match value {
                    Some(v) => rec.header(name.clone(), v.clone()),
                    None => rec.null_header(name.clone()),
                };
            }
            offsets.push(producer.send(rec).await.map_err(e)?.offset);
        }
        producer.close().await.map_err(e)?;
        Ok(offsets)
    }

    pub fn advertise(&self, node: i32, addr: SocketAddr) {
        self.broker.with_state(|s| {
            if let Some(b) = s.brokers.iter_mut().find(|b| b.node_id == node) {
                b.host = addr.ip().to_string();
                b.port = i32::from(addr.port());
            }
        });
    }

    pub fn truncate_log_start(&self, topic: &str, partition: i32, offset: i64) -> bool {
        self.broker
            .with_state(|s| match s.partition_mut(topic, partition) {
                Some(p) => {
                    p.log_start_offset = offset;
                    true
                }
                None => false,
            })
    }

    /// The next offset to be written (the high watermark).
    pub fn next_offset(&self, topic: &str, partition: i32) -> Option<i64> {
        self.broker.next_offset(topic, partition)
    }

    /// Every record of a topic still in the log, by partition then offset.
    pub fn records(&self, topic: &str) -> Result<Vec<StoredRecord>, String> {
        let recs = self.broker.all_records(topic).map_err(|e| e.to_string())?;
        Ok(recs
            .into_iter()
            .map(|r| StoredRecord {
                topic: r.topic.to_string(),
                partition: r.partition,
                offset: r.offset,
                key: r.key.map(|b| b.to_vec()),
                value: r.value.map(|b| b.to_vec()),
                headers: r
                    .headers
                    .into_iter()
                    .map(|(k, v)| (k, v.map(|b| b.to_vec())))
                    .collect(),
                timestamp_ms: r.timestamp,
            })
            .collect())
    }

    /// Stops the brokers and closes every connection (as dropping does).
    pub fn shutdown(self) {
        drop(self);
    }
}
