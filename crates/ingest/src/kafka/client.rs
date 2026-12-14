//! The narrow client interface the Kafka source needs, and its krafka implementation.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;

pub(crate) type Tp = (String, i32);

/// One consumed record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct KRecord {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub key: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
    pub headers: Vec<(String, Option<Vec<u8>>)>,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KafkaError {
    #[error("offset out of range for {0:?}")]
    OutOfRange(Vec<Tp>),
    #[error("{0}")]
    Retryable(String),
    #[error("{0}")]
    Fatal(String),
}

#[async_trait]
pub(crate) trait KafkaClient: Send {
    async fn partitions(&mut self, topic: &str) -> Result<Vec<i32>, KafkaError>;
    /// (earliest, latest) offsets.
    async fn offsets(&mut self, tps: &[Tp]) -> Result<BTreeMap<Tp, (i64, i64)>, KafkaError>;
    /// Assigns exactly these partitions of `topic`, positioned at the given offsets.
    async fn assign(&mut self, topic: &str, positions: &[(i32, i64)]) -> Result<(), KafkaError>;
    async fn seek(&mut self, tp: &Tp, offset: i64) -> Result<(), KafkaError>;
    async fn poll(&mut self, timeout: Duration) -> Result<Vec<KRecord>, KafkaError>;
    /// High watermark minus position, per partition, where known.
    async fn lag(&mut self) -> BTreeMap<Tp, u64>;
    /// Best effort; never authoritative.
    async fn commit_hint(&mut self, group: &str, offsets: &[(Tp, i64)]) -> Result<(), KafkaError>;
    async fn close(&mut self);
}

/// TLS: the CA bundle to trust (only it) and an optional client identity (PEM chain, PEM key).
pub(crate) struct TlsSettings {
    pub ca_pem: Vec<u8>,
    pub client_identity: Option<(Vec<u8>, Vec<u8>)>,
}

pub(crate) enum SaslSettings {
    Plain { username: String, password: String },
    ScramSha256 { username: String, password: String },
    ScramSha512 { username: String, password: String },
    OauthBearer { token: String },
}

pub(crate) struct ConnectSettings {
    pub bootstrap: Vec<String>,
    pub client_id: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_poll_records: usize,
    pub proxy: (std::net::SocketAddr, String, String),
    pub tls: Option<TlsSettings>,
    pub sasl: Option<SaslSettings>,
}

/// The client the source uses.
pub(crate) type Client = Krafka;

pub(crate) async fn connect(s: ConnectSettings) -> Result<Client, String> {
    use krafka::auth::{AuthConfig, TlsConfig};
    let tls = s.tls.map(|t| {
        let mut tc = TlsConfig::new().with_ca_cert_pem(t.ca_pem);
        if let Some((chain, key)) = t.client_identity {
            tc = tc.with_client_cert_pem(chain, key);
        }
        tc
    });
    let auth = match s.sasl {
        None => match tls {
            Some(tc) => AuthConfig::ssl(tc),
            None => AuthConfig::plaintext(),
        },
        Some(sasl) => {
            let base = match sasl {
                SaslSettings::Plain { username, password } => {
                    AuthConfig::sasl_plain(username, password)
                }
                SaslSettings::ScramSha256 { username, password } => {
                    AuthConfig::sasl_scram_sha256(username, password)
                }
                SaslSettings::ScramSha512 { username, password } => {
                    AuthConfig::sasl_scram_sha512(username, password)
                }
                SaslSettings::OauthBearer { token } => AuthConfig::sasl_oauthbearer(token),
            };
            match tls {
                Some(tc) => base.with_tls(tc),
                None => base,
            }
        }
    };
    let (proxy, user, pass) = s.proxy;
    let kafka = krafka::Kafka::builder(s.bootstrap.join(","))
        .client_id(s.client_id)
        .connect_timeout(s.connect_timeout)
        .request_timeout(s.request_timeout)
        .allow_auto_create_topics(false)
        .proxy(krafka::ProxyConfig::with_credentials(
            proxy.to_string(),
            user,
            pass,
        ))
        .security(auth)
        .connect()
        .await
        .map_err(|e| e.to_string())?;
    let consumer = kafka
        .consumer_without_group()
        .auto_offset_reset(krafka::consumer::AutoOffsetReset::None)
        .enable_auto_commit(false)
        .max_poll_records(i32::try_from(s.max_poll_records).unwrap_or(i32::MAX))
        .build()
        .await
        .map_err(|e| e.to_string())?;
    Ok(Krafka { kafka, consumer })
}

pub(crate) struct Krafka {
    pub kafka: krafka::Kafka,
    pub consumer: krafka::consumer::Consumer,
}

fn classify(e: krafka::error::KrafkaError) -> KafkaError {
    use krafka::error::KrafkaError as K;
    match &e {
        K::NoOffset { partitions } => KafkaError::OutOfRange(partitions.clone()),
        _ if e.is_retriable() => KafkaError::Retryable(e.to_string()),
        _ => KafkaError::Fatal(e.to_string()),
    }
}

#[async_trait]
impl KafkaClient for Krafka {
    async fn partitions(&mut self, topic: &str) -> Result<Vec<i32>, KafkaError> {
        let mut d = self
            .kafka
            .admin()
            .describe_topics([topic], Default::default())
            .await
            .map_err(classify)?;
        let desc = d
            .remove(topic)
            .ok_or_else(|| KafkaError::Fatal(format!("topic {topic} not described")))?
            .map_err(classify)?;
        Ok(desc.partitions.iter().map(|p| p.partition).collect())
    }

    async fn offsets(&mut self, tps: &[Tp]) -> Result<BTreeMap<Tp, (i64, i64)>, KafkaError> {
        use krafka::admin::OffsetSpec;
        use krafka::consumer::TopicPartition;
        let admin = self.kafka.admin();
        let mut out = BTreeMap::new();
        let specs = |spec: fn() -> OffsetSpec| {
            tps.iter()
                .map(move |(t, p)| (TopicPartition::new(t.clone(), *p), spec()))
                .collect::<Vec<_>>()
        };
        let earliest = admin
            .list_offsets(specs(|| OffsetSpec::Earliest), Default::default())
            .await
            .map_err(classify)?;
        let latest = admin
            .list_offsets(specs(|| OffsetSpec::Latest), Default::default())
            .await
            .map_err(classify)?;
        for (t, p) in tps {
            let key = TopicPartition::new(t.clone(), *p);
            let e = earliest
                .get(&key)
                .ok_or_else(|| KafkaError::Retryable(format!("no earliest offset for {t}/{p}")))?
                .as_ref()
                .map_err(|e| KafkaError::Retryable(e.to_string()))?
                .offset;
            let l = latest
                .get(&key)
                .ok_or_else(|| KafkaError::Retryable(format!("no latest offset for {t}/{p}")))?
                .as_ref()
                .map_err(|e| KafkaError::Retryable(e.to_string()))?
                .offset;
            out.insert((t.clone(), *p), (e, l));
        }
        Ok(out)
    }

    async fn assign(&mut self, topic: &str, positions: &[(i32, i64)]) -> Result<(), KafkaError> {
        self.consumer
            .assign(topic, positions.iter().map(|(p, _)| *p).collect())
            .await
            .map_err(classify)?;
        for (p, o) in positions {
            self.consumer.seek(topic, *p, *o).await.map_err(classify)?;
        }
        Ok(())
    }

    async fn seek(&mut self, tp: &Tp, offset: i64) -> Result<(), KafkaError> {
        self.consumer
            .seek(&tp.0, tp.1, offset)
            .await
            .map_err(classify)
    }

    async fn poll(&mut self, timeout: Duration) -> Result<Vec<KRecord>, KafkaError> {
        let records = self.consumer.poll(timeout).await.map_err(classify)?;
        Ok(records
            .into_iter()
            .map(|r| KRecord {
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

    async fn lag(&mut self) -> BTreeMap<Tp, u64> {
        self.consumer
            .lag()
            .await
            .into_iter()
            .filter_map(|(tp, l)| {
                let lag = l.high_watermark?.checked_sub(l.position?)?;
                Some(((tp.topic, tp.partition), u64::try_from(lag).ok()?))
            })
            .collect()
    }

    async fn commit_hint(&mut self, group: &str, offsets: &[(Tp, i64)]) -> Result<(), KafkaError> {
        use krafka::consumer::TopicPartition;
        self.kafka
            .admin()
            .alter_consumer_group_offsets(
                group,
                offsets
                    .iter()
                    .map(|((t, p), o)| (TopicPartition::new(t.clone(), *p), *o)),
                Default::default(),
            )
            .await
            .map_err(classify)?;
        Ok(())
    }

    async fn close(&mut self) {
        let _ = self.consumer.close().await;
    }
}
