//! Event archives: what a live pipeline processed, in processing order, replayable as
//! [`crate::ReplayInput::RecordedEvents`].

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sfd_contracts::{Event, TenantId};
use sfd_core::{EventProcessor, ProcessContext, ProcessorError};
use sfd_state::{StateError, Store, WriteTx};

use crate::recorder::{field, read_json, write_json};

/// Key of an idle-check line.
pub const IDLE_CHECK_KEY: &str = "sfd_idle_check";

/// One parsed archive line.
#[derive(Debug, Clone, PartialEq)]
pub enum ArchiveLine {
    Event(Box<Event>),
    IdleCheck(DateTime<Utc>),
}

/// RFC 3339 UTC with nine fractional digits.
pub(crate) fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

/// Encodes one line (with its trailing newline).
pub fn encode_line(line: &ArchiveLine) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = match line {
        ArchiveLine::Event(e) => serde_json::to_vec(e)?,
        ArchiveLine::IdleCheck(t) => serde_json::to_vec(&json!({ IDLE_CHECK_KEY: ts(*t) }))?,
    };
    out.push(b'\n');
    Ok(out)
}

/// Parses one line (without its newline).
pub fn parse_line(bytes: &[u8]) -> Result<ArchiveLine, String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let Value::Object(map) = v else {
        return Err("archive line is not a JSON object".into());
    };
    if let Some(t) = map.get(IDLE_CHECK_KEY) {
        if map.len() != 1 {
            return Err(format!("{IDLE_CHECK_KEY} line has other fields"));
        }
        let s = t
            .as_str()
            .ok_or_else(|| format!("{IDLE_CHECK_KEY} is not a string"))?;
        let t = DateTime::parse_from_rfc3339(s)
            .map_err(|e| format!("invalid {IDLE_CHECK_KEY} time {s:?}: {e}"))?;
        return Ok(ArchiveLine::IdleCheck(t.with_timezone(&Utc)));
    }
    serde_json::from_value::<Event>(Value::Object(map))
        .map(|e| ArchiveLine::Event(Box::new(e)))
        .map_err(|e| format!("not an event: {e}"))
}

/// Reads a whole archive (blank lines skipped).
pub fn read_archive(path: &Path) -> Result<Vec<ArchiveLine>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    bytes
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, l)| !l.iter().all(u8::is_ascii_whitespace))
        .map(|(i, l)| {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            parse_line(l).map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))
        })
        .collect()
}

/// The committed extent of an archive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ArchiveCommit {
    pub bytes: u64,
    pub events: u64,
    pub idle_checks: u64,
}

impl ArchiveCommit {
    fn from_value(v: &Option<Value>) -> Self {
        Self {
            bytes: field(v, "bytes"),
            events: field(v, "events"),
            idle_checks: field(v, "idle_checks"),
        }
    }
}

/// Appends every committed event (and idle-check marker) to an archive file.
#[derive(Debug)]
pub struct ArchiveRecorder {
    name: String,
    namespace: String,
    path: PathBuf,
    lock: tokio::sync::Mutex<()>,
}

impl ArchiveRecorder {
    /// `name` must be usable in a `KvState` namespace (`[a-z0-9_.:/-]`).
    pub fn new(name: &str, path: impl Into<PathBuf>) -> Result<Self, StateError> {
        let namespace = format!("sfd.archive/{name}");
        sfd_state::validate_namespace(&namespace)?;
        Ok(Self {
            name: format!("archive:{name}"),
            namespace,
            path: path.into(),
            lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The committed extent, as visible in `store`.
    pub async fn committed(
        &self,
        store: &Store,
        tenant: &TenantId,
    ) -> Result<ArchiveCommit, StateError> {
        let mut conn = store.read().await?;
        let v = read_json(&mut conn, tenant, &self.namespace, "committed").await?;
        Ok(ArchiveCommit::from_value(&v))
    }

    /// Cuts the file to its committed length.
    pub async fn seal(&self, store: &Store, tenant: &TenantId) -> Result<ArchiveCommit, String> {
        let _g = self.lock.lock().await;
        let c = self
            .committed(store, tenant)
            .await
            .map_err(|e| e.to_string())?;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || write_at(&path, c.bytes, &[]))
            .await
            .map_err(|e| e.to_string())??;
        Ok(c)
    }
}

fn write_at(path: &Path, base: u64, data: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| format!("archive {}: {e}", path.display());
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(err)?;
    let len = f.metadata().map_err(err)?.len();
    if len < base {
        return Err(format!(
            "archive {} is {len} bytes, shorter than its committed length {base}: it was \
             truncated or replaced outside the recorder",
            path.display()
        ));
    }
    if len > base {
        f.set_len(base).map_err(err)?;
    }
    if !data.is_empty() {
        f.seek(SeekFrom::Start(base)).map_err(err)?;
        f.write_all(data).map_err(err)?;
    }
    if len != base || !data.is_empty() {
        f.sync_data().map_err(err)?;
    }
    Ok(())
}

#[async_trait]
impl EventProcessor for ArchiveRecorder {
    fn name(&self) -> &str {
        &self.name
    }

    async fn process(
        &self,
        ctx: &ProcessContext<'_>,
        tx: &mut WriteTx,
    ) -> Result<(), ProcessorError> {
        let mut data = Vec::new();
        let failed = |e: serde_json::Error| ProcessorError::Failed(format!("archive encode: {e}"));
        for ce in ctx.events {
            data.extend(
                encode_line(&ArchiveLine::Event(Box::new(ce.event.clone()))).map_err(failed)?,
            );
        }
        let idle_check = ctx.idle_check_at.is_some();
        if let Some(at) = ctx.idle_check_at {
            data.extend(encode_line(&ArchiveLine::IdleCheck(at)).map_err(failed)?);
        }
        if data.is_empty() {
            return Ok(());
        }
        let _g = self.lock.lock().await;
        let c = ArchiveCommit::from_value(
            &read_json(tx, ctx.tenant, &self.namespace, "committed").await?,
        );
        let path = self.path.clone();
        let base = c.bytes;
        let len = data.len() as u64;
        tokio::task::spawn_blocking(move || write_at(&path, base, &data))
            .await
            .map_err(|e| ProcessorError::Failed(e.to_string()))?
            .map_err(ProcessorError::Failed)?;
        let next = ArchiveCommit {
            bytes: c.bytes + len,
            events: c.events + ctx.events.len() as u64,
            idle_checks: c.idle_checks + u64::from(idle_check),
        };
        write_json(
            tx,
            ctx.tenant,
            &self.namespace,
            "committed",
            &json!({"bytes": next.bytes, "events": next.events, "idle_checks": next.idle_checks}),
        )
        .await?;
        Ok(())
    }
}
