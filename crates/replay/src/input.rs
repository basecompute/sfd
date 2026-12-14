//! Input readers and the deterministic merge (see [`crate::run`] for the rules).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use sfd_contracts::{Event, TenantId};
use sfd_ingest::capture::{CaptureReplay, ReplayPipelines, RouteKey};
use sfd_ingest::loop_guard::Arrival;
use sfd_ingest::normalise::RecordOffset;
use sfd_ingest::stream_input::TransportRecord;
use sfd_ingest::{RecordInput, RecordLocation, RecordPipeline};

use crate::archive::{ArchiveLine, parse_line};
use crate::error::ReplayError;

/// A record that could not be turned into an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rejected {
    pub line: u64,
    pub offset: u64,
    pub reason: String,
    pub items: u64,
}

pub(crate) enum Body {
    Line {
        bytes: Vec<u8>,
        line: u64,
        offset: u64,
        timed: bool,
    },
    Transport {
        route: RouteKey,
        record: Box<TransportRecord>,
        index: u64,
    },
    Rejected(Rejected),
    Event(Box<Event>),
    IdleCheck(DateTime<Utc>),
}

pub(crate) struct Item {
    pub key: Option<DateTime<Utc>>,
    pub body: Body,
}

type NumberedLine<'a> = (u64, u64, Option<&'a [u8]>);

pub(crate) fn read_line_bounded<R: BufRead>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<(u64, bool)> {
    buf.clear();
    let cap = (max as u64).saturating_add(2);
    let n = std::io::Read::take(&mut *r, cap).read_until(b'\n', buf)? as u64;
    if n == 0 || buf.last() == Some(&b'\n') || n < cap {
        let mut content = buf.len();
        if buf.last() == Some(&b'\n') {
            content -= 1;
            if content > 0 && buf[content - 1] == b'\r' {
                content -= 1;
            }
        }
        let over = content > max;
        if over {
            buf.clear();
        }
        return Ok((n, over));
    }
    buf.clear();
    let rest = r.skip_until(b'\n')? as u64;
    Ok((n + rest, true))
}

/// Opens `path` for reading, refusing anything but a regular file.
pub(crate) fn open_regular(path: &Path) -> Result<File, ReplayError> {
    let not_regular = || ReplayError::Manifest(format!("{}: not a regular file", path.display()));
    let meta = std::fs::metadata(path).map_err(|e| ReplayError::io(path, e))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    let f = File::open(path).map_err(|e| ReplayError::io(path, e))?;
    if !f
        .metadata()
        .map_err(|e| ReplayError::io(path, e))?
        .is_file()
    {
        return Err(not_regular());
    }
    Ok(f)
}

struct Lines {
    reader: BufReader<File>,
    path: PathBuf,
    offset: u64,
    line: u64,
    buf: Vec<u8>,
    max: usize,
}

impl Lines {
    /// Lines of at most `max` bytes (longer ones are reported, never stored).
    fn open(path: &Path, max: usize) -> Result<Self, ReplayError> {
        let f = open_regular(path)?;
        Ok(Self {
            reader: BufReader::new(f),
            path: path.to_path_buf(),
            offset: 0,
            line: 0,
            buf: Vec::new(),
            max,
        })
    }

    fn next(&mut self) -> Result<Option<NumberedLine<'_>>, ReplayError> {
        let (line, start, len) = loop {
            let (n, over) = read_line_bounded(&mut self.reader, &mut self.buf, self.max)
                .map_err(|e| ReplayError::io(&self.path, e))?;
            if n == 0 {
                return Ok(None);
            }
            let start = self.offset;
            self.offset += n;
            self.line += 1;
            if over {
                break (self.line, start, None);
            }
            let mut l: &[u8] = &self.buf;
            l = l.strip_suffix(b"\n").unwrap_or(l);
            l = l.strip_suffix(b"\r").unwrap_or(l);
            if l.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            break (self.line, start, Some(l.len()));
        };
        Ok(Some((line, start, len.map(|n| &self.buf[..n]))))
    }
}

pub(crate) trait Input {
    fn next_item(&mut self) -> Result<Option<Item>, ReplayError>;

    /// For a raw input: its pipeline and the record input of a line at `offset`.
    fn raw(&self) -> Option<&RawInput> {
        None
    }

    /// For a capture input: the live source's pipelines.
    fn capture(&self) -> Option<&ReplayPipelines> {
        None
    }
}

pub(crate) struct CaptureSource {
    replay: CaptureReplay,
    pipelines: ReplayPipelines,
    last: Option<DateTime<Utc>>,
    index: u64,
}

impl CaptureSource {
    pub fn new(replay: CaptureReplay, pipelines: ReplayPipelines) -> Self {
        Self {
            replay,
            pipelines,
            last: None,
            index: 0,
        }
    }
}

impl Input for CaptureSource {
    fn capture(&self) -> Option<&ReplayPipelines> {
        Some(&self.pipelines)
    }

    fn next_item(&mut self) -> Result<Option<Item>, ReplayError> {
        let Some(item) = self
            .replay
            .next_item()
            .map_err(|e| ReplayError::Manifest(format!("capture: {e}")))?
        else {
            return Ok(None);
        };
        self.index += 1;
        let t = item.record.ingest_time;
        self.last = Some(self.last.map_or(t, |l| l.max(t)));
        Ok(Some(Item {
            key: self.last,
            body: Body::Transport {
                route: item.route,
                record: Box::new(item.record),
                index: self.index,
            },
        }))
    }
}

fn delay_of(ms: u64) -> chrono::Duration {
    chrono::Duration::milliseconds(i64::try_from(ms).unwrap_or(i64::MAX))
}

fn arrival(
    last: Option<DateTime<Utc>>,
    t: DateTime<Utc>,
    delay: chrono::Duration,
) -> DateTime<Utc> {
    let at = t
        .checked_add_signed(delay)
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    last.map_or(at, |l| l.max(at))
}

fn file_identity(path: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .map(|m| (m.dev(), m.ino()))
            .unwrap_or((0, 0))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (0, 0)
    }
}

/// A raw JSONL fixture of one source, in either format.
pub(crate) struct RawInput {
    lines: Lines,
    pipeline: RecordPipeline,
    delay: chrono::Duration,
    max_line_bytes: usize,
    path: String,
    id_partition: String,
    last_arrival: Option<DateTime<Utc>>,
}

impl RawInput {
    pub fn open(
        path: &Path,
        pipeline: RecordPipeline,
        delay_ms: u64,
        max_line_bytes: usize,
    ) -> Result<Self, ReplayError> {
        let (dev, ino) = file_identity(path);
        Ok(Self {
            lines: Lines::open(path, max_line_bytes)?,
            pipeline,
            delay: delay_of(delay_ms),
            max_line_bytes,
            path: path.display().to_string(),
            id_partition: format!("file:{}#{dev}:{ino}", path.display()),
            last_arrival: None,
        })
    }

    pub fn pipeline(&self) -> &RecordPipeline {
        &self.pipeline
    }

    /// The record input the JSONL source builds for a line at `offset`.
    pub fn record_input(&self, offset: u64, ingest_time: DateTime<Utc>) -> RecordInput<'_> {
        RecordInput {
            ingest_time,
            arrival: Arrival::JsonlFile,
            location: RecordLocation::File {
                path: self.path.clone(),
                offset,
            },
            offset: Some(RecordOffset {
                partition: &self.id_partition,
                offset,
            }),
        }
    }
}

impl Input for RawInput {
    fn raw(&self) -> Option<&RawInput> {
        Some(self)
    }

    fn next_item(&mut self) -> Result<Option<Item>, ReplayError> {
        let Some((line, offset, bytes)) = self.lines.next()? else {
            return Ok(None);
        };
        let Some(bytes) = bytes else {
            let reason = format!("line exceeds max_line_bytes {}", self.max_line_bytes);
            return Ok(Some(Item {
                key: self.last_arrival,
                body: Body::Rejected(Rejected {
                    line,
                    offset,
                    reason,
                    items: 1,
                }),
            }));
        };
        let bytes = bytes.to_vec();
        let probe = |t| {
            let p = self
                .pipeline
                .prepare_line(&bytes, &self.record_input(offset, t));
            p.outcome()
                .events
                .iter()
                .map(|e| e.event_time)
                .collect::<Vec<_>>()
        };
        let a = probe(DateTime::UNIX_EPOCH);
        let b = probe(DateTime::UNIX_EPOCH + chrono::Duration::days(1));
        let line_time = (a.len() == b.len())
            .then(|| {
                a.iter()
                    .zip(&b)
                    .filter(|(x, y)| x == y)
                    .map(|(x, _)| *x)
                    .max()
            })
            .flatten();
        let key = match line_time {
            Some(t) => {
                let at = arrival(self.last_arrival, t, self.delay);
                self.last_arrival = Some(at);
                Some(at)
            }
            None => self.last_arrival,
        };
        Ok(Some(Item {
            key,
            body: Body::Line {
                bytes,
                line,
                offset,
                timed: line_time.is_some(),
            },
        }))
    }
}

/// A recorded event archive.
pub(crate) struct RecordedInput {
    lines: Lines,
    tenant: TenantId,
    last: Option<DateTime<Utc>>,
}

impl RecordedInput {
    pub fn open(path: &Path, tenant: TenantId, max_line_bytes: usize) -> Result<Self, ReplayError> {
        Ok(Self {
            lines: Lines::open(path, max_line_bytes)?,
            tenant,
            last: None,
        })
    }
}

impl Input for RecordedInput {
    fn next_item(&mut self) -> Result<Option<Item>, ReplayError> {
        let Some((line, offset, bytes)) = self.lines.next()? else {
            return Ok(None);
        };
        let Some(bytes) = bytes else {
            return Err(ReplayError::Manifest(format!(
                "archive {} line {line}: longer than input_limits.max_archive_line_bytes {} \
                 (not read)",
                self.lines.path.display(),
                self.lines.max
            )));
        };
        let parsed = parse_line(bytes).and_then(|l| match l {
            ArchiveLine::Event(e) => {
                e.validate()
                    .map_err(|err| format!("invalid event: {err}"))?;
                if e.tenant_id != self.tenant {
                    return Err(format!(
                        "event {} belongs to tenant {}, the replay to {}",
                        e.event_id, e.tenant_id, self.tenant
                    ));
                }
                Ok(ArchiveLine::Event(e))
            }
            other => Ok(other),
        });
        let (t, body) = match parsed {
            Ok(ArchiveLine::Event(e)) => (Some(e.ingest_time), Body::Event(e)),
            Ok(ArchiveLine::IdleCheck(t)) => (Some(t), Body::IdleCheck(t)),
            Err(reason) => (
                None,
                Body::Rejected(Rejected {
                    line,
                    offset,
                    reason,
                    items: 1,
                }),
            ),
        };
        if let Some(t) = t {
            self.last = Some(self.last.map_or(t, |l| l.max(t)));
        }
        Ok(Some(Item {
            key: self.last,
            body,
        }))
    }
}

pub(crate) struct Merge {
    inputs: Vec<Box<dyn Input + Send>>,
    heads: Vec<Option<Item>>,
    done: Vec<bool>,
}

impl Merge {
    pub fn new(inputs: Vec<Box<dyn Input + Send>>) -> Self {
        let n = inputs.len();
        Self {
            inputs,
            heads: (0..n).map(|_| None).collect(),
            done: vec![false; n],
        }
    }

    fn fill(&mut self) -> Result<(), ReplayError> {
        for i in 0..self.inputs.len() {
            if self.heads[i].is_none() && !self.done[i] {
                match self.inputs[i].next_item()? {
                    Some(item) => self.heads[i] = Some(item),
                    None => self.done[i] = true,
                }
            }
        }
        Ok(())
    }

    /// The key of the next item, without consuming it.
    pub fn peek_key(&mut self) -> Result<Option<Option<DateTime<Utc>>>, ReplayError> {
        self.fill()?;
        Ok(self
            .best()
            .map(|i| self.heads[i].as_ref().and_then(|h| h.key)))
    }

    fn best(&self) -> Option<usize> {
        let mut best: Option<(DateTime<Utc>, usize)> = None;
        for (i, h) in self.heads.iter().enumerate() {
            if let Some(h) = h {
                let k = h.key.unwrap_or(DateTime::<Utc>::MIN_UTC);
                if best.is_none_or(|(bk, _)| k < bk) {
                    best = Some((k, i));
                }
            }
        }
        best.map(|(_, i)| i)
    }

    pub fn next(&mut self) -> Result<Option<(usize, Item)>, ReplayError> {
        self.fill()?;
        Ok(self
            .best()
            .and_then(|i| self.heads[i].take().map(|item| (i, item))))
    }

    pub fn input(&self, i: usize) -> &(dyn Input + Send) {
        &*self.inputs[i]
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Read};

    use super::read_line_bounded;

    static CHUNK: [u8; 1 << 20] = [b'a'; 1 << 20];

    struct HugeLine {
        left: u64,
        tail: &'static [u8],
    }

    impl Read for HugeLine {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = {
                let b = self.fill_buf()?;
                let n = b.len().min(out.len());
                out[..n].copy_from_slice(&b[..n]);
                n
            };
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for HugeLine {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.left > 0 {
                let n = usize::try_from(self.left.min(CHUNK.len() as u64)).unwrap();
                Ok(&CHUNK[..n])
            } else {
                Ok(self.tail)
            }
        }

        fn consume(&mut self, n: usize) {
            if self.left > 0 {
                self.left -= n as u64;
            } else {
                self.tail = &self.tail[n..];
            }
        }
    }

    #[test]
    fn a_multi_gigabyte_line_is_skipped_without_being_allocated() {
        const GIB: u64 = 1 << 30;
        let mut r = HugeLine {
            left: 3 * GIB,
            tail: b"\n{\"ok\":1}\r\n",
        };
        let mut buf = Vec::new();
        let max = 4096;
        let (n, over) = read_line_bounded(&mut r, &mut buf, max).unwrap();
        assert!(over);
        assert_eq!(n, 3 * GIB + 1, "the whole line was consumed");
        assert!(buf.is_empty());
        assert!(
            buf.capacity() <= 2 * (max + 2),
            "at most the bound was ever buffered: {}",
            buf.capacity()
        );
        let (n, over) = read_line_bounded(&mut r, &mut buf, max).unwrap();
        assert_eq!((n, over), (10, false));
        assert_eq!(buf, b"{\"ok\":1}\r\n");
        assert_eq!(
            read_line_bounded(&mut r, &mut buf, max).unwrap(),
            (0, false)
        );
    }

    #[test]
    fn the_bound_counts_content_only() {
        let read = |text: &'static [u8], max| {
            let mut r = text;
            let mut buf = Vec::new();
            let (_, over) = read_line_bounded(&mut r, &mut buf, max).unwrap();
            (over, buf)
        };
        assert_eq!(read(b"abcd\n", 4), (false, b"abcd\n".to_vec()));
        assert_eq!(read(b"abcd\r\n", 4), (false, b"abcd\r\n".to_vec()));
        assert_eq!(read(b"abcd", 4), (false, b"abcd".to_vec()));
        assert!(read(b"abcde\n", 4).0);
        assert!(read(b"abcde", 4).0);
        assert!(read(b"abcdef\r\n", 4).0);
    }
}
