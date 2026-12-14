//! Draining a worker's stdout and stderr.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::config::OutputPolicy;

/// Which pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        }
    }
}

/// The retained tail of both streams and counters.
#[derive(Debug, Default)]
pub struct OutputTail {
    lines: Mutex<VecDeque<(Stream, String)>>,
    pub bytes_read: AtomicU64,
    pub lines_read: AtomicU64,
    pub lines_not_logged: AtomicU64,
    pub lines_truncated: AtomicU64,
}

impl OutputTail {
    /// The retained lines, oldest first, prefixed with their stream.
    pub fn tail(&self, max: usize) -> Vec<String> {
        let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        let skip = lines.len().saturating_sub(max);
        lines
            .iter()
            .skip(skip)
            .map(|(s, l)| format!("{}: {l}", s.name()))
            .collect()
    }

    fn push(&self, stream: Stream, line: String, keep: usize) {
        let mut lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        while lines.len() >= keep.max(1) {
            lines.pop_front();
        }
        lines.push_back((stream, line));
    }
}

fn clean(bytes: &[u8], max: usize) -> (String, bool) {
    let cut = bytes.len() > max;
    let bytes = &bytes[..bytes.len().min(max)];
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\t' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    (text.trim_end().to_owned(), cut)
}

/// Reads `reader` to EOF.
pub(crate) async fn drain<R: AsyncRead + Unpin>(
    mut reader: R,
    stream: Stream,
    detector: String,
    pid: u32,
    policy: OutputPolicy,
    tail: std::sync::Arc<OutputTail>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut line: Vec<u8> = Vec::with_capacity(256);
    let mut line_overflow = false;
    let mut window_start = Instant::now();
    let mut logged_in_window = 0u32;
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        tail.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        for chunk in buf[..n].split_inclusive(|b| *b == b'\n') {
            let complete = chunk.last() == Some(&b'\n');
            let body = if complete {
                &chunk[..chunk.len() - 1]
            } else {
                chunk
            };
            let room = (policy.max_line_bytes + 1).saturating_sub(line.len());
            if body.len() > room {
                line_overflow = true;
            }
            line.extend_from_slice(&body[..body.len().min(room)]);
            if !complete {
                continue;
            }
            let (text, cut) = clean(&line, policy.max_line_bytes);
            line.clear();
            let truncated = cut || line_overflow;
            line_overflow = false;
            tail.lines_read.fetch_add(1, Ordering::Relaxed);
            if truncated {
                tail.lines_truncated.fetch_add(1, Ordering::Relaxed);
            }
            if window_start.elapsed().as_secs() >= 1 {
                window_start = Instant::now();
                logged_in_window = 0;
            }
            if logged_in_window < policy.log_lines_per_second {
                logged_in_window += 1;
                tracing::info!(
                    target: "sfd_worker::output",
                    detector = %detector,
                    pid,
                    stream = stream.name(),
                    truncated,
                    "{text}"
                );
            } else {
                tail.lines_not_logged.fetch_add(1, Ordering::Relaxed);
            }
            tail.push(stream, text, policy.tail_lines);
        }
    }
    if !line.is_empty() {
        let (text, _) = clean(&line, policy.max_line_bytes);
        tail.lines_read.fetch_add(1, Ordering::Relaxed);
        tail.push(stream, text, policy.tail_lines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn bounded_and_truncated() {
        let mut data = Vec::new();
        for i in 0..1000 {
            data.extend_from_slice(format!("line {i}\n").as_bytes());
        }
        data.extend_from_slice(&vec![b'x'; 10_000]);
        data.extend_from_slice(b"\nend\x07\n");
        let tail = Arc::new(OutputTail::default());
        let policy = OutputPolicy {
            max_line_bytes: 64,
            tail_lines: 3,
            log_lines_per_second: 5,
        };
        drain(
            &data[..],
            Stream::Stderr,
            "d".into(),
            1,
            policy,
            Arc::clone(&tail),
        )
        .await;
        let t = tail.tail(10);
        assert_eq!(t.len(), 3);
        assert_eq!(t[0], "stderr: line 999");
        assert_eq!(t[1].len(), "stderr: ".len() + 64);
        assert_eq!(t[2], "stderr: end\u{fffd}");
        assert_eq!(tail.lines_read.load(Ordering::Relaxed), 1002);
        assert_eq!(tail.lines_truncated.load(Ordering::Relaxed), 1);
        assert!(tail.lines_not_logged.load(Ordering::Relaxed) >= 990);
    }
}
