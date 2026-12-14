use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    OctetCounting,
    LineFeed,
}

/// Why a connection was closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    #[error("no data for {0:?}")]
    Idle(Duration),
    #[error("frame not completed within {0:?} (slow peer)")]
    SlowFrame(Duration),
    #[error("octet count {0} exceeds max_message_bytes")]
    TooLarge(u64),
    #[error("invalid octet-counting frame header")]
    BadHeader,
    #[error("i/o: {0}")]
    Io(String),
}

/// What the reader produced.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Message(Vec<u8>),
    Oversized,
}

pub(crate) struct Framer {
    buf: Vec<u8>,
    start: usize,
    mode: Option<Mode>,
    max: usize,
    discarding: bool,
    partial_since: Option<Instant>,
    idle: Duration,
    frame_timeout: Duration,
}

impl Framer {
    pub fn new(max: usize, idle: Duration, frame_timeout: Duration) -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            mode: None,
            max,
            discarding: false,
            partial_since: None,
            idle,
            frame_timeout,
        }
    }

    /// The next frame, or `Ok(None)` at a clean end of stream.
    pub async fn next<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
    ) -> Result<Option<Frame>, FrameError> {
        loop {
            if let Some(f) = self.take()? {
                self.partial_since = None;
                return Ok(Some(f));
            }
            if self.start > 0 {
                self.buf.drain(..self.start);
                self.start = 0;
            }
            let pending = !self.buf.is_empty() || self.discarding;
            if pending && self.partial_since.is_none() {
                self.partial_since = Some(Instant::now());
            }
            let wait = match self.partial_since {
                Some(since) => {
                    let left = self.frame_timeout.saturating_sub(since.elapsed());
                    if left.is_zero() {
                        return Err(FrameError::SlowFrame(self.frame_timeout));
                    }
                    left.min(self.idle)
                }
                None => self.idle,
            };
            let mut chunk = [0u8; 16 * 1024];
            let n = match tokio::time::timeout(wait, r.read(&mut chunk)).await {
                Err(_) if self.partial_since.is_some() => {
                    return Err(FrameError::SlowFrame(self.frame_timeout));
                }
                Err(_) => return Err(FrameError::Idle(self.idle)),
                Ok(Err(e)) => return Err(FrameError::Io(e.kind().to_string())),
                Ok(Ok(n)) => n,
            };
            if n == 0 {
                if self.mode == Some(Mode::LineFeed) && !self.discarding && !self.buf.is_empty() {
                    let msg = std::mem::take(&mut self.buf);
                    return Ok(Some(Frame::Message(msg)));
                }
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn take(&mut self) -> Result<Option<Frame>, FrameError> {
        let rest = &self.buf[self.start..];
        if rest.is_empty() {
            return Ok(None);
        }
        let mode = *self.mode.get_or_insert(if rest[0].is_ascii_digit() {
            Mode::OctetCounting
        } else {
            Mode::LineFeed
        });
        match mode {
            Mode::OctetCounting => {
                let Some(sp) = rest.iter().take(11).position(|b| *b == b' ') else {
                    if rest.len() > 10 || !rest.iter().all(u8::is_ascii_digit) {
                        return Err(FrameError::BadHeader);
                    }
                    return Ok(None);
                };
                let digits = &rest[..sp];
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(FrameError::BadHeader);
                }
                let len: u64 = std::str::from_utf8(digits)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(FrameError::BadHeader)?;
                if len == 0 {
                    return Err(FrameError::BadHeader);
                }
                if len > self.max as u64 {
                    return Err(FrameError::TooLarge(len));
                }
                let len = len as usize;
                if rest.len() < sp + 1 + len {
                    return Ok(None);
                }
                let msg = rest[sp + 1..sp + 1 + len].to_vec();
                self.start += sp + 1 + len;
                Ok(Some(Frame::Message(msg)))
            }
            Mode::LineFeed => match rest.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    let line = rest[..i].to_vec();
                    self.start += i + 1;
                    if std::mem::take(&mut self.discarding) {
                        return Ok(Some(Frame::Oversized));
                    }
                    if line.len() > self.max {
                        return Ok(Some(Frame::Oversized));
                    }
                    let line = line.strip_suffix(b"\r").map(<[u8]>::to_vec).unwrap_or(line);
                    Ok(Some(Frame::Message(line)))
                }
                None if rest.len() > self.max => {
                    self.discarding = true;
                    self.start = self.buf.len();
                    Ok(None)
                }
                None => Ok(None),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn frames(input: &[u8], max: usize) -> Vec<Result<Option<Frame>, FrameError>> {
        let mut r = input;
        let mut f = Framer::new(max, Duration::from_secs(5), Duration::from_secs(5));
        let mut out = Vec::new();
        loop {
            let x = f.next(&mut r).await;
            let stop = !matches!(x, Ok(Some(_)));
            out.push(x);
            if stop {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn octet_counting_and_line_feed() {
        let out = frames(b"5 <13>a3 xyz", 100).await;
        assert_eq!(
            out,
            vec![
                Ok(Some(Frame::Message(b"<13>a".to_vec()))),
                Ok(Some(Frame::Message(b"xyz".to_vec()))),
                Ok(None)
            ]
        );
        let out = frames(b"<13>one\r\n<13>two\n<13>tail", 100).await;
        assert_eq!(
            out,
            vec![
                Ok(Some(Frame::Message(b"<13>one".to_vec()))),
                Ok(Some(Frame::Message(b"<13>two".to_vec()))),
                Ok(Some(Frame::Message(b"<13>tail".to_vec()))),
                Ok(None)
            ]
        );
    }

    #[tokio::test]
    async fn limits() {
        assert_eq!(
            frames(b"999999 x", 100).await.pop().unwrap(),
            Err(FrameError::TooLarge(999_999))
        );
        assert_eq!(
            frames(b"12345678901234 x", 100).await.pop().unwrap(),
            Err(FrameError::BadHeader)
        );
        assert_eq!(
            frames(b"5x<13>a", 100).await.pop().unwrap(),
            Err(FrameError::BadHeader)
        );
        let mut long = vec![b'<'; 300];
        long.extend_from_slice(b"\n<13>ok\n");
        let out = frames(&long, 100).await;
        assert_eq!(out[0], Ok(Some(Frame::Oversized)));
        assert_eq!(out[1], Ok(Some(Frame::Message(b"<13>ok".to_vec()))));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_and_idle_peers_time_out() {
        let (mut client, mut server) = tokio::io::duplex(64);
        use tokio::io::AsyncWriteExt;
        client.write_all(b"<13>partial").await.unwrap();
        let mut f = Framer::new(100, Duration::from_secs(60), Duration::from_secs(5));
        assert_eq!(
            f.next(&mut server).await,
            Err(FrameError::SlowFrame(Duration::from_secs(5)))
        );
        let mut f = Framer::new(100, Duration::from_secs(60), Duration::from_secs(5));
        let (_c2, mut s2) = tokio::io::duplex(64);
        assert_eq!(
            f.next(&mut s2).await,
            Err(FrameError::Idle(Duration::from_secs(60)))
        );
    }
}
