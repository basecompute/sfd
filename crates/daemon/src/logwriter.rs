//! A log writer that never blocks the daemon.

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

const QUEUE_LINES: usize = 4096;

enum Msg {
    Line(Vec<u8>),
    Flush(SyncSender<()>),
}

struct Shared {
    tx: SyncSender<Msg>,
    dropped: AtomicU64,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn shared() -> &'static Shared {
    SHARED.get_or_init(|| {
        let (tx, rx) = sync_channel(QUEUE_LINES);
        // If the thread cannot start, lines are dropped (and counted): never block.
        let _ = std::thread::Builder::new()
            .name("sfd-log".into())
            .spawn(move || writer_loop(rx));
        Shared {
            tx,
            dropped: AtomicU64::new(0),
        }
    })
}

fn writer_loop(rx: Receiver<Msg>) {
    let stderr = std::io::stderr();
    while let Ok(m) = rx.recv() {
        match m {
            Msg::Line(l) => {
                let mut e = stderr.lock();
                let dropped = SHARED
                    .get()
                    .map(|s| s.dropped.swap(0, Ordering::Relaxed))
                    .unwrap_or(0);
                if dropped > 0 {
                    let _ = writeln!(
                        e,
                        "sfd: {dropped} log line(s) dropped: stderr was not being read"
                    );
                }
                let _ = e.write_all(&l);
            }
            Msg::Flush(done) => {
                let _ = stderr.lock().flush();
                let _ = done.try_send(());
            }
        }
    }
}

/// The `MakeWriter` for the tracing subscriber.
#[derive(Clone, Copy, Debug, Default)]
pub struct NonBlockingStderr;

/// One event's bytes, queued when dropped.
pub struct LineBuf(Vec<u8>);

impl Write for LineBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for LineBuf {
    fn drop(&mut self) {
        if self.0.is_empty() {
            return;
        }
        let s = shared();
        match s.tx.try_send(Msg::Line(std::mem::take(&mut self.0))) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                s.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for NonBlockingStderr {
    type Writer = LineBuf;

    fn make_writer(&'a self) -> Self::Writer {
        LineBuf(Vec::with_capacity(256))
    }
}

/// Waits up to `max` for queued lines to reach stderr (at exit).
pub fn flush(max: Duration) {
    let Some(s) = SHARED.get() else { return };
    let (tx, rx) = sync_channel(1);
    if s.tx.try_send(Msg::Flush(tx)).is_ok() {
        let _ = rx.recv_timeout(max);
    }
}

/// Writes a console message (not a log line) without ever blocking: through the same queue.
pub fn console(msg: &str) {
    let mut b = LineBuf(Vec::new());
    let _ = writeln!(b, "{msg}");
}

/// Lines dropped since stderr last moved (for tests).
pub fn dropped() -> u64 {
    SHARED
        .get()
        .map(|s| s.dropped.load(Ordering::Relaxed))
        .unwrap_or(0)
}
