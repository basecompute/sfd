//! Serving push endpoints (HTTP `/v1/events`, OTLP/HTTP, OTLP/gRPC) with resource bounds, and the
//! decode budget that keeps one request from turning a small body into a large heap.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Router;
use serde::{Deserialize, Serialize};
use sfd_core::source::SourceError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// Connection and request bounds of a push listener (the `server` block of the HTTP and
/// OTLP source configurations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServerLimits {
    /// Concurrent connections; further connections wait in the listen backlog.
    #[schemars(range(min = 1))]
    pub max_connections: usize,
    /// Time allowed to send a request's headers (also the idle time between requests).
    #[schemars(range(min = 1))]
    pub header_read_timeout_ms: u64,
    /// Time allowed for a whole request, body and processing included.
    #[schemars(range(min = 1))]
    pub request_timeout_ms: u64,
    /// HTTP/2 (and gRPC) requests in flight per connection.
    #[schemars(range(min = 1))]
    pub max_concurrent_streams: u32,
    /// Largest header block (HTTP/1 read buffer, HTTP/2 header list).
    #[schemars(range(min = 1024))]
    pub max_header_bytes: u32,
    /// Largest estimated heap one request may take to decode; larger requests are refused
    /// (413 / RESOURCE_EXHAUSTED) before decoding.
    #[schemars(range(min = 1048576))]
    pub max_decoded_bytes: u64,
    /// A compressed body may expand at most this many times.
    #[schemars(range(min = 1))]
    pub max_decompression_ratio: u64,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            header_read_timeout_ms: 10_000,
            request_timeout_ms: 30_000,
            max_concurrent_streams: 16,
            max_header_bytes: 16 * 1024,
            max_decoded_bytes: 128 * 1024 * 1024,
            max_decompression_ratio: 200,
        }
    }
}

impl ServerLimits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.max_connections == 0
            || self.header_read_timeout_ms == 0
            || self.request_timeout_ms == 0
            || self.max_concurrent_streams == 0
            || self.max_decompression_ratio == 0
        {
            return Err("server limits must be greater than zero".into());
        }
        if self.max_header_bytes < 1024 {
            return Err("server.max_header_bytes must be at least 1024".into());
        }
        if self.max_decoded_bytes < 1024 * 1024 {
            return Err("server.max_decoded_bytes must be at least 1 MiB".into());
        }
        Ok(())
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

const UNIT: u64 = 1024;
static GLOBAL: OnceLock<Arc<Semaphore>> = OnceLock::new();
const DEFAULT_GLOBAL_BYTES: u64 = 1024 * 1024 * 1024;

fn global() -> &'static Arc<Semaphore> {
    GLOBAL.get_or_init(|| Arc::new(Semaphore::new((DEFAULT_GLOBAL_BYTES / UNIT) as usize)))
}

/// Sets the process-wide in-flight decode budget shared by every push source.
pub fn set_global_decode_budget(bytes: u64) -> bool {
    GLOBAL
        .set(Arc::new(Semaphore::new(
            (bytes / UNIT).clamp(1, u64::from(u32::MAX >> 1)) as usize,
        )))
        .is_ok()
}

/// Why a request was refused by the budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BudgetRefusal {
    /// Over the per-request limit: never decodable.
    TooLarge(String),
    Busy,
}

/// A reservation of decode budget, released on drop.
#[derive(Debug)]
pub(crate) struct DecodeReservation {
    _permit: Option<OwnedSemaphorePermit>,
}

pub(crate) async fn reserve(
    estimate: u64,
    limits: &ServerLimits,
    wait: Duration,
) -> Result<DecodeReservation, BudgetRefusal> {
    if estimate > limits.max_decoded_bytes {
        return Err(BudgetRefusal::TooLarge(format!(
            "request would take about {} MiB to decode; the limit is {} MiB",
            estimate / (1024 * 1024),
            limits.max_decoded_bytes / (1024 * 1024)
        )));
    }
    let units = estimate.div_ceil(UNIT).max(1);
    let sem = global().clone();
    let Ok(units32) = u32::try_from(units) else {
        return Err(BudgetRefusal::TooLarge(
            "request too large to decode".into(),
        ));
    };
    match tokio::time::timeout(wait, sem.acquire_many_owned(units32)).await {
        Ok(Ok(p)) => Ok(DecodeReservation { _permit: Some(p) }),
        _ => Err(BudgetRefusal::Busy),
    }
}

pub(crate) fn json_decode_estimate(body: &[u8]) -> u64 {
    const OBJECT: u64 = 768;
    const ARRAY: u64 = 48;
    const SLOT: u64 = 80;
    let mut total = body.len() as u64;
    let mut in_str = false;
    let mut esc = false;
    for &b in body {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                total += 24;
            }
            b'{' => total += OBJECT,
            b'[' => total += ARRAY,
            b',' | b':' => total += SLOT,
            _ => {}
        }
    }
    total
}

/// Gunzips `body`, refusing output over `max` bytes or over `ratio` times the input.
pub(crate) fn gunzip_bounded(body: &[u8], max: usize, ratio: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let cap = (body.len() as u64).saturating_mul(ratio).min(max as u64);
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("invalid gzip body: {e}"))?;
    if out.len() as u64 > cap {
        return Err(if cap < max as u64 {
            format!("gzip body expands more than {ratio} times")
        } else {
            format!("decompressed body exceeds {max} bytes")
        });
    }
    Ok(out)
}

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    limits: &ServerLimits,
    shutdown: CancellationToken,
) -> Result<(), SourceError> {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;

    let router = router.layer(axum::middleware::from_fn_with_state(
        Duration::from_millis(limits.request_timeout_ms),
        request_timeout,
    ));
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_millis(limits.header_read_timeout_ms))
        .max_buf_size((limits.max_header_bytes as usize).max(8192));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(limits.max_concurrent_streams)
        .max_header_list_size(limits.max_header_bytes)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let builder = Arc::new(builder);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    loop {
        let permit = tokio::select! {
            _ = shutdown.cancelled() => break,
            p = slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let (stream, _peer): (tokio::net::TcpStream, SocketAddr) = tokio::select! {
            _ = shutdown.cancelled() => break,
            r = listener.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(error = %e, "push listener accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let svc = hyper_util::service::TowerToHyperService::new(router.clone());
        let conn = builder
            .serve_connection(TokioIo::new(stream), svc)
            .into_owned();
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "push connection ended with an error");
            }
        });
    }
    drop(listener);
    let _ = tokio::time::timeout(
        Duration::from_millis(limits.request_timeout_ms),
        graceful.shutdown(),
    )
    .await;
    Ok(())
}

async fn request_timeout(
    axum::extract::State(limit): axum::extract::State<Duration>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let grpc = is_grpc(req.headers());
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(r) => r,
        Err(_) if grpc => {
            tonic::Status::deadline_exceeded("request timed out").into_http::<axum::body::Body>()
        }
        Err(_) => (axum::http::StatusCode::REQUEST_TIMEOUT, "request timed out").into_response(),
    }
}

pub(crate) fn is_grpc(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/grpc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_estimate_counts_structure_not_text() {
        let small = json_decode_estimate(br#"{"a":"xxxxxxxxxxxxxxxxxxxx"}"#);
        let bomb = json_decode_estimate(&b"[{},".repeat(1000));
        assert!(small < 1024, "{small}");
        assert!(bomb > 1000 * 768, "{bomb}");
        assert!(json_decode_estimate(br#""{{{{{{{{""#) < 64);
    }

    #[test]
    fn gunzip_is_bounded_by_ratio_and_size() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(&vec![0u8; 1 << 20]).unwrap();
        let z = e.finish().unwrap();
        assert!(
            gunzip_bounded(&z, 16 << 20, 200)
                .unwrap_err()
                .contains("200 times")
        );
        assert_eq!(
            gunzip_bounded(&z, 16 << 20, 100_000).unwrap().len(),
            1 << 20
        );
        assert!(
            gunzip_bounded(&z, 1000, 100_000)
                .unwrap_err()
                .contains("exceeds")
        );
    }
}
