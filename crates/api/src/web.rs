//! The embedded dashboard.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(RustEmbed)]
#[folder = "../../web/dist/"]
#[allow_missing = true]
struct Dist;

/// The placeholder served when the dashboard is not built.
pub const PLACEHOLDER_HTML: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Superfluid Defence</title></head><body><main><h1>Superfluid Defence</h1>\
<p>The dashboard has not been built into this binary. The API is available under \
<code>/v1</code> (see <code>/v1/openapi.json</code>).</p></main></body></html>\n";

/// Where static files come from.
#[derive(Clone)]
pub enum AssetSource {
    Embedded,
    Memory(Arc<BTreeMap<String, Vec<u8>>>),
}

impl AssetSource {
    pub fn memory(files: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        AssetSource::Memory(Arc::new(files.into_iter().collect()))
    }

    /// No dashboard: the placeholder only.
    pub fn none() -> Self {
        AssetSource::Memory(Arc::new(BTreeMap::new()))
    }

    fn get(&self, path: &str) -> Option<Cow<'static, [u8]>> {
        match self {
            AssetSource::Embedded => Dist::get(path).map(|f| f.data),
            AssetSource::Memory(m) => m.get(path).map(|v| Cow::Owned(v.clone())),
        }
    }

    /// Whether a built dashboard (an `index.html`) is present.
    pub fn has_dashboard(&self) -> bool {
        self.get("index.html").is_some()
    }

    /// A one-line description for the startup log.
    pub fn describe(&self) -> &'static str {
        match (self, self.has_dashboard()) {
            (AssetSource::Embedded, true) => "embedded dashboard from web/dist",
            (AssetSource::Embedded, false) => {
                "placeholder page (web/dist was not present at build time)"
            }
            (AssetSource::Memory(_), true) => "in-memory dashboard assets",
            (AssetSource::Memory(_), false) => "placeholder page (no dashboard assets)",
        }
    }
}

fn is_api(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/") || path == "/metrics"
}

/// Fallback handler: static files, then the SPA, never API paths.
pub async fn fallback(State(state): State<AppState>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    if is_api(&path) {
        return ApiError::from_status(StatusCode::NOT_FOUND).into_response();
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let rel = path.trim_start_matches('/');
    let safe = !rel
        .split('/')
        .any(|seg| seg == ".." || seg.starts_with('.'))
        && !rel.contains('\\')
        && !rel.contains('\0');
    if safe
        && !rel.is_empty()
        && rel != "index.html"
        && let Some(data) = state.assets.get(rel)
    {
        let mime = mime_guess::from_path(rel).first_or_octet_stream();
        let cache = if rel.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return file_response(data, mime.essence_str(), cache);
    }
    // Paths that look like files but do not exist are 404, not the SPA.
    let last = rel.rsplit('/').next().unwrap_or("");
    if !safe || (last.contains('.') && rel != "index.html") {
        return (
            StatusCode::NOT_FOUND,
            [(header::CACHE_CONTROL, "no-cache")],
            "not found",
        )
            .into_response();
    }
    match state.assets.get("index.html") {
        Some(html) => file_response(html, "text/html; charset=utf-8", "no-cache"),
        None => file_response(
            Cow::Borrowed(PLACEHOLDER_HTML.as_bytes()),
            "text/html; charset=utf-8",
            "no-cache",
        ),
    }
}

fn file_response(data: Cow<'static, [u8]>, content_type: &str, cache: &'static str) -> Response {
    let mut resp = Response::new(Body::from(data.into_owned()));
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}
