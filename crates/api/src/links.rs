//! `GET /v1/links`: administrator-configured links to external tools (logs, traces, metrics).

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Serialize;
use utoipa::ToSchema;

use crate::control::ExternalLink;
use crate::error::ApiResult;
use crate::handlers::control;
use crate::middleware::json_response;
use crate::state::AppState;

/// The placeholders a URL template may use: name and meaning.
pub const PLACEHOLDERS: &[(&str, &str)] = &[
    ("entity_type", "The entity's type, e.g. `host`."),
    ("entity_id", "The entity's id, e.g. `host_42`."),
    ("source_id", "The source's id, e.g. `zeek-office`."),
    (
        "from",
        "Start of the time range, RFC 3339 UTC (`2026-12-13T09:00:00Z`).",
    ),
    ("to", "End of the time range, RFC 3339 UTC."),
    (
        "from_ms",
        "Start of the time range, milliseconds since the Unix epoch.",
    ),
    (
        "to_ms",
        "End of the time range, milliseconds since the Unix epoch.",
    ),
];

/// Most links returned.
pub const MAX_LINKS: usize = 20;
/// Longest URL template, in bytes.
pub const MAX_URL_BYTES: usize = 2048;
/// Longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// One placeholder a template may use.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LinkPlaceholder {
    /// Written `{name}` in a template.
    pub name: String,
    pub description: String,
}

/// `GET /v1/links`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExternalLinks {
    /// Valid links only (at most 20); empty when none are configured.
    pub items: Vec<ExternalLink>,
    /// Every placeholder a template may use.
    pub placeholders: Vec<LinkPlaceholder>,
}

fn loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn validate(link: &ExternalLink) -> Result<(), String> {
    let label = link.label.trim();
    if label.is_empty() || link.label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!("the label must be 1-{MAX_LABEL_CHARS} characters"));
    }
    if link.label.chars().any(char::is_control) {
        return Err("the label contains control characters".into());
    }
    let url = link.url_template.as_str();
    if url.len() > MAX_URL_BYTES {
        return Err(format!("the URL template is over {MAX_URL_BYTES} bytes"));
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("the URL template contains whitespace, control characters or `\\`".into());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("the URL template is not an absolute URL")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("the URL template has no host".into());
    }
    if authority.contains('@') {
        return Err("the URL template must not contain credentials".into());
    }
    if authority.contains(['{', '}']) {
        return Err("placeholders may only appear after the host".into());
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some((_, _)) if !authority.ends_with(']') => {
            return Err("the URL template has an invalid port".into());
        }
        _ => authority,
    };
    match scheme {
        "https" => {}
        "http" if loopback(host) => {}
        _ => return Err("the URL template must use https (http only for a loopback host)".into()),
    }
    let mut tail = &rest[authority_end..];
    while let Some(open) = tail.find(['{', '}']) {
        if tail.as_bytes()[open] == b'}' {
            return Err("unbalanced `}` in the URL template".into());
        }
        let close = tail[open..]
            .find('}')
            .ok_or("unbalanced `{` in the URL template")?
            + open;
        let name = &tail[open + 1..close];
        if !PLACEHOLDERS.iter().any(|(n, _)| *n == name) {
            return Err(format!("unknown placeholder `{{{name}}}`"));
        }
        tail = &tail[close + 1..];
    }
    Ok(())
}

pub async fn list(State(state): State<AppState>) -> ApiResult<Response> {
    let links = control(&state, state.control.external_links()).await?;
    let mut items = Vec::new();
    for link in links {
        match validate(&link) {
            Ok(()) if items.len() < MAX_LINKS => items.push(link),
            Ok(()) => {
                tracing::warn!(target: "sfd_api", "more than {MAX_LINKS} external links; the rest are left out");
                break;
            }
            Err(why) => {
                tracing::warn!(target: "sfd_api", label = %link.label, reason = %why, "external link left out");
            }
        }
    }
    Ok(json_response(
        StatusCode::OK,
        &ExternalLinks {
            items,
            placeholders: PLACEHOLDERS
                .iter()
                .map(|(n, d)| LinkPlaceholder {
                    name: (*n).into(),
                    description: (*d).into(),
                })
                .collect(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::LinkPurpose;

    fn link(url: &str) -> ExternalLink {
        ExternalLink {
            purpose: LinkPurpose::Logs,
            label: "Logs".into(),
            url_template: url.into(),
        }
    }

    #[test]
    fn templates_are_validated() {
        for ok in [
            "https://grafana.example.org/explore?left=%7B%22q%22:%22host={entity_id}%22%7D&from={from_ms}&to={to_ms}",
            "https://kibana.example.org:5601/app/discover#/?_g=(time:(from:'{from}',to:'{to}'))&q={source_id}",
            "http://127.0.0.1:3000/d/abc?var-host={entity_id}",
            "http://localhost:16686/search?service={entity_type}",
            "http://[::1]:9090/graph",
        ] {
            assert!(
                validate(&link(ok)).is_ok(),
                "{ok}: {:?}",
                validate(&link(ok))
            );
        }
        for bad in [
            "http://grafana.example.org/x",
            "javascript:alert(1)",
            "ftp://files.example.org/x",
            "https://user:pass@grafana.example.org/x",
            "https://grafana.example.org@evil.example/x",
            "https://{entity_id}.example.org/x",
            "https://grafana.example.org/x?q={password}",
            "https://grafana.example.org/x?q={entity_id",
            "https://grafana.example.org/x?q=entity_id}",
            "https://grafana.example.org/x y",
            "https://grafana.example.org:port/x",
            "//grafana.example.org/x",
            "https:///x",
        ] {
            assert!(validate(&link(bad)).is_err(), "{bad}");
        }
        let long = format!("https://a.example/{}", "x".repeat(MAX_URL_BYTES));
        assert!(validate(&link(&long)).is_err());
        let mut l = link("https://a.example/");
        l.label = String::new();
        assert!(validate(&l).is_err());
        l.label = "x".repeat(65);
        assert!(validate(&l).is_err());
        l.label = "a\u{7}b".into();
        assert!(validate(&l).is_err());
    }
}
