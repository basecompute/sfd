//! Indicators (CVE id, hash, IP, domain, URL, technique id): recognition, normalisation,
//! extraction.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_INDICATOR_BYTES: usize = 512;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    Cve,
    Technique,
    Sha256,
    Sha1,
    Md5,
    Ip,
    Domain,
    Url,
}

impl IndicatorKind {
    pub const ALL: [IndicatorKind; 8] = [
        Self::Cve,
        Self::Technique,
        Self::Sha256,
        Self::Sha1,
        Self::Md5,
        Self::Ip,
        Self::Domain,
        Self::Url,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cve => "cve",
            Self::Technique => "technique",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Ip => "ip",
            Self::Domain => "domain",
            Self::Url => "url",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub const fn is_hash(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha1 | Self::Md5)
    }
}

impl std::fmt::Display for IndicatorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
}

pub const HOST_KEYS: &[&str] = &[
    "domain",
    "host",
    "hostname",
    "fqdn",
    "qname",
    "query_name",
    "sni",
    "server_name",
    "dest_host",
    "destination_host",
    "remote_host",
    "peer_host",
];

const COMMON_SUFFIXES: &[&str] = &[
    "com",
    "net",
    "org",
    "info",
    "biz",
    "io",
    "co",
    "dev",
    "app",
    "xyz",
    "top",
    "site",
    "online",
    "cloud",
    "ru",
    "cn",
    "uk",
    "de",
    "fr",
    "nl",
    "eu",
    "us",
    "ca",
    "au",
    "jp",
    "in",
    "br",
    "it",
    "es",
    "se",
    "ch",
    "pl",
    "kr",
    "tw",
    "ua",
    "ir",
    "su",
    "cc",
    "tk",
    "ws",
    "me",
    "tv",
    "gov",
    "edu",
    "mil",
    "int",
    "example",
    "test",
    "invalid",
    "internal",
    "local",
    "lan",
    "corp",
    "home",
    "intranet",
    "localdomain",
    "localhost",
    "arpa",
    "onion",
];

const INTERNAL_SUFFIXES: &[&str] = &[
    "local",
    "internal",
    "lan",
    "corp",
    "home",
    "intranet",
    "localdomain",
    "localhost",
    "private",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
];

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_cve(s: &str) -> Option<String> {
    let u = s.to_ascii_uppercase();
    let rest = u.strip_prefix("CVE-")?;
    let (year, num) = rest.split_once('-')?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    (year.len() == 4 && digits(year) && (4..=7).contains(&num.len()) && digits(num)).then_some(u)
}

fn parse_technique(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if !(b.len() == 5 || b.len() == 9) || !(b[0] == b'T' || b[0] == b't') {
        return None;
    }
    if !b[1..5].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() == 9 && !(b[5] == b'.' && b[6..9].iter().all(u8::is_ascii_digit)) {
        return None;
    }
    Some(s.to_ascii_uppercase())
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_domain_syntax(s: &str) -> Option<String> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.len() > 253 || !s.contains('.') {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| valid_label(l)) {
        return None;
    }
    let last = labels.last()?;
    (last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic())).then_some(lower)
}

fn has_common_suffix(domain: &str) -> bool {
    domain
        .rsplit('.')
        .next()
        .is_some_and(|l| COMMON_SUFFIXES.contains(&l))
}

fn parse_url(s: &str) -> Option<(String, String)> {
    let lower = s.to_ascii_lowercase();
    let scheme = if lower.starts_with("https://") {
        "https"
    } else if lower.starts_with("http://") {
        "http"
    } else {
        return None;
    };
    let rest = &s[scheme.len() + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(h) = authority.strip_prefix('[') {
        h.split(']').next()?.to_owned()
    } else {
        authority
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(authority, |(h, _)| h)
            .to_owned()
    };
    if host.parse::<IpAddr>().is_err()
        && parse_domain_syntax(&host).is_none()
        && !valid_label(&host)
    {
        return None;
    }
    if !rest[end..].bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some((
        format!(
            "{scheme}://{}{}",
            authority.to_ascii_lowercase(),
            &rest[end..]
        ),
        host.to_ascii_lowercase(),
    ))
}

impl Indicator {
    pub fn new(kind: IndicatorKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::parse_hinted(s, false)
    }

    pub fn parse_hinted(s: &str, host_hint: bool) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() || s.len() > MAX_INDICATOR_BYTES || !s.is_ascii() {
            return None;
        }
        if let Some(v) = parse_cve(s) {
            return Some(Self::new(IndicatorKind::Cve, v));
        }
        if let Some(v) = parse_technique(s) {
            return Some(Self::new(IndicatorKind::Technique, v));
        }
        if is_hex(s) && s.bytes().any(|b| b.is_ascii_alphabetic()) {
            let kind = match s.len() {
                64 => Some(IndicatorKind::Sha256),
                40 => Some(IndicatorKind::Sha1),
                32 => Some(IndicatorKind::Md5),
                _ => None,
            };
            if let Some(kind) = kind {
                return Some(Self::new(kind, s.to_ascii_lowercase()));
            }
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Some(Self::new(IndicatorKind::Ip, ip.to_string()));
        }
        if let Some((url, _)) = parse_url(s) {
            return Some(Self::new(IndicatorKind::Url, url));
        }
        let d = parse_domain_syntax(s)?;
        (host_hint || has_common_suffix(&d)).then(|| Self::new(IndicatorKind::Domain, d))
    }

    pub fn parse_as(kind: IndicatorKind, s: &str) -> Option<Self> {
        Self::parse_hinted(s, kind == IndicatorKind::Domain).filter(|i| i.kind == kind)
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.value)
    }

    pub fn host(&self) -> Option<String> {
        match self.kind {
            IndicatorKind::Url => parse_url(&self.value).map(|(_, h)| h),
            IndicatorKind::Domain | IndicatorKind::Ip => Some(self.value.clone()),
            _ => None,
        }
    }

    pub fn is_internal(&self, extra_suffixes: &[String]) -> bool {
        match self.host() {
            Some(h) => is_internal_host(&h, extra_suffixes),
            None => false,
        }
    }
}

pub fn is_internal_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => is_internal_v4(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => is_internal_v4(v4),
            None => is_internal_v6(a),
        },
    }
}

fn is_internal_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 0
}

fn is_internal_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
}

pub fn is_internal_host(host: &str, extra_suffixes: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_internal_ip(ip);
    }
    if !h.contains('.') {
        return true;
    }
    let under = |suffix: &str| {
        let s = suffix.trim_start_matches('.').to_ascii_lowercase();
        !s.is_empty() && (h == s || h.ends_with(&format!(".{s}")))
    };
    INTERNAL_SUFFIXES.iter().any(|s| under(s)) || extra_suffixes.iter().any(|s| under(s))
}

fn trim_token(t: &str) -> &str {
    t.trim_matches(|c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"' | '`' | '=' | '*'
        )
    })
}

pub fn extract_text(text: &str, host_hint: bool, out: &mut BTreeSet<Indicator>, cap: usize) {
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | '"' | '\'' | '|'
            )
    }) {
        if out.len() >= cap {
            return;
        }
        let t = trim_token(raw);
        if t.is_empty() || t.len() > MAX_INDICATOR_BYTES {
            continue;
        }
        let candidates: [Option<&str>; 3] = [
            Some(t),
            t.split_once('=').map(|(_, v)| trim_token(v)),
            (!t.contains("://"))
                .then(|| t.split_once(':').map(|(_, v)| trim_token(v)))
                .flatten(),
        ];
        for c in candidates.into_iter().flatten() {
            if let Some(i) = Indicator::parse_hinted(c, host_hint) {
                if i.kind == IndicatorKind::Url
                    && let Some(h) = i.host()
                    && let Some(hi) = Indicator::parse_hinted(&h, true)
                    && out.len() < cap
                {
                    out.insert(hi);
                }
                if out.len() < cap {
                    out.insert(i);
                }
                break;
            }
        }
    }
}

pub fn extract_json(v: &Value, out: &mut BTreeSet<Indicator>, cap: usize) {
    fn go(v: &Value, hint: bool, depth: usize, out: &mut BTreeSet<Indicator>, cap: usize) {
        if depth > 8 || out.len() >= cap {
            return;
        }
        match v {
            Value::String(s) => extract_text(s, hint, out, cap),
            Value::Array(a) => {
                for x in a.iter().take(256) {
                    go(x, hint, depth + 1, out, cap);
                }
            }
            Value::Object(m) => {
                for (k, x) in m.iter().take(256) {
                    let hint = HOST_KEYS.contains(&k.to_ascii_lowercase().as_str());
                    go(x, hint, depth + 1, out, cap);
                }
            }
            _ => {}
        }
    }
    go(v, false, 0, out, cap);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        let mut out = BTreeSet::new();
        extract_text(text, false, &mut out, 64);
        out.iter().map(Indicator::key).collect()
    }

    #[test]
    fn recognition_is_table_driven() {
        for (input, want) in [
            ("cve-2024-3400", Some("cve:CVE-2024-3400")),
            ("CVE-2024-34", None),
            ("t1048.003", Some("technique:T1048.003")),
            ("T104", None),
            (
                "D41D8CD98F00B204E9800998ECF8427E",
                Some("md5:d41d8cd98f00b204e9800998ecf8427e"),
            ),
            ("12345678901234567890123456789012", None),
            ("203.0.113.9", Some("ip:203.0.113.9")),
            ("2001:DB8::1", Some("ip:2001:db8::1")),
            ("Evil.Example.COM.", Some("domain:evil.example.com")),
            ("network.outbound.volume", None),
            ("conn.jsonl", None),
            (
                "HTTPS://Evil.example.com/a?b=C",
                Some("url:https://evil.example.com/a?b=C"),
            ),
            ("https://user:pw@evil.example.com/", None),
            ("", None),
        ] {
            assert_eq!(
                Indicator::parse(input).map(|i| i.key()).as_deref(),
                want,
                "{input}"
            );
        }
        assert_eq!(
            Indicator::parse_hinted("build-07.prod", true)
                .unwrap()
                .key(),
            "domain:build-07.prod"
        );
    }

    #[test]
    fn internal_addresses_and_names() {
        let extra = vec!["corp.example.org".to_owned()];
        for (v, internal) in [
            ("10.1.2.3", true),
            ("172.16.0.1", true),
            ("192.168.1.1", true),
            ("127.0.0.1", true),
            ("169.254.1.1", true),
            ("100.64.0.1", true),
            ("::1", true),
            ("fd00::1", true),
            ("fe80::1", true),
            ("::ffff:10.0.0.1", true),
            ("203.0.113.9", false),
            ("2001:db8::1", false),
            ("db01.internal", true),
            ("printer.local", true),
            ("build.corp.example.org", true),
            ("evil.example.com", false),
            ("https://10.0.0.8/x", true),
            ("https://evil.example.com/x", false),
        ] {
            let i = Indicator::parse_hinted(v, true).unwrap();
            assert_eq!(i.is_internal(&extra), internal, "{v}");
        }
        assert!(is_internal_host("fileserver", &[]));
        let h = Indicator::parse("d41d8cd98f00b204e9800998ecf8427e").unwrap();
        assert!(!h.is_internal(&extra));
    }

    #[test]
    fn extraction_is_bounded_and_reads_log_lines() {
        assert_eq!(
            kinds(
                "GET https://evil.example.com/p from src=203.0.113.9, exploit of (CVE-2024-3400)."
            ),
            [
                "cve:CVE-2024-3400",
                "ip:203.0.113.9",
                "domain:evil.example.com",
                "url:https://evil.example.com/p"
            ]
        );
        let mut out = BTreeSet::new();
        let many: String = (0..50).map(|i| format!("203.0.113.{i} ")).collect();
        extract_text(&many, false, &mut out, 8);
        assert_eq!(out.len(), 8);
        let mut out = BTreeSet::new();
        extract_json(
            &serde_json::json!({"qname": "c2.badhost", "note": "c2.badhost", "n": 3}),
            &mut out,
            8,
        );
        assert_eq!(
            out.iter().map(Indicator::key).collect::<Vec<_>>(),
            ["domain:c2.badhost"]
        );
    }
}
