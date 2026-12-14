//! Egress guard: decides whether an outbound connector (sink, later inference provider) may contact
//! a URL, and pins the connection to the addresses it checked.

mod classify;
mod resolver;

pub use classify::{AddressClass, ForbiddenKind, canonical_ip, classify};
pub use resolver::{DnsResolver, PinnedResolver, StaticResolver, SystemResolver};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

use crate::config::ConfigError;

/// `runtime.network_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(
    title = "Network mode",
    description = "local-only: no public destinations, even if allowlisted. external: allowlisted public destinations are permitted."
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    /// No public destinations, even if allowlisted. Allowlisted internal destinations are
    /// permitted ("local-only prohibits unapproved external egress, not authorised internal
    /// connectors").
    LocalOnly,
    /// Allowlisted public destinations are permitted too.
    External,
}

impl NetworkMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local-only",
            Self::External => "external",
        }
    }
}

/// One allowlist entry: a host name, an IP address or an address range, the ports it covers
/// and the class of address it was approved as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Egress allow rule",
    extend("oneOf" = [{"required": ["host"]}, {"required": ["cidr"]}])
)]
pub struct EgressRuleConfig {
    /// A DNS name or an IP address (dotted-decimal IPv4, or IPv6). Give either host or cidr.
    /// Names match exactly (no wildcards); one trailing dot is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Host", length(min = 1, max = 253), example = &"workflows.internal")]
    pub host: Option<String>,
    /// An address range such as 10.20.0.0/16; matches destinations written as an IP address
    /// inside it. Give either host or cidr. The whole range must be of the class below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Address range", length(min = 1, max = 64), example = &"10.20.0.0/16")]
    pub cidr: Option<String>,
    /// Ports covered. Empty: only the scheme's default port (443 for https, 80 for http).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(title = "Ports", inner(range(min = 1)))]
    pub ports: Vec<u16>,
    /// The class of address this destination was approved as. Every address the host
    /// resolves to must be of this class; public is refused while network_mode is local-only.
    #[schemars(title = "Address class")]
    pub class: AddressClass,
    /// Permit plain http (no TLS) to this destination when it is not loopback.
    #[serde(default)]
    #[schemars(title = "Allow plain http")]
    pub allow_plaintext: bool,
}

/// Which destinations outbound connectors may contact. Everything not allowed is denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Egress policy")]
pub struct EgressPolicyConfig {
    /// local-only refuses every public address, even if allowlisted; external permits
    /// allowlisted public destinations.
    #[schemars(title = "Network mode")]
    pub network_mode: NetworkMode,
    /// The allowlist.
    #[serde(default)]
    #[schemars(title = "Allowed destinations")]
    pub allow: Vec<EgressRuleConfig>,
}

/// The rule name covering HTTP and HTTPS URLs ([`EgressGuard::check_url`]).
pub const HTTP_TRANSPORT: &str = "http";

/// An allowlist entry that can also name non-HTTP transports: the fields of
/// [`EgressRuleConfig`] plus `transports`. A configuration without `transports` parses and
/// serialises exactly as an [`EgressRuleConfig`] and means the same thing (HTTP(S) only).
///
/// ```yaml
/// - {host: kafka-1.internal, ports: [9093], class: private, transports: [kafka]}
/// - {host: hooks.internal, class: private, transports: [http, nats], ports: [443, 4222]}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Egress allow rule",
    extend("oneOf" = [{"required": ["host"]}, {"required": ["cidr"]}])
)]
pub struct EgressRule {
    /// A DNS name or an IP address (dotted-decimal IPv4, or IPv6). Give either host or cidr.
    /// Names match exactly (no wildcards); one trailing dot is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Host", length(min = 1, max = 253), example = &"workflows.internal")]
    pub host: Option<String>,
    /// An address range such as 10.20.0.0/16; matches destinations written as an IP address
    /// inside it. Give either host or cidr. The whole range must be of the class below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Address range", length(min = 1, max = 64), example = &"10.20.0.0/16")]
    pub cidr: Option<String>,
    /// Ports covered. Empty: only the default port of an http/https URL (443 or 80); a rule
    /// naming a non-HTTP transport must list its ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(title = "Ports", inner(range(min = 1)))]
    pub ports: Vec<u16>,
    /// The class of address this destination was approved as. Every address the host
    /// resolves to must be of this class; public is refused while network_mode is local-only.
    #[schemars(title = "Address class")]
    pub class: AddressClass,
    /// Permit unencrypted connections (plain http, or a transport without TLS) to this
    /// destination when it is not loopback.
    #[serde(default)]
    #[schemars(title = "Allow unencrypted connections")]
    pub allow_plaintext: bool,
    /// Transports this rule approves: http (HTTP and HTTPS URLs) and/or names such as kafka,
    /// nats, syslog, smtp or syslog-tls. Omitted: http only, so approving a web endpoint never approves
    /// another protocol on the same host and port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(
        title = "Transports",
        inner(regex(pattern = r"^[a-z][a-z0-9-]{0,31}$")),
        extend("uniqueItems" = true)
    )]
    pub transports: Vec<String>,
}

impl From<EgressRuleConfig> for EgressRule {
    fn from(r: EgressRuleConfig) -> Self {
        Self {
            host: r.host,
            cidr: r.cidr,
            ports: r.ports,
            class: r.class,
            allow_plaintext: r.allow_plaintext,
            transports: Vec::new(),
        }
    }
}

impl From<&EgressRuleConfig> for EgressRule {
    fn from(r: &EgressRuleConfig) -> Self {
        r.clone().into()
    }
}

fn valid_transport_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// A non-HTTP connection's transport, for [`EgressGuard::check_host`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Transport {
    name: String,
    encrypted: bool,
}

/// An invalid transport name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid transport name {0:?}: expected [a-z][a-z0-9-]{{0,31}}, not \"http\" (use check_url for HTTP)"
)]
pub struct InvalidTransport(pub String);

impl Transport {
    pub fn new(name: &str, encrypted: bool) -> Result<Self, InvalidTransport> {
        if !valid_transport_name(name) || name == HTTP_TRANSPORT || name == "https" {
            return Err(InvalidTransport(name.chars().take(32).collect()));
        }
        Ok(Self {
            name: name.to_owned(),
            encrypted,
        })
    }

    pub fn kafka(tls: bool) -> Self {
        Self::known("kafka", tls)
    }

    pub fn nats(tls: bool) -> Self {
        Self::known("nats", tls)
    }

    /// Syslog over TLS (RFC 5425).
    pub fn syslog_tls() -> Self {
        Self::known("syslog-tls", true)
    }

    /// The syslog output: `syslog` over TLS (RFC 5425) or, unencrypted, TCP or UDP.
    pub fn syslog(tls: bool) -> Self {
        Self::known("syslog", tls)
    }

    /// The email output: SMTP with STARTTLS or implicit TLS (`encrypted`), or plain SMTP.
    pub fn smtp(tls: bool) -> Self {
        Self::known("smtp", tls)
    }

    fn known(name: &str, encrypted: bool) -> Self {
        Self {
            name: name.to_owned(),
            encrypted,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn encrypted(&self) -> bool {
        self.encrypted
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if self.encrypted {
            f.write_str(" (TLS)")
        } else {
            f.write_str(" (unencrypted)")
        }
    }
}

/// A destination host after normalisation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DestHost {
    Domain(String),
    Ip(IpAddr),
}

impl fmt::Display for DestHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(d) => f.write_str(d),
            Self::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleTarget {
    Host(DestHost),
    Cidr(IpNet),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    target: RuleTarget,
    ports: Vec<u16>,
    class: AddressClass,
    allow_plaintext: bool,
    /// Sorted, never empty (`["http"]` when the configuration omits it).
    transports: Vec<String>,
}

impl Rule {
    fn port_ok(&self, default_port: Option<u16>, port: u16) -> bool {
        if self.ports.is_empty() {
            default_port == Some(port)
        } else {
            self.ports.contains(&port)
        }
    }

    fn covers(&self, transport: &str) -> bool {
        self.transports.iter().any(|t| t == transport)
    }

    fn host_matches(&self, host: &DestHost) -> bool {
        match (&self.target, host) {
            (RuleTarget::Host(h), host) => h == host,
            (RuleTarget::Cidr(net), DestHost::Ip(ip)) => net.contains(ip),
            (RuleTarget::Cidr(_), DestHost::Domain(_)) => false,
        }
    }
}

/// The validated allowlist and network mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    mode: NetworkMode,
    rules: Vec<Rule>,
}

impl EgressPolicy {
    /// Nothing is allowed.
    pub fn deny_all(mode: NetworkMode) -> Self {
        Self {
            mode,
            rules: Vec::new(),
        }
    }

    pub fn network_mode(&self) -> NetworkMode {
        self.mode
    }

    /// Validates an allowlist.
    pub fn from_config(cfg: &EgressPolicyConfig) -> Result<Self, ConfigError> {
        let rules: Vec<EgressRule> = cfg.allow.iter().map(EgressRule::from).collect();
        Self::from_rules(cfg.network_mode, &rules)
    }

    /// Validates an allowlist whose rules may name transports.
    pub fn from_rules(mode: NetworkMode, allow: &[EgressRule]) -> Result<Self, ConfigError> {
        let mut rules = Vec::with_capacity(allow.len());
        for (i, r) in allow.iter().enumerate() {
            let err = |field: &str, msg: String| {
                ConfigError::new("egress", format!("allow[{i}]{field}"), msg)
            };
            let target = match (&r.host, &r.cidr) {
                (Some(h), None) => {
                    RuleTarget::Host(parse_rule_host(h).map_err(|m| err(".host", m))?)
                }
                (None, Some(c)) => {
                    let net: IpNet = c
                        .trim()
                        .parse()
                        .map_err(|_| err(".cidr", format!("{c:?} is not an address range")))?;
                    RuleTarget::Cidr(net.trunc())
                }
                _ => {
                    return Err(err("", "set exactly one of `host` or `cidr`".to_owned()));
                }
            };
            match &target {
                RuleTarget::Host(DestHost::Ip(ip)) => match classify(*ip) {
                    Err(kind) => {
                        return Err(err(
                            ".host",
                            format!("{ip} is {kind}; it cannot be allowlisted"),
                        ));
                    }
                    Ok(actual) if actual != r.class => {
                        return Err(err(
                            ".class",
                            format!("{ip} is a {actual} address, not {}", r.class),
                        ));
                    }
                    Ok(_) => {}
                },
                RuleTarget::Cidr(net) => match classify::check_range(net, r.class) {
                    Ok(()) => {}
                    Err(classify::RangeConflict::Forbidden { range, kind }) => {
                        return Err(err(
                            ".cidr",
                            format!(
                                "{net} overlaps {range}, which is {kind}; allowlist narrower \
                                 ranges that exclude it"
                            ),
                        ));
                    }
                    Err(classify::RangeConflict::OtherClass { range, class }) => {
                        return Err(err(
                            ".class",
                            format!(
                                "{net} overlaps {range}, a {class} range; a range must lie \
                                 entirely within the class it is approved for ({})",
                                r.class
                            ),
                        ));
                    }
                },
                RuleTarget::Host(DestHost::Domain(_)) => {}
            }
            if r.ports.contains(&0) {
                return Err(err(
                    ".ports",
                    "port 0 is not a valid destination port".to_owned(),
                ));
            }
            let mut ports = r.ports.clone();
            ports.sort_unstable();
            ports.dedup();
            let mut transports = r.transports.clone();
            if let Some(bad) = transports.iter().find(|t| !valid_transport_name(t)) {
                return Err(err(
                    ".transports",
                    format!(
                        "{:?} is not a transport name ([a-z][a-z0-9-]{{0,31}})",
                        bad.chars().take(32).collect::<String>()
                    ),
                ));
            }
            if (1..transports.len()).any(|k| transports[k..].contains(&transports[k - 1])) {
                return Err(err(
                    ".transports",
                    "lists a transport more than once".to_owned(),
                ));
            }
            if transports.iter().any(|t| t == "https") {
                return Err(err(
                    ".transports",
                    "use http: it covers both http and https URLs".to_owned(),
                ));
            }
            if transports.is_empty() {
                transports.push(HTTP_TRANSPORT.to_owned());
            }
            transports.sort();
            transports.dedup();
            if ports.is_empty() && transports.iter().any(|t| t != HTTP_TRANSPORT) {
                return Err(err(
                    ".ports",
                    "must list the ports when the rule names a non-HTTP transport (they have no default port)"
                        .to_owned(),
                ));
            }
            let rule = Rule {
                target,
                ports,
                class: r.class,
                allow_plaintext: r.allow_plaintext,
                transports,
            };
            if let RuleTarget::Host(h) = &rule.target
                && let Some(j) = rules.iter().position(|o: &Rule| {
                    o.target == rule.target
                        && o.transports.iter().any(|t| rule.covers(t))
                        && (o.ports.is_empty()
                            || rule.ports.is_empty()
                            || o.ports.iter().any(|p| rule.ports.contains(p)))
                })
            {
                return Err(err(
                    ".host",
                    format!("{h} is already allowlisted by allow[{j}] for an overlapping port set"),
                ));
            }
            rules.push(rule);
        }
        Ok(Self { mode, rules })
    }

    fn find(
        &self,
        transport: &str,
        default_port: Option<u16>,
        host: &DestHost,
        port: u16,
    ) -> Result<&Rule, DenialReason> {
        let mut host_ports: Vec<u16> = Vec::new();
        let mut other_transports: Vec<String> = Vec::new();
        let mut host_seen = false;
        for rule in &self.rules {
            if !rule.host_matches(host) {
                continue;
            }
            host_seen = true;
            if !rule.covers(transport) {
                other_transports.extend(rule.transports.iter().cloned());
                continue;
            }
            if rule.port_ok(default_port, port) {
                return Ok(rule);
            }
            match (rule.ports.is_empty(), default_port) {
                (true, Some(d)) => host_ports.push(d),
                (true, None) => {}
                (false, _) => host_ports.extend(&rule.ports),
            }
        }
        if !host_seen {
            Err(DenialReason::NotAllowlisted {
                host: host.to_string(),
                port,
            })
        } else if host_ports.is_empty() && !other_transports.is_empty() {
            other_transports.sort();
            other_transports.dedup();
            Err(DenialReason::TransportNotAllowed {
                host: host.to_string(),
                port,
                transport: transport.to_owned(),
                allowed: other_transports,
            })
        } else {
            host_ports.sort_unstable();
            host_ports.dedup();
            Err(DenialReason::PortNotAllowed {
                host: host.to_string(),
                port,
                allowed: host_ports,
            })
        }
    }
}

fn parse_rule_host(raw: &str) -> Result<DestHost, String> {
    let h = raw.trim();
    if h.is_empty() {
        return Err("must not be empty".into());
    }
    if h.contains('*') {
        return Err("wildcards are not supported; list each host".into());
    }
    let bracketed = if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_owned()
    };
    match Host::parse(&bracketed) {
        Ok(Host::Ipv4(v4)) => {
            if h != v4.to_string() {
                return Err(format!(
                    "{h:?} is a non-canonical IPv4 literal (it means {v4}); write it in dotted-decimal form"
                ));
            }
            Ok(DestHost::Ip(IpAddr::V4(v4)))
        }
        Ok(Host::Ipv6(v6)) => Ok(DestHost::Ip(canonical_ip(IpAddr::V6(v6)))),
        Ok(Host::Domain(d)) => normalize_domain(&d)
            .map(DestHost::Domain)
            .ok_or_else(|| format!("{h:?} is not a valid host name")),
        Err(e) => Err(format!("{h:?} is not a valid host: {e}")),
    }
}

/// Lower-case and strip one trailing dot.
pub(crate) fn normalize_domain(d: &str) -> Option<String> {
    let d = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
    if d.is_empty() || d.ends_with('.') || d.starts_with('.') || d.contains("..") {
        None
    } else {
        Some(d)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Why egress was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialReason {
    InvalidUrl,
    UnsupportedScheme {
        scheme: String,
    },
    CredentialsInUrl,
    MissingHost,
    InvalidHost,
    NotAllowlisted {
        host: String,
        port: u16,
    },
    PortNotAllowed {
        host: String,
        port: u16,
        allowed: Vec<u16>,
    },
    LocalOnlyForbidsPublic {
        address: Option<IpAddr>,
    },
    PlaintextNotPermitted,
    ForbiddenAddress {
        address: IpAddr,
        kind: ForbiddenKind,
    },
    ClassMismatch {
        address: IpAddr,
        actual: AddressClass,
        approved: AddressClass,
    },
    UnexpectedHost {
        host: String,
    },
    ResolutionFailed {
        reason: String,
    },
    NoAddresses,
    TransportNotAllowed {
        host: String,
        port: u16,
        transport: String,
        allowed: Vec<String>,
    },
    UnencryptedNotPermitted {
        transport: String,
    },
    InvalidPort,
}

impl DenialReason {
    /// Resolution failures may clear up; every other denial is a policy decision.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::ResolutionFailed { .. } | Self::NoAddresses)
    }
}

impl fmt::Display for DenialReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("the URL could not be parsed"),
            Self::UnsupportedScheme { scheme } => write!(
                f,
                "scheme {scheme:?} is not supported; only http and https destinations are allowed"
            ),
            Self::CredentialsInUrl => f.write_str(
                "the URL contains user credentials (user@host); remove them and use a secret reference",
            ),
            Self::MissingHost => f.write_str("the URL has no host"),
            Self::InvalidHost => f.write_str("the URL host is not a valid host name"),
            Self::NotAllowlisted { host, port } => write!(
                f,
                "no egress allow rule matches {host} port {port}; an administrator must add one \
                 (egress.allow) with the address class it is approved for"
            ),
            Self::PortNotAllowed {
                host,
                port,
                allowed,
            } => write!(
                f,
                "{host} is allowlisted only for port(s) {allowed:?}, not {port}; add the port to \
                 its egress.allow rule"
            ),
            Self::LocalOnlyForbidsPublic { address } => {
                if let Some(a) = address {
                    write!(f, "the destination resolves to public address {a}; ")?;
                } else {
                    f.write_str("the destination is approved as a public address; ")?;
                }
                f.write_str(
                    "runtime.network_mode is local-only, which forbids public egress even when \
                     allowlisted; set runtime.network_mode: external to permit it",
                )
            }
            Self::PlaintextNotPermitted => f.write_str(
                "plain http to a non-loopback destination is not permitted; use https, or set \
                 allow_plaintext: true on the destination's egress.allow rule",
            ),
            Self::ForbiddenAddress { address, kind } => write!(
                f,
                "the destination resolves to {address}, which is {kind}; it can never be allowlisted"
            ),
            Self::ClassMismatch {
                address,
                actual,
                approved,
            } => write!(
                f,
                "the destination resolves to {address}, a {actual} address, but its egress.allow \
                 rule approves only {approved} addresses"
            ),
            Self::UnexpectedHost { host } => write!(
                f,
                "the connection asked to resolve {host}, which is not this connector's destination"
            ),
            Self::ResolutionFailed { reason } => write!(f, "DNS resolution failed: {reason}"),
            Self::NoAddresses => f.write_str("DNS resolution returned no addresses"),
            Self::TransportNotAllowed {
                host,
                port,
                transport,
                allowed,
            } => write!(
                f,
                "{host} port {port} is allowlisted for {} but not for {transport}; add \"{transport}\" \
                 to the transports of its egress.allow rule (with this port)",
                allowed.join(", ")
            ),
            Self::UnencryptedNotPermitted { transport } => write!(
                f,
                "an unencrypted {transport} connection to a non-loopback destination is not \
                 permitted; enable TLS for {transport}, or set allow_plaintext: true on the \
                 destination's egress.allow rule"
            ),
            Self::InvalidPort => f.write_str("port 0 is not a valid destination port"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("egress to {destination} denied: {reason}")]
pub struct EgressDenial {
    pub destination: String,
    pub reason: DenialReason,
}

/// A destination that passed the syntactic checks (steps 1-4) and is bound to its rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub scheme: Scheme,
    pub host: DestHost,
    pub port: u16,
    pub class: AddressClass,
}

impl Destination {
    /// `scheme://host:port`, safe to display.
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }

    /// Whether data sent here leaves the deployment's trust boundary (public addresses).
    pub fn leaves_trust_boundary(&self) -> bool {
        self.class == AddressClass::Public
    }

    fn deny(&self, reason: DenialReason) -> EgressDenial {
        EgressDenial {
            destination: self.origin(),
            reason,
        }
    }
}

/// A destination together with the checked addresses to connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedTarget {
    pub destination: Destination,
    pub addrs: Vec<SocketAddr>,
}

/// A non-HTTP destination that passed [`EgressGuard::check_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDestination {
    pub transport: Transport,
    pub host: DestHost,
    pub port: u16,
    pub class: AddressClass,
}

impl HostDestination {
    /// `<transport>://host:port`, safe to display.
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.transport.name, self.host, self.port)
    }

    /// Whether data sent here leaves the deployment's trust boundary (public addresses).
    pub fn leaves_trust_boundary(&self) -> bool {
        self.class == AddressClass::Public
    }

    fn deny(&self, reason: DenialReason) -> EgressDenial {
        EgressDenial {
            destination: self.origin(),
            reason,
        }
    }
}

/// A non-HTTP destination with the checked addresses to dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedHost {
    pub destination: HostDestination,
    pub addrs: Vec<SocketAddr>,
}

pub fn normalize_origin(raw: &str) -> Result<String, &'static str> {
    let url =
        Url::parse(raw.trim()).map_err(|_| "is not a URL origin such as https://host:port")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return Err("must be an origin only (scheme://host[:port]), without a path or query");
    }
    let scheme = url.scheme().to_ascii_lowercase();
    let host_str = url.host_str().ok_or("has no host")?;
    let host = parse_connect_host(host_str.trim_start_matches('[').trim_end_matches(']'))
        .ok_or("has an invalid host")?;
    let port = match scheme.as_str() {
        "http" | "https" => url.port_or_known_default().ok_or("has no port")?,
        _ => url
            .port()
            .ok_or("needs an explicit port for a non-HTTP transport")?,
    };
    Ok(format!("{scheme}://{host}:{port}"))
}

fn parse_connect_host(raw: &str) -> Option<DestHost> {
    if raw.is_empty()
        || raw.len() > 255
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/?#@\\".contains(c))
    {
        return None;
    }
    let bracketed = if raw.contains(':') && !raw.starts_with('[') {
        format!("[{raw}]")
    } else {
        raw.to_owned()
    };
    match Host::parse(&bracketed).ok()? {
        Host::Domain(d) => normalize_domain(&d).map(DestHost::Domain),
        Host::Ipv4(v4) => Some(DestHost::Ip(IpAddr::V4(v4))),
        Host::Ipv6(v6) => Some(DestHost::Ip(canonical_ip(IpAddr::V6(v6)))),
    }
}

/// The egress guard: a validated policy plus the resolver used for every check.
pub struct EgressGuard {
    policy: EgressPolicy,
    resolver: Arc<dyn DnsResolver>,
    lookup_timeout: Duration,
}

impl fmt::Debug for EgressGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressGuard")
            .field("policy", &self.policy)
            .field("lookup_timeout", &self.lookup_timeout)
            .finish_non_exhaustive()
    }
}

impl EgressGuard {
    pub fn new(policy: EgressPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            policy,
            resolver,
            lookup_timeout: Duration::from_secs(5),
        }
    }

    pub fn with_lookup_timeout(mut self, timeout: Duration) -> Self {
        self.lookup_timeout = timeout;
        self
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Parses and checks a URL string (steps 1-4).
    pub fn check(&self, url: &str) -> Result<Destination, EgressDenial> {
        let parsed = Url::parse(url).map_err(|_| EgressDenial {
            destination: "<unparseable URL>".into(),
            reason: DenialReason::InvalidUrl,
        })?;
        self.check_url(&parsed)
    }

    /// Steps 1-4 of the decision procedure: everything that does not need DNS.
    pub fn check_url(&self, url: &Url) -> Result<Destination, EgressDenial> {
        let scheme_str = url.scheme();
        let early = |reason| EgressDenial {
            destination: format!("{scheme_str}://<host>"),
            reason,
        };
        let scheme = match scheme_str {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            other => {
                return Err(early(DenialReason::UnsupportedScheme {
                    scheme: other.chars().take(32).collect(),
                }));
            }
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(early(DenialReason::CredentialsInUrl));
        }
        let host = match url.host() {
            None => return Err(early(DenialReason::MissingHost)),
            Some(Host::Domain(d)) => match normalize_domain(d) {
                Some(d) => DestHost::Domain(d),
                None => return Err(early(DenialReason::InvalidHost)),
            },
            Some(Host::Ipv4(v4)) => DestHost::Ip(IpAddr::V4(v4)),
            Some(Host::Ipv6(v6)) => DestHost::Ip(canonical_ip(IpAddr::V6(v6))),
        };
        let port = url.port().unwrap_or(scheme.default_port());
        let origin = format!("{}://{}:{}", scheme.as_str(), host, port);
        let deny = |reason| EgressDenial {
            destination: origin.clone(),
            reason,
        };
        if let DestHost::Ip(ip) = &host {
            // Forbidden addresses are reported as such even when no rule matches.
            if let Err(kind) = classify(*ip) {
                return Err(deny(DenialReason::ForbiddenAddress { address: *ip, kind }));
            }
        }
        let rule = self
            .policy
            .find(HTTP_TRANSPORT, Some(scheme.default_port()), &host, port)
            .map_err(deny)?;
        if let DestHost::Ip(ip) = &host {
            let actual = classify(*ip)
                .map_err(|kind| deny(DenialReason::ForbiddenAddress { address: *ip, kind }))?;
            if actual != rule.class {
                return Err(deny(DenialReason::ClassMismatch {
                    address: *ip,
                    actual,
                    approved: rule.class,
                }));
            }
        }
        if rule.class == AddressClass::Public && self.policy.mode == NetworkMode::LocalOnly {
            let address = match &host {
                DestHost::Ip(ip) => Some(*ip),
                DestHost::Domain(_) => None,
            };
            return Err(deny(DenialReason::LocalOnlyForbidsPublic { address }));
        }
        if scheme == Scheme::Http && rule.class != AddressClass::Loopback && !rule.allow_plaintext {
            return Err(deny(DenialReason::PlaintextNotPermitted));
        }
        Ok(Destination {
            scheme,
            host,
            port,
            class: rule.class,
        })
    }

    /// Step 5: resolves the destination and checks every address.
    pub async fn resolve(&self, dest: &Destination) -> Result<Vec<SocketAddr>, EgressDenial> {
        self.resolve_checked(&dest.host, dest.port, dest.class, |r| dest.deny(r))
            .await
    }

    async fn resolve_checked(
        &self,
        host: &DestHost,
        port: u16,
        class: AddressClass,
        deny: impl Fn(DenialReason) -> EgressDenial,
    ) -> Result<Vec<SocketAddr>, EgressDenial> {
        let ips = match host {
            DestHost::Ip(ip) => vec![*ip],
            DestHost::Domain(name) => {
                let lookup = self.resolver.lookup(name);
                match tokio::time::timeout(self.lookup_timeout, lookup).await {
                    Err(_) => {
                        return Err(deny(DenialReason::ResolutionFailed {
                            reason: format!("timed out after {:?}", self.lookup_timeout),
                        }));
                    }
                    Ok(Err(e)) => {
                        return Err(deny(DenialReason::ResolutionFailed {
                            reason: e.to_string(),
                        }));
                    }
                    Ok(Ok(ips)) => ips,
                }
            }
        };
        if ips.is_empty() {
            return Err(deny(DenialReason::NoAddresses));
        }
        let mut out: Vec<SocketAddr> = Vec::with_capacity(ips.len());
        for ip in ips {
            let ip = canonical_ip(ip);
            let actual = classify(ip)
                .map_err(|kind| deny(DenialReason::ForbiddenAddress { address: ip, kind }))?;
            if actual != class {
                return Err(deny(DenialReason::ClassMismatch {
                    address: ip,
                    actual,
                    approved: class,
                }));
            }
            if actual == AddressClass::Public && self.policy.mode == NetworkMode::LocalOnly {
                return Err(deny(DenialReason::LocalOnlyForbidsPublic {
                    address: Some(ip),
                }));
            }
            let sa = SocketAddr::new(ip, port);
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        Ok(out)
    }

    pub fn check_host(
        &self,
        host: &str,
        port: u16,
        transport: &Transport,
    ) -> Result<HostDestination, EgressDenial> {
        let shown: String = host.chars().filter(|c| !c.is_control()).take(255).collect();
        let early = |reason| EgressDenial {
            destination: format!("{}://{shown}:{port}", transport.name),
            reason,
        };
        if port == 0 {
            return Err(early(DenialReason::InvalidPort));
        }
        let parsed = parse_connect_host(host).ok_or_else(|| early(DenialReason::InvalidHost))?;
        let origin = format!("{}://{}:{}", transport.name, parsed, port);
        let deny = |reason| EgressDenial {
            destination: origin.clone(),
            reason,
        };
        if let DestHost::Ip(ip) = &parsed
            && let Err(kind) = classify(*ip)
        {
            return Err(deny(DenialReason::ForbiddenAddress { address: *ip, kind }));
        }
        let rule = self
            .policy
            .find(&transport.name, None, &parsed, port)
            .map_err(deny)?;
        if let DestHost::Ip(ip) = &parsed {
            let actual = classify(*ip)
                .map_err(|kind| deny(DenialReason::ForbiddenAddress { address: *ip, kind }))?;
            if actual != rule.class {
                return Err(deny(DenialReason::ClassMismatch {
                    address: *ip,
                    actual,
                    approved: rule.class,
                }));
            }
        }
        if rule.class == AddressClass::Public && self.policy.mode == NetworkMode::LocalOnly {
            let address = match &parsed {
                DestHost::Ip(ip) => Some(*ip),
                DestHost::Domain(_) => None,
            };
            return Err(deny(DenialReason::LocalOnlyForbidsPublic { address }));
        }
        if !transport.encrypted && rule.class != AddressClass::Loopback && !rule.allow_plaintext {
            return Err(deny(DenialReason::UnencryptedNotPermitted {
                transport: transport.name.clone(),
            }));
        }
        Ok(HostDestination {
            transport: transport.clone(),
            host: parsed,
            port,
            class: rule.class,
        })
    }

    pub async fn resolve_host(
        &self,
        dest: &HostDestination,
    ) -> Result<Vec<SocketAddr>, EgressDenial> {
        self.resolve_checked(&dest.host, dest.port, dest.class, |r| dest.deny(r))
            .await
    }

    /// [`Self::check_host`] then [`Self::resolve_host`].
    pub async fn authorize_host(
        &self,
        host: &str,
        port: u16,
        transport: &Transport,
    ) -> Result<ApprovedHost, EgressDenial> {
        let destination = self.check_host(host, port, transport)?;
        let addrs = self.resolve_host(&destination).await?;
        Ok(ApprovedHost { destination, addrs })
    }

    /// Steps 1-5.
    pub async fn authorize(&self, url: &Url) -> Result<ApprovedTarget, EgressDenial> {
        let destination = self.check_url(url)?;
        let addrs = self.resolve(&destination).await?;
        Ok(ApprovedTarget { destination, addrs })
    }

    /// A DNS resolver for an HTTP client that may only reach `dest`.
    pub fn pinned_resolver(self: &Arc<Self>, dest: Destination) -> PinnedResolver {
        PinnedResolver::new(self.clone(), dest)
    }
}

#[cfg(test)]
mod tests;
