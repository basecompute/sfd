//! The `knowledge` configuration section.

use serde::{Deserialize, Serialize};
use sfd_connectors::{ConfigDuration, SecretRef};
use sfd_contracts::indicator::IndicatorKind;
use sfd_contracts::{Classification, EffectiveClassification};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const HARD_MAX_DATASET_BYTES: u64 = 512 * 1024 * 1024;
pub const HARD_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    MitreAttack,
    CisaKev,
    Cve,
    IndicatorFeed,
    HttpLookup,
    AssetInventory,
    EnvironmentFacts,
    Runbooks,
}

impl SourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MitreAttack => "mitre_attack",
            Self::CisaKev => "cisa_kev",
            Self::Cve => "cve",
            Self::IndicatorFeed => "indicator_feed",
            Self::HttpLookup => "http_lookup",
            Self::AssetInventory => "asset_inventory",
            Self::EnvironmentFacts => "environment_facts",
            Self::Runbooks => "runbooks",
        }
    }

    pub const fn is_internal(self) -> bool {
        matches!(
            self,
            Self::AssetInventory | Self::EnvironmentFacts | Self::Runbooks
        )
    }

    pub const fn has_local(self) -> bool {
        !matches!(self, Self::HttpLookup)
    }

    pub const fn has_live(self) -> bool {
        matches!(
            self,
            Self::CisaKev
                | Self::Cve
                | Self::IndicatorFeed
                | Self::HttpLookup
                | Self::AssetInventory
        )
    }

    pub const fn has_download(self) -> bool {
        matches!(
            self,
            Self::MitreAttack
                | Self::CisaKev
                | Self::Cve
                | Self::IndicatorFeed
                | Self::AssetInventory
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Local,
    Live,
    LocalThenLive,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Live => "live",
            Self::LocalThenLive => "local_then_live",
        }
    }

    pub const fn uses_live(self) -> bool {
        !matches!(self, Self::Local)
    }

    pub const fn uses_local(self) -> bool {
        !matches!(self, Self::Live)
    }
}

fn d(secs: u64) -> ConfigDuration {
    ConfigDuration::secs(secs)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderConfig {
    pub name: String,
    pub secret: SecretRef,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LookupMethod {
    #[default]
    Get,
    Post,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupConfig {
    pub url_template: String,
    #[serde(default)]
    pub method: LookupMethod,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<IndicatorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(
        default = "default_not_found",
        skip_serializing_if = "is_default_not_found"
    )]
    pub not_found_status: Vec<u16>,
}

fn default_not_found() -> Vec<u16> {
    vec![404]
}

fn is_default_not_found(v: &Vec<u16>) -> bool {
    *v == default_not_found()
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormatConfig {
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<FileFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<char>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub columns: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormat {
    Csv,
    Json,
    Lines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRate {
    pub per_minute: u32,
}

impl Default for SourceRate {
    fn default() -> Self {
        Self { per_minute: 30 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerConfig {
    #[serde(default = "default_breaker_failures")]
    pub failures: u32,
    #[serde(default = "default_breaker_cooldown")]
    pub cooldown: ConfigDuration,
}

fn default_breaker_failures() -> u32 {
    5
}

fn default_breaker_cooldown() -> ConfigDuration {
    d(300)
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failures: default_breaker_failures(),
            cooldown: default_breaker_cooldown(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub id: String,
    pub kind: SourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_ceiling")]
    pub max_classification: EffectiveClassification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<EffectiveClassification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "default_refresh")]
    pub refresh: ConfigDuration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<LookupConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HeaderConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<FormatConfig>,
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl: ConfigDuration,
    #[serde(default = "default_negative_ttl")]
    pub negative_cache_ttl: ConfigDuration,
    #[serde(default = "default_timeout")]
    pub timeout: ConfigDuration,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: ConfigDuration,
    #[serde(default = "default_max_response")]
    pub max_response_bytes: usize,
    #[serde(default = "default_max_dataset")]
    pub max_dataset_bytes: u64,
    #[serde(default = "default_max_records")]
    pub max_records: u32,
    #[serde(default)]
    pub rate_limit: SourceRate,
    #[serde(default)]
    pub breaker: BreakerConfig,
}

fn default_ceiling() -> EffectiveClassification {
    EffectiveClassification::Public
}
fn default_refresh() -> ConfigDuration {
    d(24 * 3600)
}
fn default_cache_ttl() -> ConfigDuration {
    d(24 * 3600)
}
fn default_negative_ttl() -> ConfigDuration {
    d(3600)
}
fn default_timeout() -> ConfigDuration {
    d(5)
}
fn default_connect_timeout() -> ConfigDuration {
    d(3)
}
fn default_max_response() -> usize {
    256 * 1024
}
fn default_max_dataset() -> u64 {
    64 * 1024 * 1024
}
fn default_max_records() -> u32 {
    200_000
}

impl SourceConfig {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(self.kind != SourceKind::HttpLookup)
    }

    pub fn record_classification(&self) -> Classification {
        self.classification
            .map(Classification::from)
            .unwrap_or(if self.kind.is_internal() {
                Classification::Internal
            } else {
                Classification::Public
            })
    }

    pub fn indicator_kinds(&self) -> BTreeSet<IndicatorKind> {
        use IndicatorKind::*;
        if let Some(l) = &self.lookup
            && !l.kinds.is_empty()
            && self.kind != SourceKind::MitreAttack
        {
            return l.kinds.iter().copied().collect();
        }
        match self.kind {
            SourceKind::MitreAttack => [Technique].into_iter().collect(),
            SourceKind::CisaKev | SourceKind::Cve => [Cve].into_iter().collect(),
            SourceKind::IndicatorFeed | SourceKind::HttpLookup => {
                [Sha256, Sha1, Md5, Ip, Domain, Url].into_iter().collect()
            }
            SourceKind::AssetInventory | SourceKind::EnvironmentFacts | SourceKind::Runbooks => {
                BTreeSet::new()
            }
        }
    }

    pub fn trust(&self, live: bool) -> &'static str {
        match (self.kind.is_internal(), live, self.url.is_some()) {
            (_, true, _) => "external_live",
            (true, false, false) => "operator_dataset",
            (true, false, true) => "operator_dataset_downloaded",
            (false, false, _) => "external_dataset",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasesConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_max_cases")]
    pub max_rows: u32,
}

fn yes() -> bool {
    true
}
fn default_max_cases() -> u32 {
    sfd_state::DEFAULT_MAX_CASES
}

impl Default for CasesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_rows: default_max_cases(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedFactsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_proposal_ttl")]
    pub ttl: ConfigDuration,
    #[serde(default = "default_proposals")]
    pub max_per_investigation: u32,
}

fn default_proposal_ttl() -> ConfigDuration {
    d(30 * 24 * 3600)
}
fn default_proposals() -> u32 {
    2
}

impl Default for ProposedFactsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl: default_proposal_ttl(),
            max_per_investigation: default_proposals(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketConfig {
    #[serde(default = "yes")]
    pub asset_context: bool,
    #[serde(default = "default_packet_facts")]
    pub environment_facts: u32,
    #[serde(default = "default_packet_cases")]
    pub similar_cases: u32,
    #[serde(default = "yes")]
    pub runbook: bool,
    #[serde(default = "default_runbook_chars")]
    pub runbook_excerpt_chars: u32,
}

fn default_packet_facts() -> u32 {
    4
}
fn default_packet_cases() -> u32 {
    3
}
fn default_runbook_chars() -> u32 {
    1200
}

impl Default for PacketConfig {
    fn default() -> Self {
        Self {
            asset_context: true,
            environment_facts: default_packet_facts(),
            similar_cases: default_packet_cases(),
            runbook: true,
            runbook_excerpt_chars: default_runbook_chars(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupLimits {
    #[serde(default = "default_per_request")]
    pub indicators_per_request: u32,
    #[serde(default = "default_live_per_investigation")]
    pub live_lookups_per_investigation: u32,
}

fn default_per_request() -> u32 {
    4
}
fn default_live_per_investigation() -> u32 {
    8
}

impl Default for LookupLimits {
    fn default() -> Self {
        Self {
            indicators_per_request: default_per_request(),
            live_lookups_per_investigation: default_live_per_investigation(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeverSend {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub cases: CasesConfig,
    #[serde(default)]
    pub proposed_facts: ProposedFactsConfig,
    #[serde(default)]
    pub packet: PacketConfig,
    #[serde(default)]
    pub limits: LookupLimits,
    #[serde(default)]
    pub never_send: NeverSend,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEgress {
    pub source: String,
    pub what: String,
    pub origin: String,
    pub url: String,
    pub sends: String,
    pub max_classification: Option<EffectiveClassification>,
}

pub fn origin_of(url: &str) -> Option<String> {
    let u = url::Url::parse(&template_base(url)).ok()?;
    let host = u.host_str()?;
    Some(format!(
        "{}://{}:{}",
        u.scheme(),
        host,
        u.port_or_known_default()?
    ))
}

pub fn template_base(template: &str) -> String {
    template.replace("{indicator}", "x").replace("{kind}", "x")
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl KnowledgeConfig {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn source(&self, id: &str) -> Option<&SourceConfig> {
        self.sources.iter().find(|s| s.id == id)
    }

    pub fn enabled_sources(&self) -> impl Iterator<Item = &SourceConfig> {
        self.sources.iter().filter(|s| s.is_enabled())
    }

    pub fn has_kind(&self, kind: SourceKind) -> bool {
        self.enabled_sources().any(|s| s.kind == kind)
    }

    pub fn egress(&self) -> Vec<SourceEgress> {
        let mut out = Vec::new();
        for s in self.enabled_sources() {
            if let Some(u) = &s.url
                && s.mode.uses_local()
            {
                out.push(SourceEgress {
                    source: s.id.clone(),
                    what: "download".into(),
                    origin: origin_of(u).unwrap_or_else(|| "<invalid URL>".into()),
                    url: u.clone(),
                    sends: format!(
                        "a GET every {}{}; nothing about investigations",
                        s.refresh,
                        if s.header.is_some() {
                            " with the configured secret header"
                        } else {
                            ""
                        }
                    ),
                    max_classification: None,
                });
            }
            if let Some(l) = &s.lookup
                && s.mode.uses_live()
            {
                let kinds: Vec<&str> = s.indicator_kinds().iter().map(|k| k.as_str()).collect();
                out.push(SourceEgress {
                    source: s.id.clone(),
                    what: "live_lookup".into(),
                    origin: origin_of(&l.url_template).unwrap_or_else(|| "<invalid URL>".into()),
                    url: l.url_template.clone(),
                    sends: format!(
                        "the indicator being looked up ({}) and its kind, when an investigation \
                         asks{}{}; never finding text, other entities, the investigation or the \
                         tenant; never an indicator from data above {}, never an internal \
                         address or host name",
                        if s.kind == SourceKind::AssetInventory {
                            "the entity id".to_owned()
                        } else {
                            kinds.join(", ")
                        },
                        if s.mode == Mode::LocalThenLive {
                            " and the local dataset does not know it"
                        } else {
                            ""
                        },
                        if s.header.is_some() {
                            ", with the configured secret header"
                        } else {
                            ""
                        },
                        Classification::from(s.max_classification).as_str(),
                    ),
                    max_classification: Some(s.max_classification),
                });
            }
        }
        out
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        let mut ids = BTreeSet::new();
        for (i, s) in self.sources.iter().enumerate() {
            let at = format!("knowledge.sources[{i}] ({:?})", s.id);
            if !valid_id(&s.id) {
                errs.push(format!("{at}.id: must be 1-64 characters of [a-z0-9_-]"));
            }
            if !ids.insert(s.id.clone()) {
                errs.push(format!("{at}.id: duplicate source id"));
            }
            let k = s.kind;
            if s.mode.uses_local() && !k.has_local() {
                errs.push(format!(
                    "{at}.mode: `{}` exists only as an API; set mode: live",
                    k.as_str()
                ));
            }
            if s.mode.uses_live() && !k.has_live() {
                errs.push(format!("{at}.mode: `{}` is local only", k.as_str()));
            }
            if s.mode.uses_live() && s.lookup.is_none() {
                errs.push(format!(
                    "{at}.lookup: mode `{}` needs a lookup section (url_template)",
                    s.mode.as_str()
                ));
            }
            if s.url.is_some() && !k.has_download() {
                errs.push(format!(
                    "{at}.url: `{}` has no downloadable dataset",
                    k.as_str()
                ));
            }
            if s.url.is_some() && s.path.is_some() {
                errs.push(format!("{at}: give `path` or `url`, not both"));
            }
            if k == SourceKind::EnvironmentFacts && s.path.is_some() {
                errs.push(format!(
                    "{at}.path: environment facts are written with `sfd knowledge facts add` or \
                     imported once with `sfd knowledge import`; they are not re-read from a path"
                ));
            }
            for (field, url, template) in [
                ("url", s.url.as_deref(), false),
                (
                    "lookup.url_template",
                    s.lookup.as_ref().map(|l| l.url_template.as_str()),
                    true,
                ),
            ] {
                let Some(u) = url else { continue };
                match check_url(u, template) {
                    Ok(()) => {}
                    Err(e) => errs.push(format!("{at}.{field}: {e}")),
                }
            }
            if let Some(l) = &s.lookup {
                for (name, ptr) in l
                    .fields
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .chain(l.found.as_deref().map(|p| ("found", p)))
                {
                    if !(ptr.is_empty() || ptr.starts_with('/')) {
                        errs.push(format!(
                            "{at}.lookup.{name}: {ptr:?} is not a JSON pointer (it starts with `/`)"
                        ));
                    }
                    if name.is_empty() || name.len() > 64 {
                        errs.push(format!(
                            "{at}.lookup.fields: a field name is 1-64 characters"
                        ));
                    }
                }
                if l.fields.len() > 32 {
                    errs.push(format!("{at}.lookup.fields: at most 32 fields"));
                }
                if l.kinds.contains(&IndicatorKind::Technique) {
                    errs.push(format!(
                        "{at}.lookup.kinds: technique ids are answered from the local ATT&CK \
                         dataset only"
                    ));
                }
            }
            if let Some(h) = &s.header {
                if http::header::HeaderName::from_bytes(h.name.as_bytes()).is_err() {
                    errs.push(format!("{at}.header.name: not a valid header name"));
                }
                if h.prefix.len() > 64 || !h.prefix.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                    errs.push(format!(
                        "{at}.header.prefix: at most 64 printable ASCII characters"
                    ));
                }
                if s.url.is_none() && s.lookup.is_none() {
                    errs.push(format!(
                        "{at}.header: there is no url or lookup to send it with"
                    ));
                }
            }
            if s.refresh.0.as_secs() < 60 {
                errs.push(format!("{at}.refresh: at least 1m"));
            }
            if s.timeout.0.is_zero() || s.connect_timeout.0.is_zero() {
                errs.push(format!("{at}.timeout: must be greater than zero"));
            }
            if s.cache_ttl.0.as_secs() < 60 || s.negative_cache_ttl.0.as_secs() < 60 {
                errs.push(format!(
                    "{at}.cache_ttl: cache_ttl and negative_cache_ttl are at least 1m"
                ));
            }
            if s.max_response_bytes == 0 || s.max_response_bytes > HARD_MAX_RESPONSE_BYTES {
                errs.push(format!(
                    "{at}.max_response_bytes: 1 to {HARD_MAX_RESPONSE_BYTES}"
                ));
            }
            if s.max_dataset_bytes == 0 || s.max_dataset_bytes > HARD_MAX_DATASET_BYTES {
                errs.push(format!(
                    "{at}.max_dataset_bytes: 1 to {HARD_MAX_DATASET_BYTES}"
                ));
            }
            if s.max_records == 0 || s.max_records > 2_000_000 {
                errs.push(format!("{at}.max_records: 1 to 2000000"));
            }
            if s.rate_limit.per_minute == 0 || s.rate_limit.per_minute > 6000 {
                errs.push(format!("{at}.rate_limit.per_minute: 1 to 6000"));
            }
            if s.breaker.failures == 0 || s.breaker.cooldown.0.as_secs() < 1 {
                errs.push(format!(
                    "{at}.breaker: failures at least 1, cooldown at least 1s"
                ));
            }
            if let Some(f) = &s.format
                && f.delimiter
                    .is_some_and(|c| !c.is_ascii() || c == '"' || c == '\n')
            {
                errs.push(format!("{at}.format.delimiter: one ASCII character"));
            }
        }
        if self.cases.max_rows == 0 || self.cases.max_rows > 1_000_000 {
            errs.push("knowledge.cases.max_rows: 1 to 1000000".into());
        }
        if self.proposed_facts.max_per_investigation
            > sfd_contracts::triage::MAX_PROPOSED_FACTS as u32
        {
            errs.push(format!(
                "knowledge.proposed_facts.max_per_investigation: at most {}",
                sfd_contracts::triage::MAX_PROPOSED_FACTS
            ));
        }
        if self.proposed_facts.ttl.0.as_secs() < 3600 {
            errs.push("knowledge.proposed_facts.ttl: at least 1h".into());
        }
        if self.packet.environment_facts > 8 || self.packet.similar_cases > 8 {
            errs.push("knowledge.packet: environment_facts and similar_cases are at most 8".into());
        }
        if !(100..=8000).contains(&self.packet.runbook_excerpt_chars) {
            errs.push("knowledge.packet.runbook_excerpt_chars: 100 to 8000".into());
        }
        if !(1..=16).contains(&self.limits.indicators_per_request) {
            errs.push("knowledge.limits.indicators_per_request: 1 to 16".into());
        }
        if self.limits.live_lookups_per_investigation > 1000 {
            errs.push("knowledge.limits.live_lookups_per_investigation: at most 1000".into());
        }
        for (i, c) in self.never_send.cidrs.iter().enumerate() {
            if c.parse::<ipnet::IpNet>().is_err() {
                errs.push(format!(
                    "knowledge.never_send.cidrs[{i}]: {c:?} is not an address range (a.b.c.d/n)"
                ));
            }
        }
        for (i, s) in self.never_send.domain_suffixes.iter().enumerate() {
            let t = s.trim_start_matches('.');
            if t.is_empty()
                || !t
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                errs.push(format!(
                    "knowledge.never_send.domain_suffixes[{i}]: {s:?} is not a domain"
                ));
            }
        }
        errs
    }
}

pub fn check_url(raw: &str, template: bool) -> Result<(), String> {
    let lower = raw.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or("must be an http or https URL")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('{') || authority.contains('}') {
        return Err("a placeholder may appear only in the path or query, never in the host".into());
    }
    if authority.contains('@') {
        return Err("must not contain credentials (use `header` with a secret)".into());
    }
    let u = url::Url::parse(&template_base(raw)).map_err(|e| format!("not a URL: {e}"))?;
    if u.host_str().is_none() {
        return Err("has no host".into());
    }
    if u.fragment().is_some() {
        return Err("must not contain a fragment".into());
    }
    if template {
        if !raw.contains("{indicator}") {
            return Err("must contain the {indicator} placeholder".into());
        }
        let without = raw.replace("{indicator}", "").replace("{kind}", "");
        if without.contains('{') || without.contains('}') {
            return Err("only {indicator} and {kind} are placeholders".into());
        }
    } else if raw.contains('{') || raw.contains('}') {
        return Err("a download URL has no placeholders".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(y: &str) -> KnowledgeConfig {
        yaml_serde::from_str(y).unwrap()
    }

    #[test]
    fn defaults_are_local_public_and_disabled_for_api_only_kinds() {
        let c = parse(
            "sources:\n  - {id: kev, kind: cisa_kev, path: /d/kev.json}\n  - {id: rep, kind: http_lookup, mode: live, lookup: {url_template: \"https://r.example/{kind}/{indicator}\"}}\n",
        );
        assert!(c.validate().is_empty(), "{:?}", c.validate());
        let kev = c.source("kev").unwrap();
        assert_eq!(kev.mode, Mode::Local);
        assert_eq!(kev.max_classification, EffectiveClassification::Public);
        assert!(kev.is_enabled());
        assert!(
            !c.source("rep").unwrap().is_enabled(),
            "API-only: off until enabled"
        );
        assert!(c.egress().is_empty(), "nothing enabled leaves the machine");
        assert!(KnowledgeConfig::default().cases.enabled);
        assert!(!KnowledgeConfig::default().proposed_facts.enabled);
    }

    #[test]
    fn egress_lists_downloads_and_live_lookups_with_what_is_sent() {
        let c = parse(
            r#"
sources:
  - {id: kev, kind: cisa_kev, url: "https://www.cisa.gov/kev.json"}
  - id: rep
    kind: http_lookup
    enabled: true
    mode: live
    max_classification: internal
    lookup: {url_template: "https://r.example:8443/v1/{kind}/{indicator}", kinds: [ip]}
    header: {name: X-Api-Key, secret: "secret://rep-key"}
"#,
        );
        assert!(c.validate().is_empty(), "{:?}", c.validate());
        let e = c.egress();
        assert_eq!(e.len(), 2);
        assert_eq!(
            (e[0].what.as_str(), e[0].origin.as_str()),
            ("download", "https://www.cisa.gov:443")
        );
        assert!(e[0].sends.contains("nothing about investigations"));
        assert_eq!(
            (e[1].what.as_str(), e[1].origin.as_str()),
            ("live_lookup", "https://r.example:8443")
        );
        assert!(e[1].sends.contains("the indicator being looked up (ip)"));
        assert!(e[1].sends.contains("above internal"));
        assert_eq!(
            e[1].max_classification,
            Some(EffectiveClassification::Internal)
        );
    }

    #[test]
    fn validation_is_table_driven() {
        let live = "lookup: {url_template: \"https://r.example/{indicator}\"}";
        for (yaml, want) in [
            ("{id: a, kind: mitre_attack, mode: live}", "local only"),
            (
                "{id: a, kind: runbooks, mode: local_then_live}",
                "local only",
            ),
            ("{id: a, kind: http_lookup}", "exists only as an API"),
            ("{id: a, kind: cve, mode: live}", "needs a lookup section"),
            ("{id: A b, kind: cve}", "[a-z0-9_-]"),
            (
                "{id: a, kind: runbooks, url: \"https://x.example/r\"}",
                "no downloadable dataset",
            ),
            (
                "{id: a, kind: cve, url: \"ftp://x.example/r\"}",
                "http or https",
            ),
            (
                "{id: a, kind: cve, url: \"https://u:p@x.example/r\"}",
                "credentials",
            ),
            (
                "{id: a, kind: cve, path: /x, url: \"https://x.example/r\"}",
                "not both",
            ),
            (
                "{id: a, kind: cve, mode: live, lookup: {url_template: \"https://{indicator}.example/\"}}",
                "never in the host",
            ),
            (
                "{id: a, kind: cve, mode: live, lookup: {url_template: \"https://x.example/cve\"}}",
                "{indicator} placeholder",
            ),
            (
                "{id: a, kind: cve, mode: live, lookup: {url_template: \"https://x.example/{indicator}/{tenant}\"}}",
                "only {indicator} and {kind}",
            ),
            (
                "{id: a, kind: cve, mode: live, lookup: {url_template: \"https://x.example/{indicator}\", fields: {s: data.score}}}",
                "not a JSON pointer",
            ),
            ("{id: a, kind: cve, refresh: 5s}", "at least 1m"),
            (
                "{id: a, kind: cve, max_response_bytes: 99999999}",
                "max_response_bytes",
            ),
            (
                "{id: a, kind: cve, header: {name: X-K, secret: \"secret://k\"}}",
                "no url or lookup",
            ),
            ("{id: a, kind: environment_facts, path: /x}", "not re-read"),
        ] {
            let c = parse(&format!("sources:\n  - {yaml}\n"));
            let errs = c.validate();
            assert!(errs.iter().any(|e| e.contains(want)), "{yaml}: {errs:?}");
        }
        let _ = live;
        let dup = parse("sources:\n  - {id: a, kind: cve}\n  - {id: a, kind: cisa_kev}\n");
        assert!(dup.validate().iter().any(|e| e.contains("duplicate")));
        let bad = parse("never_send: {cidrs: [nonsense], domain_suffixes: [\"a b\"]}\n");
        assert_eq!(bad.validate().len(), 2);
        // Unknown keys are refused, and a classification must be one of the four labels.
        assert!(
            yaml_serde::from_str::<KnowledgeConfig>("sources: [{id: a, kind: cve, modee: live}]")
                .is_err()
        );
        assert!(
            yaml_serde::from_str::<KnowledgeConfig>(
                "sources: [{id: a, kind: cve, max_classification: secret}]"
            )
            .is_err()
        );
    }
}
