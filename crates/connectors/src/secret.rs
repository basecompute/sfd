//! Secret references (spec 14: "secret references rather than plaintext credentials").

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use zeroize::Zeroizing;

/// Largest secret a resolver will return.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretRef {
    name: String,
}

/// A string that is not a valid `secret://name` reference.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid secret reference: {reason} (expected secret://<name>, name of [a-z0-9._-])")]
pub struct InvalidSecretRef {
    pub reason: &'static str,
}

impl SecretRef {
    pub const SCHEME: &'static str = "secret://";

    pub fn parse(value: &str) -> Result<Self, InvalidSecretRef> {
        let name = value.strip_prefix(Self::SCHEME).ok_or(InvalidSecretRef {
            reason: "missing secret:// prefix",
        })?;
        Self::from_name(name)
    }

    pub fn from_name(name: &str) -> Result<Self, InvalidSecretRef> {
        let err = |reason| Err(InvalidSecretRef { reason });
        if name.is_empty() || name.len() > 128 {
            return err("name must be 1-128 characters");
        }
        if !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return err("name characters must be [a-z0-9._-]");
        }
        if !name.as_bytes()[0].is_ascii_alphanumeric() {
            return err("name must start with a letter or digit");
        }
        if name.contains("..") {
            return err("name must not contain ..");
        }
        Ok(Self {
            name: name.to_owned(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::SCHEME, self.name)
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({self})")
    }
}

impl std::str::FromStr for SecretRef {
    type Err = InvalidSecretRef;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl schemars::JsonSchema for SecretRef {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SecretRef".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "title": "Secret reference",
            "description": "A reference to a secret in the deployment's secret store, written secret://<name> (lower-case letters, digits, '.', '_' and '-'; starts with a letter or digit; no '..'). Never the secret value itself.",
            "pattern": "^secret://[a-z0-9](?:[a-z0-9_-]|\\.(?:[a-z0-9_-]|$))*$",
            "maxLength": 137,
            "examples": ["secret://webhook-signing"],
            "x-sfd-secret-ref": true
        })
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// A resolved secret value.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The secret value.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Why a secret could not be resolved.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SecretError {
    #[error("secret {reference} is not defined{hint}")]
    NotFound {
        reference: SecretRef,
        /// Where the resolver looked, for the operator (never the value).
        hint: String,
    },
    #[error("secret {reference} could not be read: {reason}")]
    Unavailable {
        reference: SecretRef,
        reason: String,
    },
    #[error("secret {reference} is invalid: {reason}")]
    Invalid {
        reference: SecretRef,
        reason: &'static str,
    },
    #[error("secret {reference} {reason}")]
    NotPermitted {
        reference: SecretRef,
        reason: String,
    },
}

impl SecretError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }

    pub fn reference(&self) -> &SecretRef {
        match self {
            Self::NotFound { reference, .. }
            | Self::Unavailable { reference, .. }
            | Self::Invalid { reference, .. }
            | Self::NotPermitted { reference, .. } => reference,
        }
    }
}

/// Resolves secret references at use time.
#[async_trait]
pub trait SecretResolver: Send + Sync + 'static {
    async fn resolve(&self, reference: &SecretRef) -> Result<SecretBytes, SecretError>;

    async fn resolve_for(
        &self,
        reference: &SecretRef,
        use_: &SecretUse,
    ) -> Result<SecretBytes, SecretError> {
        let _ = use_;
        self.resolve(reference).await
    }
}

/// Who is asking for a secret, and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretUse {
    pub consumer_kind: String,
    pub consumer_id: String,
    pub destination: Option<String>,
}

impl SecretUse {
    pub fn new(kind: &str, id: &str, destination: Option<String>) -> Self {
        Self {
            consumer_kind: kind.to_owned(),
            consumer_id: id.to_owned(),
            destination,
        }
    }

    /// `kind:id`, as grants name consumers.
    pub fn consumer(&self) -> String {
        format!("{}:{}", self.consumer_kind, self.consumer_id)
    }
}

fn check_value(reference: &SecretRef, bytes: Vec<u8>) -> Result<SecretBytes, SecretError> {
    let value = SecretBytes::new(bytes);
    if value.is_empty() {
        return Err(SecretError::Invalid {
            reference: reference.clone(),
            reason: "value is empty",
        });
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(SecretError::Invalid {
            reference: reference.clone(),
            reason: "value is larger than 64 KiB",
        });
    }
    Ok(value)
}

#[derive(Debug, Clone)]
pub struct EnvFileSecretResolver {
    directory: Option<PathBuf>,
    env_prefix: Option<String>,
    env_allow: std::collections::BTreeSet<String>,
}

impl EnvFileSecretResolver {
    pub const DEFAULT_ENV_PREFIX: &'static str = "SFD_SECRET_";

    /// Environment variables with the default prefix, no directory.
    pub fn new() -> Self {
        Self {
            directory: None,
            env_prefix: Some(Self::DEFAULT_ENV_PREFIX.to_owned()),
            env_allow: std::collections::BTreeSet::new(),
        }
    }

    /// The secrets that may be read from the environment.
    pub fn with_env_allowlist(mut self, names: impl IntoIterator<Item = SecretRef>) -> Self {
        self.env_allow = names.into_iter().map(|r| r.name).collect();
        self
    }

    pub fn with_directory(mut self, dir: impl Into<PathBuf>) -> Self {
        self.directory = Some(dir.into());
        self
    }

    /// `None` disables environment lookup.
    pub fn with_env_prefix(mut self, prefix: Option<String>) -> Self {
        self.env_prefix = prefix;
        self
    }

    pub fn env_var_name(&self, reference: &SecretRef) -> Option<String> {
        let prefix = self
            .env_prefix
            .as_ref()
            .filter(|p| valid_env_prefix(p).is_ok())?;
        if !self.env_allow.contains(reference.name()) {
            return None;
        }
        let suffix: String = reference
            .name()
            .chars()
            .map(|c| match c {
                '-' | '.' => '_',
                c => c.to_ascii_uppercase(),
            })
            .collect();
        Some(format!("{prefix}{suffix}"))
    }

    async fn read_file(
        dir: &Path,
        reference: &SecretRef,
    ) -> Result<Option<SecretBytes>, SecretError> {
        let unavailable = |e: std::io::Error| SecretError::Unavailable {
            reference: reference.clone(),
            reason: format!("reading the secrets directory failed ({})", e.kind()),
        };
        let root = match tokio::fs::canonicalize(dir).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(unavailable(e)),
        };
        let path = match tokio::fs::canonicalize(root.join(reference.name())).await {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(unavailable(e)),
        };
        if !path.starts_with(&root) {
            return Err(SecretError::NotPermitted {
                reference: reference.clone(),
                reason: "resolves to a file outside the secrets directory".into(),
            });
        }
        let meta = tokio::fs::metadata(&path).await.map_err(unavailable)?;
        if !meta.is_file() {
            return Err(SecretError::Invalid {
                reference: reference.clone(),
                reason: "secrets directory entry is not a regular file",
            });
        }
        if meta.len() > MAX_SECRET_BYTES as u64 + 2 {
            return Err(SecretError::Invalid {
                reference: reference.clone(),
                reason: "value is larger than 64 KiB",
            });
        }
        let mut bytes = Zeroizing::new(tokio::fs::read(&path).await.map_err(unavailable)?);
        let len = bytes.len();
        if bytes.ends_with(b"\r\n") {
            bytes.truncate(len - 2);
        } else if bytes.ends_with(b"\n") {
            bytes.truncate(len - 1);
        }
        check_value(reference, std::mem::take(&mut *bytes)).map(Some)
    }
}

impl Default for EnvFileSecretResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SecretResolver for EnvFileSecretResolver {
    async fn resolve(&self, reference: &SecretRef) -> Result<SecretBytes, SecretError> {
        if let Some(dir) = &self.directory
            && let Some(v) = Self::read_file(dir, reference).await?
        {
            return Ok(v);
        }
        if let Some(var) = self.env_var_name(reference)
            && let Some(v) = std::env::var_os(&var)
        {
            let s = v.into_string().map_err(|_| SecretError::Invalid {
                reference: reference.clone(),
                reason: "environment value is not valid UTF-8",
            })?;
            return check_value(reference, s.into_bytes());
        }
        let mut places = Vec::new();
        if let Some(dir) = &self.directory {
            places.push(format!("file {}", dir.join(reference.name()).display()));
        }
        match self.env_var_name(reference) {
            Some(var) => places.push(format!("environment variable {var}")),
            None if self.env_prefix.is_some() => {
                places.push("not on the environment allowlist (secrets.env_allow)".into())
            }
            None => {}
        }
        Err(SecretError::NotFound {
            reference: reference.clone(),
            hint: if places.is_empty() {
                String::new()
            } else {
                format!(" (looked for {})", places.join(", "))
            },
        })
    }
}

/// A mutable in-memory store, for tests and for embedding hosts that manage secrets themselves.
#[derive(Default)]
pub struct InMemorySecretResolver {
    values: RwLock<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl InMemorySecretResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, reference: &SecretRef, value: impl Into<Vec<u8>>) {
        self.values
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(reference.name().to_owned(), Zeroizing::new(value.into()));
    }

    pub fn remove(&self, reference: &SecretRef) {
        self.values
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(reference.name());
    }
}

impl fmt::Debug for InMemorySecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let values = self.values.read().unwrap_or_else(|p| p.into_inner());
        let mut names: Vec<&String> = values.keys().collect();
        names.sort();
        f.debug_struct("InMemorySecretResolver")
            .field("names", &names)
            .finish()
    }
}

#[async_trait]
impl SecretResolver for InMemorySecretResolver {
    async fn resolve(&self, reference: &SecretRef) -> Result<SecretBytes, SecretError> {
        let bytes = {
            let values = self.values.read().unwrap_or_else(|p| p.into_inner());
            values.get(reference.name()).map(|v| v.to_vec())
        };
        match bytes {
            Some(b) => check_value(reference, b),
            None => Err(SecretError::NotFound {
                reference: reference.clone(),
                hint: String::new(),
            }),
        }
    }
}

/// Checks an environment prefix: non-empty, `[A-Z0-9_]`, at most 64 characters.
pub fn valid_env_prefix(prefix: &str) -> Result<(), &'static str> {
    if prefix.is_empty() {
        return Err(
            "must not be empty: an empty prefix would expose the whole process environment",
        );
    }
    if prefix.len() > 64
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("must be 1-64 characters of A-Z, 0-9 and _");
    }
    Ok(())
}

/// One grant: which consumers may receive a secret, and the destinations it may be sent to.
///
/// ```yaml
/// secrets:
///   grants:
///     - secret: secret://secops-slack-bot
///       consumers: [output:secops-slack]
///       destinations: [https://slack.com]
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Secret grant")]
pub struct SecretGrant {
    /// The secret this grant covers.
    #[schemars(title = "Secret")]
    pub secret: SecretRef,
    /// Components allowed to use it, written kind:id (for example output:secops-slack,
    /// source:infra-metrics, inference-provider:datacentre).
    #[schemars(
        title = "Consumers",
        length(min = 1),
        inner(regex(pattern = r"^[a-z][a-z0-9-]{0,31}:[a-z0-9_-]{1,64}$"))
    )]
    pub consumers: Vec<String>,
    /// Origins the value may be sent to: scheme://host[:port], no path, no credentials (the
    /// port defaults to the scheme's). Non-HTTP transports are written transport://host:port.
    #[serde(default)]
    #[schemars(title = "Destinations")]
    pub destinations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledGrant {
    consumers: std::collections::BTreeSet<String>,
    destinations: std::collections::BTreeSet<String>,
}

/// Validated grants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretGrants {
    by_secret: std::collections::BTreeMap<String, Vec<CompiledGrant>>,
}

fn valid_consumer(c: &str) -> bool {
    let Some((kind, id)) = c.split_once(':') else {
        return false;
    };
    let kb = kind.as_bytes();
    !kb.is_empty()
        && kb.len() <= 32
        && kb[0].is_ascii_lowercase()
        && kb
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl SecretGrants {
    /// Validates grants; errors name `secrets.grants[i].<field>` and never echo a URL.
    pub fn from_config(grants: &[SecretGrant]) -> Result<Self, crate::config::ConfigError> {
        let mut by_secret: std::collections::BTreeMap<String, Vec<CompiledGrant>> =
            std::collections::BTreeMap::new();
        for (i, g) in grants.iter().enumerate() {
            let err = |field: &str, msg: String| {
                crate::config::ConfigError::new("secrets", format!("grants[{i}].{field}"), msg)
            };
            if g.consumers.is_empty() {
                return Err(err("consumers", "must name at least one consumer".into()));
            }
            if let Some(bad) = g.consumers.iter().find(|c| !valid_consumer(c)) {
                return Err(err(
                    "consumers",
                    format!(
                        "{:?} is not kind:id (for example output:secops-slack)",
                        bad.chars().take(80).collect::<String>()
                    ),
                ));
            }
            let mut destinations = std::collections::BTreeSet::new();
            for (j, d) in g.destinations.iter().enumerate() {
                let origin = crate::egress::normalize_origin(d)
                    .map_err(|m| err(&format!("destinations[{j}]"), m.to_owned()))?;
                destinations.insert(origin);
            }
            by_secret
                .entry(g.secret.name().to_owned())
                .or_default()
                .push(CompiledGrant {
                    consumers: g.consumers.iter().cloned().collect(),
                    destinations,
                });
        }
        Ok(Self { by_secret })
    }

    /// Whether `use_` may receive `reference`.
    pub fn check(&self, reference: &SecretRef, use_: &SecretUse) -> Result<(), SecretError> {
        let consumer = use_.consumer();
        let allowed = self.by_secret.get(reference.name()).is_some_and(|grants| {
            grants.iter().any(|g| {
                g.consumers.contains(&consumer)
                    && match &use_.destination {
                        None => true,
                        Some(d) => g.destinations.contains(d),
                    }
            })
        });
        if allowed {
            Ok(())
        } else {
            Err(SecretError::NotPermitted {
                reference: reference.clone(),
                reason: format!(
                    "is not granted to {consumer}{} (secrets.grants)",
                    use_.destination
                        .as_deref()
                        .map(|d| format!(" for {d}"))
                        .unwrap_or_default()
                ),
            })
        }
    }
}

pub struct BoundSecretResolver {
    inner: std::sync::Arc<dyn SecretResolver>,
    grants: SecretGrants,
}

impl fmt::Debug for BoundSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundSecretResolver")
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

impl BoundSecretResolver {
    pub fn new(inner: std::sync::Arc<dyn SecretResolver>, grants: SecretGrants) -> Self {
        Self { inner, grants }
    }
}

#[async_trait]
impl SecretResolver for BoundSecretResolver {
    async fn resolve(&self, reference: &SecretRef) -> Result<SecretBytes, SecretError> {
        Err(SecretError::NotPermitted {
            reference: reference.clone(),
            reason: "was requested without declaring a consumer and destination".into(),
        })
    }

    async fn resolve_for(
        &self,
        reference: &SecretRef,
        use_: &SecretUse,
    ) -> Result<SecretBytes, SecretError> {
        self.grants.check(reference, use_)?;
        self.inner.resolve_for(reference, use_).await
    }
}

/// The `secrets` configuration section: where values come from and who may use them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Secrets")]
pub struct SecretStoreConfig {
    /// Directory holding one file per secret (file name = secret name). Files must resolve,
    /// after following links, to a path inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Secrets directory")]
    pub directory: Option<PathBuf>,
    /// Prefix of environment variables holding secrets (A-Z, 0-9, _; not empty). Omit to
    /// disable the environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(title = "Environment prefix", regex(pattern = r"^[A-Z0-9_]{1,64}$"))]
    pub env_prefix: Option<String>,
    /// The only secrets that may be read from the environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(title = "Environment allowlist")]
    pub env_allow: Vec<SecretRef>,
    /// Which consumers and destinations may receive each secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(title = "Grants")]
    pub grants: Vec<SecretGrant>,
}

impl SecretStoreConfig {
    /// Validates the section and builds the binding resolver over a file/environment store.
    pub fn build(&self) -> Result<BoundSecretResolver, crate::config::ConfigError> {
        if let Some(p) = &self.env_prefix {
            valid_env_prefix(p)
                .map_err(|m| crate::config::ConfigError::new("secrets", "env_prefix", m))?;
        }
        if !self.env_allow.is_empty() && self.env_prefix.is_none() {
            return Err(crate::config::ConfigError::new(
                "secrets",
                "env_allow",
                "needs env_prefix",
            ));
        }
        let grants = SecretGrants::from_config(&self.grants)?;
        let mut store = EnvFileSecretResolver::new()
            .with_env_prefix(self.env_prefix.clone())
            .with_env_allowlist(self.env_allow.iter().cloned());
        if let Some(d) = &self.directory {
            store = store.with_directory(d.clone());
        }
        Ok(BoundSecretResolver::new(std::sync::Arc::new(store), grants))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rejects_references() {
        let r = SecretRef::parse("secret://hook-key.v2").unwrap();
        assert_eq!(r.name(), "hook-key.v2");
        assert_eq!(r.to_string(), "secret://hook-key.v2");
        for bad in [
            "hook-key",
            "secret://",
            "secret://../etc/passwd",
            "secret://a/b",
            "secret://UPPER",
            "secret://.hidden",
            "secret://a..b",
        ] {
            let e = SecretRef::parse(bad).unwrap_err();
            // The error never echoes the input (it might be a pasted secret).
            if bad != "secret://" {
                assert!(!e.to_string().contains(bad), "{e}");
            }
        }
    }

    #[test]
    fn env_var_mapping() {
        let r = SecretRef::parse("secret://hook-key.v2").unwrap();
        assert_eq!(
            EnvFileSecretResolver::new()
                .with_env_allowlist([r.clone()])
                .env_var_name(&r)
                .as_deref(),
            Some("SFD_SECRET_HOOK_KEY_V2")
        );
        assert_eq!(EnvFileSecretResolver::new().env_var_name(&r), None);
        assert_eq!(
            EnvFileSecretResolver::new()
                .with_env_prefix(Some(String::new()))
                .with_env_allowlist([r.clone()])
                .env_var_name(&r),
            None
        );
    }

    #[tokio::test]
    async fn file_directory_resolution_strips_one_newline() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hook"), b"s3cr3t-value\n").unwrap();
        let resolver = EnvFileSecretResolver::new()
            .with_env_prefix(None)
            .with_directory(dir.path());
        let v = resolver
            .resolve(&SecretRef::parse("secret://hook").unwrap())
            .await
            .unwrap();
        assert_eq!(v.expose(), b"s3cr3t-value");
        assert_eq!(format!("{v:?}"), "SecretBytes(<redacted>)");

        let missing = resolver
            .resolve(&SecretRef::parse("secret://nope").unwrap())
            .await
            .unwrap_err();
        assert!(!missing.is_retryable());
        assert!(missing.to_string().contains("secret://nope"));

        std::fs::write(dir.path().join("empty"), b"\n").unwrap();
        let empty = resolver
            .resolve(&SecretRef::parse("secret://empty").unwrap())
            .await
            .unwrap_err();
        assert!(matches!(empty, SecretError::Invalid { .. }));
    }

    #[tokio::test]
    async fn in_memory_debug_lists_names_only() {
        let r = InMemorySecretResolver::new();
        let key = SecretRef::parse("secret://k").unwrap();
        r.insert(&key, "super-secret-material");
        let dbg = format!("{r:?}");
        assert!(dbg.contains("\"k\""));
        assert!(!dbg.contains("super-secret-material"));
        assert_eq!(
            r.resolve(&key).await.unwrap().expose(),
            b"super-secret-material"
        );
    }
}
