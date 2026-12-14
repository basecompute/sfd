use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sfd_contracts::canonical::sha256_hex;
use sfd_contracts::{DetectorId, TenantId};
use sfd_state::{Db, KV_MAX_NAMESPACE_BYTES, KvExpect, KvState, StateError, WriteTx};

use crate::coverage::PluginKind;

/// Where the stage records every plugin namespace it has written.
pub const REGISTRY_NAMESPACE: &str = "sfd.intel.namespaces";

fn escape_version(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    for b in version.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
}

/// The state namespace of a plugin version.
pub fn plugin_namespace(kind: PluginKind, id: &DetectorId, version: &str) -> String {
    let base = format!("sfd.intel.{}/{id}/", kind.as_str());
    let escaped = escape_version(version);
    if base.len() + escaped.len() <= KV_MAX_NAMESPACE_BYTES && !escaped.is_empty() {
        format!("{base}{escaped}")
    } else {
        format!("{base}sha256:{}", &sha256_hex(version.as_bytes())[..32])
    }
}

/// State namespace of a detector version.
pub fn detector_namespace(id: &DetectorId, version: &str) -> String {
    plugin_namespace(PluginKind::Detector, id, version)
}

/// State namespace of a correlator version.
pub fn correlator_namespace(id: &DetectorId, version: &str) -> String {
    plugin_namespace(PluginKind::Correlator, id, version)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RegistryEntry {
    kind: PluginKind,
    id: DetectorId,
    version: String,
}

/// Records (or touches) a namespace after the plugin wrote to it in this transaction.
pub(crate) async fn touch(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    kind: PluginKind,
    id: &DetectorId,
    version: &str,
) -> Result<(), StateError> {
    let entry = RegistryEntry {
        kind,
        id: id.clone(),
        version: version.to_owned(),
    };
    let bytes = serde_json::to_vec(&entry).unwrap_or_default();
    KvState::put(
        tx,
        tenant,
        REGISTRY_NAMESPACE,
        namespace,
        &bytes,
        KvExpect::Any,
    )
    .await?;
    Ok(())
}

/// A plugin state namespace that no registered plugin version uses any more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanNamespace {
    pub namespace: String,
    pub kind: PluginKind,
    pub id: DetectorId,
    pub version: String,
    pub last_write: DateTime<Utc>,
    pub id_registered: bool,
    #[serde(default = "recorded_default")]
    pub recorded: bool,
}

fn recorded_default() -> bool {
    true
}

/// Rows read to estimate `last_write` of a namespace the registry does not know.
pub const MAX_UNRECORDED_SCAN_ROWS: usize = 10_000;

/// Parses a plugin namespace name: `sfd.intel.<detector|correlator>/<id>[/<version>]`.
pub fn parse_plugin_namespace(namespace: &str) -> Option<(PluginKind, DetectorId, String)> {
    let (kind, rest) = if let Some(r) = namespace.strip_prefix("sfd.intel.detector/") {
        (PluginKind::Detector, r)
    } else {
        (
            PluginKind::Correlator,
            namespace.strip_prefix("sfd.intel.correlator/")?,
        )
    };
    let (id, version) = match rest.split_once('/') {
        Some((id, v)) => (id, unescape_version(v)),
        None => (rest, String::new()),
    };
    Some((kind, DetectorId::new(id).ok()?, version))
}

fn unescape_version(v: &str) -> String {
    if v.starts_with("sha256:") {
        return v.to_owned();
    }
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_'
            && let Some(b) = v
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| v.to_owned())
}

async fn recorded<D: Db>(
    db: &mut D,
    tenant: &TenantId,
) -> Result<std::collections::BTreeMap<String, (RegistryEntry, DateTime<Utc>)>, StateError> {
    let mut out = std::collections::BTreeMap::new();
    let mut after: Option<String> = None;
    loop {
        let page =
            KvState::scan(db, tenant, REGISTRY_NAMESPACE, "", after.as_deref(), 1000).await?;
        for e in &page.entries {
            let entry: RegistryEntry = serde_json::from_slice(&e.value).map_err(|err| {
                StateError::Corrupt(format!("namespace registry entry {:?}: {err}", e.key))
            })?;
            out.insert(e.key.clone(), (entry, e.updated_at));
        }
        match page.next_after {
            Some(n) => after = Some(n),
            None => return Ok(out),
        }
    }
}

async fn latest_write<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    namespace: &str,
) -> Result<Option<DateTime<Utc>>, StateError> {
    let mut latest = None;
    let mut after: Option<String> = None;
    let mut seen = 0;
    loop {
        let page = KvState::scan(db, tenant, namespace, "", after.as_deref(), 1000).await?;
        for e in &page.entries {
            latest = Some(latest.map_or(e.updated_at, |l: DateTime<Utc>| l.max(e.updated_at)));
        }
        seen += page.entries.len();
        match page.next_after {
            Some(n) if seen < MAX_UNRECORDED_SCAN_ROWS => after = Some(n),
            _ => return Ok(latest),
        }
    }
}

async fn is_empty<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    namespace: &str,
) -> Result<bool, StateError> {
    Ok(KvState::scan(db, tenant, namespace, "", None, 1)
        .await?
        .entries
        .is_empty())
}

pub(crate) async fn list_orphans<D: Db>(
    db: &mut D,
    tenant: &TenantId,
    current: &[(PluginKind, &DetectorId, String)],
) -> Result<Vec<OrphanNamespace>, StateError> {
    let is_current = |ns: &str| current.iter().any(|(_, _, c)| c == ns);
    let id_registered =
        |kind: PluginKind, id: &DetectorId| current.iter().any(|(k, i, _)| *k == kind && *i == id);
    let registry = recorded(db, tenant).await?;
    let mut out = Vec::new();

    let mut seen = std::collections::BTreeSet::new();
    for prefix in ["sfd.intel.correlator/", "sfd.intel.detector/"] {
        let mut after: Option<String> = None;
        loop {
            let page = KvState::list_namespaces(db, tenant, prefix, after.as_deref(), 1000).await?;
            for ns in &page.namespaces {
                seen.insert(ns.clone());
                if is_current(ns) || is_empty(db, tenant, ns).await? {
                    continue;
                }
                if let Some((entry, last_write)) = registry.get(ns) {
                    out.push(OrphanNamespace {
                        namespace: ns.clone(),
                        id_registered: id_registered(entry.kind, &entry.id),
                        kind: entry.kind,
                        id: entry.id.clone(),
                        version: entry.version.clone(),
                        last_write: *last_write,
                        recorded: true,
                    });
                } else if let Some((kind, id, version)) = parse_plugin_namespace(ns)
                    && let Some(last_write) = latest_write(db, tenant, ns).await?
                {
                    out.push(OrphanNamespace {
                        namespace: ns.clone(),
                        id_registered: id_registered(kind, &id),
                        kind,
                        id,
                        version,
                        last_write,
                        recorded: false,
                    });
                }
            }
            match page.next_after {
                Some(n) => after = Some(n),
                None => break,
            }
        }
    }
    // Defensive: a recorded namespace the listing did not return (cannot happen while the store
    // lists every namespace ever written) is still reported.
    for (ns, (entry, last_write)) in &registry {
        if !seen.contains(ns) && !is_current(ns) && !is_empty(db, tenant, ns).await? {
            out.push(OrphanNamespace {
                namespace: ns.clone(),
                id_registered: id_registered(entry.kind, &entry.id),
                kind: entry.kind,
                id: entry.id.clone(),
                version: entry.version.clone(),
                last_write: *last_write,
                recorded: true,
            });
        }
    }
    out.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    Ok(out)
}

/// Result of one bounded [`crate::IntelStage::delete_orphan_namespace`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanDeletion {
    pub deleted: u64,
    pub done: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum OrphanError {
    #[error("namespace {0} belongs to a registered plugin version")]
    InUse(String),
    #[error("namespace {0} is not a plugin state namespace")]
    Unknown(String),
    #[error(transparent)]
    State(#[from] StateError),
}

pub(crate) async fn delete_orphan(
    tx: &mut WriteTx,
    tenant: &TenantId,
    namespace: &str,
    limit: u32,
) -> Result<OrphanDeletion, OrphanError> {
    let recorded = KvState::get(tx, tenant, REGISTRY_NAMESPACE, namespace)
        .await?
        .is_some();
    if !recorded && parse_plugin_namespace(namespace).is_none() {
        return Err(OrphanError::Unknown(namespace.to_owned()));
    }
    let limit = limit.clamp(1, 1000);
    let page = KvState::scan(tx, tenant, namespace, "", None, limit).await?;
    let mut deleted = 0;
    for e in &page.entries {
        if KvState::delete(tx, tenant, namespace, &e.key, KvExpect::Any).await? {
            deleted += 1;
        }
    }
    let done = page.next_after.is_none();
    if done && recorded {
        KvState::delete(tx, tenant, REGISTRY_NAMESPACE, namespace, KvExpect::Any).await?;
    }
    Ok(OrphanDeletion { deleted, done })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_map_into_the_namespace_alphabet() {
        let id = DetectorId::new("brute_force").unwrap();
        let ns = detector_namespace(&id, "1.2.0+cfg.3fa9c1d2e4b7");
        assert_eq!(
            ns,
            "sfd.intel.detector/brute_force/1.2.0_2bcfg.3fa9c1d2e4b7"
        );
        sfd_state::validate_namespace(&ns).unwrap();
        assert_ne!(
            detector_namespace(&id, "a_2b"),
            detector_namespace(&id, "a+")
        );
        assert_eq!(
            detector_namespace(&id, "A"),
            "sfd.intel.detector/brute_force/_41"
        );
        assert_ne!(detector_namespace(&id, "1"), correlator_namespace(&id, "1"));
        let long = "9".repeat(200);
        let ns = detector_namespace(&id, &long);
        assert!(ns.contains("/sha256:"), "{ns}");
        sfd_state::validate_namespace(&ns).unwrap();
        assert_ne!(ns, detector_namespace(&id, &"9".repeat(201)));
        let max_id = DetectorId::new("x".repeat(64)).unwrap();
        sfd_state::validate_namespace(&correlator_namespace(&max_id, "1.0.0+cfg.abc")).unwrap();
        assert_eq!(
            parse_plugin_namespace("sfd.intel.detector/brute_force/1.2.0_2bcfg.3fa9c1d2e4b7"),
            Some((
                PluginKind::Detector,
                id.clone(),
                "1.2.0+cfg.3fa9c1d2e4b7".into()
            ))
        );
        assert_eq!(
            parse_plugin_namespace(&correlator_namespace(&id, "A_b")),
            Some((PluginKind::Correlator, id.clone(), "A_b".into()))
        );
        assert_eq!(
            parse_plugin_namespace("sfd.intel.detector/brute_force"),
            Some((PluginKind::Detector, id.clone(), String::new()))
        );
        let hashed = detector_namespace(&id, &long);
        assert!(
            parse_plugin_namespace(&hashed)
                .unwrap()
                .2
                .starts_with("sha256:")
        );
        assert_eq!(parse_plugin_namespace("sfd.intel.coverage"), None);
        assert_eq!(parse_plugin_namespace("sfd.watermarks/x"), None);
        // Empty version cannot be registered, but still maps to a valid namespace.
        sfd_state::validate_namespace(&detector_namespace(&id, "")).unwrap();
    }
}
