//! Free disk space under the data directory (`state.disk_space`; health kind `store.disk_space`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// `state.disk_space`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiskSpaceConfig {
    pub warning_below_bytes: u64,
    pub critical_below_bytes: u64,
}

impl Default for DiskSpaceConfig {
    fn default() -> Self {
        Self {
            warning_below_bytes: 5 * 1024 * 1024 * 1024,
            critical_below_bytes: 1024 * 1024 * 1024,
        }
    }
}

impl DiskSpaceConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Vec<String> {
        if self.warning_below_bytes < self.critical_below_bytes {
            vec![
                "state.disk_space: warning_below_bytes must be at least critical_below_bytes"
                    .into(),
            ]
        } else {
            Vec::new()
        }
    }
}

/// Free bytes available to this user on the volume of a path (`None`: unknown).
pub type FreeSpaceProbe = Arc<dyn Fn(&Path) -> Option<u64> + Send + Sync>;

/// The system probe: `statvfs`, blocks available to unprivileged users.
pub fn system_probe() -> FreeSpaceProbe {
    Arc::new(|p: &Path| {
        let s = nix::sys::statvfs::statvfs(p).ok()?;
        #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
        let free = u64::from(s.blocks_available()).saturating_mul(s.fragment_size() as u64);
        Some(free)
    })
}

/// The disk check health runs.
#[derive(Clone)]
pub struct DiskCheck {
    pub path: PathBuf,
    pub config: DiskSpaceConfig,
    pub probe: FreeSpaceProbe,
}

impl DiskCheck {
    pub fn free(&self) -> Option<u64> {
        (self.probe)(&self.path)
    }
}

/// `bytes` as `12.3 GiB`.
pub fn human(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.0} MiB", bytes as f64 / MIB)
    }
}

/// Whether an error text is the event stream (JetStream) refusing a write for lack of storage.
pub fn is_stream_out_of_storage(e: &str) -> bool {
    e.contains("insufficient storage") || e.contains("error code 10047")
}

/// The startup refusal, when free space is below the critical floor.
pub fn startup_check(c: &DiskCheck) -> Result<(), String> {
    match c.free() {
        Some(free) if free < c.config.critical_below_bytes => Err(format!(
            "only {} free under the data directory {} (state.disk_space.critical_below_bytes \
             is {}): the state database and the event stream would refuse writes. Free space \
             on that volume, or lower the floor",
            human(free),
            c.path.display(),
            human(c.config.critical_below_bytes)
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jetstream_out_of_storage_is_recognised() {
        let e = "ingestion unavailable: transport error: jetstream error: insufficient storage \
                 resources available (code 500, error code 10047)";
        assert!(is_stream_out_of_storage(e));
        assert!(!is_stream_out_of_storage(
            "ingestion unavailable: connection refused"
        ));
    }

    #[test]
    fn floors() {
        let c = DiskCheck {
            path: "/x".into(),
            config: DiskSpaceConfig::default(),
            probe: Arc::new(|_: &Path| Some(100 * 1024 * 1024)),
        };
        let e = startup_check(&c).unwrap_err();
        assert!(e.contains("only 100 MiB free"), "{e}");
        let ok = DiskCheck {
            probe: Arc::new(|_: &Path| None),
            ..c
        };
        assert!(
            startup_check(&ok).is_ok(),
            "unknown free space never refuses"
        );
        assert!(
            !DiskSpaceConfig {
                warning_below_bytes: 1,
                critical_below_bytes: 2
            }
            .validate()
            .is_empty()
        );
    }
}
