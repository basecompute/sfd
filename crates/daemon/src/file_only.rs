//! Settings taken from the configuration FILE only.

use std::path::PathBuf;

use serde_json::Value;

use crate::config::DaemonConfig;

/// The configuration file's file-only settings besides `secrets` (which travel as `file_secrets`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct FileOnly {
    pub workers: Vec<sfd_worker::WorkerConfig>,
    pub worker_detectors: Vec<crate::workers::WorkerDetectorConfig>,
    pub packs_directory: Option<PathBuf>,
}

impl FileOnly {
    /// The file-only settings of the loaded configuration file.
    pub(crate) fn from_file(file: &DaemonConfig) -> Self {
        Self {
            workers: file.workers.clone(),
            worker_detectors: file.worker_detectors.clone(),
            packs_directory: file.packs.as_ref().map(|p| p.directory.clone()),
        }
    }

    /// Replaces `config`'s file-only settings with the file's.
    pub(crate) fn apply(&self, config: &mut DaemonConfig) {
        if config.workers != self.workers || config.worker_detectors != self.worker_detectors {
            tracing::warn!(
                "the active revision's workers / worker_detectors differ from the configuration \
                 file's; running the file's (they are configured only in the file)"
            );
        }
        config.workers = self.workers.clone();
        config.worker_detectors = self.worker_detectors.clone();
        match (&mut config.packs, &self.packs_directory) {
            (Some(p), Some(dir)) => {
                if p.directory != *dir {
                    tracing::warn!(
                        revision = %p.directory.display(),
                        file = %dir.display(),
                        "the active revision's packs.directory differs from the configuration \
                         file's; loading packs from the file's (it is configured only in the file)"
                    );
                }
                p.directory = dir.clone();
            }
            (packs @ Some(_), None) => {
                tracing::warn!(
                    "the active revision has a packs section but the configuration file has \
                     none; running without packs (packs.directory is configured only in the file)"
                );
                *packs = None;
            }
            (None, _) => {}
        }
    }
}

/// The file-only settings, as `(document path, what the message names)`.
pub(crate) const FILE_ONLY: &[(&str, &str)] = &[
    ("secrets", "secrets (directory, env_allow, grants)"),
    ("workers", "workers (worker commands)"),
    (
        "worker_detectors",
        "worker_detectors (sources, kinds, rules)",
    ),
    ("packs.directory", "packs.directory"),
];

fn present(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => true,
    })
}

fn packs_directory(doc: &Value) -> Option<Value> {
    match doc.get("packs")? {
        Value::Null => None,
        Value::Array(_) => Some(Value::from(
            crate::sections::default_packs_dir().display().to_string(),
        )),
        v => Some(v.get("directory").cloned().unwrap_or_else(|| {
            Value::from(crate::sections::default_packs_dir().display().to_string())
        })),
    }
}

/// The file-only settings `proposed` changes relative to `current` (whole documents, as committed).
pub(crate) fn api_changes(proposed: &Value, current: &Value) -> Vec<(&'static str, &'static str)> {
    FILE_ONLY
        .iter()
        .copied()
        .filter(|(path, _)| match *path {
            "packs.directory" => {
                let p = packs_directory(proposed);
                p.is_some() && p != packs_directory(current)
            }
            key => present(proposed.get(key)) != present(current.get(key)),
        })
        .collect()
}

/// The message of a refused file-only change.
pub(crate) fn message(what: &str) -> String {
    format!(
        "{what} is configured only in the configuration file; edit the file, then `sfd config \
         adopt-file` and restart"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_only_changes_are_listed() {
        let cur = json!({"secrets": {"directory": "/s"}, "packs": {"directory": "/p", "enabled": []},
            "workers": [{"detector_id": "a", "command": "/x"}]});
        assert!(api_changes(&cur, &cur).is_empty());
        let mut p = cur.clone();
        p["workers"] = json!([]);
        assert_eq!(api_changes(&p, &cur), [FILE_ONLY[1]]);
        let mut p = cur.clone();
        p["worker_detectors"] = json!([{"detector_id": "a"}]);
        assert_eq!(api_changes(&p, &cur), [FILE_ONLY[2]]);
        let mut p = cur.clone();
        p["packs"]["directory"] = json!("/etc");
        assert_eq!(api_changes(&p, &cur), [FILE_ONLY[3]]);
        let mut p = cur.clone();
        p["packs"] = json!([{"id": "x"}]);
        assert_eq!(api_changes(&p, &cur), [FILE_ONLY[3]]);
        let mut p = cur.clone();
        p.as_object_mut().unwrap().remove("packs");
        assert!(api_changes(&p, &cur).is_empty());
        let mut p = cur.clone();
        p["packs"]["enabled"] = json!([{"id": "x"}]);
        assert!(api_changes(&p, &cur).is_empty());
        let mut c2 = cur.clone();
        c2.as_object_mut().unwrap().remove("packs");
        assert_eq!(api_changes(&cur, &c2), [FILE_ONLY[3]]);
    }
}
