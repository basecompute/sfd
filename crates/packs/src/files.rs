//! Reading a pack directory safely, and the pack content hash.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{ErrorKind, PackError, PackErrors};

/// Top-level directories a pack may contain.
pub const PACK_DIRS: &[&str] = &[
    "schemas",
    "detectors",
    "correlations",
    "monitors",
    "policies",
    "fixtures",
    "evaluations",
    "investigators",
    "prompts",
];

/// Allowed file extensions (data only).
pub const ALLOWED_EXTENSIONS: &[&str] = &["yaml", "yml", "json", "jsonl", "md"];

/// Extensions allowed under `prompts/` (plain text only).
pub const PROMPT_EXTENSIONS: &[&str] = &["txt", "md"];

/// Size and count limits for one pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
    pub max_document_bytes: u64,
    pub max_yaml_nodes: u64,
    pub max_yaml_depth: usize,
}

impl Default for LoadLimits {
    fn default() -> Self {
        Self {
            max_files: 1024,
            max_file_bytes: 16 * 1024 * 1024,
            max_total_bytes: 128 * 1024 * 1024,
            max_depth: 4,
            max_document_bytes: 1024 * 1024,
            max_yaml_nodes: 100_000,
            max_yaml_depth: 64,
        }
    }
}

/// The files of a pack, in memory, keyed by `/`-separated relative path (sorted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFiles {
    root: PathBuf,
    files: BTreeMap<String, String>,
    scope: ReadScope,
}

/// What a read takes from the pack directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadScope {
    #[default]
    Full,
    Runtime,
}

/// Top-level directories that hold evaluation material only.
pub const EVALUATION_DIRS: &[&str] = &["fixtures", "evaluations"];

fn is_evaluation_material(path: &str) -> bool {
    EVALUATION_DIRS
        .iter()
        .any(|d| path.strip_prefix(d).is_some_and(|r| r.starts_with('/')))
}

fn is_structured(path: &str) -> bool {
    [".yaml", ".yml", ".json"].iter().any(|e| path.ends_with(e))
}

fn check_document(path: &str, content: &str, limits: &LoadLimits) -> Result<(), PackError> {
    if !is_structured(path) {
        return Ok(());
    }
    if content.len() as u64 > limits.max_document_bytes {
        return Err(PackError::new(
            ErrorKind::Limit,
            format!(
                "document is {} bytes, more than the limit of {} for a structured pack file",
                content.len(),
                limits.max_document_bytes
            ),
        )
        .in_file(path));
    }
    crate::yaml::check_bounds(path, content, limits.max_yaml_nodes, limits.max_yaml_depth)
}

fn path_err(file: &str, msg: impl Into<String>) -> PackError {
    PackError::new(ErrorKind::Path, msg).in_file(file)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl PackFiles {
    /// Reads a pack directory, evaluation material included.
    pub fn read(root: &Path, limits: &LoadLimits) -> Result<Self, PackErrors> {
        Self::read_scoped(root, limits, ReadScope::Full)
    }

    /// Reads a pack directory, taking what `scope` says.
    pub fn read_scoped(
        root: &Path,
        limits: &LoadLimits,
        scope: ReadScope,
    ) -> Result<Self, PackErrors> {
        let meta = std::fs::symlink_metadata(root).map_err(|e| {
            PackError::new(
                ErrorKind::Io,
                format!("cannot read pack directory {}: {e}", root.display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(path_err(".", "the pack root is a symlink").into());
        }
        if !meta.is_dir() {
            return Err(path_err(".", "the pack root is not a directory").into());
        }
        let mut out = Self {
            root: root.to_path_buf(),
            files: BTreeMap::new(),
            scope,
        };
        let mut errors = Vec::new();
        let mut total = 0u64;
        out.walk(root, "", limits, &mut total, &mut errors);
        if !out.files.contains_key("manifest.yaml") && errors.is_empty() {
            errors.push(path_err("manifest.yaml", "the pack has no manifest.yaml"));
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(PackErrors(errors))
        }
    }

    /// Builds a pack from in-memory files (tests, API uploads).
    pub fn from_memory(
        root: impl Into<PathBuf>,
        files: impl IntoIterator<Item = (String, String)>,
        limits: &LoadLimits,
    ) -> Result<Self, PackErrors> {
        let mut out = Self {
            root: root.into(),
            files: BTreeMap::new(),
            scope: ReadScope::Full,
        };
        let mut errors = Vec::new();
        let mut total = 0u64;
        for (path, content) in files {
            if let Err(e) = check_relative(&path) {
                errors.push(path_err(&path, e));
                continue;
            }
            let parts: Vec<&str> = path.split('/').collect();
            if let Err(e) = check_entry_names(&parts, limits) {
                errors.push(path_err(&path, e));
                continue;
            }
            if content.len() as u64 > limits.max_file_bytes {
                errors.push(
                    PackError::new(
                        ErrorKind::Limit,
                        format!(
                            "file is {} bytes, more than the limit of {}",
                            content.len(),
                            limits.max_file_bytes
                        ),
                    )
                    .in_file(&path),
                );
                continue;
            }
            if let Err(e) = check_document(&path, &content, limits) {
                errors.push(e);
                continue;
            }
            total += content.len() as u64;
            out.files.insert(path, content);
        }
        if out.files.len() > limits.max_files {
            errors.push(PackError::new(
                ErrorKind::Limit,
                format!("more than {} files", limits.max_files),
            ));
        }
        if total > limits.max_total_bytes {
            errors.push(PackError::new(
                ErrorKind::Limit,
                format!("more than {} bytes in total", limits.max_total_bytes),
            ));
        }
        if !out.files.contains_key("manifest.yaml") {
            errors.push(path_err("manifest.yaml", "the pack has no manifest.yaml"));
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(PackErrors(errors))
        }
    }

    fn walk(
        &mut self,
        dir: &Path,
        rel: &str,
        limits: &LoadLimits,
        total: &mut u64,
        errors: &mut Vec<PackError>,
    ) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                errors.push(
                    PackError::new(ErrorKind::Io, format!("cannot list directory: {e}"))
                        .in_file(if rel.is_empty() { "." } else { rel }),
                );
                return;
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            match entry {
                Ok(e) => names.push(e.file_name()),
                Err(e) => errors.push(
                    PackError::new(ErrorKind::Io, format!("cannot list directory: {e}"))
                        .in_file(if rel.is_empty() { "." } else { rel }),
                ),
            }
        }
        names.sort();
        for os_name in names {
            let Some(name) = os_name.to_str().map(str::to_owned) else {
                errors.push(path_err(
                    rel,
                    format!("file name {os_name:?} is not valid UTF-8"),
                ));
                continue;
            };
            let rel_path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if rel.is_empty()
                && self.scope == ReadScope::Runtime
                && EVALUATION_DIRS.contains(&name.as_str())
            {
                continue;
            }
            let full = dir.join(&name);
            let meta = match std::fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(
                        PackError::new(ErrorKind::Io, format!("cannot inspect: {e}"))
                            .in_file(&rel_path),
                    );
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                errors.push(path_err(
                    &rel_path,
                    "symlinks are not allowed in a pack (a link could point outside the pack root)",
                ));
                continue;
            }
            let parts: Vec<&str> = rel_path.split('/').collect();
            if meta.is_dir() {
                if let Err(e) = check_dir_names(&parts, limits) {
                    errors.push(path_err(&rel_path, e));
                    continue;
                }
                self.walk(&full, &rel_path, limits, total, errors);
                continue;
            }
            if !meta.is_file() {
                errors.push(path_err(&rel_path, "only regular files are allowed"));
                continue;
            }
            if let Err(e) = check_entry_names(&parts, limits) {
                errors.push(path_err(&rel_path, e));
                continue;
            }
            if self.files.len() >= limits.max_files {
                errors.push(
                    PackError::new(
                        ErrorKind::Limit,
                        format!("more than {} files in the pack", limits.max_files),
                    )
                    .in_file(&rel_path),
                );
                return;
            }
            if meta.len() > limits.max_file_bytes {
                errors.push(
                    PackError::new(
                        ErrorKind::Limit,
                        format!(
                            "file is {} bytes, more than the limit of {}",
                            meta.len(),
                            limits.max_file_bytes
                        ),
                    )
                    .in_file(&rel_path),
                );
                continue;
            }
            *total += meta.len();
            if *total > limits.max_total_bytes {
                errors.push(
                    PackError::new(
                        ErrorKind::Limit,
                        format!("pack exceeds {} bytes in total", limits.max_total_bytes),
                    )
                    .in_file(&rel_path),
                );
                return;
            }
            match read_checked(&full, &meta, limits.max_file_bytes) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(s) => match check_document(&rel_path, &s, limits) {
                        Ok(()) => {
                            self.files.insert(rel_path, s);
                        }
                        Err(e) => errors.push(e),
                    },
                    Err(_) => errors.push(
                        PackError::new(ErrorKind::Syntax, "file is not valid UTF-8")
                            .in_file(&rel_path),
                    ),
                },
                Err(e) => errors.push(e.in_file(&rel_path)),
            }
        }
    }

    /// The directory the pack was read from (for messages only).
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn get(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }

    /// All files, in path order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.files.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Files directly inside top-level directory `dir` with one of `exts`, in path order.
    pub fn in_dir<'a>(
        &'a self,
        dir: &'a str,
        exts: &'a [&'a str],
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.iter().filter(move |(p, _)| {
            p.strip_prefix(dir)
                .and_then(|r| r.strip_prefix('/'))
                .is_some_and(|r| !r.contains('/') && exts.iter().any(|e| r.ends_with(e)))
        })
    }

    pub fn resolve(&self, from_dir: &str, reference: &str) -> Result<(String, &str), String> {
        check_relative(reference)?;
        let full = format!("{from_dir}/{reference}");
        match self.files.get(&full) {
            Some(c) => Ok((full, c.as_str())),
            None => Err(format!("{reference:?} does not exist in {from_dir}/")),
        }
    }

    pub fn resolve_document(
        &self,
        from_dir: &str,
        reference: &str,
    ) -> Result<(String, &str), String> {
        if !is_structured(reference) {
            return Err(format!(
                "{reference:?} is not a structured document (.yaml, .yml or .json)"
            ));
        }
        self.resolve(from_dir, reference)
    }

    /// What this read took (see [`ReadScope`]).
    pub fn scope(&self) -> ReadScope {
        self.scope
    }

    /// The content hash (module docs).
    pub fn content_hash(&self) -> String {
        let mut h = Sha256::new();
        let field = |h: &mut Sha256, b: &[u8]| {
            h.update((b.len() as u64).to_be_bytes());
            h.update(b);
        };
        field(&mut h, b"sfd.pack.v1");
        for (path, content) in self
            .files
            .iter()
            .filter(|(p, _)| !is_evaluation_material(p))
        {
            field(&mut h, path.as_bytes());
            field(&mut h, normalise_line_endings(content).as_bytes());
        }
        format!("sha256:{}", hex::encode(h.finalize()))
    }
}

/// CRLF and lone CR become LF.
pub fn normalise_line_endings(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\r') {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(s.replace("\r\n", "\n").replace('\r', "\n"))
}

pub fn check_relative(p: &str) -> Result<(), String> {
    if p.is_empty() {
        return Err("empty path".into());
    }
    if p.starts_with('/') || p.contains('\\') || p.contains(':') {
        return Err(format!(
            "path {p:?} must be relative and `/`-separated (no absolute, drive or `\\` paths)"
        ));
    }
    for seg in p.split('/') {
        if seg == ".." {
            return Err(format!("path {p:?} must not contain `..`"));
        }
        if !valid_name(seg) {
            return Err(format!(
                "path {p:?} has a segment {seg:?} that is not allowed (hidden, or outside [A-Za-z0-9._-])"
            ));
        }
    }
    Ok(())
}

fn check_dir_names(parts: &[&str], limits: &LoadLimits) -> Result<(), String> {
    for p in parts {
        if !valid_name(p) {
            return Err(format!(
                "entry name {p:?} is not allowed (hidden or outside [A-Za-z0-9._-])"
            ));
        }
    }
    if !PACK_DIRS.contains(&parts[0]) {
        return Err(format!(
            "unknown top-level directory {:?}; allowed: {}",
            parts[0],
            PACK_DIRS.join(", ")
        ));
    }
    if parts.len() > limits.max_depth {
        return Err(format!(
            "directory nesting deeper than {} levels",
            limits.max_depth
        ));
    }
    Ok(())
}

fn check_entry_names(parts: &[&str], limits: &LoadLimits) -> Result<(), String> {
    for p in parts {
        if !valid_name(p) {
            return Err(format!(
                "entry name {p:?} is not allowed (hidden or outside [A-Za-z0-9._-])"
            ));
        }
    }
    if parts.len() == 1 {
        return match parts[0] {
            "manifest.yaml" | "README.md" => Ok(()),
            other => Err(format!(
                "unknown top-level file {other:?}; only manifest.yaml and README.md are allowed at the root"
            )),
        };
    }
    if !PACK_DIRS.contains(&parts[0]) {
        return Err(format!(
            "unknown top-level directory {:?}; allowed: {}",
            parts[0],
            PACK_DIRS.join(", ")
        ));
    }
    if parts.len() - 1 > limits.max_depth {
        return Err(format!("nested deeper than {} levels", limits.max_depth));
    }
    let name = parts[parts.len() - 1];
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if parts[0] == "prompts" {
        if !PROMPT_EXTENSIONS.contains(&ext) {
            return Err(format!(
                "file type {ext:?} is not allowed in prompts/; prompts are plain text ({})",
                PROMPT_EXTENSIONS.join(", ")
            ));
        }
        return Ok(());
    }
    if !ALLOWED_EXTENSIONS.contains(&ext) {
        return Err(format!(
            "file type {ext:?} is not allowed; a pack contains only data files ({})",
            ALLOWED_EXTENSIONS.join(", ")
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.is_file() == b.is_file()
}

fn read_checked(
    path: &Path,
    inspected: &std::fs::Metadata,
    max: u64,
) -> Result<Vec<u8>, PackError> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| PackError::new(ErrorKind::Io, format!("cannot open: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| PackError::new(ErrorKind::Io, format!("cannot inspect: {e}")))?;
    if !opened.is_file() || !same_file(inspected, &opened) {
        return Err(PackError::new(
            ErrorKind::Path,
            "file changed while the pack was being read (replaced or linked)",
        ));
    }
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| PackError::new(ErrorKind::Io, format!("cannot read: {e}")))?;
    if buf.len() as u64 > max {
        return Err(PackError::new(
            ErrorKind::Limit,
            format!("file grew beyond the limit of {max} bytes while being read"),
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths() {
        assert!(check_relative("a/b.jsonl").is_ok());
        assert!(check_relative("../x").is_err());
        assert!(check_relative("a/../../x").is_err());
        assert!(check_relative("/etc/passwd").is_err());
        assert!(check_relative("a\\b").is_err());
        assert!(check_relative("C:/x").is_err());
        assert!(check_relative(".hidden").is_err());
        assert!(check_relative("a//b").is_err());
    }

    #[test]
    fn line_endings() {
        assert_eq!(normalise_line_endings("a\r\nb\rc\n"), "a\nb\nc\n");
    }
}
