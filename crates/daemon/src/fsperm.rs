//! File modes for everything the daemon writes.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Sets the process umask to 077 (files 0600, directories 0700 by default).
pub fn restrict_umask() {
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
}

/// Writes `bytes` to `path`, created (or truncated) with mode 0600, its parent created 0700.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(bytes)
}

/// What [`prepare_data_dir`] repaired.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Repairs {
    pub files: u64,
    pub directories: u64,
}

pub fn prepare_data_dir(dir: &Path, allow_insecure: bool) -> Result<Repairs, String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        // Follow it once: the target is what must be private.
        return prepare_data_dir(
            &std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?,
            allow_insecure,
        );
    }
    let me = nix::unistd::geteuid().as_raw();
    if meta.uid() != me && !allow_insecure {
        return Err(format!(
            "the data directory {} is owned by uid {}, not by this user (uid {me}): another \
             user could replace the state database. Fix its ownership, or set \
             state.allow_insecure_data_directory: true",
            dir.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 && !allow_insecure {
        return Err(format!(
            "the data directory {} is group or world writable (mode {:o}): another user could \
             replace the state database. Run `chmod 700 {}`, or set \
             state.allow_insecure_data_directory: true",
            dir.display(),
            meta.mode() & 0o7777,
            dir.display()
        ));
    }
    let mut repairs = Repairs::default();
    restrict_tree(dir, &mut repairs);
    Ok(repairs)
}

pub fn check_private_dir(dir: &Path, what: &str) -> Result<(), String> {
    let meta = match std::fs::metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{what} {}: {e}", dir.display())),
    };
    if !meta.is_dir() {
        return Err(format!("{what} {} is not a directory", dir.display()));
    }
    let me = nix::unistd::geteuid().as_raw();
    if meta.uid() != me {
        return Err(format!(
            "{what} {} is owned by uid {}, not by this user (uid {me}): another user could \
             plant or replace entries in it. Fix its ownership",
            dir.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{what} {} is group or world writable (mode {:o}): another user could plant or \
             replace entries in it. Run `chmod 700 {}`",
            dir.display(),
            meta.mode() & 0o7777,
            dir.display()
        ));
    }
    Ok(())
}

fn restrict_tree(path: &Path, repairs: &mut Repairs) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let mode = meta.mode() & 0o7777;
    if meta.is_dir() {
        if mode & 0o077 != 0
            && std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700 | 0o700))
                .is_ok()
        {
            repairs.directories += 1;
        }
        if let Ok(rd) = std::fs::read_dir(path) {
            for e in rd.flatten() {
                restrict_tree(&e.path(), repairs);
            }
        }
    } else if meta.is_file()
        && mode & 0o077 != 0
        && std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700)).is_ok()
    {
        repairs.files += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_directory_is_private_and_repaired() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("data");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.join("state.db"), b"x").unwrap();
        std::fs::set_permissions(dir.join("state.db"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::create_dir(dir.join("nats")).unwrap();
        std::fs::set_permissions(dir.join("nats"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = prepare_data_dir(&dir, false).unwrap();
        assert_eq!(
            r,
            Repairs {
                files: 1,
                directories: 2
            }
        );
        let m = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(m(&dir), 0o700);
        assert_eq!(m(&dir.join("state.db")), 0o600);
        assert_eq!(m(&dir.join("nats")), 0o700);
        // World writable: refused unless overridden.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = prepare_data_dir(&dir, false).unwrap_err();
        assert!(e.contains("world writable"), "{e}");
        prepare_data_dir(&dir, true).unwrap();
        let f = dir.join("setup-token");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&f, b"new").unwrap();
        assert_eq!(m(&f), 0o600);
    }
}
