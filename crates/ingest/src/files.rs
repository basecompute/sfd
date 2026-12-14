use std::io::Read;
use std::path::Path;

/// The largest configuration file read (a CA bundle is tens of KiB).
pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) fn read_bounded(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let bad = |m: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, m);
    if !std::fs::metadata(path)?.is_file() {
        return Err(bad("not a regular file".into()));
    }
    let f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(bad("not a regular file".into()));
    }
    if meta.len() > max {
        return Err(bad(format!("larger than {max} bytes")));
    }
    let mut out = Vec::new();
    f.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(bad(format!("larger than {max} bytes")));
    }
    Ok(out)
}

/// [`read_bounded`] with [`MAX_CONFIG_FILE_BYTES`].
pub(crate) fn read_config_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_bounded(path, MAX_CONFIG_FILE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn devices_and_large_files_are_refused() {
        assert!(read_config_file(Path::new("/dev/zero")).is_err());
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.pem");
        std::fs::write(&p, vec![b'a'; 2048]).unwrap();
        assert!(read_bounded(&p, 1024).is_err());
        assert_eq!(read_bounded(&p, 4096).unwrap().len(), 2048);
        assert!(read_config_file(dir.path()).is_err());
    }
}
