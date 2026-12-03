//! Atomic file writes.
//!
//! Persisted JSON must survive crashes without being left half-written, so we
//! write to a temporary sibling, sync, then atomically rename over the target.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use super::{StorageError, StorageResult};

/// Serialize `value` as pretty JSON and write it atomically.
pub fn write_json_atomic<T: serde::Serialize>(
    path: impl AsRef<Path>,
    value: &T,
) -> StorageResult<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_atomic(path, &bytes)
}

/// Write UTF-8 text atomically.
pub fn write_text_atomic(path: impl AsRef<Path>, text: &str) -> StorageResult<()> {
    write_atomic(path, text.as_bytes())
}

/// Write bytes atomically: temp file in the same directory, fsync, rename.
fn write_atomic(path: impl AsRef<Path>, bytes: &[u8]) -> StorageResult<()> {
    let target = path.as_ref();
    let dir = target
        .parent()
        .ok_or_else(|| StorageError::InvalidPath(target.display().to_string()))?;
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| StorageError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "ctforge.tmp".to_string());
    let tmp_path = dir.join(format!(".{file_name}.tmp-{name}", name = unique_suffix()));

    {
        let mut file = File::create(&tmp_path).map_err(|source| StorageError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| StorageError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| StorageError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    }

    fs::rename(&tmp_path, target).map_err(|source| StorageError::Io {
        path: target.to_path_buf(),
        source,
    })
}

/// A short unique suffix so concurrent writers in the same directory do not
/// collide on the temp filename.
fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}-{}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn json_write_is_atomic_and_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("manifest.json");
        write_json_atomic(&path, &serde_json::json!({"a": 1, "b": "x"})).unwrap();

        let raw = fs::read(&path).unwrap();
        assert!(String::from_utf8_lossy(&raw).starts_with('{'));
        // No stray temp files left behind.
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn second_write_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.txt");
        write_text_atomic(&path, "first").unwrap();
        write_text_atomic(&path, "second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
    }
}
