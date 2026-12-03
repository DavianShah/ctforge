//! Workspace path layout and containment checks.
//!
//! Every persisted path must stay inside the workspace root. We resolve the
//! requested path and reject anything that would escape it (traversal, symlink).

use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{StorageError, StorageResult};

/// Known subdirectories of a workspace.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceLayout;

impl WorkspaceLayout {
    /// Build a layout rooted at `root`.
    pub fn new(_root: &Path) -> Self {
        Self
    }

    /// The directories that must exist in an initialized workspace.
    pub fn required_dirs(&self) -> [PathBuf; 4] {
        [
            PathBuf::from("challenges"),
            PathBuf::from("cache"),
            PathBuf::from("logs"),
            PathBuf::from("exports"),
        ]
    }
}

/// Resolve `path` and reject it if it escapes `root`.
///
/// The root is canonicalized (following symlinks) so a symlinked workspace
/// directory still works, and the target is canonicalized where it exists.
pub fn resolve_within(root: &Path, path: &Path) -> Result<PathBuf, StorageError> {
    let canonical_root = fs::canonicalize(root).map_err(|source| StorageError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    let target = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_root.join(path)
    };

    // Normalize lexical traversal first, then verify via canonicalization of the
    // deepest existing ancestor so symlink escapes are caught too.
    let normalized = normalize(&target);
    let existing = deepest_existing(&normalized);
    let canonical_existing = fs::canonicalize(&existing).map_err(|source| StorageError::Io {
        path: existing.clone(),
        source,
    })?;
    let remainder = normalized
        .strip_prefix(&existing)
        .map_err(|_| StorageError::InvalidPath(normalized.display().to_string()))?;
    // Joining an empty remainder would append a trailing slash, turning a file
    // reference into a directory reference, so only join when non-empty.
    let resolved = if remainder.as_os_str().is_empty() {
        canonical_existing
    } else {
        canonical_existing.join(remainder)
    };

    if resolved.starts_with(&canonical_root) {
        Ok(resolved)
    } else {
        Err(StorageError::OutsideWorkspace(resolved))
    }
}

/// Lexically remove `.` and `..` components without touching the filesystem.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Walk up from `path` to the deepest existing ancestor.
fn deepest_existing(path: &Path) -> PathBuf {
    let mut current = path.to_path_buf();
    loop {
        if current.as_os_str().is_empty() || current.parent().is_none() {
            return current;
        }
        if current.exists() {
            return current;
        }
        if !current.pop() {
            return current;
        }
    }
}

/// Create a directory, verifying it stays within `root`.
pub fn ensure_contained_dir(root: &Path, dir: &Path) -> StorageResult<()> {
    let resolved = resolve_within(root, dir)?;
    fs::create_dir_all(&resolved).map_err(|source| StorageError::Io {
        path: resolved.clone(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn absolute_path_inside_root_is_allowed() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("challenges")).unwrap();
        let resolved = resolve_within(root.path(), Path::new("challenges")).unwrap();
        assert!(resolved.starts_with(fs::canonicalize(root.path()).unwrap()));
    }

    #[test]
    fn traversal_outside_root_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let result = resolve_within(root.path(), Path::new("../escape"));
        assert!(matches!(result, Err(StorageError::OutsideWorkspace(_))));
    }

    #[test]
    fn symlink_escape_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();

        let result = resolve_within(root.path(), Path::new("link/secret.txt"));
        assert!(matches!(result, Err(StorageError::OutsideWorkspace(_))));
    }

    #[test]
    fn nested_traversal_cannot_escape_via_middle_segment() {
        let root = tempfile::tempdir().unwrap();
        let result = resolve_within(root.path(), Path::new("challenges/../../etc/passwd"));
        assert!(matches!(result, Err(StorageError::OutsideWorkspace(_))));
    }
}
