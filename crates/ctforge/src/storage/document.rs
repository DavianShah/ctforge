//! JSON document load/store helpers.
//!
//! Adds the shared read path over the atomic writer: distinguish a missing
//! document from a corrupt one from one written by an unsupported schema
//! version, and always canonicalize-and-contain before touching disk.

use std::fs;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{StorageError, StorageResult};
use crate::domain::DomainError;
use crate::domain::SCHEMA_VERSION;

/// What happened when we tried to load a JSON document.
#[derive(Debug)]
pub enum LoadOutcome<T> {
    /// No file at the path — the caller decides if that is an error.
    Missing,
    /// The file parsed and its `schema_version` matched `SCHEMA_VERSION`.
    Loaded(T),
}

/// Load a versioned JSON document, containing `path` within `root`.
///
/// A file whose top-level `schema_version` is not `SCHEMA_VERSION` is a hard
/// error, not a silent miss: silently ignoring it would let a future workspace
/// be read as if empty and then rewritten, destroying data.
pub fn load_versioned<T: DeserializeOwned>(
    root: &Path,
    path: &Path,
) -> StorageResult<LoadOutcome<T>> {
    let resolved = super::paths::resolve_within(root, path)?;
    if !resolved.is_file() {
        return Ok(LoadOutcome::Missing);
    }
    let bytes = fs::read(&resolved).map_err(|source| StorageError::Io {
        path: resolved.clone(),
        source,
    })?;

    // Read the version field first so a wrong-version document produces an
    // actionable error even if other fields would fail to deserialize.
    let version: VersionProbe =
        serde_json::from_slice(&bytes).map_err(|source| StorageError::CorruptDocument {
            path: resolved.clone(),
            detail: source.to_string(),
        })?;
    if version.schema_version != SCHEMA_VERSION {
        return Err(DomainError::UnsupportedSchemaVersion {
            found: version.schema_version,
            supported: SCHEMA_VERSION,
        }
        .into());
    }

    let value: T =
        serde_json::from_slice(&bytes).map_err(|source| StorageError::CorruptDocument {
            path: resolved,
            detail: source.to_string(),
        })?;
    Ok(LoadOutcome::Loaded(value))
}

/// Store a versioned JSON document atomically, contained within `root`.
pub fn store_versioned<T: Serialize>(root: &Path, path: &Path, value: &T) -> StorageResult<()> {
    let resolved = super::paths::resolve_within(root, path)?;
    super::atomic::write_json_atomic(resolved, value)
}

#[derive(Debug, serde::Deserialize)]
struct VersionProbe {
    schema_version: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::fs;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Doc {
        schema_version: u32,
        name: String,
    }

    fn doc() -> Doc {
        Doc {
            schema_version: SCHEMA_VERSION,
            name: "x".to_string(),
        }
    }

    #[test]
    fn round_trip_contained_path() {
        let root = tempfile::tempdir().unwrap();
        let rel = Path::new("challenges").join("doc.json");
        store_versioned(root.path(), &rel, &doc()).unwrap();

        assert!(
            root.path().join(&rel).is_file(),
            "store_versioned must write at the caller-supplied relative path"
        );
        match load_versioned::<Doc>(root.path(), &rel).unwrap() {
            LoadOutcome::Loaded(d) => assert_eq!(d, doc()),
            LoadOutcome::Missing => panic!("expected loaded document"),
        }
    }

    #[test]
    fn missing_document_is_reported_not_error() {
        let root = tempfile::tempdir().unwrap();
        assert!(matches!(
            load_versioned::<Doc>(root.path(), Path::new("nope.json")).unwrap(),
            LoadOutcome::Missing
        ));
    }

    #[test]
    fn wrong_version_is_hard_error() {
        let root = tempfile::tempdir().unwrap();
        let rel = Path::new("doc.json");
        let bad = serde_json::json!({
            "schema_version": SCHEMA_VERSION + 1,
            "name": "x",
        });
        fs::write(root.path().join(rel), bad.to_string()).unwrap();
        let err = load_versioned::<Doc>(root.path(), rel).unwrap_err();
        assert!(
            err.to_string().contains("unsupported schema version"),
            "{err}"
        );
    }

    #[test]
    fn corrupt_json_is_hard_error() {
        let root = tempfile::tempdir().unwrap();
        let rel = Path::new("doc.json");
        fs::write(root.path().join(rel), "{ not json").unwrap();
        let err = load_versioned::<Doc>(root.path(), rel).unwrap_err();
        assert!(
            matches!(err, StorageError::CorruptDocument { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn store_rejects_path_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = Path::new("../../../etc/ctforge-escape.json");
        let err = store_versioned(root.path(), outside, &doc());
        assert!(
            matches!(err, Err(StorageError::OutsideWorkspace(_))),
            "{err:?}"
        );
    }
}
