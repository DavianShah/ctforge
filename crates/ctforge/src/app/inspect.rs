//! Artifact inspection use case.
//!
//! Static fingerprinting only — never executes the input (`04-cli-specification.md`
//! §3, ADR-005). Accepts either a filesystem path or an artifact ID.

use std::path::PathBuf;

use crate::domain::ArtifactId;
use crate::fingerprint::{FileFacts, collect_facts};
use crate::storage::{self, StorageError, StorageResult, Workspace};

/// Inspect a file directly (fingerprint only).
pub fn inspect_path(path: PathBuf) -> StorageResult<FileFacts> {
    if !path.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "input is not a regular file: {}",
            path.display()
        )));
    }
    collect_facts(&path)
}

/// Inspect an artifact already in the workspace.
pub fn inspect_artifact(ws: &Workspace, artifact_id: ArtifactId) -> StorageResult<FileFacts> {
    let artifact = storage::show_artifact(ws, artifact_id)?;
    collect_facts(ws.root().join(&artifact.relative_path))
}
