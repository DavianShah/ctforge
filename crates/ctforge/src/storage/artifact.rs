//! Artifact list / show / verify.
//!
//! `verify` recomputes the SHA-256 of an artifact's file and compares it to the
//! recorded hash, so a mutated or truncated workspace file is detected
//! (`11-implementation-tasks.md` T014).

use std::path::Path;

use super::hash::sha256_file;
use super::paths::resolve_within;
use super::{StorageError, StorageResult, Workspace};
use crate::domain::{Artifact, ArtifactId};

/// Result of verifying an artifact against its recorded hash.
#[derive(Debug)]
pub struct VerifyOutcome {
    pub artifact_id: ArtifactId,
    pub recorded_sha256: String,
    pub actual_sha256: String,
    pub matches: bool,
}

/// Load all artifacts of a challenge.
pub fn list_artifacts(
    ws: &Workspace,
    challenge_id: crate::domain::ChallengeId,
) -> StorageResult<Vec<Artifact>> {
    let index = super::challenge::open_challenge(ws, challenge_id)?;
    Ok(index.artifacts)
}

/// Load a single artifact by ID across all challenges.
pub fn show_artifact(ws: &Workspace, artifact_id: ArtifactId) -> StorageResult<Artifact> {
    for challenge in super::challenge::list_challenges(ws)? {
        if let Ok(index) = super::challenge::open_challenge(ws, challenge.challenge_id)
            && let Some(a) = index
                .artifacts
                .into_iter()
                .find(|a| a.artifact_id == artifact_id)
        {
            return Ok(a);
        }
    }
    Err(StorageError::ArtifactNotFound(artifact_id))
}

/// Recompute the SHA-256 of an artifact's file and compare to the record.
pub fn verify_artifact(ws: &Workspace, artifact: &Artifact) -> StorageResult<VerifyOutcome> {
    let path: &Path = artifact.relative_path.as_ref();
    let resolved = resolve_within(ws.root(), path)?;
    if !resolved.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "artifact file missing: {}",
            resolved.display()
        )));
    }
    let actual = sha256_file(&resolved)?;
    let matches = actual == artifact.sha256;
    Ok(VerifyOutcome {
        artifact_id: artifact.artifact_id,
        recorded_sha256: artifact.sha256.clone(),
        actual_sha256: actual,
        matches,
    })
}
