//! Challenge intake, listing and inspection.
//!
//! Inputs are copied into the workspace under
//! `challenges/<id>/inputs/<original_name>` and never modified. Copying (not
//! referencing) is the default and the only path for now: a reference option
//! carries mutability risk and is deferred (`04-cli-specification.md` §3).

use std::fs;
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use super::hash::{file_size, sha256_file};
use super::paths::resolve_within;
use super::{LoadOutcome, StorageError, StorageResult, Workspace};
use crate::domain::{Artifact, ArtifactId, ArtifactOrigin, Challenge, ChallengeId};

/// The per-challenge persisted index document.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ChallengeIndex {
    pub schema_version: u32,
    pub challenge: Option<Challenge>,
    pub artifacts: Vec<Artifact>,
}

impl ChallengeIndex {
    fn new(challenge: Challenge, artifacts: Vec<Artifact>) -> Self {
        Self {
            schema_version: crate::domain::SCHEMA_VERSION,
            challenge: Some(challenge),
            artifacts,
        }
    }
}

/// Ceiling for a single copied input (2 GiB).
const MAX_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Result of adding an artifact to a challenge.
#[derive(Debug)]
pub struct AddOutcome {
    pub challenge: Challenge,
    pub artifact: Artifact,
}

/// Add a challenge with a single input file, copying and hashing it.
///
/// `source` is never executed and never modified. The workspace copy is the
/// artifact of record.
pub fn add_challenge(
    ws: &Workspace,
    source: impl Into<PathBuf>,
    name: impl Into<String>,
) -> StorageResult<AddOutcome> {
    let source = source.into();
    let name = name.into();

    validate_name(&name)?;
    if !source.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "input is not a regular file: {}",
            source.display()
        )));
    }

    // Reject oversize inputs before copying so we never balloon the disk.
    let source_size = file_size(&source)?;
    if source_size > MAX_INPUT_BYTES {
        return Err(StorageError::InputTooLarge {
            path: source.clone(),
            size: source_size,
            max: MAX_INPUT_BYTES,
        });
    }

    let challenge_id = ChallengeId::new();
    let challenge_rel = Path::new("challenges").join(challenge_id.to_string());
    let inputs_dir = resolve_within(ws.root(), &challenge_rel.join("inputs"))?;
    fs::create_dir_all(&inputs_dir).map_err(|source| StorageError::Io {
        path: inputs_dir.clone(),
        source,
    })?;

    let original_name = source
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| StorageError::InvalidPath(source.display().to_string()))?;
    validate_filename(&original_name)?;

    let dest = resolve_within(
        ws.root(),
        &challenge_rel.join("inputs").join(&original_name),
    )?;
    if dest.exists() {
        return Err(StorageError::InvalidPath(format!(
            "input already present in this workspace: {original_name}"
        )));
    }
    fs::copy(&source, &dest).map_err(|source| StorageError::Io {
        path: dest.clone(),
        source,
    })?;

    // Hash and measure the workspace copy — the authoritative record.
    let sha256 = sha256_file(&dest)?;
    let size = file_size(&dest)?;

    let challenge = Challenge {
        challenge_id,
        name,
        category: None,
        description: None,
        source_label: None,
        tags: Vec::new(),
        created_at: OffsetDateTime::now_utc(),
    };
    let artifact = Artifact {
        artifact_id: ArtifactId::new(),
        challenge_id,
        relative_path: dest
            .strip_prefix(ws.root())
            .unwrap_or(&dest)
            .to_string_lossy()
            .to_string(),
        original_name,
        sha256,
        size_bytes: size,
        parent_artifact_id: None,
        origin: ArtifactOrigin::UserInput,
        created_at: OffsetDateTime::now_utc(),
        is_original: true,
    };

    let index = ChallengeIndex::new(challenge.clone(), vec![artifact.clone()]);
    store_challenge(ws, &index)?;

    Ok(AddOutcome {
        challenge,
        artifact,
    })
}

/// Load one challenge index.
pub fn open_challenge(ws: &Workspace, id: ChallengeId) -> StorageResult<ChallengeIndex> {
    match load_challenge(ws, id)? {
        LoadOutcome::Loaded(idx) => Ok(idx),
        LoadOutcome::Missing => Err(StorageError::ChallengeNotFound(id)),
    }
}

/// List every challenge in the workspace by scanning `challenges/`.
pub fn list_challenges(ws: &Workspace) -> StorageResult<Vec<Challenge>> {
    let dir = resolve_within(ws.root(), Path::new("challenges"))?;
    let entries = fs::read_dir(&dir).map_err(|source| StorageError::Io {
        path: dir.clone(),
        source,
    })?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| StorageError::Io {
            path: dir.clone(),
            source,
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let id_str = match path.file_name().and_then(|n| n.to_str()) {
            Some(s) => s.to_string(),
            None => continue,
        };
        let Ok(id) = ChallengeId::parse(&id_str) else {
            continue;
        };
        if let Ok(idx) = open_challenge(ws, id)
            && let Some(c) = idx.challenge
        {
            out.push(c);
        }
    }
    out.sort_by_key(|a| a.created_at);
    Ok(out)
}

fn challenge_manifest_rel(id: ChallengeId) -> PathBuf {
    Path::new("challenges")
        .join(id.to_string())
        .join("challenge.json")
}

fn load_challenge(ws: &Workspace, id: ChallengeId) -> StorageResult<LoadOutcome<ChallengeIndex>> {
    super::document::load_versioned(ws.root(), &challenge_manifest_rel(id))
}

fn store_challenge(ws: &Workspace, index: &ChallengeIndex) -> StorageResult<()> {
    let id = index
        .challenge
        .as_ref()
        .map(|c| c.challenge_id)
        .ok_or_else(|| StorageError::InvalidPath("index has no challenge".into()))?;
    super::document::store_versioned(ws.root(), &challenge_manifest_rel(id), index)
}

/// Remove a challenge.
///
/// Without `purge`, removes only the challenge record (`challenge.json`) and
/// leaves artifacts in place; refuses if artifacts still exist. With `purge`,
/// removes the entire challenge directory. The target is containment-checked
/// and must be exactly `challenges/<uuid>` — never a traversal or symlink out.
pub fn remove_challenge(ws: &Workspace, id: ChallengeId, purge: bool) -> StorageResult<()> {
    let index = open_challenge(ws, id)?;

    if !purge {
        if !index.artifacts.is_empty() {
            return Err(StorageError::InvalidPath(format!(
                "challenge {id} has artifacts; use --purge"
            )));
        }
        let manifest = resolve_within(ws.root(), &challenge_manifest_rel(id))?;
        std::fs::remove_file(&manifest).map_err(|source| StorageError::Io {
            path: manifest,
            source,
        })?;
        return Ok(());
    }

    // Purge: delete the whole challenge directory, containment-checked.
    let dir_rel = Path::new("challenges").join(id.to_string());
    let dir = resolve_within(ws.root(), &dir_rel)?;
    // Fetch the canonical challenges root and require the target to be a direct
    // child of it, so a tampered path cannot delete outside the workspace.
    let challenges_root = resolve_within(ws.root(), Path::new("challenges"))?;
    if dir.parent() != Some(challenges_root.as_path()) {
        return Err(StorageError::InvalidPath(format!(
            "refusing to purge unexpected path: {}",
            dir.display()
        )));
    }
    if !dir.is_dir() {
        return Err(StorageError::ChallengeNotFound(id));
    }
    std::fs::remove_dir_all(&dir).map_err(|source| StorageError::Io { path: dir, source })?;
    Ok(())
}

fn validate_name(name: &str) -> StorageResult<()> {
    if name.trim().is_empty() {
        return Err(StorageError::InvalidPath("challenge name is empty".into()));
    }
    if name.chars().any(char::is_control) {
        return Err(StorageError::InvalidPath(
            "challenge name contains control characters".into(),
        ));
    }
    Ok(())
}

fn validate_filename(name: &str) -> StorageResult<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(StorageError::InvalidPath(format!(
            "unsafe input filename: {name}"
        )));
    }
    Ok(())
}
