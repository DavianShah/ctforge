//! Filesystem persistence for the workspace.
//!
//! All workspace writes go through this module. It owns the documented
//! directory layout, atomic JSON writes, and path-containment checks.

pub mod artifact;
pub mod atomic;
pub mod challenge;
pub mod document;
pub mod findings;
pub mod hash;
pub mod paths;

pub use artifact::{VerifyOutcome, list_artifacts, show_artifact, verify_artifact};
pub use challenge::{
    AddOutcome, ChallengeIndex, add_challenge, list_challenges, open_challenge, remove_challenge,
};
pub use document::{LoadOutcome, load_versioned, store_versioned};
pub use findings::{FindingsDocument, list_findings, load_findings, show_finding, store_findings};
pub use hash::{file_size, sha256_bytes, sha256_file};

/// Public atomic text write, for callers outside `storage` (e.g. the cache).
pub fn write_text_atomic_public(path: &Path, text: &str) -> StorageResult<()> {
    atomic::write_text_atomic(path, text)
}
pub use paths::{WorkspaceLayout, resolve_within};

use paths::ensure_contained_dir;

use std::fs;
use std::path::{Path, PathBuf};

use crate::domain::{WorkspaceId, WorkspaceManifest};

use atomic::{write_json_atomic, write_text_atomic};

/// Errors surfaced by storage operations.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("path is outside the workspace root: {0}")]
    OutsideWorkspace(PathBuf),
    #[error("invalid workspace path: {0}")]
    InvalidPath(String),
    #[error("cannot initialize workspace at {path}: {reason}")]
    InitConflict { path: PathBuf, reason: &'static str },
    #[error("workspace already initialized at {0}")]
    AlreadyInitialized(PathBuf),
    #[error("challenge not found: {0}")]
    ChallengeNotFound(crate::domain::ChallengeId),
    #[error("artifact not found: {0}")]
    ArtifactNotFound(crate::domain::ArtifactId),
    #[error("finding not found: {0}")]
    FindingNotFound(crate::domain::FindingId),
    #[error("invalid finding: {0}")]
    Finding(#[from] crate::domain::FindingError),
    #[error("input too large at {path}: {size} bytes (max {max})")]
    InputTooLarge { path: PathBuf, size: u64, max: u64 },
    #[error("workspace manifest missing at {0}")]
    ManifestMissing(PathBuf),
    #[error("cannot read persisted document at {path}: {detail}")]
    CorruptDocument { path: PathBuf, detail: String },
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Domain(#[from] crate::domain::DomainError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type StorageResult<T> = Result<T, StorageError>;

/// An initialized workspace on disk.
#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
    manifest: WorkspaceManifest,
}

impl Workspace {
    /// Path to the workspace root.
    pub fn root(&self) -> &PathBuf {
        &self.root
    }

    pub fn id(&self) -> WorkspaceId {
        self.manifest.workspace_id
    }

    pub fn manifest(&self) -> &WorkspaceManifest {
        &self.manifest
    }

    /// Load and validate the manifest of an existing workspace.
    pub fn open(root: impl Into<PathBuf>) -> StorageResult<Self> {
        let root = root.into();
        let manifest_path = root.join("ctforge.json");
        if !manifest_path.is_file() {
            return Err(StorageError::ManifestMissing(manifest_path));
        }
        let bytes = fs::read(&manifest_path).map_err(|source| StorageError::Io {
            path: manifest_path.clone(),
            source,
        })?;
        let manifest: WorkspaceManifest = serde_json::from_slice(&bytes)?;
        manifest.validate()?;
        Ok(Self { root, manifest })
    }

    /// Create the documented directory layout under the workspace root.
    fn ensure_layout(&self) -> StorageResult<()> {
        let layout = WorkspaceLayout::new(&self.root);
        for dir in layout.required_dirs() {
            ensure_contained_dir(&self.root, &dir)?;
        }
        Ok(())
    }
}

/// Initialize a new workspace at `path`.
///
/// Refuses to initialize over a directory that already contains a manifest or
/// is a non-empty unrelated directory, so unrelated user data is never touched.
pub fn init(path: impl Into<PathBuf>, name: impl Into<String>) -> StorageResult<Workspace> {
    let root = path.into();
    let manifest_path = root.join("ctforge.json");

    if manifest_path.exists() {
        return Err(StorageError::AlreadyInitialized(manifest_path));
    }
    if root.exists() {
        // Only allow initializing in an existing (empty) directory.
        let is_empty = fs::read_dir(&root)
            .map_err(|source| StorageError::Io {
                path: root.clone(),
                source,
            })?
            .next()
            .is_none();
        if !is_empty {
            return Err(StorageError::InitConflict {
                path: root.clone(),
                reason: "directory is not empty",
            });
        }
    }

    let manifest = WorkspaceManifest::new(name, WorkspaceId::new())?;

    // Create the root first so containment checks can canonicalize it.
    fs::create_dir_all(&root).map_err(|source| StorageError::Io {
        path: root.clone(),
        source,
    })?;

    let ws = Workspace { root, manifest };
    ws.ensure_layout()?;
    write_json_atomic(ws.root().join("ctforge.json"), ws.manifest())?;
    Ok(ws)
}

/// Append a timestamped line to the workspace log (best effort).
pub fn log_event(root: &Path, message: &str) -> StorageResult<()> {
    let logs_dir = root.join("logs");
    ensure_contained_dir(root, &logs_dir)?;
    let log_path = logs_dir.join("ctforge.log");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut line = format!("{now}\t{message}\n");

    // Read existing log so appends stay atomic and ordered.
    if let Ok(existing) = fs::read_to_string(&log_path) {
        line = format!("{existing}{line}");
    }
    write_text_atomic(&log_path, &line)
}
