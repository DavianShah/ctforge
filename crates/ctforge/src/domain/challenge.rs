//! Challenge and artifact entities.
//!
//! A challenge owns artifacts, runs, notes and findings. Inputs are copied into
//! the workspace and treated as immutable (see `05-data-model.md` §5).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::{ArtifactId, ArtifactOrigin, ChallengeId};

/// A CTF task the player is working on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub challenge_id: ChallengeId,
    pub name: String,
    /// Optional user hint. Never an authoritative detector result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A file associated with a challenge (input or derived).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub artifact_id: ArtifactId,
    pub challenge_id: ChallengeId,
    /// Path relative to the workspace root.
    pub relative_path: String,
    pub original_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    /// Derived artifact parent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_id: Option<ArtifactId>,
    pub origin: ArtifactOrigin,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// True for files the user supplied directly.
    pub is_original: bool,
}
