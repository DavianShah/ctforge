//! Workspace manifest entity and validation.
//!
//! The manifest is the root persisted document of a workspace. It lives in the
//! domain so validation is unit-testable without touching the filesystem.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::{DomainError, DomainResult, SCHEMA_VERSION, WorkspaceId};

/// A `ctforge.json` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub schema_version: u32,
    pub workspace_id: WorkspaceId,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// `ctforge` package version that created the workspace.
    pub ctforge_version_created: String,
    #[serde(default)]
    pub default_config: DefaultConfig,
}

/// Optional configuration defaults stored in the manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", default)]
pub struct DefaultConfig {
    #[serde(default)]
    pub default_profile: Option<String>,
}

impl WorkspaceManifest {
    /// Create a new manifest for a fresh workspace.
    pub fn new(name: impl Into<String>, workspace_id: WorkspaceId) -> DomainResult<Self> {
        let name = name.into();
        Self::validate_name(&name)?;
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            workspace_id,
            name,
            created_at: OffsetDateTime::now_utc(),
            ctforge_version_created: env!("CARGO_PKG_VERSION").to_string(),
            default_config: DefaultConfig::default(),
        })
    }

    /// Validate a manifest on read. Currently only checks the schema version
    /// and name; structural checks live with serde.
    pub fn validate(&self) -> DomainResult<()> {
        DomainError::check_schema_version(self.schema_version, SCHEMA_VERSION)?;
        Self::validate_name(&self.name)
    }

    fn validate_name(name: &str) -> DomainResult<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(DomainError::invalid_field("name", "must not be empty"));
        }
        if trimmed.len() > 200 {
            return Err(DomainError::invalid_field(
                "name",
                "must be at most 200 bytes",
            ));
        }
        // Control characters are rejected so the manifest stays readable and
        // cannot smuggle terminal escapes into reports.
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::invalid_field(
                "name",
                "must not contain control characters",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_manifest_uses_current_schema_version() {
        let m = WorkspaceManifest::new("CTF Workspace", WorkspaceId::new()).unwrap();
        assert_eq!(m.schema_version, SCHEMA_VERSION);
        m.validate().unwrap();
    }

    #[test]
    fn manifest_serializes_with_schema_version() {
        let m = WorkspaceManifest::new("WS", WorkspaceId::new()).unwrap();
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("\"schema_version\":1"), "{json}");
        assert!(json.contains("\"created_at\""), "{json}");
        let back: WorkspaceManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.workspace_id, m.workspace_id);
    }

    #[test]
    fn rejects_empty_and_control_character_names() {
        assert!(WorkspaceManifest::new("   ", WorkspaceId::new()).is_err());
        assert!(WorkspaceManifest::new("bad\u{1b}[31mname", WorkspaceId::new()).is_err());
    }

    #[test]
    fn rejects_unsupported_schema_version_on_read() {
        let json = format!(
            "{{\"schema_version\":999,\"workspace_id\":\"{}\",\"name\":\"x\",\"created_at\":\"2026-01-01T00:00:00Z\",\"ctforge_version_created\":\"0\"}}",
            WorkspaceId::new()
        );
        let m: WorkspaceManifest = serde_json::from_str(&json).unwrap();
        assert!(m.validate().is_err());
    }
}
