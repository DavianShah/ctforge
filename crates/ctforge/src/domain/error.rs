//! Domain errors. Typed categories so the CLI can map them to exit codes and
//! actionable messages instead of collapsing everything into a string.

use thiserror::Error;

/// Result alias for domain operations.
pub type DomainResult<T> = Result<T, DomainError>;

/// Errors produced by pure domain validation and parsing.
#[derive(Debug, Error)]
pub enum DomainError {
    /// A string that should have been an ID was not a valid one.
    #[error("invalid {kind}: {detail}")]
    InvalidId { kind: &'static str, detail: String },

    /// A persisted schema version is not supported by this build.
    #[error("unsupported schema version {found} (this build supports {supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },

    /// A required field was empty or malformed.
    #[error("invalid field `{field}`: {detail}")]
    InvalidField { field: &'static str, detail: String },
}

impl DomainError {
    pub(crate) fn invalid_id(kind: &'static str, detail: impl Into<String>) -> Self {
        DomainError::InvalidId {
            kind,
            detail: detail.into(),
        }
    }

    /// Build a validation error for a malformed field.
    pub fn invalid_field(field: &'static str, detail: impl Into<String>) -> Self {
        DomainError::InvalidField {
            field,
            detail: detail.into(),
        }
    }

    /// Check a persisted schema version against what this build supports.
    pub fn check_schema_version(found: u32, supported: u32) -> DomainResult<()> {
        if found == supported {
            Ok(())
        } else {
            Err(DomainError::UnsupportedSchemaVersion { found, supported })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_mismatch_is_actionable() {
        let err = DomainError::check_schema_version(2, 1).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unsupported schema version 2"), "{msg}");
        assert!(msg.contains("supports 1"), "{msg}");
    }

    #[test]
    fn matching_schema_version_passes() {
        assert!(DomainError::check_schema_version(1, 1).is_ok());
    }
}
