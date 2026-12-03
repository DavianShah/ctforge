//! Typed identifiers. Each ID is a distinct newtype so IDs cannot be mixed up
//! at compile time and serialize as their stable string form.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{DomainError, DomainResult};

macro_rules! typed_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a fresh random ID.
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Wrap an existing UUID.
            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            /// Parse from a canonical UUID string.
            pub fn parse(value: &str) -> DomainResult<Self> {
                Uuid::parse_str(value)
                    .map(Self)
                    .map_err(|e| DomainError::invalid_id(stringify!($name), e.to_string()))
            }

            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0.to_string())
            }
        }
    };
}

typed_id!(
    /// Identifies a workspace.
    WorkspaceId
);
typed_id!(
    /// Identifies a challenge within a workspace.
    ChallengeId
);
typed_id!(
    /// Identifies an artifact (input or derived file).
    ArtifactId
);
typed_id!(
    /// Identifies one execution of a workflow.
    RunId
);
typed_id!(
    /// Identifies a single child-process execution.
    ExecutionId
);
typed_id!(
    /// Identifies a normalized finding.
    FindingId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_serialize_as_strings() {
        let id = ChallengeId::new();
        let json = serde_json::to_string(&id).unwrap();
        assert!(!json.contains("0,"));
        let back = serde_json::from_str::<ChallengeId>(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn parse_rejects_invalid_input() {
        assert!(ChallengeId::parse("not-a-uuid").is_err());
        let valid = RunId::new().to_string();
        assert!(RunId::parse(&valid).is_ok());
    }

    #[test]
    fn distinct_id_types_are_not_confused() {
        // Compile-level guarantee; this just exercises each type.
        let a = ArtifactId::new();
        let b = FindingId::new();
        assert_ne!(a.as_uuid(), b.as_uuid());
    }
}
