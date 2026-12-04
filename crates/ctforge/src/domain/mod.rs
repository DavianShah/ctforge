//! Stable domain types: typed IDs, enums and the persisted schema version.
//!
//! This module stays pure — no process spawning, no filesystem, no terminal.

pub mod challenge;
mod error;
pub mod finding;
mod ids;
pub mod workspace;

pub use challenge::{Artifact, Challenge};
pub use error::{DomainError, DomainResult};
pub use finding::{
    Evidence, EvidenceLocation, EvidenceProvenance, EvidenceType, Finding, FindingError,
    FindingStatus,
};
pub use ids::{ArtifactId, ChallengeId, ExecutionId, FindingId, RunId, WorkspaceId};
pub use workspace::WorkspaceManifest;

use serde::{Deserialize, Serialize};

/// Version of the persisted JSON formats produced by this build.
///
/// Bump on any breaking change to a persisted document and add a migration
/// plus fixtures (see `ctforge-docs/docs/05-data-model.md` §4).
pub const SCHEMA_VERSION: u32 = 1;

/// How a piece of evidence was established. Deliberately non-numeric so we do
/// not invent probabilities a detector did not measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionQuality {
    ExactMagic,
    ToolReported,
    Heuristic,
    Unknown,
}

/// Execution class of a task. Static is the default and only class permitted
/// without explicit authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionClass {
    Static,
    DynamicLocal,
    RemoteScoped,
}

impl ExecutionClass {
    /// The more restrictive of two classes. `Static < DynamicLocal < RemoteScoped`
    /// in restrictiveness. Used so a task declared dynamic cannot be downgraded
    /// to static by an adapter's plan (or vice versa): the stricter wins.
    pub fn most_restrictive(self, other: Self) -> Self {
        fn rank(c: ExecutionClass) -> u8 {
            match c {
                ExecutionClass::Static => 0,
                ExecutionClass::DynamicLocal => 1,
                ExecutionClass::RemoteScoped => 2,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

#[cfg(test)]
mod execution_class_tests {
    use super::ExecutionClass;

    #[test]
    fn most_restrictive_prefers_dynamic_over_static() {
        assert_eq!(
            ExecutionClass::Static.most_restrictive(ExecutionClass::DynamicLocal),
            ExecutionClass::DynamicLocal
        );
        assert_eq!(
            ExecutionClass::DynamicLocal.most_restrictive(ExecutionClass::Static),
            ExecutionClass::DynamicLocal
        );
        assert_eq!(
            ExecutionClass::RemoteScoped.most_restrictive(ExecutionClass::DynamicLocal),
            ExecutionClass::RemoteScoped
        );
        assert_eq!(
            ExecutionClass::Static.most_restrictive(ExecutionClass::Static),
            ExecutionClass::Static
        );
    }
}

/// Lifecycle state of a task within a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Planned,
    Queued,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    SkippedToolMissing,
    SkippedConditionFalse,
    SkippedDependencyFailed,
    RequiresAuthorization,
    Unsupported,
}

impl TaskStatus {
    /// True when the task produced usable results.
    pub fn is_success(self) -> bool {
        matches!(self, TaskStatus::Succeeded)
    }

    /// True when the task was not run and is not expected to run.
    pub fn is_skipped(self) -> bool {
        matches!(
            self,
            TaskStatus::SkippedToolMissing
                | TaskStatus::SkippedConditionFalse
                | TaskStatus::SkippedDependencyFailed
        )
    }
}

/// Tool availability as reported by a version probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolAvailability {
    Available,
    NotFound,
    VersionUnsupported,
    Misconfigured,
    ProbeFailed,
}

/// Origin of an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOrigin {
    UserInput,
    Extracted,
    Generated,
    ToolOutput,
}

/// Finding severity. Informational by default; CTF observations are rarely
/// high-impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

/// Strength of the evidence behind a finding — not exploitability probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
    Confirmed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_round_trip_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&TaskStatus::SkippedDependencyFailed).unwrap(),
            "\"skipped_dependency_failed\""
        );
        assert_eq!(
            serde_json::to_string(&ExecutionClass::DynamicLocal).unwrap(),
            "\"dynamic_local\""
        );
        let back: TaskStatus = serde_json::from_str("\"skipped_tool_missing\"").unwrap();
        assert_eq!(back, TaskStatus::SkippedToolMissing);
    }

    #[test]
    fn skip_semantics_are_correct() {
        assert!(TaskStatus::SkippedToolMissing.is_skipped());
        assert!(!TaskStatus::Failed.is_skipped());
        assert!(TaskStatus::Succeeded.is_success());
        assert!(!TaskStatus::TimedOut.is_success());
    }
}
