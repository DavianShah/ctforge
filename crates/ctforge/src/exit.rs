//! Exit-code mapping (`04-cli-specification.md` §4).

use crate::app::AppError;

/// Documented process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Success = 0,
    General = 1,
    Usage = 2,
    Workspace = 3,
    RequiredTaskFailed = 4,
    ToolUnavailable = 5,
    Cancelled = 6,
    Authorization = 7,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Map an application error to the documented exit code.
pub fn for_error(err: &AppError) -> ExitCode {
    match err {
        AppError::Storage(
            crate::storage::StorageError::ChallengeNotFound(_)
            | crate::storage::StorageError::ArtifactNotFound(_)
            | crate::storage::StorageError::ManifestMissing(_),
        ) => ExitCode::Workspace,
        AppError::Storage(_) => ExitCode::Workspace,
        AppError::Domain(_) => ExitCode::Usage,
        AppError::Json(_) => ExitCode::General,
        AppError::NotImplemented(_) => ExitCode::Usage,
        AppError::WorkspaceMissing => ExitCode::Workspace,
        AppError::ChallengeNotFoundByName(_) => ExitCode::Workspace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_errors_map_to_2() {
        assert_eq!(for_error(&AppError::NotImplemented("x")), ExitCode::Usage);
        let d = AppError::Domain(crate::domain::DomainError::invalid_field("f", "bad"));
        assert_eq!(for_error(&d), ExitCode::Usage);
    }

    #[test]
    fn storage_errors_map_to_3() {
        let e = AppError::WorkspaceMissing;
        assert_eq!(for_error(&e), ExitCode::Workspace);
        assert_eq!(ExitCode::Success.as_i32(), 0);
    }
}
