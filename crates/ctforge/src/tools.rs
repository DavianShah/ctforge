//! Executable discovery and version probing.
//!
//! Resolves a tool's executable from an explicit path, a configured override,
//! or `PATH`, then probes its version with a bounded, supervised child process.
//! Availability is a typed state, never a crash (`NFR-001`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::domain::ToolAvailability;
use crate::runtime::{InvocationSpec, ProcessRunner, RunError};

/// Where an executable came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Found at this absolute path.
    Found(PathBuf),
    /// Not found on the search path.
    NotFound,
}

/// A discovered tool with its availability and version.
#[derive(Debug, Clone)]
pub struct ToolStatus {
    pub tool_id: String,
    pub executable_path: Option<PathBuf>,
    pub availability: ToolAvailability,
    pub version: Option<String>,
    /// Why it is unavailable / unsupported, when applicable.
    pub detail: Option<String>,
}

/// Resolve an executable.
///
/// Order: explicit absolute path (must be a file and, on Unix, executable),
/// then each directory on `PATH`. Never resolves through a shell.
pub fn resolve_executable(
    name: &OsString,
    explicit: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
) -> Resolution {
    if let Some(path) = explicit {
        return if is_executable_file(path) {
            Resolution::Found(path.to_path_buf())
        } else {
            Resolution::NotFound
        };
    }

    let name_path = Path::new(name);
    if name_path.is_absolute() {
        return if is_executable_file(name_path) {
            Resolution::Found(name_path.to_path_buf())
        } else {
            Resolution::NotFound
        };
    }

    let Some(path_var) = path_var else {
        return Resolution::NotFound;
    };
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(name_path);
        if is_executable_file(&candidate) {
            return Resolution::Found(candidate);
        }
    }
    Resolution::NotFound
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// A known external tool CTFORGE can integrate with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSpec {
    /// Stable tool/adapter id (matches `AdapterMeta::id` where applicable).
    pub id: &'static str,
    pub display_name: &'static str,
    /// Executable name resolved on `PATH`.
    pub executable: &'static str,
    /// Argument vector for a bounded version probe.
    pub version_args: &'static [&'static str],
    /// Capability category (e.g. `general`, `elf`, `reverse`).
    pub category: &'static str,
    /// Capabilities this tool provides.
    pub capabilities: &'static [&'static str],
}

/// The built-in tool registry (`03-tech-stack.md` §4).
///
/// These are the tools CTFORGE knows how to drive. Detection never installs.
pub const REGISTRY: &[ToolSpec] = &[
    ToolSpec {
        id: "system.file",
        display_name: "file(1)",
        executable: "file",
        version_args: &["--version"],
        category: "general",
        capabilities: &["file.type_identification"],
    },
    ToolSpec {
        id: "bin.strings",
        display_name: "strings(1)",
        executable: "strings",
        version_args: &["--version"],
        category: "elf",
        capabilities: &["strings.extract"],
    },
    ToolSpec {
        id: "elf.readelf",
        display_name: "readelf(1)",
        executable: "readelf",
        version_args: &["--version"],
        category: "elf",
        capabilities: &["elf.headers", "elf.sections", "elf.symbols"],
    },
    ToolSpec {
        id: "elf.checksec",
        display_name: "checksec",
        executable: "checksec",
        version_args: &["--version"],
        category: "elf",
        capabilities: &["elf.protections"],
    },
    ToolSpec {
        id: "reverse.ghidra-headless",
        display_name: "Ghidra Headless",
        executable: "analyzeHeadless",
        version_args: &["-version"],
        category: "reverse",
        capabilities: &["reverse.decompile", "reverse.functions"],
    },
    ToolSpec {
        id: "reverse.pyghidra",
        display_name: "Ghidra PyGhidra launcher",
        executable: "pyghidraRun",
        version_args: &["--help"],
        category: "reverse",
        capabilities: &["reverse.decompile", "reverse.functions"],
    },
    ToolSpec {
        id: "forensics.exiftool",
        display_name: "ExifTool",
        executable: "exiftool",
        version_args: &["-ver"],
        category: "forensics",
        capabilities: &["forensics.metadata"],
    },
];

/// Look up a registry entry by id.
pub fn find_tool(id: &str) -> Option<&'static ToolSpec> {
    REGISTRY.iter().find(|t| t.id == id)
}

/// Tools in a category (all when `category` is `None`).
pub fn tools_in_category(category: Option<&str>) -> Vec<&'static ToolSpec> {
    REGISTRY
        .iter()
        .filter(|t| match category {
            Some(c) => t.category == c,
            None => true,
        })
        .collect()
}

/// Probe a tool by resolving it and running a version command.
///
/// `version_args` is passed as an argument vector. The probe is bounded by
/// `timeout` and small output caps. A non-zero exit or timeout yields
/// `ProbeFailed`, not an error.
pub async fn probe_tool(
    runner: &ProcessRunner,
    tool_id: &str,
    executable_name: &str,
    version_args: &[&str],
    timeout: Duration,
) -> ToolStatus {
    let name = OsString::from(executable_name);
    let path_var = std::env::var_os("PATH");
    let resolution = resolve_executable(&name, None, path_var.as_deref());

    let path = match resolution {
        Resolution::Found(p) => p,
        Resolution::NotFound => {
            return ToolStatus {
                tool_id: tool_id.to_string(),
                executable_path: None,
                availability: ToolAvailability::NotFound,
                version: None,
                detail: Some(format!("{executable_name} not found on PATH")),
            };
        }
    };

    let mut spec = InvocationSpec::new(&path, version_args.iter().map(OsString::from).collect());
    spec.label = tool_id.to_string();
    spec.timeout = timeout;
    spec.stdout_limit_bytes = 64 * 1024;
    spec.stderr_limit_bytes = 64 * 1024;

    match runner.run(&spec).await {
        Ok(outcome) => {
            let text = String::from_utf8_lossy(&outcome.stdout);
            let stderr = String::from_utf8_lossy(&outcome.stderr);
            let version = first_version_line(&text).or_else(|| first_version_line(&stderr));
            let availability = if outcome.timed_out {
                ToolAvailability::ProbeFailed
            } else if outcome.exit_code == Some(0) {
                ToolAvailability::Available
            } else {
                ToolAvailability::ProbeFailed
            };
            ToolStatus {
                tool_id: tool_id.to_string(),
                executable_path: Some(path),
                availability,
                version,
                detail: if availability == ToolAvailability::ProbeFailed {
                    Some(format!(
                        "version probe exited {:?}{}",
                        outcome.exit_code,
                        if outcome.timed_out {
                            " (timed out)"
                        } else {
                            ""
                        }
                    ))
                } else {
                    None
                },
            }
        }
        Err(RunError::ProgramUnavailable(msg)) => ToolStatus {
            tool_id: tool_id.to_string(),
            executable_path: None,
            availability: ToolAvailability::Misconfigured,
            version: None,
            detail: Some(msg),
        },
        Err(err) => ToolStatus {
            tool_id: tool_id.to_string(),
            executable_path: Some(path),
            availability: ToolAvailability::ProbeFailed,
            version: None,
            detail: Some(err.to_string()),
        },
    }
}

/// First non-empty line, trimmed and length-bounded.
fn first_version_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_absolute_existing_executable() {
        let exe = std::env::current_exe().unwrap();
        let name = OsString::from("x");
        assert_eq!(
            resolve_executable(&name, Some(&exe), None),
            Resolution::Found(exe)
        );
    }

    #[test]
    fn missing_absolute_path_is_not_found() {
        let name = OsString::from("x");
        assert_eq!(
            resolve_executable(&name, Some(Path::new("/no/such/exe")), None),
            Resolution::NotFound
        );
    }

    #[test]
    fn resolves_from_path_var() {
        let name = OsString::from("sh");
        let path_var = std::env::var_os("PATH").unwrap();
        let resolved = resolve_executable(&name, None, Some(&path_var));
        assert!(matches!(resolved, Resolution::Found(_)));
    }

    #[test]
    fn no_path_var_and_no_explicit_is_not_found() {
        let name = OsString::from("sh");
        assert_eq!(resolve_executable(&name, None, None), Resolution::NotFound);
    }

    #[tokio::test]
    async fn probe_missing_tool_is_not_found_state() {
        let runner = ProcessRunner::static_only();
        let status = probe_tool(
            &runner,
            "test.missing",
            "ctforge-definitely-not-a-real-tool",
            &["--version"],
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(status.availability, ToolAvailability::NotFound);
        assert!(status.executable_path.is_none());
    }

    #[tokio::test]
    async fn probe_available_tool_reports_version() {
        let runner = ProcessRunner::static_only();
        let status = probe_tool(
            &runner,
            "test.sh",
            "sh",
            &["-c", "echo sh-version-1.0"],
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(status.availability, ToolAvailability::Available);
        assert_eq!(status.version.as_deref(), Some("sh-version-1.0"));
        assert!(status.executable_path.is_some());
    }

    #[tokio::test]
    async fn probe_nonzero_exit_is_probe_failed() {
        let runner = ProcessRunner::static_only();
        let status = probe_tool(
            &runner,
            "test.fail",
            "sh",
            &["-c", "exit 2"],
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(status.availability, ToolAvailability::ProbeFailed);
    }
}
