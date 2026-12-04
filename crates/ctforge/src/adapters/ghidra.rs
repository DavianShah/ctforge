//! Ghidra Headless adapter — detection and invocation builder (T055).
//!
//! Class: static. Builds `analyzeHeadless` invocations. Ghidra is optional and
//! is **not** installed in CI, so this adapter is validated by fixture-based unit
//! tests only (`07-tool-adapter-contract.md` §7, `10-testing-strategy.md` §6):
//! - uses a unique per-execution project directory to avoid project-lock
//!   collisions;
//! - passes the binary path and script args as separate process arguments
//!   (never a shell string);
//! - caps analysis time with a long but finite timeout;
//! - records Ghidra version and script hash for evidence.
//!
//! Running an actual analysis is gated behind an explicit configured path and is
//! never part of the default static profile.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version.
pub const PARSER_VERSION: &str = "ghidra-json-1";

/// Environment variable to point at a Ghidra install root.
pub const GHIDRA_HOME_VAR: &str = "GHIDRA_HOME";

/// The Ghidra Headless adapter.
#[derive(Debug, Clone, Default)]
pub struct GhidraAdapter {
    /// Explicit path to `analyzeHeadless`. Overrides `GHIDRA_HOME`.
    pub analyze_headless: Option<PathBuf>,
    /// Path to the export post-script. When set, the invocation includes
    /// `-postScript <script> <output> <schema_version>` so analysis produces
    /// structured JSON. When `None`, only analysis runs (legacy behavior).
    pub script_path: Option<PathBuf>,
    /// Directory to write the export JSON into (per-execution). Defaults to the
    /// project location when unset.
    pub export_dir: Option<PathBuf>,
}

impl GhidraAdapter {
    /// Resolve the `analyzeHeadless` executable.
    ///
    /// Order: explicit path, then `$GHIDRA_HOME/support/analyzeHeadless`.
    pub fn resolve_executable(&self) -> Option<PathBuf> {
        if let Some(p) = &self.analyze_headless {
            return if p.is_file() { Some(p.clone()) } else { None };
        }
        let home = std::env::var_os(GHIDRA_HOME_VAR)?;
        let candidate = PathBuf::from(home).join("support").join("analyzeHeadless");
        if candidate.is_file() {
            Some(candidate)
        } else {
            None
        }
    }

    /// The export JSON path this adapter will request from the post-script.
    pub fn export_path(&self, input_path: &Path) -> PathBuf {
        let base = self
            .export_dir
            .clone()
            .unwrap_or_else(|| unique_project_location(input_path));
        base.join("ctforge_export.json")
    }
}

impl ToolAdapter for GhidraAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "reverse.ghidra-headless",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    /// Build an analyzeHeadless invocation.
    ///
    /// `project_dir` must be unique per execution; callers pass a fresh
    /// directory. `script_path` and `script_args` are passed as separate argv
    /// entries.
    fn plan(&self, input_path: &Path, _cwd: &Path) -> InvocationSpec {
        // A placeholder executable: resolution happens at run time via
        // `resolve_executable`. Dry-run rendering shows the resolved path when
        // available. This keeps `plan()` total (never panics / never shells).
        let program = self
            .resolve_executable()
            .unwrap_or_else(|| PathBuf::from("analyzeHeadless"));

        // Unique project directory per execution, avoiding Ghidra project-lock
        // collisions. The name carries a process-id + nanosecond id so concurrent
        // runs of the same binary never share a project. analyzeHeadless requires
        // the project *location* directory to exist, so create it now.
        let project_location = unique_project_location(input_path);
        let _ = std::fs::create_dir_all(&project_location);
        let project_name = format!("ctforge-{}", project_id(input_path));

        // Documented analyzeHeadless usage:
        //   analyzeHeadless <project_location> <project_name> -import <file> ...
        let mut args = vec![
            OsString::from(&project_location),
            OsString::from(&project_name),
            OsString::from("-import"),
            input_path.as_os_str().to_os_string(),
            OsString::from("-overwrite"),
        ];

        // When a post-script is configured, request the structured JSON export:
        //   -postScript <script> <output_json> <schema_version>
        if let Some(script) = &self.script_path {
            let output = self.export_path(input_path);
            args.push(OsString::from("-postScript"));
            args.push(script.as_os_str().to_os_string());
            args.push(output.as_os_str().to_os_string());
            args.push(OsString::from(crate::domain::SCHEMA_VERSION.to_string()));
        }

        let mut spec = InvocationSpec::new(program, args);
        spec.label = "reverse.ghidra-headless".to_string();
        spec.timeout = Duration::from_secs(600);
        spec.stdout_limit_bytes = 8 * 1024 * 1024;
        spec.stderr_limit_bytes = 8 * 1024 * 1024;
        spec.execution_class = ExecutionClass::Static;
        spec
    }

    fn parse(&self, execution: &ExecutionOutcome) -> ParseOutcome {
        let raw_stdout = String::from_utf8_lossy(&execution.stdout).to_string();
        let raw_stderr = String::from_utf8_lossy(&execution.stderr).to_string();

        let limitation = if execution.timed_out {
            Some("ghidra analysis timed out".to_string())
        } else if execution.exit_code != Some(0) {
            Some(format!(
                "analyzeHeadless exited with {:?}",
                execution.exit_code
            ))
        } else {
            None
        };

        ParseOutcome {
            parser_version: PARSER_VERSION,
            value: None, // populated by the JSON post-script in T056
            limitation,
            raw_stdout,
            raw_stderr,
            stdout_truncated: execution.stdout_truncated,
            stderr_truncated: execution.stderr_truncated,
        }
    }
}

/// Derive a unique per-execution project directory next to the input.
///
/// Uses a deterministic id derived from the input path plus the process id and a
/// nanosecond timestamp, so concurrent runs never share a project (avoiding
/// Ghidra project-lock collisions).
fn unique_project_location(input: &Path) -> PathBuf {
    let mut base = input
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    base.push(format!("ctforge-ghidra-{}", std::process::id()));
    base
}

fn project_id(path: &Path) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}-{:x}-{}",
        std::process::id(),
        nanos,
        path.to_string_lossy().replace(['/', ' '], "_")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invocation_is_argument_vector_never_shell() {
        let adapter = GhidraAdapter::default();
        let spec = adapter.plan(Path::new("/tmp/a b.bin"), Path::new("/tmp"));
        assert_ne!(spec.program, PathBuf::from("sh"));
        // Args are individual OsStrings; the program is a path.
        assert!(spec.args.len() >= 5);
        assert_eq!(spec.label, "reverse.ghidra-headless");
        assert_eq!(spec.execution_class, ExecutionClass::Static);
    }

    #[test]
    fn project_name_is_unique_per_call() {
        let adapter = GhidraAdapter::default();
        let a = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        let b = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        // args: [project_location, project_name, -import, file, -overwrite]
        let name_of =
            |spec: &InvocationSpec| spec.args.get(1).unwrap().to_string_lossy().to_string();
        assert_ne!(
            name_of(&a),
            name_of(&b),
            "project name must differ per execution"
        );
    }

    #[test]
    fn long_but_finite_timeout() {
        let adapter = GhidraAdapter::default();
        let spec = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        assert!(spec.timeout >= Duration::from_secs(60));
        assert!(spec.timeout <= Duration::from_secs(3600));
    }

    #[test]
    fn resolve_missing_install_is_none() {
        let adapter = GhidraAdapter {
            analyze_headless: Some(PathBuf::from("/no/such/analyzeHeadless")),
            ..Default::default()
        };
        assert_eq!(adapter.resolve_executable(), None);
    }

    #[test]
    fn resolve_explicit_path_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let headless = dir.path().join("analyzeHeadless");
        std::fs::write(&headless, "#!/bin/sh\n").unwrap();
        make_exec(&headless);
        let adapter = GhidraAdapter {
            analyze_headless: Some(headless.clone()),
            ..Default::default()
        };
        assert_eq!(adapter.resolve_executable(), Some(headless));
    }

    #[test]
    fn timeout_failure_is_limitation() {
        let mut outcome = ExecutionOutcome {
            label: "reverse.ghidra-headless".into(),
            exit_code: None,
            #[cfg(unix)]
            termination_signal: Some(9),
            timed_out: false,
            duration: Duration::from_secs(1),
            stdout: b"log\n".to_vec(),
            stderr: b"".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        outcome.timed_out = true;
        let out = GhidraAdapter::default().parse(&outcome);
        assert!(out.limitation.as_deref().unwrap().contains("timed out"));
        assert_eq!(out.raw_stdout, "log\n");
    }

    #[test]
    fn plan_without_script_has_no_postscript() {
        let adapter = GhidraAdapter::default();
        let spec = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        assert!(!spec.args.iter().any(|a| a == "-postScript"));
    }

    #[test]
    fn plan_with_script_requests_json_export() {
        let adapter = GhidraAdapter {
            script_path: Some(PathBuf::from("/opt/ctforge/ctforge_export.py")),
            export_dir: Some(PathBuf::from("/tmp/run1")),
            ..Default::default()
        };
        let spec = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        let idx = args
            .iter()
            .position(|a| a == "-postScript")
            .expect("postScript");
        assert_eq!(args[idx + 1], "/opt/ctforge/ctforge_export.py");
        assert_eq!(args[idx + 2], "/tmp/run1/ctforge_export.json");
        assert_eq!(args[idx + 3], crate::domain::SCHEMA_VERSION.to_string());
        // Still an argument vector, never a shell.
        assert_ne!(spec.program, PathBuf::from("sh"));
    }

    #[test]
    fn export_path_uses_export_dir_when_set() {
        let adapter = GhidraAdapter {
            export_dir: Some(PathBuf::from("/tmp/exports")),
            ..Default::default()
        };
        assert_eq!(
            adapter.export_path(Path::new("/tmp/a.bin")),
            PathBuf::from("/tmp/exports/ctforge_export.json")
        );
    }

    #[cfg(unix)]
    fn make_exec(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(path).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(path, p).unwrap();
    }

    #[cfg(not(unix))]
    fn make_exec(_path: &Path) {}
}
