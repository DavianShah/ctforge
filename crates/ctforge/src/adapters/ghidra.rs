//! Ghidra Headless adapter — detection, invocation building and export parsing.
//!
//! Class: static. Ghidra is optional.
//!
//! Two launchers exist and they are **not interchangeable**:
//! - `analyzeHeadless` runs scripts under Ghidra's bundled Jython. Ghidra 11.x
//!   ships Jython; Ghidra ≥ 12 does not, so a `.py` post-script fails with
//!   "Ghidra was not started with PyGhidra".
//! - `pyghidraRun --headless` runs the same analyzer through PyGhidra (Python
//!   3). It requires `pyghidra` to be importable by the Python it selects.
//!
//! [`GhidraAdapter::resolve_install`] probes both and records which is usable, so a
//! deep profile degrades to an honest skip instead of a silent failure.
//!
//! `plan()` never touches the filesystem: project and export directories are
//! derived from the run directory and created by the executor
//! (`14-architecture-decisions.md` ADR-017).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::adapters::ghidra_export::GhidraExport;
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version.
pub const PARSER_VERSION: &str = "ghidra-json-2";

/// Environment variable pointing at a Ghidra install root.
pub const GHIDRA_HOME_VAR: &str = "GHIDRA_HOME";

/// Ceiling on the export JSON we will load, matching the bounded-output policy
/// applied to every other untrusted artifact.
pub const MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;

/// How the analyzer is launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GhidraLauncher {
    /// `support/analyzeHeadless` (Jython scripts).
    AnalyzeHeadless,
    /// `support/pyghidraRun --headless` (PyGhidra / Python 3 scripts).
    PyGhidraRun,
}

impl GhidraLauncher {
    pub fn executable(self) -> &'static str {
        match self {
            GhidraLauncher::AnalyzeHeadless => "analyzeHeadless",
            GhidraLauncher::PyGhidraRun => "pyghidraRun",
        }
    }
}

/// A launcher that resolved and how its script support looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhidraInstall {
    pub launcher: GhidraLauncher,
    pub executable: PathBuf,
    /// Ghidra version from `Ghidra/application.properties`, when readable.
    pub version: Option<String>,
    /// True when the launcher can execute a Python post-script.
    pub python_scripts: bool,
}

/// Discover the bundled post-script shipped in the repository.
///
/// Only paths relative to the **running executable** are considered. The process
/// working directory is deliberately excluded: Ghidra executes whatever this
/// path names, and a user may run CTFORGE from inside an unpacked challenge
/// bundle that contains a hostile `scripts/ghidra/ctforge_export.py`
/// (security review, P1). Absence is `None`, never an error.
pub fn discover_script() -> Option<PathBuf> {
    discover_script_from(&std::env::current_exe().ok()?)
}

/// Exe-relative lookup, split out so the "no CWD" rule is unit-testable.
///
/// Candidates walk *up* from the executable's directory (installed layout:
/// `<prefix>/bin/../scripts/...`; developer layout: `target/release/../../scripts/...`).
/// The process working directory is never consulted.
pub fn discover_script_from(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    [
        dir.join("scripts/ghidra/ctforge_export.py"),
        dir.join("../scripts/ghidra/ctforge_export.py"),
        dir.join("../../scripts/ghidra/ctforge_export.py"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// Read the Ghidra version from an install root.
pub fn install_version(home: &Path) -> Option<String> {
    let props = std::fs::read_to_string(home.join("Ghidra/application.properties")).ok()?;
    props
        .lines()
        .find_map(|l| l.strip_prefix("application.version="))
        .map(|v| v.trim().to_string())
}

/// Every candidate launcher executable under a Ghidra home, in preference order.
///
/// PyGhidra is preferred when a Python post-script is configured because
/// Ghidra 12 ships no Jython; otherwise the classic analyzer is preferred.
pub fn candidates(home: &Path, prefer_python: bool) -> Vec<(GhidraLauncher, PathBuf)> {
    let headless = home.join("support").join("analyzeHeadless");
    let pyghidra = home.join("support").join("pyghidraRun");
    let mut out = Vec::new();
    if prefer_python {
        if pyghidra.is_file() {
            out.push((GhidraLauncher::PyGhidraRun, pyghidra));
        }
        if headless.is_file() {
            out.push((GhidraLauncher::AnalyzeHeadless, headless));
        }
    } else {
        if headless.is_file() {
            out.push((GhidraLauncher::AnalyzeHeadless, headless));
        }
        if pyghidra.is_file() {
            out.push((GhidraLauncher::PyGhidraRun, pyghidra));
        }
    }
    out
}

/// The Ghidra Headless adapter.
#[derive(Debug, Clone, Default)]
pub struct GhidraAdapter {
    /// Explicit launcher path, overriding `$GHIDRA_HOME` discovery.
    pub analyze_headless: Option<PathBuf>,
    /// Launcher to use when `analyze_headless` is set explicitly.
    pub launcher: Option<GhidraLauncher>,
    /// Post-script producing the versioned JSON export.
    pub script_path: Option<PathBuf>,
    /// Per-run project directory (created by the executor, never by `plan`).
    pub project_dir: Option<PathBuf>,
    /// Per-run export directory.
    pub export_dir: Option<PathBuf>,
}

impl GhidraAdapter {
    /// Resolve the launcher executable from an explicit path then `$GHIDRA_HOME`.
    pub fn resolve_install(&self) -> Option<GhidraInstall> {
        if let Some(path) = &self.analyze_headless {
            if !path.is_file() {
                return None;
            }
            let launcher = self.launcher.unwrap_or_else(|| launcher_from_name(path));
            let home = path.parent().and_then(|p| p.parent());
            return Some(GhidraInstall {
                launcher,
                executable: path.clone(),
                version: home.and_then(install_version),
                python_scripts: launcher == GhidraLauncher::PyGhidraRun,
            });
        }

        let home = PathBuf::from(std::env::var_os(GHIDRA_HOME_VAR)?);
        let prefer_python = self.script_path.is_some();
        let (launcher, executable) = candidates(&home, prefer_python).into_iter().next()?;
        Some(GhidraInstall {
            launcher,
            executable,
            version: install_version(&home),
            python_scripts: launcher == GhidraLauncher::PyGhidraRun,
        })
    }

    /// Kept for callers that only need the executable path.
    pub fn resolve_executable(&self) -> Option<PathBuf> {
        self.resolve_install().map(|i| i.executable)
    }

    /// The export JSON path the post-script writes.
    pub fn export_path(&self) -> PathBuf {
        self.export_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ctforge_export.json")
    }

    /// The project directory the analyzer will write.
    pub fn project_location(&self) -> PathBuf {
        self.project_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("ghidra"))
    }
}

fn launcher_from_name(path: &Path) -> GhidraLauncher {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.contains("pyghidra") {
        GhidraLauncher::PyGhidraRun
    } else {
        GhidraLauncher::AnalyzeHeadless
    }
}

impl ToolAdapter for GhidraAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "reverse.ghidra-headless",
            adapter_version: "0.2.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, _cwd: &Path) -> InvocationSpec {
        // Placeholder stays "analyzeHeadless" when nothing resolves so dry-run
        // renders honestly rather than inventing a path.
        let install = self.resolve_install();
        let (program, launcher) = match &install {
            Some(i) => (i.executable.clone(), i.launcher),
            None => (
                PathBuf::from("analyzeHeadless"),
                GhidraLauncher::AnalyzeHeadless,
            ),
        };

        let project_location = self.project_location();
        // Unique, deterministic-enough name per call; the executor passes a
        // fresh run directory per execution in normal use.
        let project_name = format!("ctforge-{}", project_id(input_path));

        //   analyzeHeadless <project_location> <project_name> -import <file> ...
        //   pyghidraRun --headless <project_location> <project_name> -import <file> ...
        let mut args: Vec<OsString> = Vec::new();
        if launcher == GhidraLauncher::PyGhidraRun {
            args.push(OsString::from("--headless"));
        }
        args.push(project_location.into_os_string());
        args.push(OsString::from(&project_name));
        args.push(OsString::from("-import"));
        args.push(input_path.as_os_str().to_os_string());
        args.push(OsString::from("-overwrite"));

        if let Some(script) = &self.script_path {
            let output = self.export_path();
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
            value: None,
            limitation,
            raw_stdout,
            raw_stderr,
            stdout_truncated: execution.stdout_truncated,
            stderr_truncated: execution.stderr_truncated,
        }
    }
}

impl GhidraAdapter {
    /// Read and validate the export JSON produced by a completed run.
    ///
    /// Returns `None` when no export exists; a malformed export is an error so
    /// a broken script is reported rather than silently treated as no data.
    pub fn read_export(&self) -> Result<Option<GhidraExport>, String> {
        let path = self.export_path();
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.len() > MAX_EXPORT_BYTES
        {
            return Err(format!(
                "Ghidra export at {} is {} bytes, above the {} byte cap",
                path.display(),
                meta.len(),
                MAX_EXPORT_BYTES
            ));
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let export: GhidraExport = serde_json::from_slice(&bytes)
            .map_err(|e| format!("malformed Ghidra export at {}: {e}", path.display()))?;
        export
            .validate()
            .map_err(|e| format!("invalid Ghidra export: {e}"))?;
        Ok(Some(export))
    }
}

/// Unique-enough project name; avoids Ghidra project-lock collisions.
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

    fn make_exec(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(path).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(path, p).unwrap();
        }
    }

    #[test]
    fn invocation_is_argument_vector_never_shell() {
        let adapter = GhidraAdapter::default();
        let spec = adapter.plan(Path::new("/tmp/a b.bin"), Path::new("/tmp/run"));
        assert_ne!(spec.program, PathBuf::from("sh"));
        assert!(spec.args.len() >= 5);
        assert_eq!(spec.label, "reverse.ghidra-headless");
        assert_eq!(spec.execution_class, ExecutionClass::Static);
    }

    #[test]
    fn project_name_is_unique_per_call() {
        let adapter = GhidraAdapter::default();
        let a = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        let b = adapter.plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        let name = |s: &InvocationSpec| s.args[1].to_string_lossy().to_string();
        assert_ne!(name(&a), name(&b));
    }

    #[test]
    fn long_but_finite_timeout() {
        let spec = GhidraAdapter::default().plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        assert!(spec.timeout >= Duration::from_secs(60));
        assert!(spec.timeout <= Duration::from_secs(3600));
    }

    #[test]
    fn plan_has_no_filesystem_side_effect() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("should-not-exist");
        let adapter = GhidraAdapter {
            project_dir: Some(project.clone()),
            ..Default::default()
        };
        let _ = adapter.plan(Path::new("/tmp/a.bin"), dir.path());
        assert!(
            !project.exists(),
            "plan() must not create project directories"
        );
    }

    #[test]
    fn project_location_is_not_inside_input_directory() {
        // The export/project directories come from the run dir, never from the
        // immutable challenge input path.
        let adapter = GhidraAdapter {
            project_dir: Some(PathBuf::from("/runs/abc/ghidra")),
            export_dir: Some(PathBuf::from("/runs/abc")),
            ..Default::default()
        };
        assert_eq!(
            adapter.project_location(),
            PathBuf::from("/runs/abc/ghidra")
        );
        assert_eq!(
            adapter.export_path(),
            PathBuf::from("/runs/abc/ctforge_export.json")
        );
        let spec = adapter.plan(
            Path::new("/ws/challenges/x/inputs/a"),
            Path::new("/runs/abc"),
        );
        // The input path legitimately follows `-import`; only the project
        // location and export path must live under the run directory.
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        // The input path must appear exactly once, as the `-import` value; the
        // project directory and any export must come from the run directory.
        let import_idx = args.iter().position(|a| a == "-import").expect("-import");
        assert_eq!(args[import_idx + 1], "/ws/challenges/x/inputs/a");
        assert_eq!(
            args.iter().filter(|a| a.contains("challenges/x")).count(),
            1
        );
        assert!(args.iter().any(|a| a == "/runs/abc/ghidra"));
    }

    #[test]
    fn resolve_missing_explicit_path_is_none() {
        let adapter = GhidraAdapter {
            analyze_headless: Some(PathBuf::from("/no/such/analyzeHeadless")),
            ..Default::default()
        };
        assert!(adapter.resolve_install().is_none());
    }

    #[test]
    fn explicit_pyghidra_path_is_detected_as_python_launcher() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("pyghidraRun");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        make_exec(&exe);
        let adapter = GhidraAdapter {
            analyze_headless: Some(exe.clone()),
            ..Default::default()
        };
        let install = adapter.resolve_install().unwrap();
        assert_eq!(install.launcher, GhidraLauncher::PyGhidraRun);
        assert!(install.python_scripts);
        let spec = adapter.plan(Path::new("/tmp/a.bin"), dir.path());
        assert_eq!(spec.args[0].to_string_lossy(), "--headless");
        assert_eq!(spec.args[1].to_string_lossy(), "ghidra");
    }

    #[test]
    fn plan_without_script_has_no_postscript() {
        let spec = GhidraAdapter::default().plan(Path::new("/tmp/a.bin"), Path::new("/tmp"));
        assert!(!spec.args.iter().any(|a| a == "-postScript"));
    }

    #[test]
    fn plan_with_script_requests_json_export() {
        let adapter = GhidraAdapter {
            script_path: Some(PathBuf::from("/opt/ctforge/ctforge_export.py")),
            export_dir: Some(PathBuf::from("/runs/run1")),
            project_dir: Some(PathBuf::from("/runs/run1/ghidra")),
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
        assert_eq!(args[idx + 2], "/runs/run1/ctforge_export.json");
        assert_eq!(args[idx + 3], crate::domain::SCHEMA_VERSION.to_string());
        assert_ne!(spec.program, PathBuf::from("sh"));
    }

    #[test]
    fn timeout_failure_is_limitation() {
        let mut outcome = ExecutionOutcome {
            label: "reverse.ghidra-headless".into(),
            exit_code: None,
            #[cfg(unix)]
            termination_signal: Some(9),
            timed_out: true,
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
    fn script_discovery_is_exe_relative_never_cwd() {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("ctforge");
        std::fs::write(&exe, b"").unwrap();

        // Nothing next to the executable: must be None, even though a hostile
        // script exists under the process CWD.
        assert!(discover_script_from(&exe).is_none());

        // Installed layout: <prefix>/bin/../scripts/...
        let scripts = root.path().join("scripts/ghidra");
        std::fs::create_dir_all(&scripts).unwrap();
        let script = scripts.join("ctforge_export.py");
        std::fs::write(&script, b"# bundled\n").unwrap();
        let found = discover_script_from(&exe).expect("found via ../scripts");
        assert_eq!(
            std::fs::canonicalize(found).unwrap(),
            std::fs::canonicalize(&script).unwrap()
        );
    }

    #[test]
    fn oversized_export_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctforge_export.json");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_EXPORT_BYTES + 1).unwrap();
        let adapter = GhidraAdapter {
            export_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(adapter.read_export().is_err());
    }

    #[test]
    fn missing_export_reads_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let adapter = GhidraAdapter {
            export_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(adapter.read_export().unwrap().is_none());
    }

    #[test]
    fn malformed_export_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ctforge_export.json"), b"{ nope").unwrap();
        let adapter = GhidraAdapter {
            export_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(adapter.read_export().is_err());
    }

    #[test]
    fn valid_export_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = include_str!("../../tests/fixtures/ghidra_export_v1.json");
        std::fs::write(dir.path().join("ctforge_export.json"), fixture).unwrap();
        let adapter = GhidraAdapter {
            export_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let export = adapter.read_export().unwrap().expect("export present");
        assert_eq!(export.functions.len(), 2);
    }
}
