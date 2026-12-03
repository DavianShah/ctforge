//! `file` adapter — file-type identification (T032).
//!
//! Class: static. Runs `file -b -- <path>` and treats the first output line as
//! the human-reported description. `file` output wording varies across
//! implementations/versions, so the description is recorded as `tool_reported`
//! data, never parsed into a hard claim (`07-tool-adapter-contract.md` §7).
//!
//! Known limitations (documented per T032 acceptance):
//! - `file` may consult magic files and its output is implementation/version
//!   dependent; we never treat the string as authoritative.
//! - `-b` suppresses the filename prefix. We pass the path after `--` so a path
//!   beginning with `-` is not read as a flag.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version; bump when the extraction logic changes.
pub const PARSER_VERSION: &str = "file-text-1";

/// The `file` adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct FileAdapter;

impl ToolAdapter for FileAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "system.file",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        let mut spec = InvocationSpec::new(
            "file",
            vec![
                OsString::from("-b"),
                OsString::from("--"),
                input_path.as_os_str().to_os_string(),
            ],
        );
        spec.label = "system.file".to_string();
        spec.cwd = cwd.to_path_buf();
        spec.timeout = Duration::from_secs(10);
        spec.stdout_limit_bytes = 1024 * 1024;
        spec.stderr_limit_bytes = 256 * 1024;
        spec.execution_class = ExecutionClass::Static;
        spec
    }

    fn parse(&self, execution: &ExecutionOutcome) -> ParseOutcome {
        let raw_stdout = String::from_utf8_lossy(&execution.stdout).to_string();
        let raw_stderr = String::from_utf8_lossy(&execution.stderr).to_string();

        let (value, limitation) = if execution.timed_out {
            (None, Some("tool timed out".to_string()))
        } else if execution.exit_code != Some(0) {
            (
                None,
                Some(format!("tool exited with {:?}", execution.exit_code)),
            )
        } else {
            match raw_stdout.lines().find(|l| !l.trim().is_empty()) {
                Some(line) => (Some(line.trim().to_string()), None),
                None => (None, Some("tool produced no description".to_string())),
            }
        };

        ParseOutcome {
            parser_version: PARSER_VERSION,
            value,
            limitation,
            raw_stdout,
            raw_stderr,
            stdout_truncated: execution.stdout_truncated,
            stderr_truncated: execution.stderr_truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(stdout: &[u8], code: Option<i32>) -> ExecutionOutcome {
        ExecutionOutcome {
            label: "system.file".into(),
            exit_code: code,
            #[cfg(unix)]
            termination_signal: None,
            timed_out: false,
            duration: Duration::from_millis(1),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn plan_puts_path_after_double_dash_and_never_shells() {
        let spec = FileAdapter.plan(Path::new("/tmp/-weird name"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["-b", "--", "/tmp/-weird name"]);
        assert_eq!(spec.program, std::path::PathBuf::from("file"));
        assert_eq!(spec.execution_class, ExecutionClass::Static);
    }

    #[test]
    fn parses_first_nonempty_line() {
        let out = FileAdapter.parse(&outcome(b"\n  ELF 64-bit LSB pie executable\n", Some(0)));
        assert_eq!(out.value.as_deref(), Some("ELF 64-bit LSB pie executable"));
        assert!(out.limitation.is_none());
        assert!(out.raw_stdout.contains("ELF"));
    }

    #[test]
    fn nonzero_exit_yields_limitation_but_keeps_raw() {
        let out = FileAdapter.parse(&outcome(b"", Some(1)));
        assert!(out.value.is_none());
        assert!(out.limitation.as_deref().unwrap().contains("exited"));
        assert_eq!(out.parser_version, PARSER_VERSION);
    }

    #[test]
    fn empty_output_is_a_documented_limitation_not_a_fake_success() {
        let out = FileAdapter.parse(&outcome(b"   \n", Some(0)));
        assert!(out.value.is_none());
        assert!(out.limitation.is_some());
    }

    #[test]
    fn timed_out_is_reported() {
        let mut o = outcome(b"partial", None);
        o.timed_out = true;
        let out = FileAdapter.parse(&o);
        assert!(out.value.is_none());
        assert_eq!(out.limitation.as_deref(), Some("tool timed out"));
        assert_eq!(out.raw_stdout, "partial");
    }
}
