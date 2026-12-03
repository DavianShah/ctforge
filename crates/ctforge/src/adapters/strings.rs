//! `strings` adapter — printable-string extraction (T051).
//!
//! Class: static. Runs `strings -n <min> -- <path>` and returns the lines.
//! Output is capped; a truncation flag is preserved. Paths with spaces and
//! leading dashes are safe (argument vector + `--`), and non-zero exit is a
//! limitation, never a fake success (`07-tool-adapter-contract.md` §7).
//!
//! Strings are leads, not proof of program logic. Findings derived from them
//! must say so.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version; bump when extraction changes.
pub const PARSER_VERSION: &str = "strings-lines-1";

/// Default minimum printable run length.
pub const DEFAULT_MIN_LEN: u32 = 4;

/// Cap stored lines so a huge binary cannot exhaust memory.
pub const MAX_LINES: usize = 20_000;

/// The `strings` adapter.
#[derive(Debug, Clone, Copy)]
pub struct StringsAdapter {
    pub min_len: u32,
}

impl Default for StringsAdapter {
    fn default() -> Self {
        Self {
            min_len: DEFAULT_MIN_LEN,
        }
    }
}

impl ToolAdapter for StringsAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "bin.strings",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        let mut spec = InvocationSpec::new(
            "strings",
            vec![
                OsString::from("-n"),
                OsString::from(self.min_len.to_string()),
                OsString::from("--"),
                input_path.as_os_str().to_os_string(),
            ],
        );
        spec.label = "bin.strings".to_string();
        spec.cwd = cwd.to_path_buf();
        spec.timeout = Duration::from_secs(30);
        spec.stdout_limit_bytes = 16 * 1024 * 1024;
        spec.stderr_limit_bytes = 1024 * 1024;
        spec.execution_class = ExecutionClass::Static;
        spec
    }

    fn parse(&self, execution: &ExecutionOutcome) -> ParseOutcome {
        let raw_stdout = String::from_utf8_lossy(&execution.stdout).to_string();
        let raw_stderr = String::from_utf8_lossy(&execution.stderr).to_string();

        let limitation = if execution.timed_out {
            Some("tool timed out".to_string())
        } else if execution.exit_code != Some(0) {
            Some(format!("tool exited with {:?}", execution.exit_code))
        } else {
            None
        };

        // When the process failed, do not present partial output as results.
        let value = if limitation.is_some() {
            None
        } else {
            let non_empty: Vec<&str> = raw_stdout.lines().filter(|l| !l.is_empty()).collect();
            let total = non_empty.len();
            let mut rendered = non_empty
                .into_iter()
                .take(MAX_LINES)
                .collect::<Vec<_>>()
                .join("\n");
            if total > MAX_LINES {
                rendered.push_str(&format!("\n[truncated at {MAX_LINES} lines]"));
            }
            Some(rendered)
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
            label: "bin.strings".into(),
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
    fn plan_is_argument_vector_with_double_dash() {
        let spec = StringsAdapter::default().plan(Path::new("/tmp/-odd name"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["-n", "4", "--", "/tmp/-odd name"]);
        assert_eq!(spec.program, std::path::PathBuf::from("strings"));
    }

    #[test]
    fn parses_lines() {
        let out = StringsAdapter::default().parse(&outcome(b"alpha\nbeta\n\ngamma\n", Some(0)));
        assert_eq!(out.value.as_deref(), Some("alpha\nbeta\ngamma"));
        assert!(out.limitation.is_none());
    }

    #[test]
    fn nonzero_exit_keeps_raw_but_no_value() {
        let out = StringsAdapter::default().parse(&outcome(b"partial", Some(1)));
        assert!(out.value.is_none());
        assert!(out.limitation.as_deref().unwrap().contains("exited"));
        assert_eq!(out.raw_stdout, "partial");
    }

    #[test]
    fn truncates_at_line_cap() {
        let big = (0..MAX_LINES + 10)
            .map(|i| format!("line{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let out = StringsAdapter::default().parse(&outcome(big.as_bytes(), Some(0)));
        let v = out.value.unwrap();
        assert!(v.contains("[truncated at"));
    }
}
