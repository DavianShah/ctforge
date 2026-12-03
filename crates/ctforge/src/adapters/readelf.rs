//! `readelf` adapter — ELF header/section/symbol inspection (T052).
//!
//! Class: static. Runs `readelf -a -- <path>` and preserves the full output.
//! Machine-readable ELF facts come from the native fingerprint module; this
//! adapter's value is the raw section/symbol listing, so parsing is intentionally
//! shallow (first line + whole output retained). A malformed ELF makes readelf
//! exit non-zero, which we report as a limitation (`07-tool-adapter-contract.md`).

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version.
pub const PARSER_VERSION: &str = "readelf-text-1";

/// Cap stored output lines.
pub const MAX_LINES: usize = 50_000;

/// The `readelf` adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadelfAdapter;

impl ToolAdapter for ReadelfAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "elf.readelf",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        let mut spec = InvocationSpec::new(
            "readelf",
            vec![
                OsString::from("-a"),
                OsString::from("--"),
                input_path.as_os_str().to_os_string(),
            ],
        );
        spec.label = "elf.readelf".to_string();
        spec.cwd = cwd.to_path_buf();
        spec.timeout = Duration::from_secs(20);
        spec.stdout_limit_bytes = 8 * 1024 * 1024;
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
            Some(format!(
                "tool exited with {:?}; likely not a valid ELF",
                execution.exit_code
            ))
        } else {
            None
        };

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

    fn outcome(stdout: &[u8], stderr: &[u8], code: Option<i32>) -> ExecutionOutcome {
        ExecutionOutcome {
            label: "elf.readelf".into(),
            exit_code: code,
            #[cfg(unix)]
            termination_signal: None,
            timed_out: false,
            duration: Duration::from_millis(1),
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn plan_uses_dash_a_and_double_dash() {
        let spec = ReadelfAdapter.plan(Path::new("/tmp/a b"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["-a", "--", "/tmp/a b"]);
    }

    #[test]
    fn parses_valid_elf_output() {
        let out = ReadelfAdapter.parse(&outcome(
            b"ELF Header:\n  Magic:   7f 45 4c 46\nSection Headers:\n",
            b"",
            Some(0),
        ));
        assert!(out.value.as_deref().unwrap().contains("Section Headers"));
        assert!(out.limitation.is_none());
    }

    #[test]
    fn non_elf_nonzero_is_limitation_not_value() {
        let out = ReadelfAdapter.parse(&outcome(b"", b"readelf: Error: not ELF\n", Some(1)));
        assert!(out.value.is_none());
        assert!(out.limitation.as_deref().unwrap().contains("exited"));
        assert_eq!(out.raw_stderr, "readelf: Error: not ELF\n");
    }

    #[test]
    fn empty_success_is_documented() {
        let out = ReadelfAdapter.parse(&outcome(b"", b"", Some(0)));
        assert!(out.value.is_none() || out.value.as_deref() == Some(""));
    }
}
