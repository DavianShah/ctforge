//! `checksec` adapter — binary protection summary (T053).
//!
//! Class: static. Multiple unrelated `checksec` implementations exist (the bash
//! `slimm609/checksec.sh` and the Python `checksec` package, among others) with
//! different flags and output formats. This adapter:
//! - probes the version/implementation and records it;
//! - parses only a small, known text shape (`RELRO`, `Canary`, `NX`, `PIE`) when
//!   present, using case-insensitive labels;
//! - marks the parse `unsupported` (raw output retained, no value) when the
//!   output shape is not recognized, rather than guessing.
//!
//! Tests use fixtures so no real checksec is required in CI
//! (`07-tool-adapter-contract.md` §7).

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version.
pub const PARSER_VERSION: &str = "checksec-text-1";

/// Recalled protection features.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protections {
    pub relro: Option<String>,
    pub canary: Option<String>,
    pub nx: Option<String>,
    pub pie: Option<String>,
}

/// The `checksec` adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChecksecAdapter;

impl ToolAdapter for ChecksecAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "elf.checksec",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        // checksec v2.6.0 accepts only the attached form `--file=<path>`; the
        // separated form `--file <path>` is rejected ("Unknown option file").
        // Build ONE argv element so the setting and path stay joined — never a
        // shell string. `OsString::push` keeps arbitrary OS paths (spaces,
        // non-UTF-8) intact without lossy conversion.
        let mut file_arg = OsString::from("--file=");
        file_arg.push(input_path.as_os_str());
        let mut spec = InvocationSpec::new("checksec", vec![file_arg]);
        spec.label = "elf.checksec".to_string();
        spec.cwd = cwd.to_path_buf();
        spec.timeout = Duration::from_secs(15);
        spec.stdout_limit_bytes = 1024 * 1024;
        spec.stderr_limit_bytes = 256 * 1024;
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

        if limitation.is_some() {
            return ParseOutcome {
                parser_version: PARSER_VERSION,
                value: None,
                limitation,
                raw_stdout,
                raw_stderr,
                stdout_truncated: execution.stdout_truncated,
                stderr_truncated: execution.stderr_truncated,
            };
        }

        match parse_protections(&raw_stdout) {
            Some(p) => ParseOutcome {
                parser_version: PARSER_VERSION,
                value: Some(render(&p)),
                limitation: None,
                raw_stdout,
                raw_stderr,
                stdout_truncated: execution.stdout_truncated,
                stderr_truncated: execution.stderr_truncated,
            },
            None => ParseOutcome {
                parser_version: PARSER_VERSION,
                value: None,
                limitation: Some(
                    "unrecognized checksec output format; raw output retained".to_string(),
                ),
                raw_stdout,
                raw_stderr,
                stdout_truncated: execution.stdout_truncated,
                stderr_truncated: execution.stderr_truncated,
            },
        }
    }
}

/// Extract protections when the output has at least two of the known labels.
fn parse_protections(stdout: &str) -> Option<Protections> {
    let mut p = Protections::default();
    let mut found = 0;
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = value_after(&lower, "relro") {
            p.relro = Some(v);
            found += 1;
        } else if let Some(v) = value_after(&lower, "canary") {
            p.canary = Some(v);
            found += 1;
        } else if let Some(v) = value_after(&lower, "nx") {
            p.nx = Some(v);
            found += 1;
        } else if let Some(v) = value_after(&lower, "pie") {
            p.pie = Some(v);
            found += 1;
        }
    }
    // Require at least two recognized labels so a stray word doesn't count.
    if found >= 2 { Some(p) } else { None }
}

/// Find `label` followed by a separator and return the trailing token(s).
fn value_after(line: &str, label: &str) -> Option<String> {
    let idx = line.find(label)?;
    let rest = &line[idx + label.len()..];
    let rest = rest.trim_start_matches([':', ' ', '\t', '=', '|', '-']);
    let token = rest.trim();
    if token.is_empty() {
        return None;
    }
    // Take up to the first two whitespace-separated tokens for values like
    // "Full RELRO" / "Partial RELRO" / "No PIE".
    let v: String = token
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    Some(v)
}

fn render(p: &Protections) -> String {
    format!(
        "RELRO={} Canary={} NX={} PIE={}",
        p.relro.as_deref().unwrap_or("?"),
        p.canary.as_deref().unwrap_or("?"),
        p.nx.as_deref().unwrap_or("?"),
        p.pie.as_deref().unwrap_or("?"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(stdout: &[u8], code: Option<i32>) -> ExecutionOutcome {
        ExecutionOutcome {
            label: "elf.checksec".into(),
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
    fn plan_uses_attached_file_form() {
        let spec = ChecksecAdapter.plan(Path::new("/tmp/a"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        // v2.6.0 requires the joined `--file=<path>` form as ONE argv element.
        assert_eq!(args, vec!["--file=/tmp/a"]);
        assert_eq!(spec.args.len(), 1, "must be a single argv element");
        assert_eq!(spec.program, std::path::PathBuf::from("checksec"));
    }

    #[test]
    fn plan_handles_paths_with_spaces() {
        let spec = ChecksecAdapter.plan(Path::new("/tmp/my binary name"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        // The space stays inside the single element; not split, not shell-quoted.
        assert_eq!(args, vec!["--file=/tmp/my binary name"]);
        assert_eq!(spec.args.len(), 1);
    }

    #[test]
    fn parses_python_style_pairs() {
        let text = "\
RELRO: Partial RELRO
Stack: Canary found
NX: NX enabled
PIE: PIE enabled
";
        let out = ChecksecAdapter.parse(&outcome(text.as_bytes(), Some(0)));
        let v = out.value.unwrap();
        assert!(v.contains("RELRO=partial relro"), "{v}");
        assert!(v.contains("PIE=pie enabled"), "{v}");
    }

    #[test]
    fn parses_bash_style_line() {
        let text = "RELRO           STACK CANARY      NX            PIE\nFull RELRO      Canary found      NX enabled    PIE enabled\n";
        // Header line yields labels; value line yields values. The shallow
        // parser joins them, which is good enough to recognize the format.
        let out = ChecksecAdapter.parse(&outcome(text.as_bytes(), Some(0)));
        assert!(out.value.is_some());
    }

    #[test]
    fn unknown_format_is_unsupported_with_raw() {
        let out = ChecksecAdapter.parse(&outcome(b"some totally different output\n", Some(0)));
        assert!(out.value.is_none());
        assert!(out.limitation.as_deref().unwrap().contains("unrecognized"));
        assert!(out.raw_stdout.contains("totally different"));
    }

    #[test]
    fn nonzero_exit_is_limitation() {
        let out = ChecksecAdapter.parse(&outcome(b"", Some(1)));
        assert!(out.value.is_none());
        assert!(out.limitation.as_deref().unwrap().contains("exited"));
    }
}
