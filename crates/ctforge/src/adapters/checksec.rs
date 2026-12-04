//! `checksec` adapter — binary protection summary.
//!
//! Class: static. Multiple unrelated `checksec` implementations exist with
//! different flags and output formats. This adapter:
//! - asks `checksec v2.x` for `--format=json` (structured, locale-independent,
//!   and immune to the ANSI colouring the text output carries);
//! - falls back to a narrow text parse only when JSON is unavailable or the tool
//!   is an older/different implementation;
//! - reports `unsupported` (raw retained, no value) rather than guessing.
//!
//! The JSON form was verified against `checksec v2.6.0`
//! (`{"<path>":{"relro":"full","canary":"yes",...}}`).

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

/// Parser version; bumped because JSON is now the primary form.
pub const PARSER_VERSION: &str = "checksec-json-2";

/// Protection features recalled from either output form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protections {
    pub relro: Option<String>,
    pub canary: Option<String>,
    pub nx: Option<String>,
    pub pie: Option<String>,
    /// True when values came from `--format=json`.
    pub from_json: bool,
}

/// The `checksec` adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChecksecAdapter;

impl ToolAdapter for ChecksecAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "elf.checksec",
            adapter_version: "0.2.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        // `--file=<path>` must be ONE argv element: checksec v2.6.0 rejects the
        // separated form. `OsString::push` keeps arbitrary OS paths intact.
        let mut file_arg = OsString::from("--file=");
        file_arg.push(input_path.as_os_str());
        let mut spec =
            InvocationSpec::new("checksec", vec![file_arg, OsString::from("--format=json")]);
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

        let parsed = parse_json(&raw_stdout).or_else(|| parse_text(&raw_stdout));
        match parsed {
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

/// Parse checksec v2 JSON: `{"<path>": {"relro":"full","canary":"yes",...}}`.
fn parse_json(stdout: &str) -> Option<Protections> {
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).ok()?;
    let obj = value.as_object()?;
    // The document is keyed by file path; take the first entry that looks right.
    let entry = obj.values().find_map(|v| v.as_object())?;

    let field = |key: &str| -> Option<String> {
        entry
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
    };

    let mut p = Protections {
        relro: field("relro"),
        canary: field("canary"),
        nx: field("nx"),
        pie: field("pie"),
        from_json: true,
    };
    // Normalize yes/no into descriptive values so reports read the same as the
    // text form.
    p.canary = p.canary.map(|v| match v.as_str() {
        "yes" => "canary found".to_string(),
        "no" => "no canary".to_string(),
        other => other.to_string(),
    });
    p.pie = p.pie.map(|v| match v.as_str() {
        "yes" => "pie enabled".to_string(),
        "no" => "no pie".to_string(),
        other => other.to_string(),
    });
    p.nx = p.nx.map(|v| match v.as_str() {
        "yes" => "nx enabled".to_string(),
        "no" => "nx disabled".to_string(),
        other => other.to_string(),
    });
    if p.relro.is_none() && p.canary.is_none() && p.nx.is_none() && p.pie.is_none() {
        return None;
    }
    Some(p)
}

/// Fallback text parse for implementations without JSON output.
///
/// Handles both `RELRO: Partial RELRO` pairs and the bash tool's columnar
/// header+value layout. ANSI escapes are stripped first.
fn parse_text(stdout: &str) -> Option<Protections> {
    let clean = strip_ansi(stdout);
    let mut p = Protections::default();
    for line in clean.lines() {
        let lower = line.to_ascii_lowercase();
        if p.relro.is_none()
            && let Some(v) = value_after(&lower, "relro")
        {
            p.relro = Some(v);
        }
        if p.canary.is_none()
            && let Some(v) = value_after(&lower, "canary")
        {
            p.canary = Some(v);
        }
        if p.nx.is_none()
            && let Some(v) = value_after(&lower, "nx")
        {
            p.nx = Some(v);
        }
        if p.pie.is_none()
            && let Some(v) = value_after(&lower, "pie")
        {
            p.pie = Some(v);
        }
    }
    let found = [
        p.relro.is_some(),
        p.canary.is_some(),
        p.nx.is_some(),
        p.pie.is_some(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if found >= 2 { Some(p) } else { None }
}

/// Remove CSI/OSC/two-character escape sequences.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                // CSI: consume until a final byte in 0x40..=0x7e.
                for n in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&n) {
                        break;
                    }
                }
            }
            Some(']') => {
                // OSC: consume until BEL or ST.
                while let Some(n) = chars.next() {
                    if n == '\u{7}' {
                        break;
                    }
                    if n == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) | None => {}
        }
    }
    out
}

/// Find `label: value` and return the value.
///
/// Only the explicit `label:` form is accepted. Columnar layouts (the bash
/// `checksec.sh` table) are positionally ambiguous — a `find`-based guess could
/// attribute one column's value to another — so they are reported as an
/// unrecognized format with raw output retained instead of being misparsed
/// (`07-tool-adapter-contract.md` §8). Modern checksec answers `--format=json`,
/// which is parsed precisely.
fn value_after(line: &str, label: &str) -> Option<String> {
    let idx = line.find(label)?;
    let rest = &line[idx + label.len()..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':')?;
    let token = rest.trim();
    if token.is_empty() {
        return None;
    }
    Some(
        token
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    )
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
    fn plan_uses_attached_file_form_and_json() {
        let spec = ChecksecAdapter.plan(Path::new("/tmp/a"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["--file=/tmp/a", "--format=json"]);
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
        assert_eq!(args[0], "--file=/tmp/my binary name");
    }

    /// Verbatim output from `checksec v2.6.0 --format=json`.
    #[test]
    fn parses_real_checksec_v2_json() {
        let text = r#"{ "/tmp/duar": { "relro":"full","canary":"yes","nx":"yes","pie":"yes","rpath":"no","runpath":"no","symbols":"yes","fortify_source":"no","fortified":"0","fortify-able":"0" } }"#;
        let out = ChecksecAdapter.parse(&outcome(text.as_bytes(), Some(0)));
        let v = out.value.expect("json parsed");
        assert!(v.contains("RELRO=full"), "{v}");
        assert!(v.contains("Canary=canary found"), "{v}");
        assert!(v.contains("NX=nx enabled"), "{v}");
        assert!(v.contains("PIE=pie enabled"), "{v}");
        assert!(out.limitation.is_none());
    }

    #[test]
    fn json_no_values_are_reported_plainly() {
        let text = r#"{ "/x": { "relro":"partial","canary":"no","nx":"yes","pie":"no" } }"#;
        let v = ChecksecAdapter
            .parse(&outcome(text.as_bytes(), Some(0)))
            .value
            .unwrap();
        assert!(v.contains("Canary=no canary"), "{v}");
        assert!(v.contains("PIE=no pie"), "{v}");
    }

    #[test]
    fn parses_python_style_pairs_when_json_unavailable() {
        let text = "RELRO: Partial RELRO\nStack: Canary found\nNX: NX enabled\nPIE: PIE enabled\n";
        let out = ChecksecAdapter.parse(&outcome(text.as_bytes(), Some(0)));
        let v = out.value.unwrap();
        assert!(v.contains("RELRO=partial relro"), "{v}");
        assert!(v.contains("PIE=pie enabled"), "{v}");
    }

    /// Columnar text (bash `checksec.sh`) is positionally ambiguous, so it must
    /// be reported as unrecognized rather than misattributed. Raw output, with
    /// its ANSI colours stripped only at display time, is retained.
    #[test]
    fn columnar_output_is_not_misparsed() {
        let text = "RELRO           STACK CANARY      NX            PIE\n\
                    \u{1b}[32mFull RELRO   \u{1b}[m   \u{1b}[32mCanary found   \u{1b}[m   \u{1b}[32mNX enabled \u{1b}[m   \u{1b}[32mPIE enabled  \u{1b}[m\n";
        let out = ChecksecAdapter.parse(&outcome(text.as_bytes(), Some(0)));
        assert!(out.value.is_none(), "must not guess for columnar output");
        assert!(out.limitation.as_deref().unwrap().contains("unrecognized"));
        assert!(out.raw_stdout.contains("Full RELRO"));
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

    #[test]
    fn ansi_stripper_handles_osc_and_csi() {
        let raw = "\u{1b}[1;31mred\u{1b}[0m \u{1b}]0;title\u{7}done";
        assert_eq!(strip_ansi(raw), "red done");
    }
}
