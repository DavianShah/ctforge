//! `exiftool` adapter — file metadata extraction (JSON mode).
//!
//! Class: static. Runs `exiftool -j -q -q -- <path>` and parses the single JSON
//! object. ExifTool's own keys (`SourceFile`, `Directory`, `ExifToolVersion`) and
//! volatile filesystem timestamps are dropped so findings are stable across
//! runs; the remaining metadata is surfaced as evidence.
//!
//! Metadata is a lead: a GPS tag or an author string is an observation, not a
//! proof of anything. The adapter never claims hidden content.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{AdapterMeta, ParseOutcome, ToolAdapter};
use crate::domain::ExecutionClass;
use crate::runtime::{ExecutionOutcome, InvocationSpec};

pub const PARSER_VERSION: &str = "exiftool-json-1";

/// Volatile / non-informative keys to drop so output is reproducible.
const DROP_KEYS: &[&str] = &[
    "SourceFile",
    "Directory",
    "ExifToolVersion",
    "FileModifyDate",
    "FileAccessDate",
    "FileInodeChangeDate",
    "FilePermissions",
    "FileSize",
];

/// Maximum metadata entries rendered.
pub const MAX_ENTRIES: usize = 200;

/// The `exiftool` adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExiftoolAdapter;

impl ToolAdapter for ExiftoolAdapter {
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            id: "forensics.exiftool",
            adapter_version: "0.1.0",
            execution_class: ExecutionClass::Static,
        }
    }

    fn plan(&self, input_path: &Path, cwd: &Path) -> InvocationSpec {
        let mut spec = InvocationSpec::new(
            "exiftool",
            vec![
                OsString::from("-j"),
                OsString::from("-q"),
                OsString::from("-q"),
                OsString::from("--"),
                input_path.as_os_str().to_os_string(),
            ],
        );
        spec.label = "forensics.exiftool".to_string();
        spec.cwd = cwd.to_path_buf();
        spec.timeout = Duration::from_secs(20);
        spec.stdout_limit_bytes = 4 * 1024 * 1024;
        spec.stderr_limit_bytes = 512 * 1024;
        spec.execution_class = ExecutionClass::Static;
        spec
    }

    fn parse(&self, execution: &ExecutionOutcome) -> ParseOutcome {
        let raw_stdout = String::from_utf8_lossy(&execution.stdout).to_string();
        let raw_stderr = String::from_utf8_lossy(&execution.stderr).to_string();

        let limitation = if execution.timed_out {
            Some("exiftool timed out".to_string())
        } else if execution.exit_code != Some(0) {
            Some(format!("exiftool exited with {:?}", execution.exit_code))
        } else {
            None
        };

        let value = if limitation.is_some() {
            None
        } else {
            render_metadata(&raw_stdout)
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

/// Render the parsed metadata as sorted `Key: value` lines, dropping volatile
/// keys. Returns `None` when the output is not the expected JSON array.
fn render_metadata(stdout: &str) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_str(stdout.trim()).ok()?;
    let obj = doc.get(0)?.as_object()?;
    let mut lines: Vec<(String, String)> = obj
        .iter()
        .filter(|(k, _)| !DROP_KEYS.contains(&k.as_str()))
        .map(|(k, v)| {
            let val = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), val.chars().take(300).collect())
        })
        .collect();
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    lines.truncate(MAX_ENTRIES);
    if lines.is_empty() {
        return None;
    }
    Some(
        lines
            .into_iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(stdout: &[u8], code: Option<i32>) -> ExecutionOutcome {
        ExecutionOutcome {
            label: "forensics.exiftool".into(),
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
        let spec = ExiftoolAdapter.plan(Path::new("/tmp/-odd name"), Path::new("/tmp"));
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["-j", "-q", "-q", "--", "/tmp/-odd name"]);
        assert_eq!(spec.program, std::path::PathBuf::from("exiftool"));
    }

    #[test]
    fn parses_and_drops_volatile_keys() {
        let json = r#"[{"SourceFile":"a.png","ExifToolVersion":12.76,
            "FileModifyDate":"2020:01:01","ImageWidth":750,"Author":"alice"}]"#;
        let out = ExiftoolAdapter.parse(&outcome(json.as_bytes(), Some(0)));
        let v = out.value.expect("value");
        assert!(v.contains("ImageWidth: 750"));
        assert!(v.contains("Author: alice"));
        assert!(!v.contains("SourceFile"));
        assert!(!v.contains("FileModifyDate"));
    }

    #[test]
    fn nonzero_exit_keeps_raw_no_value() {
        let out = ExiftoolAdapter.parse(&outcome(b"garbage", Some(1)));
        assert!(out.value.is_none());
        assert!(out.limitation.unwrap().contains("exited"));
        assert_eq!(out.raw_stdout, "garbage");
    }

    #[test]
    fn non_json_output_is_a_limitation_not_a_fake_value() {
        // exit 0 but unparseable: must not fabricate metadata.
        let out = ExiftoolAdapter.parse(&outcome(b"not json", Some(0)));
        assert!(out.value.is_none());
    }

    #[test]
    fn empty_metadata_after_drop_is_none() {
        let json = r#"[{"SourceFile":"a","FileSize":"1 kB"}]"#;
        let out = ExiftoolAdapter.parse(&outcome(json.as_bytes(), Some(0)));
        assert!(out.value.is_none());
    }
}
