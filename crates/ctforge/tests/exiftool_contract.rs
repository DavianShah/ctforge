//! Contract tests for the `exiftool` forensic adapter.
//!
//! Proves the exact argv (§7 adapter contract), JSON parsing with volatile-key
//! filtering, and safe failure behavior. No real exiftool required: the parse
//! path is exercised with captured output, and the missing-tool path through the
//! runner.

use ctforge::adapters::ToolAdapter;
use ctforge::adapters::exiftool::ExiftoolAdapter;
use ctforge::runtime::{ExecutionOutcome, InvocationSpec, ProcessRunner};
use std::path::Path;
use std::time::Duration;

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
fn plans_exact_argument_vector() {
    let spec: InvocationSpec = ExiftoolAdapter.plan(Path::new("/tmp/a b.png"), Path::new("/tmp"));
    let args: Vec<String> = spec
        .args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect();
    assert_eq!(args, vec!["-j", "-q", "-q", "--", "/tmp/a b.png"]);
    assert_eq!(spec.program, std::path::PathBuf::from("exiftool"));
    assert_eq!(
        spec.execution_class,
        ctforge::domain::ExecutionClass::Static
    );
}

#[test]
fn parses_metadata_and_drops_volatile_keys() {
    let json = br#"[{"SourceFile":"x","ExifToolVersion":12.76,"FileModifyDate":"t",
        "ImageWidth":750,"Author":"alice","Comment":"hint goes here"}]"#;
    let out = ExiftoolAdapter.parse(&outcome(json, Some(0)));
    let v = out.value.expect("metadata value");
    assert!(v.contains("ImageWidth: 750"));
    assert!(v.contains("Author: alice"));
    assert!(v.contains("Comment: hint goes here"));
    assert!(!v.contains("SourceFile"));
    assert!(!v.contains("FileModifyDate"));
}

#[test]
fn malformed_output_yields_no_value() {
    let out = ExiftoolAdapter.parse(&outcome(b"not json", Some(0)));
    assert!(out.value.is_none());
}

#[tokio::test]
async fn missing_tool_is_a_typed_runner_error_not_a_panic() {
    // A program that will not resolve: the runner returns ProgramUnavailable,
    // which the executor maps to skipped_tool_missing. No panic, no fake success.
    let mut spec = ExiftoolAdapter.plan(Path::new("/tmp/x.png"), Path::new("/tmp"));
    spec.program = std::path::PathBuf::from("ctforge-definitely-no-such-tool-xyz");
    spec.timeout = Duration::from_secs(3);
    let res = ProcessRunner::static_only().run(&spec).await;
    assert!(
        matches!(res, Err(ctforge::runtime::RunError::ProgramUnavailable(_))),
        "expected ProgramUnavailable, got {res:?}"
    );
}
