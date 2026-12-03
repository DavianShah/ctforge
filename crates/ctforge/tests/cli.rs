//! End-to-end CLI tests (T020): exit codes, JSON stdout, help.
//!
//! Exercises the real binary via `assert_cmd` against temporary workspaces.

use assert_cmd::Command;
use predicates::prelude::*;

fn ctforge() -> Command {
    Command::cargo_bin("ctforge").unwrap()
}

#[test]
fn help_and_version_work() {
    ctforge().arg("--help").assert().success();
    ctforge()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("ctforge"));
}

#[test]
fn no_args_is_usage_error_exit_2() {
    ctforge()
        .assert()
        .code(2)
        .stderr(predicate::str::contains("Usage"));
}

#[test]
fn init_then_add_then_list_round_trip() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");

    ctforge()
        .args(["init"])
        .arg(&ws)
        .args(["--name", "My WS"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Initialized"));

    let src = base.path().join("sample.bin");
    std::fs::write(&src, b"\x7fELF payload").unwrap();

    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", "First"])
        .assert()
        .success();

    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("First"));
}

#[test]
fn json_mode_emits_valid_json_on_stdout() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");

    ctforge().args(["init"]).arg(&ws).assert().success();

    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();

    let out = ctforge()
        .args(["--json", "-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", "J"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("stdout must be JSON");
    assert_eq!(parsed["ok"], true);
    assert!(parsed["challenge_id"].as_str().is_some());
    assert!(parsed["sha256"].as_str().is_some());
}

#[test]
fn opening_missing_workspace_exits_3() {
    let base = tempfile::tempdir().unwrap();
    ctforge()
        .args(["-w"])
        .arg(base.path().join("nope"))
        .args(["challenge", "list"])
        .assert()
        .code(3);
}

#[test]
fn verbose_logs_go_to_stderr_not_stdout() {
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    ctforge().args(["init"]).arg(&ws).assert().success();

    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();

    let assert = ctforge()
        .args(["--json", "-v", "-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", "J"])
        .assert()
        .success();

    // stdout must still be valid JSON even with verbose logging enabled.
    let stdout = assert.get_output().stdout.clone();
    serde_json::from_slice::<serde_json::Value>(&stdout).expect("stdout must remain JSON");
    // And the log line must appear on stderr.
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(
        stderr.contains("challenge added"),
        "expected log on stderr, got: {stderr}"
    );
}

#[test]
fn inspect_reports_facts_without_executing() {
    let base = tempfile::tempdir().unwrap();
    let src = base.path().join("thing.elf");
    std::fs::write(
        &src,
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00",
    )
    .unwrap();

    let assert = ctforge().args(["inspect"]).arg(&src).assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).to_string();
    assert!(stdout.contains("SHA-256"), "{stdout}");
    assert!(stdout.contains("Elf"), "{stdout}");
    assert!(
        stdout.contains("No challenge binary was executed"),
        "{stdout}"
    );
}

#[test]
fn inspect_json_mode_is_valid_json() {
    let base = tempfile::tempdir().unwrap();
    let src = base.path().join("x.png");
    std::fs::write(&src, b"\x89PNG\r\n\x1a\n").unwrap();
    let out = ctforge()
        .args(["--json", "inspect"])
        .arg(&src)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["format"].as_str().unwrap().contains("Png"));
}

#[test]
fn unimplemented_command_exits_2() {
    ctforge().args(["plan", "whatever"]).assert().code(2);
}
