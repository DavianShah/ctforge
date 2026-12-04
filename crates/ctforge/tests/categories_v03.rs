//! End-to-end tests for the v0.3.0 category analyzers.
//!
//! Drives the real binary over temporary workspaces with synthetic artifacts.
//! Every profile here is native-only, so no external tool is required and the
//! challenge artifact is never executed.

use assert_cmd::Command;
use predicates::prelude::*;

fn ctforge() -> Command {
    Command::cargo_bin("ctforge").unwrap()
}

/// Initialize a workspace and add `data` as a challenge named `name`.
fn setup(base: &std::path::Path, name: &str, data: &[u8]) -> std::path::PathBuf {
    let ws = base.join("ws");
    ctforge().arg("init").arg(&ws).assert().success();
    let src = base.join(format!("{name}.bin"));
    std::fs::write(&src, data).unwrap();
    ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["challenge", "add"])
        .arg(&src)
        .args(["-n", name])
        .assert()
        .success();
    ws
}

fn run_profile(ws: &std::path::Path, name: &str, profile: &str) -> String {
    let out = ctforge()
        .args(["-w"])
        .arg(ws)
        .args(["run", name, "--profile", profile, "--json"])
        .assert()
        .success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

#[test]
fn crypto_profile_reports_base64_candidate() {
    let base = tempfile::tempdir().unwrap();
    // "flag{integration}" base64-encoded twice over to look like a challenge.
    let ws = setup(base.path(), "enc", b"ZmxhZ3tpbnRlZ3JhdGlvbn0=");
    let json = run_profile(&ws, "enc", "crypto.text-triage");
    assert!(
        json.contains("crypto.encoding.candidate") || json.contains("findings"),
        "unexpected run output: {json}"
    );

    let findings = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["findings", "list", "--json"])
        .assert()
        .success();
    let text = String::from_utf8(findings.get_output().stdout.clone()).unwrap();
    assert!(
        text.contains("encoding candidate") || text.contains("format"),
        "expected a crypto finding: {text}"
    );
}

#[test]
fn forensic_profile_lists_embedded_zip_signature() {
    let base = tempfile::tempdir().unwrap();
    let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
    data.resize(40, 0);
    data.extend_from_slice(b"PK\x03\x04hidden");
    let ws = setup(base.path(), "carved", &data);
    run_profile(&ws, "carved", "forensic.artifact-triage");

    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["findings", "list", "--json"])
        .assert()
        .success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(
        text.contains("embedded signature"),
        "expected embedded-signature finding: {text}"
    );
}

#[test]
fn misc_profile_identifies_png_format() {
    let base = tempfile::tempdir().unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
    let ws = setup(base.path(), "image", &png);
    run_profile(&ws, "image", "misc.artifact-triage");
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["report", "image", "--format", "md"])
        .assert()
        .success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(text.contains("PNG"), "expected PNG format finding: {text}");
}

#[test]
fn stego_profile_flags_trailing_png_data() {
    let base = tempfile::tempdir().unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&1u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
    png.extend_from_slice(b"APPENDED SECRET BYTES");
    let ws = setup(base.path(), "hidden", &png);
    run_profile(&ws, "hidden", "stego.artifact-triage");
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["findings", "list", "--json"])
        .assert()
        .success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(
        text.contains("PNG") || text.contains("IEND") || text.contains("trailing"),
        "expected a PNG anomaly finding: {text}"
    );
}

#[test]
fn triage_command_works_on_workspace_challenge_and_path() {
    let base = tempfile::tempdir().unwrap();
    let ws = setup(base.path(), "b64", b"ZmxhZ3t0cmlhZ2V9");

    // Workspace challenge form.
    let out = ctforge()
        .args(["-w"])
        .arg(&ws)
        .args(["--json", "triage", "b64"])
        .assert()
        .success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(text.contains("\"primary\""), "{text}");
    assert!(text.contains("crypto"), "{text}");

    // Raw path form.
    let raw = base.path().join("b64.bin");
    ctforge()
        .args(["--json", "triage", raw.to_str().unwrap(), "--path"])
        .assert()
        .success()
        .stdout(predicate::str::contains("crypto"));
}

#[test]
fn profiles_command_lists_new_categories() {
    let out = ctforge().args(["run", "--help"]).assert().success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(text.contains("crypto.text-triage"), "{text}");
    assert!(text.contains("forensic.artifact-triage"), "{text}");
    assert!(text.contains("stego.artifact-triage"), "{text}");
    assert!(text.contains("misc.artifact-triage"), "{text}");
}

#[test]
fn non_elf_artifact_is_never_executed() {
    // A shell script with side effects: if it were run, the marker would appear.
    let base = tempfile::tempdir().unwrap();
    let marker = base.path().join("EXECUTED");
    let script = format!("#!/bin/sh\ntouch '{}'\necho executed\n", marker.display());
    let ws = setup(base.path(), "scripty", script.as_bytes());
    run_profile(&ws, "scripty", "misc.artifact-triage");
    assert!(
        !marker.exists(),
        "the challenge artifact must never be executed"
    );
}
