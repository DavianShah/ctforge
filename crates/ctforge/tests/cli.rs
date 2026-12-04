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
fn findings_show_persists_and_renders() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();

    let challenge_id = ctforge::domain::ChallengeId::new();
    let run_id = ctforge::domain::RunId::new();
    let finding_id = ctforge::domain::FindingId::new();
    let artifact_id = ctforge::domain::ArtifactId::new();

    let finding = ctforge::domain::Finding {
        finding_id,
        run_id,
        challenge_id,
        artifact_id: Some(artifact_id),
        rule_id: None,
        category: "reverse".into(),
        kind: "observation".into(),
        title: "Interesting string".into(),
        summary: "A comparison routine is referenced.".into(),
        severity: ctforge::domain::Severity::Info,
        confidence: ctforge::domain::Confidence::Medium,
        status: ctforge::domain::FindingStatus::New,
        evidence_ids: vec!["e1".into()],
        created_at: time::OffsetDateTime::now_utc(),
    };
    let evidence = ctforge::domain::Evidence {
        evidence_id: "e1".into(),
        finding_id,
        source_artifact_id: artifact_id,
        execution_id: None,
        evidence_type: ctforge::domain::EvidenceType::ToolOutputLine,
        location: ctforge::domain::EvidenceLocation::Line { line: 12 },
        excerpt: Some("strcmp".into()),
        raw_ref: None,
        provenance: ctforge::domain::EvidenceProvenance {
            source: "elf.strings".into(),
            tool_version: None,
            detection_quality: None,
        },
    };
    let mut doc = ctforge::storage::FindingsDocument::new();
    doc.add(finding, vec![evidence]).unwrap();
    ctforge::storage::store_findings(&ws, run_id, &doc).unwrap();

    // Findings stored under the workspace; --json on stdout stays parseable.
    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["findings", "show", &finding_id.to_string()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["evidence"].as_array().unwrap().len(), 1);
}

#[test]
fn findings_list_and_severity_filter() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let run_id = ctforge::domain::RunId::new();
    let mut doc = ctforge::storage::FindingsDocument::new();

    for (title, sev) in [
        ("info one", ctforge::domain::Severity::Info),
        ("high one", ctforge::domain::Severity::High),
    ] {
        let fid = ctforge::domain::FindingId::new();
        let art = ctforge::domain::ArtifactId::new();
        let f = ctforge::domain::Finding {
            finding_id: fid,
            run_id,
            challenge_id: ctforge::domain::ChallengeId::new(),
            artifact_id: Some(art),
            rule_id: None,
            category: "reverse".into(),
            kind: "observation".into(),
            title: title.into(),
            summary: "s".into(),
            severity: sev,
            confidence: ctforge::domain::Confidence::Low,
            status: ctforge::domain::FindingStatus::New,
            evidence_ids: vec!["e".into()],
            created_at: time::OffsetDateTime::now_utc(),
        };
        let e = ctforge::domain::Evidence {
            evidence_id: "e".into(),
            finding_id: fid,
            source_artifact_id: art,
            execution_id: None,
            evidence_type: ctforge::domain::EvidenceType::RuleMatch,
            location: ctforge::domain::EvidenceLocation::Line { line: 1 },
            excerpt: None,
            raw_ref: None,
            provenance: ctforge::domain::EvidenceProvenance {
                source: "elf.strings".into(),
                tool_version: None,
                detection_quality: None,
            },
        };
        doc.add(f, vec![e]).unwrap();
    }
    ctforge::storage::store_findings(&ws, run_id, &doc).unwrap();

    // Unfiltered list shows both.
    let all = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["findings", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&all).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 2);

    // Severity filter returns only the high one.
    let high = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["findings", "list", "--severity", "high"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&high).unwrap();
    let arr = v["findings"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["title"], "high one");
}

#[test]
fn report_markdown_renders_persisted_records() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "Reported").unwrap();

    let out = ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args([
            "report",
            &added.challenge.challenge_id.to_string(),
            "--format",
            "md",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let md = String::from_utf8_lossy(&out);
    assert!(
        md.contains("# CTFORGE report") || md.contains("Challenge:"),
        "{md}"
    );
    assert!(md.contains("no tool was re-executed"), "{md}");
}

#[test]
fn report_can_write_to_file() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "Reported").unwrap();
    let dest = base.path().join("report.md");

    ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["report", &added.challenge.challenge_id.to_string()])
        .args(["--output"])
        .arg(&dest)
        .assert()
        .success();

    let md = std::fs::read_to_string(&dest).unwrap();
    assert!(md.contains("Reported"), "{md}");
}

#[test]
fn report_json_is_versioned_and_valid() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "J").unwrap();

    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args([
            "report",
            &added.challenge.challenge_id.to_string(),
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert!(
        v["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "J")
    );
}

#[test]
fn terminal_output_is_sanitized_in_human_mode() {
    // The challenge name is control-checked at the boundary, but a filename with
    // an ANSI escape reaches the artifact listing; the terminal renderer must
    // neutralize it.
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let hostile = base.path().join("\u{1b}[31mevil.bin");
    std::fs::write(&hostile, b"data").unwrap();
    let _ = ctforge::storage::add_challenge(&ws, &hostile, "ok").unwrap();

    let out = ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["challenge", "show", "ok"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains('\u{1b}'),
        "ANSI escape reached terminal: {text:?}"
    );
}

#[test]
fn json_mode_keeps_valid_json_not_sanitized_to_text() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["challenge", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice::<serde_json::Value>(&out).expect("stdout must stay JSON");
}

#[test]
fn status_reports_healthy_and_corrupt() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();

    ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Workspace status: OK"));

    // Corrupt the manifest and expect a non-success status with an error.
    std::fs::write(ws.root().join("ctforge.json"), "{ broken").unwrap();
    let assert = ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["status"])
        .assert()
        .code(1);
    let text = String::from_utf8_lossy(&assert.get_output().stdout).to_string();
    assert!(text.contains("PROBLEMS"), "{text}");
}

#[test]
fn run_executes_static_workflow_without_running_binary() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    // A synthetic ELF64 header. If this were executed it would segfault/no-op —
    // the run must treat it as data only.
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16] = 3;
    elf[18] = 0x3e;
    elf.extend_from_slice(b"flag{synthetic}\n");
    let src = base.path().join("synth.elf");
    std::fs::write(&src, &elf).unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "Synth").unwrap();

    let out = ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["run", &added.challenge.challenge_id.to_string()])
        .args(["--profile", "reverse.elf-triage"])
        .assert()
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8_lossy(&out);
    // The run always attempts the workflow and reports per-task status. Whether
    // `identify` succeeds depends on whether `file` is installed; this test
    // asserts the run structure, not tool presence (the hermetic success path is
    // covered by the unit test in run.rs with a fake `file`).
    assert!(text.contains("identify"), "{text}");
    assert!(text.contains("Run "), "{text}");
    // Persisted run records exist regardless of tool availability.
    let runs = ws.root().join("runs");
    assert!(runs.is_dir());
    assert!(runs.read_dir().unwrap().next().is_some());
    // The challenge binary was treated as data: a run.json was written.
    let run_dir = runs.read_dir().unwrap().next().unwrap().unwrap().path();
    assert!(run_dir.join("run.json").is_file());
}

#[test]
fn tools_list_reports_registry() {
    let out = ctforge()
        .args(["--json", "tools", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    let tools = v["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["tool_id"] == "system.file"));
    assert!(tools.iter().any(|t| t["tool_id"] == "elf.readelf"));
    for t in tools {
        assert!(t["available"].is_boolean());
        assert!(t["capabilities"].is_array());
    }
}

#[test]
fn tools_check_probes_versions() {
    let out = ctforge()
        .args(["--json", "tools", "check"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    for t in v["tools"].as_array().unwrap() {
        // Availability is a documented state string, never a fake success claim.
        let a = t["availability"].as_str().expect("availability string");
        assert!(!a.is_empty());
    }
}

#[test]
fn tools_info_known_and_unknown() {
    ctforge()
        .args(["tools", "info", "system.file"])
        .assert()
        .success();
    ctforge()
        .args(["tools", "info", "no.such.tool"])
        .assert()
        .code(3);
}

#[test]
fn config_show_and_validate() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();

    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["config", "show"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["name"], "WS");

    ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["config", "validate"])
        .assert()
        .success();
}

#[test]
fn challenge_remove_requires_purge_when_artifacts_exist() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "A").unwrap();
    let cid = added.challenge.challenge_id.to_string();

    // Without --purge: refuses (exit 3) because artifacts exist.
    ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["challenge", "remove", &cid])
        .assert()
        .code(3);

    // With --purge: removes the challenge directory.
    ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args(["challenge", "remove", &cid, "--purge"])
        .assert()
        .success();

    let challenges = ws.root().join("challenges");
    let remaining: Vec<_> = std::fs::read_dir(&challenges)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .collect();
    assert!(remaining.is_empty(), "challenge dir should be gone");
}

#[test]
fn cache_clear_dry_run_does_not_delete() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let k = ctforge::cache::CacheKey {
        input_sha256: "abc".into(),
        adapter_id: "bin.strings".into(),
        adapter_version: "0.1.0".into(),
        tool_version: Some("1.0".into()),
        args: vec!["-n".into(), "4".into()],
        config_hash: "cfg".into(),
        workflow_version: "0.1.0".into(),
        parser_version: "strings-lines-1".into(),
    };
    ctforge::cache::store(
        &ws,
        &k,
        ctforge::cache::CachedResult {
            digest: String::new(),
            parser_version: "v".into(),
            value: None,
            limitation: None,
            stdout: String::new(),
            stderr: String::new(),
        },
    )
    .unwrap();

    ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["cache", "clear", "--dry-run"])
        .assert()
        .success();

    // Dry run preserved the entry.
    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["cache", "stats"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["entries"], 1);
}

#[test]
fn plan_lists_tasks_without_executing() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(
        &src,
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00",
    )
    .unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "A").unwrap();

    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args(["plan", &added.challenge.challenge_id.to_string()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["ok"], true);
    let tasks = v["plan"]["tasks"].as_array().unwrap();
    // identify + strings + elf_headers + checksec
    assert!(tasks.len() >= 4);
    // Args are arrays, never shell strings.
    for t in tasks {
        assert!(t["args"].is_array());
    }
}

/// Regression: `--profile` must reach the run. Before the v0.2.0 fix the flag
/// was parsed and discarded, so a user asking for PWN got ELF triage. This
/// drives the real binary and asserts the PWN profile actually ran.
#[test]
fn run_honours_profile_flag() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16] = 3;
    elf[18] = 0x3e;
    let src = base.path().join("synth.elf");
    std::fs::write(&src, &elf).unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "Synth").unwrap();

    let out = ctforge()
        .args(["--json", "-w"])
        .arg(ws.root())
        .args([
            "run",
            &added.challenge.challenge_id.to_string(),
            "--profile",
            "pwn.elf-triage",
        ])
        .assert()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(v["profile"], "pwn.elf-triage", "profile was ignored: {v}");
    assert_eq!(v["native_analysis"], "analyzed");
}

/// An unknown profile is a usage error that names the known ids.
#[test]
fn unknown_profile_errors_with_known_ids() {
    let base = tempfile::tempdir().unwrap();
    let ws = ctforge::storage::init(base.path().join("ws"), "WS").unwrap();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = ctforge::storage::add_challenge(&ws, &src, "A").unwrap();
    let assert = ctforge()
        .args(["-w"])
        .arg(ws.root())
        .args([
            "run",
            &added.challenge.challenge_id.to_string(),
            "--profile",
            "nope",
        ])
        .assert()
        .failure();
    let err = String::from_utf8_lossy(&assert.get_output().stderr).to_string();
    assert!(err.contains("unknown profile"), "{err}");
    assert!(err.contains("pwn.elf-triage"), "{err}");
}
