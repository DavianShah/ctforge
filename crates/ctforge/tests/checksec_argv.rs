//! Integration test: the checksec adapter's exact argv reaches a real process.
//!
//! Spawns a fake `checksec` that echoes its arguments, via the central
//! `ProcessRunner`, and asserts the process received a single `--file=<path>`
//! argument (v2.6.0 compatibility), including for a path with spaces.

mod common;

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use common::FakeTools;
use ctforge::adapters::ToolAdapter;
use ctforge::adapters::checksec::ChecksecAdapter;
use ctforge::runtime::ProcessRunner;

/// Run the adapter's plan against a fake `checksec` on an isolated PATH and
/// return the argv the fake actually received (one per line on stdout).
async fn argv_seen_by_fake(input_path: &Path) -> Vec<String> {
    let _g = common::serial_guard().await;

    let tools = FakeTools::new();
    // Fake checksec: print each argument on its own line.
    let fake = tools.echo_args("checksec");
    let fake_dir = fake.parent().unwrap().to_path_buf();

    let adapter = ChecksecAdapter;
    let mut spec = adapter.plan(input_path, tools.dir());
    // Isolate resolution: PATH = fake dir only, so `checksec` is the fake.
    spec.env = std::collections::BTreeMap::from([(
        OsString::from("PATH"),
        OsString::from(fake_dir.display().to_string()),
    )]);
    spec.timeout = Duration::from_secs(10);

    let outcome = ProcessRunner::static_only().run(&spec).await.unwrap();
    assert!(
        outcome.succeeded(),
        "fake checksec should exit 0; stderr={:?}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    String::from_utf8_lossy(&outcome.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[tokio::test]
async fn fake_checksec_receives_single_attached_file_arg() {
    let argv = argv_seen_by_fake(Path::new("/tmp/challenge.bin")).await;
    // The path is one attached `--file=<path>` element (v2.6.0 rejects the
    // separated form), plus the structured-output request.
    assert_eq!(
        argv,
        vec![
            "--file=/tmp/challenge.bin".to_string(),
            "--format=json".to_string()
        ]
    );
    // Guard against the v2.6.0-breaking separated form.
    assert!(!argv.iter().any(|a| a == "--file"));
}

#[tokio::test]
async fn fake_checksec_receives_path_with_spaces_intact() {
    let argv = argv_seen_by_fake(Path::new("/tmp/my challenge file")).await;
    assert_eq!(argv[0], "--file=/tmp/my challenge file");
    assert_eq!(argv.len(), 2, "space must not split the argument");
    assert_eq!(argv[1], "--format=json");
}
