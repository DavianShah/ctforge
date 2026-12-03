//! Integration tests exercising the fake-tool harness through the process runner.
//!
//! Proves no test needs a real external analyzer (T024 acceptance).
//!
//! Each test holds the shared [`common::serial_guard`] for its whole body.
//! Writing a script while another test forks lets the fork inherit the write fd,
//! and `exec` then fails with ETXTBSY. Serializing the write→spawn window across
//! tests removes that interleaving.

mod common;

use std::ffi::OsString;
use std::time::{Duration, Instant};

use common::FakeTools;
use ctforge::runtime::{InvocationSpec, ProcessRunner};
use tokio::time::timeout as deadline;

fn spec(program: std::path::PathBuf, args: &[&str]) -> InvocationSpec {
    let mut s = InvocationSpec::new(program, args.iter().map(OsString::from).collect());
    s.timeout = Duration::from_secs(5);
    s
}

#[tokio::test]
async fn fake_tool_output_flows_through_runner() {
    let _g = common::serial_guard().await;
    let tools = FakeTools::new();
    let exe = tools.fake("faketool", "tool-output", 0);
    let out = ProcessRunner::static_only()
        .run(&spec(exe, &["--version"]))
        .await
        .unwrap();
    assert!(out.succeeded());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "tool-output");
}

#[tokio::test]
async fn arbitrary_arguments_reach_fake_tool_verbatim() {
    let _g = common::serial_guard().await;
    let tools = FakeTools::new();
    let exe = tools.echo_args("echoargs");
    let args = ["plain", "with space", "$(whoami)", "`id`", "a;b", "--dash"];
    let out = ProcessRunner::static_only()
        .run(&spec(exe, &args))
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines, args);
}

#[tokio::test]
async fn fake_sleeper_times_out_under_runner() {
    let _g = common::serial_guard().await;
    let tools = FakeTools::new();
    // Sleep far longer than the deadline so a fast pass can only mean the
    // deadline fired and killed the process group — not a race with a short
    // sleep.
    let exe = tools.sleeper("slow", 30);
    let mut s = spec(exe, &[]);
    s.timeout = Duration::from_millis(500);
    let started = Instant::now();
    let out = ProcessRunner::static_only().run(&s).await.unwrap();
    assert!(out.timed_out);
    // Killed well before the 30s sleep would end.
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn timeout_return_is_prompt() {
    let _g = common::serial_guard().await;
    let tools = FakeTools::new();
    // A broken kill path would make the runner hang; bound the whole call so
    // this fails instead of hanging if cleanup regresses.
    let exe = tools.sleeper("slow2", 30);
    let mut s = spec(exe, &[]);
    s.timeout = Duration::from_millis(200);
    let whole = Duration::from_secs(5);
    let result = deadline(whole, async { ProcessRunner::static_only().run(&s).await }).await;
    assert!(
        result.is_ok(),
        "runner did not return before {whole:?}; kill path likely broken"
    );
    assert!(result.unwrap().unwrap().timed_out);
}

#[tokio::test]
async fn fake_nontool_exit_code_is_preserved() {
    let _g = common::serial_guard().await;
    let tools = FakeTools::new();
    let exe = tools.fake("failing", "nope", 7);
    let out = ProcessRunner::static_only()
        .run(&spec(exe, &[]))
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(7));
    assert!(!out.succeeded());
}
