//! Integration tests exercising the fake-tool harness through the process runner.
//!
//! Proves no test needs a real external analyzer (T024 acceptance).

mod common;

use std::ffi::OsString;
use std::time::Duration;

use common::FakeTools;
use ctforge::runtime::{InvocationSpec, ProcessRunner};

fn spec(program: std::path::PathBuf, args: &[&str]) -> InvocationSpec {
    let mut s = InvocationSpec::new(program, args.iter().map(OsString::from).collect());
    s.timeout = Duration::from_secs(5);
    s
}

#[tokio::test]
async fn fake_tool_output_flows_through_runner() {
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
    let tools = FakeTools::new();
    let exe = tools.sleeper("slow", 5);
    let mut s = spec(exe, &[]);
    s.timeout = Duration::from_millis(200);
    let out = ProcessRunner::static_only().run(&s).await.unwrap();
    assert!(out.timed_out);
}

#[tokio::test]
async fn fake_nontool_exit_code_is_preserved() {
    let tools = FakeTools::new();
    let exe = tools.fake("failing", "nope", 7);
    let out = ProcessRunner::static_only()
        .run(&spec(exe, &[]))
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(7));
    assert!(!out.succeeded());
}
