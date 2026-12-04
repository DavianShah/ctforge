//! Startup-behavior tests: interactive (TTY) vs non-interactive (pipe).
//!
//! The critical safety property is non-TTY must **not block** waiting for input.
//! TTY launch (banner + prompt) is verified with a pseudo-terminal via `script`
//! when available; skipped otherwise so CI on minimal images still passes.

use std::io::Write;
use std::process::{Command, Stdio};

fn binary() -> std::path::PathBuf {
    // assert_cmd locates the built binary; reuse that resolution.
    assert_cmd::cargo::cargo_bin("ctforge")
}

#[test]
fn non_tty_without_subcommand_does_not_block() {
    // stdin is a pipe (not a TTY) and closed: the process must exit promptly
    // with a usage error rather than waiting for interactive input.
    let mut child = Command::new(binary())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    // Close stdin immediately.
    drop(child.stdin.take());
    // Wait with a hard bound: if it blocks, this test hangs (the failure signal).
    let out = wait_timeout(&mut child, std::time::Duration::from_secs(5))
        .expect("process did not exit within 5s on a non-TTY (would block in a REPL)");
    assert_eq!(out, 2, "bare non-TTY invocation should exit 2 (usage)");
}

/// Poll `try_wait` until exit or timeout.
fn wait_timeout(child: &mut std::process::Child, timeout: std::time::Duration) -> Option<i32> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
}

#[test]
fn one_shot_subcommand_still_works_with_piped_stdin() {
    // A real subcommand must behave exactly as before (non-interactive).
    let base = tempfile::tempdir().unwrap();
    let ws = base.path().join("ws");
    let out = Command::new(binary())
        .args(["init"])
        .arg(&ws)
        .arg("--name")
        .arg("W")
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(out.status.success(), "init should succeed");
}

#[test]
fn tty_launch_shows_banner_or_skips_without_script() {
    // Use `script` to allocate a pty; feed `exit` so it terminates.
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipping: `script` (util-linux) not available for pty test");
        return;
    }
    let bin = binary();
    // `script -qec "<cmd>" /dev/null` runs cmd under a pty.
    let out = Command::new("script")
        .args(["-qec", &format!("{} ; true", bin.display()), "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            if let Some(mut si) = c.stdin.take() {
                let _ = si.write_all(b"exit\n");
            }
            c.wait_with_output()
        });
    let Ok(out) = out else {
        eprintln!("skipping: pty invocation failed");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    // On a pty with no subcommand, the REPL banner/identity should appear.
    assert!(
        text.contains("CTFORGE") || text.contains("AI-free"),
        "expected REPL banner on a TTY, got: {text}"
    );
}
