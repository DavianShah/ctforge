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

#[test]
fn banner_wide_renders_wordmark_without_prompt_duplication() {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipping: `script` not available");
        return;
    }
    let bin = binary();
    // Force wide + Unicode so the block wordmark is deterministic in the pty.
    let cmd = format!(
        "CTFORGE_TERM_WIDTH=120 CTFORGE_ASCII_BANNER=0 {} ; true",
        bin.display()
    );
    let out = Command::new("script")
        .args(["-qec", &cmd, "/dev/null"])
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
    // Strip ANSI to inspect the text banner + prompt.
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    let text: String = strip_ansi(&raw);

    // The block wordmark is present (heavy block char) and reads CTFORGE.
    assert!(
        text.contains('█'),
        "expected Unicode block wordmark: {text}"
    );
    assert!(
        text.contains("AI-free, local-first CTF reconnaissance orchestrator"),
        "identity line missing: {text}"
    );
    // Prompt appears exactly once at startup (not duplicated by banner code).
    let prompts = text.matches("CTFORGE>").count();
    assert_eq!(
        prompts, 1,
        "startup prompt should appear exactly once, saw {prompts}: {text}"
    );
}

/// Minimal ANSI/CSI stripper for pty output.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            } else {
                let _ = chars.next();
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}
