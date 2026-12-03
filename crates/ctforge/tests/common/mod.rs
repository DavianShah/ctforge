//! Shared fake-executable harness for integration tests (T024).
//!
//! Creates real, tiny shell scripts in a temp dir so process-execution tests
//! never need a real external analyzer (`10-testing-strategy.md` §3).

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// A temporary directory of fake executables.
#[derive(Debug)]
pub struct FakeTools {
    dir: tempfile::TempDir,
}

impl FakeTools {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Write an executable shell script named `name`.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake script");
        make_executable(&path);
        path
    }

    /// A fake tool that prints `stdout` and exits `code`.
    pub fn fake(&self, name: &str, stdout: &str, code: i32) -> PathBuf {
        let escaped = stdout.replace('\'', "'\\''");
        self.script(name, &format!("printf '%s' '{escaped}'\nexit {code}"))
    }

    /// A fake tool that echoes its own arguments, one per line.
    pub fn echo_args(&self, name: &str) -> PathBuf {
        self.script(name, "for a in \"$@\"; do printf '%s\\n' \"$a\"; done")
    }

    /// A fake tool that sleeps for `seconds`.
    pub fn sleeper(&self, name: &str, seconds: u64) -> PathBuf {
        self.script(name, &format!("sleep {seconds}"))
    }
}

impl Default for FakeTools {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).expect("stat").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod");
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}
