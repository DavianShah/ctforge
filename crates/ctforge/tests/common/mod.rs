//! Shared fake-executable harness for integration tests (T024).
//!
//! Creates real, tiny shell scripts in a temp dir so process-execution tests
//! never need a real external analyzer (`10-testing-strategy.md` §3).

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tokio::sync::{Mutex, MutexGuard};

/// Serializes process-spawning tests within this test binary.
///
/// Writing a script while another thread forks lets the forked child inherit
/// the write fd, and then `exec` fails with ETXTBSY ("Text file busy"). Mutexing
/// the whole write→spawn window across tests removes the interleaving. Held
/// across `.await` points, so this is a tokio (async) mutex. Each test should
/// call [`serial_guard`] first and hold it for its duration.
pub async fn serial_guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<&'static Mutex<()>> = OnceLock::new();
    let lock = LOCK.get_or_init(|| Box::leak(Box::new(Mutex::new(()))));
    lock.lock().await
}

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
    ///
    /// Written to a temp path and renamed into place. Renaming avoids ETXTBSY
    /// ("Text file busy"): a concurrently-spawned child can briefly hold a
    /// writable fd to the destination, and exec'ing a file that is open for
    /// writing fails. Rename gives readers only the fully-written inode.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        let tmp = self.dir.path().join(format!(".{name}.tmp"));
        fs::write(&tmp, format!("#!/bin/sh\n{body}\n")).expect("write fake script");
        make_executable(&tmp);
        fs::rename(&tmp, &path).expect("rename fake script into place");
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
