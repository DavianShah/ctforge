//! The process runner: spawn, capture, time out, record.
//!
//! The deadline is enforced by racing `child.wait()` against a timer; stdout and
//! stderr are drained on separate tasks that are collected once the child is
//! reaped (killing it closes the pipes). Racing the whole child — not just the
//! reads — is what makes a timeout actually interrupt a stuck process.

use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout as deadline;

use super::spec::{InvocationSpec, StdioPolicy};

/// Errors that prevent a process from running at all (as opposed to a process
/// that ran and returned non-zero).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("dynamic/remote invocation requires explicit authorization: {0}")]
    AuthorizationRequired(String),
    #[error("executable not found or not executable: {0}")]
    ProgramUnavailable(String),
    #[error("failed to spawn `{program}`: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
    #[error("failed to capture output: {0}")]
    Capture(String),
}

/// Everything recorded about one completed (or killed) process execution.
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub label: String,
    pub exit_code: Option<i32>,
    #[cfg(unix)]
    pub termination_signal: Option<i32>,
    pub timed_out: bool,
    pub duration: Duration,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl ExecutionOutcome {
    /// True when the process exited cleanly with status 0 and did not time out.
    pub fn succeeded(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

/// Runs child processes according to an [`InvocationSpec`].
#[derive(Debug, Clone, Default)]
pub struct ProcessRunner {
    /// Whether dynamic/remote invocations are permitted. Off by default.
    allow_authorized: bool,
}

impl ProcessRunner {
    /// A runner that refuses dynamic/remote invocations (the safe default).
    pub fn static_only() -> Self {
        Self {
            allow_authorized: false,
        }
    }

    /// A runner that permits dynamic/remote invocations that were explicitly
    /// planned as such. Callers must still perform their own per-run consent.
    pub fn with_authorization() -> Self {
        Self {
            allow_authorized: true,
        }
    }

    /// Execute one process, enforcing deadlines, output caps and authorization.
    pub async fn run(&self, spec: &InvocationSpec) -> Result<ExecutionOutcome, RunError> {
        if spec.requires_authorization() && !self.allow_authorized {
            return Err(RunError::AuthorizationRequired(spec.label.clone()));
        }

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&spec.env)
            .stdin(match spec.stdin {
                StdioPolicy::Null => Stdio::null(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            // Put the child in its own process group so a timeout can kill any
            // descendants too (`08-security-model.md` §4, `03-tech-stack.md` §5).
            cmd.process_group(0);
        }

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|source| match source.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
                RunError::ProgramUnavailable(spec.program.display().to_string())
            }
            _ => RunError::Spawn {
                program: spec.program.display().to_string(),
                source,
            },
        })?;

        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RunError::Capture("stdout pipe missing".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| RunError::Capture("stderr pipe missing".into()))?;

        // Drain pipes concurrently. They close once the child (and its
        // descendants) exit, so they complete naturally on a normal exit and
        // after the kill on a timeout.
        let read_out = tokio::spawn(read_capped(stdout, spec.stdout_limit_bytes));
        let read_err = tokio::spawn(read_capped(stderr, spec.stderr_limit_bytes));

        // Race the *whole* wait, not the pipe reads, against the deadline.
        let wait_result = deadline(spec.timeout, child.wait()).await;
        let duration = started.elapsed();

        let timed_out = wait_result.is_err();
        let status = match wait_result {
            Ok(Ok(status)) => Some(status),
            Ok(Err(source)) => {
                return Err(RunError::Spawn {
                    program: spec.program.display().to_string(),
                    source,
                });
            }
            Err(_elapsed) => {
                if let Some(pid) = pid {
                    kill_process_group(pid);
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                None
            }
        };

        let (stdout_bytes, stdout_truncated) = read_out
            .await
            .map_err(|e| RunError::Capture(e.to_string()))?
            .map_err(|e| RunError::Capture(e.to_string()))?;
        let (stderr_bytes, stderr_truncated) = read_err
            .await
            .map_err(|e| RunError::Capture(e.to_string()))?
            .map_err(|e| RunError::Capture(e.to_string()))?;

        let (exit_code, termination_signal) = match &status {
            Some(status) => {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    (status.code(), status.signal())
                }
                #[cfg(not(unix))]
                {
                    (status.code(), None)
                }
            }
            None => (None, None),
        };

        Ok(ExecutionOutcome {
            label: spec.label.clone(),
            exit_code,
            #[cfg(unix)]
            termination_signal,
            timed_out,
            duration,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            stdout_truncated,
            stderr_truncated,
        })
    }
}

/// Read up to `limit` bytes; returns (bytes, truncated).
///
/// Reads one byte past the limit so truncation is detectable without buffering
/// the entire stream in memory.
async fn read_capped<R: AsyncRead + Unpin>(
    reader: R,
    limit: u64,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut buf = Vec::new();
    let mut limited = reader.take(limit.saturating_add(1));
    limited.read_to_end(&mut buf).await?;
    let truncated = buf.len() as u64 > limit;
    if truncated {
        buf.truncate(limit as usize);
    }
    Ok((buf, truncated))
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    // Negative pid targets the process group created via `process_group(0)`.
    // SAFETY: `kill` is async-signal-safe and does not dereference pointers.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn spec(program: &str, args: &[&str]) -> InvocationSpec {
        let mut s = InvocationSpec::new(program, args.iter().map(OsString::from).collect());
        s.timeout = Duration::from_secs(5);
        s
    }

    #[tokio::test]
    async fn captures_stdout_and_success() {
        let runner = ProcessRunner::static_only();
        let out = runner.run(&spec("/bin/echo", &["hello"])).await.unwrap();
        assert!(out.succeeded());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello\n");
    }

    #[tokio::test]
    async fn nonzero_exit_is_recorded_not_an_error() {
        let runner = ProcessRunner::static_only();
        let out = runner
            .run(&spec("/bin/sh", &["-c", "exit 3"]))
            .await
            .unwrap();
        assert!(!out.succeeded());
        assert_eq!(out.exit_code, Some(3));
        assert!(!out.timed_out);
    }

    #[tokio::test]
    async fn arguments_are_passed_literally_not_interpreted() {
        // Critical shell-injection regression test: a metacharacter-laden
        // argument must reach the program verbatim and must not spawn a second
        // command (`10-testing-strategy.md` §3).
        let runner = ProcessRunner::static_only();
        let nasty = "; echo PWNED; $(touch /tmp/ctforge-pwned) `id` --flag";
        let marker = std::path::Path::new("/tmp/ctforge-pwned");
        let _ = std::fs::remove_file(marker);
        let out = runner.run(&spec("/bin/echo", &[nasty])).await.unwrap();
        assert!(out.succeeded());
        assert_eq!(String::from_utf8_lossy(&out.stdout), format!("{nasty}\n"));
        assert!(!marker.exists(), "argument was interpreted by a shell");
    }

    #[tokio::test]
    async fn output_is_truncated_and_flagged() {
        let runner = ProcessRunner::static_only();
        let mut s = InvocationSpec::new(
            "/bin/sh",
            vec![OsString::from("-c"), OsString::from("printf 'aaaaaaaaaa'")],
        );
        s.stdout_limit_bytes = 4;
        s.timeout = Duration::from_secs(5);
        let out = runner.run(&s).await.unwrap();
        assert!(out.stdout_truncated);
        assert_eq!(out.stdout.len(), 4);
    }

    /// A grandchild in the *same* process group must be killed on timeout, not
    /// left orphaned. This is the realistic descendant case (a tool that forks a
    /// worker without `setsid`). A grandchild that deliberately calls `setsid`
    /// escapes the group and is a documented residual (`08-security-model.md` §4).
    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_descendant_in_same_group() {
        let pidfile =
            std::env::temp_dir().join(format!("ctforge-grandchild-{}", std::process::id()));
        let _ = std::fs::remove_file(&pidfile);
        let pidfile_str = pidfile.display().to_string();

        // The shell spawns a background `sleep` (grandchild, same group), writes
        // its PID to the pidfile, then blocks. On timeout the whole group is
        // killed, so the grandchild must be gone.
        let script = format!("sleep 30 & echo $! > '{pidfile_str}'; wait");
        let mut s = InvocationSpec::new(
            "/bin/sh",
            vec![OsString::from("-c"), OsString::from(script)],
        );
        s.timeout = Duration::from_millis(400);

        let runner = ProcessRunner::static_only();
        let out = runner.run(&s).await.unwrap();
        assert!(out.timed_out);

        // Read the grandchild PID and confirm it is not alive.
        let grandchild = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok());
        let _ = std::fs::remove_file(&pidfile);
        if let Some(pid) = grandchild {
            // Give the kernel a moment to reap the killed group.
            tokio::time::sleep(Duration::from_millis(200)).await;
            // SAFETY: `kill(pid, 0)` only probes existence; no pointer deref.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(!alive, "grandchild {pid} survived the process-group kill");
        }
    }

    #[tokio::test]
    async fn timeout_kills_and_is_flagged() {
        let runner = ProcessRunner::static_only();
        let mut s = InvocationSpec::new(
            "/bin/sh",
            vec![OsString::from("-c"), OsString::from("sleep 10")],
        );
        s.timeout = Duration::from_millis(300);
        let started = Instant::now();
        let out = runner.run(&s).await.unwrap();
        assert!(out.timed_out);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn missing_program_is_typed_error() {
        let runner = ProcessRunner::static_only();
        let err = runner
            .run(&spec("/nonexistent/definitely/missing", &[]))
            .await
            .unwrap_err();
        assert!(matches!(err, RunError::ProgramUnavailable(_)), "{err:?}");
    }

    #[tokio::test]
    async fn dynamic_invocation_requires_authorization() {
        let runner = ProcessRunner::static_only();
        let mut s = spec("/bin/true", &[]);
        s.execution_class = super::super::ExecutionClass::DynamicLocal;
        let err = runner.run(&s).await.unwrap_err();
        assert!(matches!(err, RunError::AuthorizationRequired(_)), "{err:?}");

        let runner = ProcessRunner::with_authorization();
        let out = runner.run(&s).await.unwrap();
        assert!(out.succeeded());
    }

    #[tokio::test]
    async fn environment_is_minimal_not_inherited() {
        // A variable set only in the parent must not leak into the child.
        // SAFETY: this test process is single-threaded for this key's lifetime.
        unsafe { std::env::set_var("CTFORGE_PARENT_SECRET", "leak") };
        let runner = ProcessRunner::static_only();
        let out = runner
            .run(&spec(
                "/bin/sh",
                &["-c", "printf '%s' \"${CTFORGE_PARENT_SECRET:-absent}\""],
            ))
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "absent");
        unsafe { std::env::remove_var("CTFORGE_PARENT_SECRET") };
    }
}
