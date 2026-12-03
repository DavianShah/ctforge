//! Invocation specification for one child process.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

/// Execution class of an invocation. Dynamic/remote require authorization and
/// are rejected by the runner unless explicitly enabled (see `08-security-model.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionClass {
    Static,
    DynamicLocal,
    RemoteScoped,
}

/// What the child's stdin is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioPolicy {
    /// stdin is `/dev/null` (the default; static tools must not read stdin).
    Null,
}

/// Everything the supervisor needs to run one process safely.
#[derive(Debug, Clone)]
pub struct InvocationSpec {
    /// Adapter/task that planned this invocation (for metadata).
    pub label: String,
    /// Resolved executable path (never a shell).
    pub program: PathBuf,
    /// Individual OS arguments — never a command string.
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    /// Explicit environment; nothing is inherited from the parent.
    pub env: BTreeMap<OsString, OsString>,
    pub stdin: StdioPolicy,
    pub timeout: Duration,
    pub stdout_limit_bytes: u64,
    pub stderr_limit_bytes: u64,
    pub execution_class: ExecutionClass,
}

impl InvocationSpec {
    /// A minimal static invocation with sane defaults.
    pub fn new(program: impl Into<PathBuf>, args: Vec<OsString>) -> Self {
        Self {
            label: String::new(),
            program: program.into(),
            args,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            env: BTreeMap::new(),
            stdin: StdioPolicy::Null,
            timeout: Duration::from_secs(30),
            stdout_limit_bytes: 16 * 1024 * 1024,
            stderr_limit_bytes: 1024 * 1024,
            execution_class: ExecutionClass::Static,
        }
    }

    /// Whether this invocation needs explicit dynamic authorization.
    pub fn requires_authorization(&self) -> bool {
        !matches!(self.execution_class, ExecutionClass::Static)
    }
}
