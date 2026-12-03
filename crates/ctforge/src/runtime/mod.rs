//! Central child-process supervisor.
//!
//! Every external tool execution goes through here (`09-development-rules.md`
//! §6, `08-security-model.md` §4). Guarantees:
//! - the program and its arguments are passed as a vector, never a shell string;
//! - the child gets an explicit, minimal environment;
//! - stdout/stderr are captured with hard byte caps and truncation is recorded;
//! - a wall-clock deadline races the whole child, not just its exit, and kills
//!   the entire process group on Unix when it fires;
//! - exit status, signal, duration and truncation are preserved.

mod spec;
pub mod supervisor;

pub use spec::{ExecutionClass, InvocationSpec, StdioPolicy};
pub use supervisor::{ExecutionOutcome, ProcessRunner, RunError};
