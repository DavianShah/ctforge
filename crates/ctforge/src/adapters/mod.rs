//! Built-in external tool adapters.
//!
//! An adapter owns tool discovery, command construction, invocation metadata and
//! tool-specific parsing. It never spawns a process itself — it returns an
//! [`InvocationSpec`] for the central runtime and parses the resulting
//! [`ExecutionOutcome`] (`07-tool-adapter-contract.md`).

pub mod checksec;
pub mod exiftool;
pub mod file;
pub mod ghidra;
pub mod ghidra_export;
pub mod ghidra_script;
pub mod readelf;
pub mod registry;
pub mod strings;

use crate::runtime::ExecutionOutcome;

/// Stable adapter identity and version, used in cache keys and evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterMeta {
    pub id: &'static str,
    pub adapter_version: &'static str,
    /// Execution class this adapter's tasks declare.
    pub execution_class: crate::domain::ExecutionClass,
}

/// Adapter contract. `plan` builds an invocation; `parse` interprets captured
/// output. Parsing must never discard raw output on failure — callers keep the
/// [`ExecutionOutcome`] regardless of the parse result.
pub trait ToolAdapter {
    fn meta(&self) -> AdapterMeta;
    /// Build the invocation for `input` referencing `input_path`.
    fn plan(
        &self,
        input_path: &std::path::Path,
        cwd: &std::path::Path,
    ) -> crate::runtime::InvocationSpec;
    /// Interpret a completed execution.
    fn parse(&self, execution: &ExecutionOutcome) -> ParseOutcome;
}

/// Result of parsing a tool execution. `raw` always carries the captured output
/// so evidence stays available even when parsing reports a limitation.
#[derive(Debug, Clone)]
pub struct ParseOutcome {
    pub parser_version: &'static str,
    /// Best-effort structured value; `None` when the parser cannot interpret it.
    pub value: Option<String>,
    /// Human-readable limitation when the value is partial/absent.
    pub limitation: Option<String>,
    pub raw_stdout: String,
    pub raw_stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}
