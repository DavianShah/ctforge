//! The single adapter registry.
//!
//! Constructs a built-in adapter for a stable adapter id, given a per-execution
//! context. Both the dry-run planner and the run executor resolve through this,
//! so the planned argv and the executed argv cannot drift
//! (`07-tool-adapter-contract.md` §4).
//!
//! `plan()` must never touch the filesystem; the executor creates directories.

use std::path::PathBuf;

use super::ToolAdapter;
use super::checksec::ChecksecAdapter;
use super::exiftool::ExiftoolAdapter;
use super::file::FileAdapter;
use super::ghidra::GhidraAdapter;
use super::readelf::ReadelfAdapter;
use super::strings::StringsAdapter;

/// Per-execution context passed to adapters.
#[derive(Debug, Clone)]
pub struct AdapterContext {
    /// Working/run directory. Adapters write run products (Ghidra exports)
    /// beneath it; the executor creates those directories, not `plan()`.
    pub cwd: PathBuf,
    /// Ghidra post-script, when one is discoverable.
    pub ghidra_script: Option<PathBuf>,
}

impl AdapterContext {
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            ghidra_script: super::ghidra::discover_script(),
        }
    }
}

/// Build a boxed adapter for `adapter_id`, or `None` when the id is unknown.
pub fn adapter_for(adapter_id: &str, ctx: &AdapterContext) -> Option<Box<dyn ToolAdapter + Send>> {
    match adapter_id {
        "system.file" => Some(Box::new(FileAdapter)),
        "bin.strings" => Some(Box::new(StringsAdapter::default())),
        "elf.readelf" => Some(Box::new(ReadelfAdapter)),
        "elf.checksec" => Some(Box::new(ChecksecAdapter)),
        "forensics.exiftool" => Some(Box::new(ExiftoolAdapter)),
        "reverse.ghidra-headless" => Some(Box::new(GhidraAdapter {
            analyze_headless: None,
            launcher: None,
            script_path: ctx.ghidra_script.clone(),
            project_dir: Some(ctx.cwd.join("ghidra")),
            export_dir: Some(ctx.cwd.clone()),
        })),
        _ => None,
    }
}

/// Every built-in adapter id.
pub const ADAPTER_IDS: &[&str] = &[
    "system.file",
    "bin.strings",
    "elf.readelf",
    "elf.checksec",
    "forensics.exiftool",
    "reverse.ghidra-headless",
];

/// Whether an adapter id is registered.
pub fn is_known(adapter_id: &str) -> bool {
    ADAPTER_IDS.contains(&adapter_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_id_resolves_and_unknown_does_not() {
        let ctx = AdapterContext::new("/tmp/run");
        for id in ADAPTER_IDS {
            assert!(adapter_for(id, &ctx).is_some(), "missing adapter {id}");
            assert!(is_known(id));
        }
        assert!(adapter_for("nope", &ctx).is_none());
    }

    #[test]
    fn checksec_plans_its_real_single_argv() {
        let ctx = AdapterContext::new("/tmp/run");
        let spec = adapter_for("elf.checksec", &ctx)
            .unwrap()
            .plan(std::path::Path::new("/tmp/a b"), &ctx.cwd);
        let args: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["--file=/tmp/a b", "--format=json"]);
    }
}
