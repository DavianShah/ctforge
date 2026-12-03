//! Built-in workflow profiles (`11-implementation-tasks.md` T054).
//!
//! Profiles are deterministic, static-only DAG definitions. The ELF triage
//! profile runs file identification, then optional strings/readelf/checksec in
//! parallel; every external step is optional so a missing tool degrades to a
//! skip rather than failing the run (`06-user-workflows.md` §5).

use std::collections::BTreeMap;

use super::{TaskDef, WORKFLOW_SCHEMA_VERSION, Workflow};
use crate::domain::ExecutionClass;

/// Stable profile identifier for ELF triage.
pub const ELF_TRIAGE_ID: &str = "reverse.elf-triage";
pub const ELF_TRIAGE_VERSION: &str = "0.1.0";

fn optional_task(adapter_id: &str, deps: &[&str]) -> TaskDef {
    TaskDef {
        adapter_id: adapter_id.to_string(),
        depends_on: deps.iter().map(|s| s.to_string()).collect(),
        input: "$primary_artifact".to_string(),
        optional: true,
        timeout_seconds: 30,
        stdout_limit_bytes: 16 * 1024 * 1024,
        stderr_limit_bytes: 1024 * 1024,
        max_concurrency: None,
        execution_class: None,
    }
}

/// The static ELF triage workflow.
///
/// `identify` is required (pure native-plus-`file` metadata is the minimum);
/// the rest are optional and independent so one missing tool never blocks the
/// others.
pub fn elf_triage() -> Workflow {
    let mut tasks = BTreeMap::new();
    tasks.insert(
        "identify".to_string(),
        TaskDef {
            adapter_id: "system.file".to_string(),
            depends_on: Vec::new(),
            input: "$primary_artifact".to_string(),
            optional: false,
            timeout_seconds: 10,
            stdout_limit_bytes: 1024 * 1024,
            stderr_limit_bytes: 256 * 1024,
            max_concurrency: None,
            execution_class: None,
        },
    );
    tasks.insert(
        "strings".to_string(),
        optional_task("bin.strings", &["identify"]),
    );
    tasks.insert(
        "elf_headers".to_string(),
        optional_task("elf.readelf", &["identify"]),
    );
    tasks.insert(
        "checksec".to_string(),
        optional_task("elf.checksec", &["identify"]),
    );

    Workflow {
        schema_version: WORKFLOW_SCHEMA_VERSION,
        workflow_id: ELF_TRIAGE_ID.to_string(),
        workflow_version: ELF_TRIAGE_VERSION.to_string(),
        title: "Static ELF Triage".to_string(),
        execution_class: ExecutionClass::Static,
        tasks,
    }
}

/// Resolve a profile name to a workflow.
pub fn resolve_profile(name: &str) -> Option<Workflow> {
    match name {
        ELF_TRIAGE_ID | "elf-triage" => Some(elf_triage()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_triage_is_valid_and_static_only() {
        let wf = elf_triage();
        assert!(wf.validate().is_ok());
        assert_eq!(wf.execution_class, ExecutionClass::Static);
        // No task declares a dynamic/remote class.
        for task in wf.tasks.values() {
            assert!(matches!(
                task.execution_class.unwrap_or(ExecutionClass::Static),
                ExecutionClass::Static
            ));
        }
    }

    #[test]
    fn identify_is_required_others_optional() {
        let wf = elf_triage();
        assert!(!wf.tasks["identify"].optional);
        assert!(wf.tasks["strings"].optional);
        assert!(wf.tasks["elf_headers"].optional);
        assert!(wf.tasks["checksec"].optional);
    }

    #[test]
    fn resolve_profile_aliases() {
        assert!(resolve_profile("reverse.elf-triage").is_some());
        assert!(resolve_profile("elf-triage").is_some());
        assert!(resolve_profile("nope").is_none());
    }
}
