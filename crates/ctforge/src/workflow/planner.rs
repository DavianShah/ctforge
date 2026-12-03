//! Dry-run planner (T044).
//!
//! Renders a validated workflow as a deterministic plan showing, per task, the
//! exact adapter, executable and argument vector — without invoking any child
//! process (`04-cli-specification.md` §3 plan / `ctforge run --dry-run`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::domain::ExecutionClass;
use crate::workflow::Workflow;

/// A single planned task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTask {
    pub task_key: String,
    pub adapter_id: String,
    pub input: String,
    pub depends_on: Vec<String>,
    pub optional: bool,
    pub execution_class: ExecutionClass,
    pub timeout_seconds: u64,
    /// Adapter-resolved executable, when the adapter is known.
    pub executable: Option<String>,
    /// Exact argument array; never a shell string. Empty for unknown adapters.
    pub args: Vec<String>,
    /// True when the adapter is registered and its invocation is fully known.
    pub adapter_known: bool,
}

/// The complete plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub workflow_id: String,
    pub workflow_version: String,
    pub execution_class: ExecutionClass,
    /// Tasks in deterministic (topological) order.
    pub tasks: Vec<PlannedTask>,
}

/// Adapter invocation resolution for dry-run.
///
/// MVP adapters have a single, well-known invocation shape; this central table
/// renders it. It is the single source for both dry-run rendering and what the
/// adapters will build, so they cannot drift.
fn resolve(adapter_id: &str, artifact_path: &Path) -> (Option<String>, Vec<String>, bool) {
    let p = artifact_path.to_string_lossy().to_string();
    match adapter_id {
        "system.file" => (Some("file".into()), vec!["-b".into(), "--".into(), p], true),
        "bin.strings" => (Some("strings".into()), vec![p], true),
        "elf.readelf" => (Some("readelf".into()), vec!["-a".into(), p], true),
        "elf.checksec" => (Some("checksec".into()), vec!["--file".into(), p], true),
        _ => (None, Vec::new(), false),
    }
}

/// Build a dry-run plan for a workflow.
///
/// `artifact_path` renders concrete argument vectors. No child process runs.
/// Unknown adapters are still planned (marked `adapter_known: false`) so the
/// dry-run shows the full graph; a real run would fail on those tasks.
pub fn build_plan(
    workflow: &Workflow,
    artifact_path: &Path,
) -> Result<Plan, crate::workflow::WorkflowError> {
    let order = workflow.validate()?;
    let tasks = order
        .iter()
        .map(|key| {
            let def = &workflow.tasks[key];
            let (executable, args, adapter_known) = resolve(&def.adapter_id, artifact_path);
            PlannedTask {
                task_key: key.clone(),
                adapter_id: def.adapter_id.clone(),
                input: def.input.clone(),
                depends_on: def.depends_on.clone(),
                optional: def.optional,
                execution_class: def.execution_class.unwrap_or(workflow.execution_class),
                timeout_seconds: def.timeout_seconds,
                executable,
                args,
                adapter_known,
            }
        })
        .collect();

    Ok(Plan {
        workflow_id: workflow.workflow_id.clone(),
        workflow_version: workflow.workflow_version.clone(),
        execution_class: workflow.execution_class,
        tasks,
    })
}

/// Look up planned tasks by key.
pub fn plan_index(plan: &Plan) -> BTreeMap<String, PlannedTask> {
    plan.tasks
        .iter()
        .map(|t| (t.task_key.clone(), t.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::{TaskDef, WORKFLOW_SCHEMA_VERSION};

    fn task(adapter: &str, deps: &[&str]) -> TaskDef {
        TaskDef {
            adapter_id: adapter.into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            input: "$primary_artifact".into(),
            optional: false,
            timeout_seconds: 10,
            stdout_limit_bytes: 1 << 20,
            stderr_limit_bytes: 1 << 18,
            max_concurrency: None,
            execution_class: None,
        }
    }

    fn wf(tasks: Vec<(&str, TaskDef)>) -> Workflow {
        Workflow {
            schema_version: WORKFLOW_SCHEMA_VERSION,
            workflow_id: "reverse.elf-triage".into(),
            workflow_version: "0.1.0".into(),
            title: "ELF Triage".into(),
            execution_class: ExecutionClass::Static,
            tasks: tasks.into_iter().map(|(k, t)| (k.to_string(), t)).collect(),
        }
    }

    #[test]
    fn plan_is_deterministic_and_orders_dependencies() {
        let w = wf(vec![
            ("strings", task("bin.strings", &["identify"])),
            ("identify", task("system.file", &[])),
            ("headers", task("elf.readelf", &["identify"])),
        ]);
        let plan = build_plan(&w, Path::new("/tmp/bin")).unwrap();
        let keys: Vec<&str> = plan.tasks.iter().map(|t| t.task_key.as_str()).collect();
        assert_eq!(keys, vec!["identify", "headers", "strings"]);
        // Rebuilding gives the same order.
        assert_eq!(build_plan(&w, Path::new("/tmp/bin")).unwrap(), plan);
    }

    #[test]
    fn plan_shows_exact_args_and_executable() {
        let w = wf(vec![("identify", task("system.file", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/my bin")).unwrap();
        let t = &plan.tasks[0];
        assert_eq!(t.executable.as_deref(), Some("file"));
        assert_eq!(t.args, vec!["-b", "--", "/tmp/my bin"]);
        assert!(t.adapter_known);
    }

    #[test]
    fn unknown_adapter_is_planned_but_marked_unknown() {
        let w = wf(vec![("x", task("future.thing", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/b")).unwrap();
        assert!(!plan.tasks[0].adapter_known);
        assert!(plan.tasks[0].args.is_empty());
    }

    #[test]
    fn cyclic_workflow_is_not_planned() {
        let w = wf(vec![("a", task("x", &["b"])), ("b", task("x", &["a"]))]);
        assert!(build_plan(&w, Path::new("/tmp/b")).is_err());
    }

    #[test]
    fn plan_serializes_with_arg_array_not_shell_string() {
        let w = wf(vec![("identify", task("system.file", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/b")).unwrap();
        let json = serde_json::to_string(&plan).unwrap();
        assert!(json.contains("\"args\""));
        // Args is an array of strings, never a single shell string.
        assert!(!json.contains("\"args\":\"file -b"));
    }
}
