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
/// Uses the real adapter registry and the adapter's own `plan()`, so the argv a
/// dry-run prints is the argv the executor will run. The only unavoidable
/// difference is the per-run directory, which does not exist at plan time:
/// callers pass [`RUN_DIR_PLACEHOLDER`] so products are shown relative to the
/// run directory instead of a directory that will not be used.
fn resolve(
    adapter_id: &str,
    artifact_path: &Path,
    cwd: &Path,
) -> (Option<String>, Vec<String>, bool) {
    let ctx = crate::adapters::registry::AdapterContext::new(cwd);
    let Some(adapter) = crate::adapters::registry::adapter_for(adapter_id, &ctx) else {
        return (None, Vec::new(), false);
    };
    let spec = adapter.plan(artifact_path, cwd);
    let program = spec.program.to_string_lossy().to_string();
    let args: Vec<String> = spec
        .args
        .iter()
        .map(|a| a.to_string_lossy().to_string())
        .collect();
    (Some(program), args, true)
}

/// Placeholder for the per-run directory in dry-run argv. A real run uses
/// `<workspace>/runs/<run-id>/`; the placeholder makes that shape explicit
/// rather than printing a path the executor would not use.
pub const RUN_DIR_PLACEHOLDER: &str = "<run-dir>";

/// Build a dry-run plan for a workflow.
///
/// `artifact_path` renders concrete argument vectors and `cwd` scopes
/// per-run product paths. No child process runs.
/// Unknown adapters are still planned (marked `adapter_known: false`) so the
/// dry-run shows the full graph; a real run would fail on those tasks.
pub fn build_plan(
    workflow: &Workflow,
    artifact_path: &Path,
    cwd: &Path,
) -> Result<Plan, crate::workflow::WorkflowError> {
    let order = workflow.validate()?;
    let tasks = order
        .iter()
        .map(|key| {
            let def = &workflow.tasks[key];
            let (executable, args, adapter_known) = resolve(&def.adapter_id, artifact_path, cwd);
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
        let plan = build_plan(&w, Path::new("/tmp/bin"), Path::new("/tmp/run")).unwrap();
        let keys: Vec<&str> = plan.tasks.iter().map(|t| t.task_key.as_str()).collect();
        assert_eq!(keys, vec!["identify", "headers", "strings"]);
        // Rebuilding gives the same order.
        assert_eq!(
            build_plan(&w, Path::new("/tmp/bin"), Path::new("/tmp/run")).unwrap(),
            plan
        );
    }

    #[test]
    fn plan_shows_exact_args_and_executable() {
        let w = wf(vec![("identify", task("system.file", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/my bin"), Path::new("/tmp/run")).unwrap();
        let t = &plan.tasks[0];
        assert_eq!(t.executable.as_deref(), Some("file"));
        assert_eq!(t.args, vec!["-b", "--", "/tmp/my bin"]);
        assert!(t.adapter_known);
    }

    #[test]
    fn unknown_adapter_is_planned_but_marked_unknown() {
        let w = wf(vec![("x", task("future.thing", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/b"), Path::new("/tmp/run")).unwrap();
        assert!(!plan.tasks[0].adapter_known);
        assert!(plan.tasks[0].args.is_empty());
    }

    #[test]
    fn cyclic_workflow_is_not_planned() {
        let w = wf(vec![("a", task("x", &["b"])), ("b", task("x", &["a"]))]);
        assert!(build_plan(&w, Path::new("/tmp/b"), Path::new("/tmp/run")).is_err());
    }

    #[test]
    fn ghidra_products_render_under_the_run_dir_placeholder() {
        let mut t = task("reverse.ghidra-headless", &[]);
        t.optional = true;
        let w = wf(vec![("ghidra", t)]);
        let plan = build_plan(
            &w,
            Path::new("/ws/challenges/x/inputs/a"),
            Path::new(RUN_DIR_PLACEHOLDER),
        )
        .unwrap();
        let args = &plan.tasks[0].args;
        assert!(
            args.iter().any(|a| a.starts_with("<run-dir>")),
            "products must be shown under the run directory: {args:?}"
        );
        // The input path itself still appears exactly once, as -import's value.
        assert_eq!(
            args.iter().filter(|a| a.contains("challenges/x")).count(),
            1
        );
    }

    #[test]
    fn plan_serializes_with_arg_array_not_shell_string() {
        let w = wf(vec![("identify", task("system.file", &[]))]);
        let plan = build_plan(&w, Path::new("/tmp/b"), Path::new("/tmp/run")).unwrap();
        let json = serde_json::to_string(&plan).unwrap();
        assert!(json.contains("\"args\""));
        // Args is an array of strings, never a single shell string.
        assert!(!json.contains("\"args\":\"file -b"));
    }
}
