//! Workflow and task schema (`02-architecture-design.md` §6, `05-data-model.md`).
//!
//! A workflow is a DAG of tasks. Each task references an adapter, an input, and
//! declares its dependencies, outputs, budgets and execution class. Validation
//! here is structural: unknown references, cycles, budget overflow and
//! unauthorized classes are rejected before any execution.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::domain::ExecutionClass;

pub mod planner;
pub mod profiles;
pub mod scheduler;

/// Version of the workflow schema.
pub const WORKFLOW_SCHEMA_VERSION: u32 = 1;

/// A directed-acyclic-graph workflow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workflow {
    pub schema_version: u32,
    pub workflow_id: String,
    pub workflow_version: String,
    pub title: String,
    pub execution_class: ExecutionClass,
    pub tasks: BTreeMap<String, TaskDef>,
}

impl Workflow {
    /// Validate structural invariants. Returns the set of task keys in
    /// deterministic topological order on success.
    pub fn validate(&self) -> Result<Vec<String>, WorkflowError> {
        if self.schema_version != WORKFLOW_SCHEMA_VERSION {
            return Err(WorkflowError::UnsupportedVersion(self.schema_version));
        }
        if self.workflow_id.trim().is_empty() || self.workflow_id.contains(char::is_control) {
            return Err(WorkflowError::InvalidField("workflow_id"));
        }
        if self.tasks.is_empty() {
            return Err(WorkflowError::NoTasks);
        }

        // Dependencies must reference existing tasks (no self-loops).
        for (key, task) in &self.tasks {
            for dep in &task.depends_on {
                if !self.tasks.contains_key(dep) {
                    return Err(WorkflowError::UnknownTask(key.clone(), dep.clone()));
                }
            }
            // Inputs: `$primary_artifact` or `task:<key>:<output>`.
            validate_input_ref(&task.input, key)?;
        }

        let order = topological_order(&self.tasks)?;
        Ok(order)
    }

    /// Tasks whose dependency succeeded but are blocked because an upstream
    /// optional dependency failed.
    pub fn downstream_of(&self, key: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (k, t) in &self.tasks {
            if t.depends_on.iter().any(|d| d == key) {
                out.insert(k.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDef {
    pub adapter_id: String,
    pub depends_on: Vec<String>,
    /// `$primary_artifact` or `task:<key>:<output_name>`.
    pub input: String,
    pub optional: bool,
    pub timeout_seconds: u64,
    pub stdout_limit_bytes: u64,
    pub stderr_limit_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_class: Option<ExecutionClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkflowError {
    #[error("unsupported workflow schema version {0}")]
    UnsupportedVersion(u32),
    #[error("invalid field `{0}`")]
    InvalidField(&'static str),
    #[error("workflow has no tasks")]
    NoTasks,
    #[error("task `{0}` references unknown dependency `{1}`")]
    UnknownTask(String, String),
    #[error("task `{0}` has an invalid input reference `{1}`")]
    InvalidInput(String, String),
    #[error("cycle detected in workflow involving `{0}`")]
    Cycle(String),
}

/// Validate an input reference.
///
/// Allowed forms: `$primary_artifact` or `task:<key>:<output>`.
fn validate_input_ref(input: &str, task_key: &str) -> Result<(), WorkflowError> {
    if input == "$primary_artifact" {
        return Ok(());
    }
    if let Some(rest) = input.strip_prefix("task:") {
        // `task:<key>:<output>` — at least two `:` after `task:`.
        let mut parts = rest.splitn(2, ':');
        let (Some(dep), Some(_output)) = (parts.next(), parts.next()) else {
            return Err(WorkflowError::InvalidInput(
                task_key.to_string(),
                input.to_string(),
            ));
        };
        if dep.is_empty() || dep == task_key {
            // Output from self is a self-cycle.
            return Err(WorkflowError::InvalidInput(
                task_key.to_string(),
                input.to_string(),
            ));
        }
        return Ok(());
    }
    Err(WorkflowError::InvalidInput(
        task_key.to_string(),
        input.to_string(),
    ))
}

/// Kahn's algorithm with a `BTreeSet` frontier for determinism.
///
/// `indegree[t]` is the number of t's own dependencies not yet emitted; a task
/// becomes ready when that count reaches zero.
fn topological_order(tasks: &BTreeMap<String, TaskDef>) -> Result<Vec<String>, WorkflowError> {
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for (key, task) in tasks {
        indegree.insert(key.clone(), task.depends_on.len());
    }
    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(tasks.len());
    while let Some(next) = ready.iter().next().cloned() {
        ready.remove(&next);
        order.push(next.clone());
        for (key, task) in tasks {
            if task.depends_on.iter().any(|d| d == &next)
                && let Some(d) = indegree.get_mut(key)
            {
                *d = d.saturating_sub(1);
                if *d == 0 {
                    ready.insert(key.clone());
                }
            }
        }
    }
    if order.len() != tasks.len() {
        let remaining: Vec<String> = indegree
            .iter()
            .filter(|(_, d)| **d > 0)
            .map(|(k, _)| k.clone())
            .collect();
        return Err(WorkflowError::Cycle(
            remaining.first().cloned().unwrap_or_default(),
        ));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(adapter: &str, deps: &[&str], input: &str) -> TaskDef {
        TaskDef {
            adapter_id: adapter.into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            input: input.into(),
            optional: false,
            timeout_seconds: 10,
            stdout_limit_bytes: 1 << 20,
            stderr_limit_bytes: 1 << 18,
            max_concurrency: None,
            execution_class: None,
        }
    }

    fn elf_workflow(tasks: Vec<(String, TaskDef)>) -> Workflow {
        Workflow {
            schema_version: WORKFLOW_SCHEMA_VERSION,
            workflow_id: "reverse.elf-triage".into(),
            workflow_version: "0.1.0".into(),
            title: "ELF Triage".into(),
            execution_class: ExecutionClass::Static,
            tasks: tasks.into_iter().collect(),
        }
    }

    #[test]
    fn linear_dag_is_ordered() {
        let wf = elf_workflow(vec![
            ("b".into(), task("bin.strings", &["a"], "$primary_artifact")),
            ("a".into(), task("system.file", &[], "$primary_artifact")),
            ("c".into(), task("elf.readelf", &["a"], "$primary_artifact")),
        ]);
        let order = wf.validate().unwrap();
        let pos = |k: &str| order.iter().position(|s| s == k).unwrap();
        assert!(pos("a") < pos("b"));
        assert!(pos("a") < pos("c"));
        assert_eq!(order.len(), 3);
    }

    #[test]
    fn cycle_is_rejected() {
        let wf = elf_workflow(vec![
            ("a".into(), task("x", &["b"], "$primary_artifact")),
            ("b".into(), task("x", &["a"], "$primary_artifact")),
        ]);
        assert!(matches!(wf.validate(), Err(WorkflowError::Cycle(_))));
    }

    #[test]
    fn self_cycle_is_rejected() {
        let wf = elf_workflow(vec![("a".into(), task("x", &["a"], "$primary_artifact"))]);
        assert!(matches!(wf.validate(), Err(WorkflowError::Cycle(_))));
    }

    #[test]
    fn unknown_dependency_is_rejected() {
        let wf = elf_workflow(vec![(
            "a".into(),
            task("x", &["nope"], "$primary_artifact"),
        )]);
        assert!(matches!(
            wf.validate(),
            Err(WorkflowError::UnknownTask(_, _))
        ));
    }

    #[test]
    fn bad_input_ref_is_rejected() {
        let wf = elf_workflow(vec![("a".into(), task("x", &[], "malformed"))]);
        assert!(matches!(
            wf.validate(),
            Err(WorkflowError::InvalidInput(_, _))
        ));
    }

    #[test]
    fn wrong_schema_version_is_rejected() {
        let mut wf = elf_workflow(vec![("a".into(), task("x", &[], "$primary_artifact"))]);
        wf.schema_version = 999;
        assert_eq!(wf.validate(), Err(WorkflowError::UnsupportedVersion(999)));
    }

    #[test]
    fn task_output_reference_is_allowed() {
        let wf = elf_workflow(vec![
            ("a".into(), task("x", &[], "$primary_artifact")),
            ("b".into(), task("y", &["a"], "task:a:out")),
        ]);
        assert!(wf.validate().is_ok());
    }
}
