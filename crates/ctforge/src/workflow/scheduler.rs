//! Workflow scheduler: bounded, dependency-aware execution (`02-architecture-design.md` §6).
//!
//! The scheduler runs a validated workflow's tasks through a pluggable task
//! executor, honoring dependencies, a global concurrency cap, per-adapter caps,
//! and partial-failure semantics:
//! - a task runs only when all its dependencies succeeded (or were skipped in a
//!   way that the task tolerates — MVP: only success unblocks);
//! - an optional task that fails is recorded as failed but does not abort
//!   independent branches;
//! - a required dependency failure skips dependents with
//!   `skipped_dependency_failed`;
//! - a missing tool skips the task as `skipped_tool_missing`.
//!
//! The scheduler is generic over the executor so it is testable without real
//! processes.

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::domain::TaskStatus;
use crate::workflow::{TaskDef, Workflow};

/// What a task executor reports back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOutcome {
    pub status: TaskStatus,
    /// Human-readable note (e.g. failure reason, skip reason).
    pub note: Option<String>,
}

impl TaskOutcome {
    pub fn succeeded() -> Self {
        Self {
            status: TaskStatus::Succeeded,
            note: None,
        }
    }

    pub fn failed(note: impl Into<String>) -> Self {
        Self {
            status: TaskStatus::Failed,
            note: Some(note.into()),
        }
    }

    pub fn skipped_tool_missing(note: impl Into<String>) -> Self {
        Self {
            status: TaskStatus::SkippedToolMissing,
            note: Some(note.into()),
        }
    }
}

/// Executes a single task. Must not know about concurrency or dependencies.
///
/// Returns a boxed `Send` future so the scheduler can spawn tasks on the Tokio
/// runtime (whose task futures must be `Send`).
pub trait TaskExecutor: Send + Sync + 'static {
    fn execute(
        &self,
        key: String,
        task: TaskDef,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TaskOutcome> + Send + '_>>;
}

/// Final per-task result of a scheduled run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskResult {
    pub key: String,
    pub status: TaskStatus,
    pub note: Option<String>,
}

/// Configuration for a scheduled run.
#[derive(Debug, Clone, Copy)]
pub struct SchedulerConfig {
    /// Maximum tasks running at once across all adapters.
    pub max_concurrency: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self { max_concurrency: 4 }
    }
}

/// Validate the config; a zero cap is meaningless.
pub fn validate_config(config: &SchedulerConfig) -> Result<(), SchedulerError> {
    if config.max_concurrency == 0 {
        return Err(SchedulerError::ZeroConcurrency);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SchedulerError {
    #[error("max_concurrency must be greater than zero")]
    ZeroConcurrency,
    #[error("workflow validation failed: {0}")]
    InvalidWorkflow(String),
}

/// Run the workflow, returning per-task results keyed by task key.
///
/// Execution order respects dependencies; concurrency is bounded globally and
/// per adapter. This is deterministic in *results* though task start order among
/// independent tasks may vary.
pub async fn run<E: TaskExecutor>(
    workflow: &Workflow,
    executor: Arc<E>,
    config: SchedulerConfig,
) -> Result<BTreeMap<String, TaskResult>, SchedulerError> {
    validate_config(&config)?;
    let order = workflow
        .validate()
        .map_err(|e| SchedulerError::InvalidWorkflow(e.to_string()))?;

    // Dependency counts are not tracked incrementally: readiness is recomputed
    // from `results` each iteration, which is simple and correct for MVP DAGs.
    let global = Arc::new(Semaphore::new(config.max_concurrency));
    // Per-adapter caps: default to the global cap when unset.
    let adapter_caps: BTreeMap<String, usize> = workflow
        .tasks
        .values()
        .map(|t| {
            (
                t.adapter_id.clone(),
                t.max_concurrency.unwrap_or(config.max_concurrency),
            )
        })
        .collect();
    let adapter_sems: BTreeMap<String, Arc<Semaphore>> = adapter_caps
        .into_iter()
        .map(|(id, cap)| (id, Arc::new(Semaphore::new(cap.max(1)))))
        .collect();

    let mut results: BTreeMap<String, TaskResult> = BTreeMap::new();
    let mut pending: Vec<String> = order;

    // A simple loop: repeatedly launch every ready task, await the batch, then
    // update. Bounded by the semaphores. This favors clarity over maximal
    // pipelining, which is fine for MVP-sized DAGs.
    while !pending.is_empty() {
        // A task is ready when all deps have a terminal result.
        let ready: Vec<String> = pending
            .iter()
            .filter(|k| {
                let t = &workflow.tasks[*k];
                t.depends_on.iter().all(|d| results.contains_key(d))
            })
            .cloned()
            .collect();

        if ready.is_empty() {
            // No progress possible; remaining tasks are blocked by non-terminal
            // deps, which cannot happen after a validated topological order.
            // Guard against a logic error rather than looping forever.
            for key in pending {
                results.insert(
                    key.clone(),
                    TaskResult {
                        key,
                        status: TaskStatus::SkippedDependencyFailed,
                        note: Some("scheduler could not make progress".into()),
                    },
                );
            }
            break;
        }

        let mut handles = Vec::new();
        for key in &ready {
            let task = workflow.tasks[key].clone();
            let deps = task.depends_on.clone();

            // Decide whether the task can run: every dependency must have
            // succeeded, else skip with dependency_failed.
            let blocked = deps.iter().find_map(|d| {
                let r = results.get(d)?;
                if r.status.is_success() {
                    None
                } else {
                    Some((d.clone(), r.status))
                }
            });
            if let Some((dep, status)) = blocked {
                results.insert(
                    key.clone(),
                    TaskResult {
                        key: key.clone(),
                        status: TaskStatus::SkippedDependencyFailed,
                        note: Some(format!("dependency {dep} {status:?}")),
                    },
                );
                continue;
            }

            let executor = executor.clone();
            let global = global.clone();
            let adapter_sem = adapter_sems.get(&task.adapter_id).cloned();
            let k = key.clone();
            handles.push(tokio::spawn(async move {
                let _global = global.acquire().await;
                let _adapter = match adapter_sem {
                    Some(sem) => Some(sem.acquire_owned().await),
                    None => None,
                };
                let outcome = executor.execute(k.clone(), task).await;
                (k, outcome)
            }));
        }

        for handle in handles {
            match handle.await {
                Ok((key, outcome)) => {
                    results.insert(
                        key.clone(),
                        TaskResult {
                            key,
                            status: outcome.status,
                            note: outcome.note,
                        },
                    );
                }
                Err(join_err) => {
                    return Err(SchedulerError::InvalidWorkflow(format!(
                        "task panicked: {join_err}"
                    )));
                }
            }
        }

        pending.retain(|k| !results.contains_key(k));
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    fn task(adapter: &str, deps: &[&str], optional: bool) -> TaskDef {
        TaskDef {
            adapter_id: adapter.into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            input: "$primary_artifact".into(),
            optional,
            timeout_seconds: 10,
            stdout_limit_bytes: 1 << 20,
            stderr_limit_bytes: 1 << 18,
            max_concurrency: None,
            execution_class: None,
        }
    }

    fn workflow(tasks: Vec<(&str, TaskDef)>) -> Workflow {
        Workflow {
            schema_version: crate::workflow::WORKFLOW_SCHEMA_VERSION,
            workflow_id: "test.wf".into(),
            workflow_version: "0.1.0".into(),
            title: "test".into(),
            execution_class: crate::domain::ExecutionClass::Static,
            tasks: tasks.into_iter().map(|(k, t)| (k.to_string(), t)).collect(),
        }
    }

    /// Test executor: maps task key → scripted outcome, records execution order.
    struct ScriptedExecutor {
        outcomes: HashMap<String, TaskOutcome>,
        log: Mutex<Vec<String>>,
    }

    impl ScriptedExecutor {
        fn new(outcomes: HashMap<String, TaskOutcome>) -> Self {
            Self {
                outcomes,
                log: Mutex::new(Vec::new()),
            }
        }
    }

    impl TaskExecutor for ScriptedExecutor {
        fn execute(
            &self,
            key: String,
            _task: TaskDef,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TaskOutcome> + Send + '_>> {
            self.log.lock().unwrap().push(key.clone());
            let outcome = self
                .outcomes
                .get(&key)
                .cloned()
                .unwrap_or_else(TaskOutcome::succeeded);
            Box::pin(async move { outcome })
        }
    }

    #[tokio::test]
    async fn dependencies_run_before_dependents() {
        let wf = workflow(vec![
            ("a", task("x", &[], false)),
            ("b", task("x", &["a"], false)),
        ]);
        let ex = Arc::new(ScriptedExecutor::new(HashMap::new()));
        let results = run(&wf, ex.clone(), SchedulerConfig::default())
            .await
            .unwrap();
        let log = ex.log.lock().unwrap().clone();
        assert_eq!(log, vec!["a", "b"]);
        assert!(results["a"].status.is_success());
        assert!(results["b"].status.is_success());
    }

    #[tokio::test]
    async fn required_failure_skips_dependents() {
        let mut outcomes = HashMap::new();
        outcomes.insert("a".to_string(), TaskOutcome::failed("boom"));
        let wf = workflow(vec![
            ("a", task("x", &[], false)),
            ("b", task("x", &["a"], false)),
        ]);
        let ex = Arc::new(ScriptedExecutor::new(outcomes));
        let results = run(&wf, ex, SchedulerConfig::default()).await.unwrap();
        assert_eq!(results["a"].status, TaskStatus::Failed);
        assert_eq!(results["b"].status, TaskStatus::SkippedDependencyFailed);
    }

    #[tokio::test]
    async fn optional_failure_does_not_block_independent_branch() {
        let mut outcomes = HashMap::new();
        outcomes.insert("opt".to_string(), TaskOutcome::failed("boom"));
        let wf = workflow(vec![
            ("opt", task("x", &[], true)),
            ("indep", task("y", &[], false)),
        ]);
        let ex = Arc::new(ScriptedExecutor::new(outcomes));
        let results = run(&wf, ex, SchedulerConfig::default()).await.unwrap();
        assert_eq!(results["opt"].status, TaskStatus::Failed);
        assert!(results["indep"].status.is_success());
    }

    #[tokio::test]
    async fn missing_tool_skips_but_independent_continues() {
        let mut outcomes = HashMap::new();
        outcomes.insert(
            "strings".to_string(),
            TaskOutcome::skipped_tool_missing("strings not installed"),
        );
        let wf = workflow(vec![
            ("strings", task("bin.strings", &[], true)),
            ("headers", task("elf.readelf", &[], true)),
        ]);
        let ex = Arc::new(ScriptedExecutor::new(outcomes));
        let results = run(&wf, ex, SchedulerConfig::default()).await.unwrap();
        assert_eq!(results["strings"].status, TaskStatus::SkippedToolMissing);
        assert!(results["headers"].status.is_success());
    }

    #[tokio::test]
    async fn concurrency_is_bounded() {
        struct CountingExecutor {
            active: Arc<Mutex<usize>>,
            peak: Arc<Mutex<usize>>,
        }
        impl TaskExecutor for CountingExecutor {
            fn execute(
                &self,
                _key: String,
                _task: TaskDef,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TaskOutcome> + Send + '_>>
            {
                Box::pin(async move {
                    {
                        let mut a = self.active.lock().unwrap();
                        *a += 1;
                        let mut p = self.peak.lock().unwrap();
                        *p = (*p).max(*a);
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    *self.active.lock().unwrap() -= 1;
                    TaskOutcome::succeeded()
                })
            }
        }

        let tasks: Vec<(String, TaskDef)> = (0..8)
            .map(|i| (format!("t{i}"), task("x", &[], false)))
            .collect();
        let wf = workflow(tasks.iter().map(|(k, t)| (k.as_str(), t.clone())).collect());
        let counting = Arc::new(CountingExecutor {
            active: Arc::new(Mutex::new(0)),
            peak: Arc::new(Mutex::new(0)),
        });
        let cfg = SchedulerConfig { max_concurrency: 2 };
        let results = run(&wf, counting.clone(), cfg).await.unwrap();
        assert_eq!(results.len(), 8);
        assert!(
            *counting.peak.lock().unwrap() <= 2,
            "peak concurrency exceeded cap: {}",
            *counting.peak.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn cyclic_workflow_is_rejected() {
        let wf = workflow(vec![
            ("a", task("x", &["b"], false)),
            ("b", task("x", &["a"], false)),
        ]);
        let ex = Arc::new(ScriptedExecutor::new(HashMap::new()));
        let err = run(&wf, ex, SchedulerConfig::default()).await.unwrap_err();
        assert!(matches!(err, SchedulerError::InvalidWorkflow(_)));
    }

    #[tokio::test]
    async fn zero_concurrency_config_is_rejected() {
        let wf = workflow(vec![("a", task("x", &[], false))]);
        let ex = Arc::new(ScriptedExecutor::new(HashMap::new()));
        let err = run(&wf, ex, SchedulerConfig { max_concurrency: 0 })
            .await
            .unwrap_err();
        assert_eq!(err, SchedulerError::ZeroConcurrency);
    }
}
