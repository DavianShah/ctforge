//! Workflow run execution (T071): plan → schedule → persist.
//!
//! Executes the static ELF triage workflow with real adapters through the central
//! process runner. Each task's raw output and metadata are persisted under
//! `<workspace>/runs/<run-id>/executions/<task>/`. Findings derived from parsed
//! output carry evidence pointing back to the artifact and execution.
//!
//! Static-only: the profile declares no dynamic/remote tasks and the runner is
//! `static_only`, so no challenge binary is executed.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;

use crate::adapters::ToolAdapter;
use crate::adapters::checksec::ChecksecAdapter;
use crate::adapters::file::FileAdapter;
use crate::adapters::readelf::ReadelfAdapter;
use crate::adapters::strings::StringsAdapter;
use crate::domain::{
    Artifact, ChallengeId, Confidence, DetectionQuality, Evidence, EvidenceLocation,
    EvidenceProvenance, EvidenceType, Finding, FindingId, FindingStatus, RunId, Severity,
    TaskStatus,
};
use crate::runtime::ExecutionOutcome;
use crate::runtime::ProcessRunner;
use crate::storage::{self, StorageResult, Workspace};
use crate::workflow::TaskDef;
use crate::workflow::profiles;
use crate::workflow::scheduler::{SchedulerConfig, TaskExecutor, TaskOutcome};

/// Adapter implementations backing task `adapter_id`s.
fn adapter_for(adapter_id: &str) -> Option<Box<dyn ToolAdapter + Send>> {
    match adapter_id {
        "system.file" => Some(Box::new(FileAdapter)),
        "bin.strings" => Some(Box::new(StringsAdapter::default())),
        "elf.readelf" => Some(Box::new(ReadelfAdapter)),
        "elf.checksec" => Some(Box::new(ChecksecAdapter)),
        _ => None,
    }
}

/// A parsed observation collected during execution, awaiting finding creation.
struct Collected {
    key: String,
    adapter_id: String,
    value: Option<String>,
    stdout_truncated: bool,
}

/// Persisted run summary written at the end of execution.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunSummary {
    pub schema_version: u32,
    pub run_id: String,
    pub challenge_id: String,
    pub workflow_id: String,
    pub workflow_version: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub input_artifact_sha256: String,
    pub tasks: Vec<TaskRecord>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TaskRecord {
    pub key: String,
    pub adapter_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Outcome of a full run.
#[derive(Debug)]
pub struct RunOutcome {
    pub run_id: RunId,
    pub summary: RunSummary,
    pub findings: usize,
}

/// Execute the static ELF triage workflow for a challenge's original artifact.
pub async fn run_static_workflow(
    ws: &Workspace,
    challenge_id: ChallengeId,
) -> StorageResult<RunOutcome> {
    run_static_workflow_in_env(ws, challenge_id, BTreeMap::new()).await
}

/// Execute the workflow, injecting an explicit child environment.
///
/// The child environment is empty by default (production): no PATH is inherited
/// and the runner resolves bare program names via the default system PATH.
/// Tests inject a PATH pointing at fake executables to stay hermetic without a
/// host `file`/`strings`/etc.
pub async fn run_static_workflow_in_env(
    ws: &Workspace,
    challenge_id: ChallengeId,
    env: BTreeMap<OsString, OsString>,
) -> StorageResult<RunOutcome> {
    let index = storage::open_challenge(ws, challenge_id)?;
    let artifact = index
        .artifacts
        .iter()
        .find(|a| a.is_original)
        .or_else(|| index.artifacts.first())
        .cloned()
        .ok_or_else(|| storage::StorageError::InvalidPath("challenge has no artifacts".into()))?;

    let workflow = profiles::elf_triage();
    let run_id = RunId::new();
    let run_dir = ws.root().join("runs").join(run_id.to_string());
    std::fs::create_dir_all(&run_dir).map_err(|source| storage::StorageError::Io {
        path: run_dir.clone(),
        source,
    })?;

    let artifact_path = ws.root().join(&artifact.relative_path);
    let started_at = OffsetDateTime::now_utc();

    let collected: Arc<Mutex<Vec<Collected>>> = Arc::new(Mutex::new(Vec::new()));
    let executor = Arc::new(RealExecutor {
        artifact_path,
        run_dir: run_dir.clone(),
        collected: collected.clone(),
        env: Arc::new(env),
    });

    let results: BTreeMap<String, crate::workflow::scheduler::TaskResult> =
        crate::workflow::scheduler::run(
            &workflow,
            executor,
            SchedulerConfig { max_concurrency: 2 },
        )
        .await
        .map_err(|e| storage::StorageError::InvalidPath(e.to_string()))?;

    let finished_at = OffsetDateTime::now_utc();
    let tasks: Vec<TaskRecord> = results
        .values()
        .map(|r| TaskRecord {
            key: r.key.clone(),
            adapter_id: workflow
                .tasks
                .get(&r.key)
                .map(|t| t.adapter_id.clone())
                .unwrap_or_default(),
            status: status_label(r.status).to_string(),
            note: r.note.clone(),
        })
        .collect();

    // A required task that could not run (missing tool) or that failed/timed out
    // makes the run fail. Optional tasks never do — the scheduler already skips
    // their dependents. Treating a required `skipped_tool_missing` as a failure
    // is the honest reading of "required": the analysis could not be performed.
    let required_failed = results.values().any(|r| {
        matches!(
            r.status,
            TaskStatus::Failed | TaskStatus::TimedOut | TaskStatus::SkippedToolMissing
        ) && workflow
            .tasks
            .get(&r.key)
            .map(|t| !t.optional)
            .unwrap_or(false)
    });

    let summary = RunSummary {
        schema_version: crate::domain::SCHEMA_VERSION,
        run_id: run_id.to_string(),
        challenge_id: challenge_id.to_string(),
        workflow_id: workflow.workflow_id.clone(),
        workflow_version: workflow.workflow_version.clone(),
        status: if required_failed {
            "failed"
        } else {
            "completed"
        }
        .to_string(),
        started_at,
        finished_at,
        input_artifact_sha256: artifact.sha256.clone(),
        tasks,
    };

    storage::store_versioned(
        ws.root(),
        &Path::new("runs").join(run_id.to_string()).join("run.json"),
        &summary,
    )?;

    let findings_count = create_findings(
        ws,
        &run_id,
        &artifact,
        &collected.lock().unwrap_or_else(|p| p.into_inner()),
    )?;

    Ok(RunOutcome {
        run_id,
        summary,
        findings: findings_count,
    })
}

fn status_label(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Succeeded => "succeeded",
        TaskStatus::Failed => "failed",
        TaskStatus::TimedOut => "timed_out",
        TaskStatus::Cancelled => "cancelled",
        TaskStatus::SkippedToolMissing => "skipped_tool_missing",
        TaskStatus::SkippedConditionFalse => "skipped_condition_false",
        TaskStatus::SkippedDependencyFailed => "skipped_dependency_failed",
        TaskStatus::RequiresAuthorization => "requires_authorization",
        TaskStatus::Unsupported => "unsupported",
        TaskStatus::Planned => "planned",
        TaskStatus::Queued => "queued",
        TaskStatus::Running => "running",
    }
}

/// Turn collected parse outputs into evidence-backed findings.
fn create_findings(
    ws: &Workspace,
    run_id: &RunId,
    artifact: &Artifact,
    collected: &[Collected],
) -> StorageResult<usize> {
    let mut doc = storage::FindingsDocument::new();
    for c in collected {
        let Some(value) = &c.value else { continue };
        let finding_id = FindingId::new();
        let evidence_id = format!("ev-{}-{finding_id}", c.key);
        let rel = format!("runs/{run_id}/executions/{}/stdout.log", c.key);

        let finding = Finding {
            finding_id,
            run_id: *run_id,
            challenge_id: artifact.challenge_id,
            artifact_id: Some(artifact.artifact_id),
            rule_id: None,
            category: "reverse".into(),
            kind: "observation".into(),
            title: format!("{} output ({})", c.key, c.adapter_id),
            summary: value.chars().take(200).collect(),
            severity: Severity::Info,
            confidence: if c.stdout_truncated {
                Confidence::Low
            } else {
                Confidence::Medium
            },
            status: FindingStatus::New,
            evidence_ids: vec![evidence_id.clone()],
            created_at: OffsetDateTime::now_utc(),
        };
        let evidence = Evidence {
            evidence_id,
            finding_id,
            source_artifact_id: artifact.artifact_id,
            execution_id: Some(format!("{run_id}-{}", c.key)),
            evidence_type: EvidenceType::ToolOutputLine,
            location: EvidenceLocation::RelativePath { path: rel.clone() },
            excerpt: Some(value.chars().take(500).collect()),
            raw_ref: Some(rel),
            provenance: EvidenceProvenance {
                source: c.adapter_id.clone(),
                tool_version: None,
                detection_quality: Some(DetectionQuality::ToolReported),
            },
        };
        doc.add(finding, vec![evidence])?;
    }
    let n = doc.findings.len();
    storage::store_findings(ws, run_id, &doc)?;
    Ok(n)
}

/// Runs tasks with real adapters through the central runner and logs execution.
struct RealExecutor {
    artifact_path: PathBuf,
    run_dir: PathBuf,
    collected: Arc<Mutex<Vec<Collected>>>,
    /// Explicit child environment; empty in production, a test PATH for hermetic
    /// tests. Never inherited from the parent.
    env: Arc<BTreeMap<OsString, OsString>>,
}

impl TaskExecutor for RealExecutor {
    fn execute(
        &self,
        key: String,
        task: TaskDef,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TaskOutcome> + Send + '_>> {
        let artifact_path = self.artifact_path.clone();
        let run_dir = self.run_dir.clone();
        let collected = self.collected.clone();
        let env = self.env.clone();
        Box::pin(async move {
            let Some(adapter) = adapter_for(&task.adapter_id) else {
                return TaskOutcome::skipped_tool_missing(format!(
                    "no adapter registered for {}",
                    task.adapter_id
                ));
            };

            let runner = ProcessRunner::static_only();
            let mut spec = adapter.plan(&artifact_path, &run_dir);
            spec.env = (*env).clone();
            // Never let an adapter's plan downgrade a task's declared class: the
            // stricter of the two wins, so a dynamic/remote task cannot slip past
            // the static-only runner via a static-planning adapter.
            if let Some(declared) = task.execution_class {
                spec.execution_class = spec.execution_class.most_restrictive(declared);
            }
            spec.timeout = Duration::from_secs(task.timeout_seconds.max(1));
            spec.stdout_limit_bytes = task.stdout_limit_bytes.max(1);
            spec.stderr_limit_bytes = task.stderr_limit_bytes.max(1);

            match runner.run(&spec).await {
                Ok(outcome) => {
                    let parsed = adapter.parse(&outcome);
                    write_logs(&run_dir, &key, &outcome);

                    collected
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(Collected {
                            key: key.clone(),
                            adapter_id: task.adapter_id.clone(),
                            value: parsed.value,
                            stdout_truncated: parsed.stdout_truncated,
                        });

                    if outcome.timed_out {
                        TaskOutcome {
                            status: TaskStatus::TimedOut,
                            note: Some("timed out".into()),
                        }
                    } else if outcome.exit_code == Some(0) {
                        TaskOutcome::succeeded()
                    } else {
                        TaskOutcome {
                            status: TaskStatus::Failed,
                            note: Some(format!("exit {:?}", outcome.exit_code)),
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    if matches!(err, crate::runtime::RunError::ProgramUnavailable(_)) {
                        TaskOutcome::skipped_tool_missing(msg)
                    } else {
                        TaskOutcome::failed(msg)
                    }
                }
            }
        })
    }
}

fn write_logs(run_dir: &Path, key: &str, outcome: &ExecutionOutcome) {
    let dir = run_dir.join("executions").join(key);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = std::fs::write(dir.join("stdout.log"), &outcome.stdout);
    let _ = std::fs::write(dir.join("stderr.log"), &outcome.stderr);
    let meta = serde_json::json!({
        "exit_code": outcome.exit_code,
        "timed_out": outcome.timed_out,
        "duration_ms": outcome.duration.as_millis(),
        "stdout_truncated": outcome.stdout_truncated,
        "stderr_truncated": outcome.stderr_truncated,
    });
    let _ = std::fs::write(
        dir.join("execution.json"),
        serde_json::to_vec_pretty(&meta).unwrap_or_default(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf() -> Vec<u8> {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[6] = 1;
        data[16] = 3;
        data[18] = 0x3e;
        data.extend_from_slice(b"flag{synthetic}\n");
        data
    }

    /// Create a fake `file` executable in `dir` that prints a fixed ELF
    /// description and exits 0. Written via rename to avoid ETXTBSY.
    #[cfg(unix)]
    fn fake_file_executable(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("file");
        let tmp = dir.join(".file.tmp");
        std::fs::write(
            &tmp,
            "#!/bin/sh\nprintf '%s\\n' 'ELF 64-bit LSB executable, x86-64'\n",
        )
        .expect("write fake file");
        let mut perms = std::fs::metadata(&tmp).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&tmp, perms).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
    }

    /// A PATH env pointing only at the fake dir plus the real system bins (so a
    /// stray real tool cannot accidentally satisfy the test, but core utilities
    /// like `sh` used by adapters still resolve). Kept minimal.
    #[cfg(unix)]
    fn fake_path_env(fake_dir: &Path) -> BTreeMap<OsString, OsString> {
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(format!("{}:/usr/bin:/bin", fake_dir.display())),
        );
        env
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn run_executes_workflow_and_persists_records() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "Synth").unwrap();

        // Deterministic fake `file` on an isolated PATH — no host dependency.
        let fake_dir = tempfile::tempdir().unwrap();
        fake_file_executable(fake_dir.path());
        let env = fake_path_env(fake_dir.path());

        let outcome = run_static_workflow_in_env(&ws, added.challenge.challenge_id, env)
            .await
            .unwrap();

        // run.json persisted.
        let run_dir = ws.root().join("runs").join(outcome.run_id.to_string());
        assert!(run_dir.join("run.json").is_file());
        // Required identify task ran against the fake `file` executable.
        assert!(
            outcome
                .summary
                .tasks
                .iter()
                .any(|t| t.key == "identify" && t.status == "succeeded"),
            "identify should succeed with fake file: {:?}",
            outcome.summary.tasks
        );
        assert_eq!(outcome.summary.status, "completed");
        // Findings are evidence-backed.
        let findings = storage::load_findings(&ws, outcome.run_id).unwrap();
        assert!(
            findings.findings.iter().all(|f| !f.evidence_ids.is_empty()),
            "every finding must cite evidence"
        );
    }

    /// The run degrades gracefully when the required tool is absent: `identify`
    /// (system.file) fails, dependents skip, but the run record is still written
    /// and the overall status reflects the required-task failure honestly.
    #[tokio::test]
    #[cfg(unix)]
    async fn run_without_file_tool_fails_required_but_persists() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "S").unwrap();

        // PATH with an empty temp dir and a dir with no `file` — resolution fails.
        let empty = tempfile::tempdir().unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(empty.path().display().to_string()),
        );

        let outcome = run_static_workflow_in_env(&ws, added.challenge.challenge_id, env)
            .await
            .unwrap();
        // Required identify could not run → required failure, status failed.
        assert_eq!(outcome.summary.status, "failed");
        assert!(
            outcome
                .summary
                .tasks
                .iter()
                .any(|t| t.key == "identify" && t.status == "skipped_tool_missing")
        );
        // Record still persisted (no data loss).
        let run_dir = ws.root().join("runs").join(outcome.run_id.to_string());
        assert!(run_dir.join("run.json").is_file());
    }

    /// A task declared DynamicLocal must be refused by the static-only runner,
    /// even though its adapter plans as static. Guards against a workflow
    /// silently running a dynamic step without authorization.
    #[tokio::test]
    #[cfg(unix)]
    async fn dynamic_declared_task_is_not_run_without_authorization() {
        use crate::domain::ExecutionClass;

        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "D").unwrap();

        // Build a profile whose single task declares DynamicLocal.
        let mut workflow = crate::workflow::profiles::elf_triage();
        let mut task = workflow.tasks["identify"].clone();
        task.execution_class = Some(ExecutionClass::DynamicLocal);
        workflow.tasks.insert("identify".to_string(), task);

        let artifact = ws.root().join(&added.artifact.relative_path);
        let run_dir = ws.root().join("runs").join(RunId::new().to_string());
        std::fs::create_dir_all(&run_dir).unwrap();
        let collected: Arc<Mutex<Vec<Collected>>> = Arc::new(Mutex::new(Vec::new()));
        let executor = Arc::new(RealExecutor {
            artifact_path: artifact,
            run_dir: run_dir.clone(),
            collected,
            env: Arc::new(BTreeMap::new()),
        });

        let results = crate::workflow::scheduler::run(
            &workflow,
            executor,
            SchedulerConfig { max_concurrency: 2 },
        )
        .await
        .unwrap();

        // The dynamic task must NOT have executed successfully.
        let identify = &results["identify"];
        assert_ne!(
            identify.status,
            TaskStatus::Succeeded,
            "a dynamic task must not run on a static-only runner"
        );
        assert!(
            matches!(
                identify.status,
                TaskStatus::Failed | TaskStatus::RequiresAuthorization
            ),
            "dynamic task should be refused: {:?}",
            identify.status
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn missing_optional_tool_degrades_not_fails() {
        // Fake `file` present (required identify succeeds); optional tools
        // (strings/readelf/checksec) are absent → skip, run still completes.
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "S").unwrap();

        let fake_dir = tempfile::tempdir().unwrap();
        fake_file_executable(fake_dir.path());
        // PATH contains only the fake dir — strings/readelf/checksec not found.
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(fake_dir.path().display().to_string()),
        );

        let outcome = run_static_workflow_in_env(&ws, added.challenge.challenge_id, env)
            .await
            .unwrap();
        assert_eq!(outcome.summary.status, "completed");
        assert!(
            outcome
                .summary
                .tasks
                .iter()
                .any(|t| t.key == "strings" && t.status == "skipped_tool_missing")
        );
    }
}
