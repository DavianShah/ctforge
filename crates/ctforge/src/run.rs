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

    let required_failed = results.values().any(|r| {
        matches!(r.status, TaskStatus::Failed | TaskStatus::TimedOut)
            && workflow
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
        Box::pin(async move {
            let Some(adapter) = adapter_for(&task.adapter_id) else {
                return TaskOutcome::skipped_tool_missing(format!(
                    "no adapter registered for {}",
                    task.adapter_id
                ));
            };

            let runner = ProcessRunner::static_only();
            let mut spec = adapter.plan(&artifact_path, &run_dir);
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

    #[tokio::test]
    async fn run_executes_workflow_and_persists_records() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "Synth").unwrap();

        let outcome = run_static_workflow(&ws, added.challenge.challenge_id)
            .await
            .unwrap();

        // run.json persisted.
        let run_dir = ws.root().join("runs").join(outcome.run_id.to_string());
        assert!(run_dir.join("run.json").is_file());
        // Required identify task ran (file is installed locally).
        assert!(
            outcome
                .summary
                .tasks
                .iter()
                .any(|t| t.key == "identify" && t.status == "succeeded")
        );
        assert_eq!(outcome.summary.status, "completed");
        // Findings are evidence-backed.
        let findings = storage::load_findings(&ws, outcome.run_id).unwrap();
        assert!(
            findings.findings.iter().all(|f| !f.evidence_ids.is_empty()),
            "every finding must cite evidence"
        );
    }

    #[tokio::test]
    async fn missing_optional_tool_degrades_not_fails() {
        // checksec may be absent; the run should still complete.
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "S").unwrap();
        let outcome = run_static_workflow(&ws, added.challenge.challenge_id)
            .await
            .unwrap();
        assert_eq!(outcome.summary.status, "completed");
    }
}
