//! Workflow run execution.
//!
//! Pipeline: open challenge → native ELF analysis → plan profile → schedule
//! tasks through the central runner → collect tool facts → evaluate rules →
//! persist run, findings and evidence.
//!
//! Static-only: every profile used here declares no dynamic/remote tasks and
//! the runner is `static_only`, so no challenge binary is executed. The
//! artifact is only read.
//!
//! Native analysis runs first and does not depend on any external tool, so a
//! host with no `file`/`strings`/`readelf` still produces protection, import and
//! structure findings.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;

use crate::adapters::registry::AdapterContext;
use crate::analysis;
use crate::domain::{ChallengeId, RunId, SCHEMA_VERSION, TaskStatus};
use crate::rules;
use crate::runtime::{ExecutionOutcome, ProcessRunner};
use crate::storage::{self, StorageResult, Workspace};
use crate::workflow::TaskDef;
use crate::workflow::profiles::{self, ProfileSpec};
use crate::workflow::scheduler::{SchedulerConfig, TaskExecutor, TaskOutcome};

/// A parsed observation collected during execution.
struct Collected {
    adapter_id: String,
    value: Option<String>,
    raw_ref: String,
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
    /// Native-analysis outcome: `analyzed`, or a short reason it was skipped.
    /// Defaulted so runs written before v0.2.0 still deserialize.
    #[serde(default)]
    pub native_analysis: String,
    pub tasks: Vec<TaskRecord>,
    #[serde(default)]
    pub findings: usize,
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

/// Execute a profile for a challenge's original artifact.
pub async fn run_static_workflow(
    ws: &Workspace,
    challenge_id: ChallengeId,
    profile: Option<&str>,
    jobs: Option<usize>,
) -> StorageResult<RunOutcome> {
    run_static_workflow_in_env(ws, challenge_id, profile, jobs, BTreeMap::new()).await
}

/// Execute the workflow, injecting an explicit child environment.
///
/// Production passes an empty environment: nothing is inherited and the runner
/// resolves bare program names via the default system PATH. Tests inject a PATH
/// pointing at fake executables to stay hermetic.
pub async fn run_static_workflow_in_env(
    ws: &Workspace,
    challenge_id: ChallengeId,
    profile: Option<&str>,
    jobs: Option<usize>,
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

    let spec: ProfileSpec = profiles::resolve(profile)?;
    // A user-requested job count can lower concurrency but never raise it above
    // what the profile declares safe (deep profiles cap Ghidra at one).
    let max_concurrency = jobs
        .unwrap_or(spec.max_concurrency)
        .min(spec.max_concurrency);
    let run_id = RunId::new();
    let run_dir = ws.root().join("runs").join(run_id.to_string());
    std::fs::create_dir_all(&run_dir).map_err(|source| storage::StorageError::Io {
        path: run_dir.clone(),
        source,
    })?;

    let artifact_path = ws.root().join(&artifact.relative_path);
    let started_at = OffsetDateTime::now_utc();

    // Native analysis: independent of every external tool, and honest about
    // failure. A refusal (e.g. not an ELF) is recorded, not fatal. Cap warnings
    // are surfaced in the run summary so a truncated analysis is not mistaken
    // for a clean one.
    let (native_facts, native_status) = match analysis::analyze_path(&artifact_path) {
        Ok(facts) => {
            let mut notes = facts.warnings.clone();
            if !notes.is_empty() {
                notes.sort();
                notes.dedup();
                notes.truncate(5);
            }
            let status = if notes.is_empty() {
                "analyzed".to_string()
            } else {
                format!("analyzed with warnings: {}", notes.join("; "))
            };
            (Some(facts), status)
        }
        Err(err) => (None, format!("skipped: {err}")),
    };

    // Text/encoding/crypto + structural container facts, via the one shared
    // helper so `run` and `triage` cannot diverge. Both read a bounded prefix.
    let (text, structural) = analysis::category_facts(&artifact_path, artifact.size_bytes);

    let collected: Arc<Mutex<Vec<Collected>>> = Arc::new(Mutex::new(Vec::new()));
    let executor = Arc::new(RealExecutor {
        artifact_path: artifact_path.clone(),
        run_dir: run_dir.clone(),
        collected: collected.clone(),
        env: Arc::new(env),
    });

    let results = crate::workflow::scheduler::run(
        &spec.workflow,
        executor,
        SchedulerConfig { max_concurrency },
    )
    .await
    .map_err(|e| storage::StorageError::InvalidPath(e.to_string()))?;

    // External tool facts. The Ghidra export lives on disk; read it through the
    // adapter so a malformed export is reported (in run.json) rather than
    // silently treated as "no Ghidra data". A broken post-script is evidence
    // worth not losing.
    let mut tool_text = BTreeMap::new();
    let mut raw_refs = BTreeMap::new();
    let mut ghidra_errors: Vec<String> = Vec::new();
    let (ghidra, ghidra_ref) = read_ghidra_export(&run_dir, &mut ghidra_errors);
    // Record which Ghidra produced the export (ADR-017); absent installs yield None.
    let ghidra_version = crate::adapters::ghidra::GhidraAdapter::default()
        .resolve_install()
        .and_then(|i| i.version);
    {
        let collected = collected.lock().unwrap_or_else(|p| p.into_inner());
        for c in collected.iter() {
            if let Some(v) = &c.value {
                tool_text.insert(c.adapter_id.clone(), v.clone());
                raw_refs.insert(c.adapter_id.clone(), c.raw_ref.clone());
            }
        }
    }

    let facts = rules::FactBundle {
        elf: native_facts,
        tool_text,
        raw_refs,
        ghidra,
        ghidra_ref,
        ghidra_version: ghidra_version.clone(),
        text,
        artifact: structural,
    };
    let outcomes = rules::evaluate(&facts);
    let (findings, evidence) =
        rules::materialize(outcomes, run_id, challenge_id, artifact.artifact_id);
    let findings_count = persist_findings(ws, run_id, &findings, &evidence)?;

    let finished_at = OffsetDateTime::now_utc();
    let tasks: Vec<TaskRecord> = results
        .values()
        .map(|r| TaskRecord {
            key: r.key.clone(),
            adapter_id: spec
                .workflow
                .tasks
                .get(&r.key)
                .map(|t| t.adapter_id.clone())
                .unwrap_or_default(),
            status: status_label(r.status).to_string(),
            note: r.note.clone(),
        })
        .collect();

    // A required task that could not run (missing tool) or that failed/timed out
    // makes the run fail. Optional tasks never do.
    let required_failed = results.values().any(|r| {
        // Any non-success terminal status on a required task fails the run,
        // including a dependency skip, so the status cannot silently read
        // "completed".
        !r.status.is_success()
            && !matches!(
                r.status,
                TaskStatus::Planned | TaskStatus::Queued | TaskStatus::Running
            )
            && spec
                .workflow
                .tasks
                .get(&r.key)
                .map(|t| !t.optional)
                .unwrap_or(false)
    });

    let status = if required_failed {
        "failed"
    } else {
        "completed"
    }
    .to_string();
    let summary = RunSummary {
        schema_version: SCHEMA_VERSION,
        run_id: run_id.to_string(),
        challenge_id: challenge_id.to_string(),
        workflow_id: spec.workflow.workflow_id.clone(),
        workflow_version: spec.workflow.workflow_version.clone(),
        status,
        started_at,
        finished_at,
        input_artifact_sha256: artifact.sha256.clone(),
        native_analysis: native_status,
        tasks,
        findings: findings_count,
    };
    let mut summary = summary;
    if !ghidra_errors.is_empty() {
        summary.native_analysis = format!(
            "{}; ghidra: {}",
            summary.native_analysis,
            ghidra_errors.join("; ")
        );
    }

    storage::store_versioned(
        ws.root(),
        &Path::new("runs").join(run_id.to_string()).join("run.json"),
        &summary,
    )?;

    Ok(RunOutcome {
        run_id,
        summary,
        findings: findings_count,
    })
}

fn persist_findings(
    ws: &Workspace,
    run_id: RunId,
    findings: &[crate::domain::Finding],
    evidence: &[crate::domain::Evidence],
) -> StorageResult<usize> {
    let mut doc = storage::FindingsDocument::new();
    let mut evidence_left: Vec<crate::domain::Evidence> = evidence.to_vec();
    for finding in findings {
        let mut mine = Vec::new();
        evidence_left.retain(|e| {
            if e.finding_id == finding.finding_id {
                mine.push(e.clone());
                false
            } else {
                true
            }
        });
        doc.add(finding.clone(), mine)?;
    }
    let n = doc.findings.len();
    storage::store_findings(ws, run_id, &doc)?;
    Ok(n)
}

/// Read the Ghidra export if the deep profile produced one.
///
/// Uses [`crate::adapters::ghidra::GhidraAdapter::read_export`], which reports a
/// malformed or oversized export; the message is collected into `errors` and
/// recorded in the run summary rather than silently swallowed.
fn read_ghidra_export(
    run_dir: &Path,
    errors: &mut Vec<String>,
) -> (
    Option<crate::adapters::ghidra_export::GhidraExport>,
    Option<String>,
) {
    let adapter = crate::adapters::ghidra::GhidraAdapter {
        export_dir: Some(run_dir.to_path_buf()),
        ..Default::default()
    };
    match adapter.read_export() {
        Ok(Some(export)) => {
            let rel = run_dir
                .file_name()
                .map(|n| format!("runs/{}/ctforge_export.json", n.to_string_lossy()))
                .unwrap_or_default();
            (Some(export), Some(rel))
        }
        Ok(None) => (None, None),
        Err(msg) => {
            errors.push(msg);
            (None, None)
        }
    }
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

/// Runs tasks with the real adapter registry and logs execution.
struct RealExecutor {
    artifact_path: PathBuf,
    run_dir: PathBuf,
    collected: Arc<Mutex<Vec<Collected>>>,
    /// Explicit child environment; empty in production, a test PATH for
    /// hermetic tests. Never inherited from the parent.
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
            let ctx = AdapterContext::new(&run_dir);
            let Some(adapter) = crate::adapters::registry::adapter_for(&task.adapter_id, &ctx)
            else {
                return TaskOutcome::skipped_tool_missing(format!(
                    "no adapter registered for {}",
                    task.adapter_id
                ));
            };

            // The runner resolves the bare program through the child env; a
            // missing executable is reported, never guessed. Change to the run
            // directory so adapters' relative products stay inside it.
            let runner = ProcessRunner::static_only();
            let mut spec = adapter.plan(&artifact_path, &run_dir);
            spec.env = (*env).clone();
            spec.cwd = run_dir.clone();
            // Never let an adapter's plan downgrade a task's declared class.
            if let Some(declared) = task.execution_class {
                spec.execution_class = spec.execution_class.most_restrictive(declared);
            }
            spec.timeout = Duration::from_secs(task.timeout_seconds.max(1));
            spec.stdout_limit_bytes = task.stdout_limit_bytes.max(1);
            spec.stderr_limit_bytes = task.stderr_limit_bytes.max(1);

            // Directories the adapter expects must exist before it runs; plan()
            // is side-effect free by contract.
            if task.adapter_id == "reverse.ghidra-headless" {
                let _ = std::fs::create_dir_all(run_dir.join("ghidra"));
            }

            match runner.run(&spec).await {
                Ok(outcome) => {
                    let parsed = adapter.parse(&outcome);
                    let raw_ref = write_logs(&run_dir, &key, &outcome);
                    collected
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push(Collected {
                            adapter_id: task.adapter_id.clone(),
                            value: parsed.value,
                            raw_ref,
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

fn write_logs(run_dir: &Path, key: &str, outcome: &ExecutionOutcome) -> String {
    let dir = run_dir.join("executions").join(key);
    let rel = format!(
        "runs/{}/executions/{key}/stdout.log",
        run_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    );
    if std::fs::create_dir_all(&dir).is_err() {
        return rel;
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
    rel
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;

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

    /// Write a fake `file` executable via rename to avoid ETXTBSY.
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

        let fake_dir = tempfile::tempdir().unwrap();
        fake_file_executable(fake_dir.path());
        let env = fake_path_env(fake_dir.path());

        let outcome =
            run_static_workflow_in_env(&ws, added.challenge.challenge_id, None, None, env)
                .await
                .unwrap();

        let run_dir = ws.root().join("runs").join(outcome.run_id.to_string());
        assert!(run_dir.join("run.json").is_file());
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
        assert_eq!(outcome.summary.native_analysis, "analyzed");
        // Native rules fire even without any real external tool.
        let findings = storage::load_findings(&ws, outcome.run_id).unwrap();
        assert!(findings.findings.iter().all(|f| !f.evidence_ids.is_empty()));
        assert!(findings.findings.iter().any(|f| f.rule_id.is_some()));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn run_without_file_tool_fails_required_but_persists() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "S").unwrap();

        let empty = tempfile::tempdir().unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(empty.path().display().to_string()),
        );

        let outcome =
            run_static_workflow_in_env(&ws, added.challenge.challenge_id, None, None, env)
                .await
                .unwrap();
        assert_eq!(outcome.summary.status, "failed");
        assert!(
            outcome
                .summary
                .tasks
                .iter()
                .any(|t| t.key == "identify" && t.status == "skipped_tool_missing")
        );
        let run_dir = ws.root().join("runs").join(outcome.run_id.to_string());
        assert!(run_dir.join("run.json").is_file());
        // Native findings still exist: no external tool was needed for them.
        assert!(outcome.findings > 0);
    }

    /// A task declared DynamicLocal must be refused by the static-only runner.
    #[tokio::test]
    #[cfg(unix)]
    async fn dynamic_declared_task_is_not_run_without_authorization() {
        use crate::domain::ExecutionClass;

        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "D").unwrap();

        let mut workflow = profiles::elf_triage().workflow;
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

        let identify = &results["identify"];
        assert_ne!(
            identify.status,
            TaskStatus::Succeeded,
            "a dynamic task must not run on a static-only runner"
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn missing_optional_tool_degrades_not_fails() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "S").unwrap();

        let fake_dir = tempfile::tempdir().unwrap();
        fake_file_executable(fake_dir.path());
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(fake_dir.path().display().to_string()),
        );

        let outcome =
            run_static_workflow_in_env(&ws, added.challenge.challenge_id, None, None, env)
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

    #[tokio::test]
    #[cfg(unix)]
    async fn pwn_profile_runs_native_rules_even_with_no_tools() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "P").unwrap();

        let empty = tempfile::tempdir().unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            OsString::from(empty.path().display().to_string()),
        );

        let outcome = run_static_workflow_in_env(
            &ws,
            added.challenge.challenge_id,
            Some("pwn.elf-triage"),
            None,
            env,
        )
        .await
        .unwrap();
        // The pwn triage profile's only required task is native analysis, which
        // needs no executable; external corroboration is optional.
        assert_eq!(outcome.summary.workflow_id, "pwn.elf-triage");
        assert!(outcome.findings > 0, "native rules must produce findings");
        let findings = storage::load_findings(&ws, outcome.run_id).unwrap();
        assert!(
            findings
                .findings
                .iter()
                .any(|f| f.category == "pwn" && f.severity != Severity::Info),
            "expected at least one non-info pwn finding"
        );
    }

    /// A run.json written before v0.2.0 (no native_analysis/findings) must still
    /// deserialize; schema compatibility for existing workspaces.
    #[test]
    fn old_run_summary_deserializes_with_defaults() {
        let old = r#"{
          "schema_version": 1,
          "run_id": "42048bf1-e836-4f18-ad92-bb99eaee6919",
          "challenge_id": "2b2a6835-ca2b-4dad-ac5e-2398c6a7e117",
          "workflow_id": "reverse.elf-triage",
          "workflow_version": "0.1.0",
          "status": "completed",
          "started_at": "2026-12-04T07:38:24Z",
          "finished_at": "2026-12-04T07:38:25Z",
          "input_artifact_sha256": "abc",
          "tasks": []
        }"#;
        let summary: RunSummary = serde_json::from_str(old).unwrap();
        assert_eq!(summary.native_analysis, "");
        assert_eq!(summary.findings, 0);
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn unknown_profile_is_a_typed_error() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("synth.elf");
        std::fs::write(&src, synthetic_elf()).unwrap();
        let added = storage::add_challenge(&ws, &src, "X").unwrap();
        let err = run_static_workflow_in_env(
            &ws,
            added.challenge.challenge_id,
            Some("no.such-profile"),
            None,
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("unknown profile"), "{err}");
    }
}
