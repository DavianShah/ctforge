//! Versioned JSON report (T061).
//!
//! Renders persisted records into a schema-versioned JSON document. Never reruns
//! tools. Includes findings and (when present) run/execution failures.

use serde::{Deserialize, Serialize};

use crate::domain::{Artifact, Finding, SCHEMA_VERSION};
use crate::storage::{self, StorageResult, Workspace};

/// Top-level JSON report document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub workspace_name: String,
    pub challenges: Vec<JsonChallengeReport>,
    /// Execution failures captured across runs, when available.
    #[serde(default)]
    pub execution_failures: Vec<JsonExecutionFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonChallengeReport {
    pub challenge_id: String,
    pub name: String,
    pub artifacts: Vec<JsonArtifact>,
    pub findings: Vec<JsonFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonArtifact {
    pub artifact_id: String,
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub relative_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonFinding {
    pub finding_id: String,
    pub title: String,
    pub summary: String,
    pub severity: crate::domain::Severity,
    pub confidence: crate::domain::Confidence,
    pub status: crate::domain::FindingStatus,
    pub evidence_ids: Vec<String>,
}

/// A failed/skipped execution, as persisted in run metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonExecutionFailure {
    pub run_id: String,
    pub task_key: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Build the JSON report for an entire workspace.
pub fn build_report(ws: &Workspace) -> StorageResult<JsonReport> {
    let mut challenges = Vec::new();
    for challenge in storage::list_challenges(ws)? {
        let index = storage::open_challenge(ws, challenge.challenge_id)?;
        let findings = storage::list_findings(ws, None)?
            .iter()
            .filter(|f| f.challenge_id == challenge.challenge_id)
            .map(to_json_finding)
            .collect();

        let artifacts = index
            .artifacts
            .iter()
            .map(to_json_artifact)
            .collect::<Vec<_>>();

        challenges.push(JsonChallengeReport {
            challenge_id: challenge.challenge_id.to_string(),
            name: challenge.name.clone(),
            artifacts,
            findings,
        });
    }

    Ok(JsonReport {
        schema_version: SCHEMA_VERSION,
        workspace_id: ws.manifest().workspace_id.to_string(),
        workspace_name: ws.manifest().name.clone(),
        challenges,
        execution_failures: collect_execution_failures(ws)?,
    })
}

/// Render the report as pretty JSON.
pub fn render_json(ws: &Workspace) -> StorageResult<String> {
    let report = build_report(ws)?;
    serde_json::to_string_pretty(&report)
        .map_err(|e| crate::storage::StorageError::InvalidPath(format!("json: {e}")))
}

fn to_json_artifact(a: &Artifact) -> JsonArtifact {
    JsonArtifact {
        artifact_id: a.artifact_id.to_string(),
        name: a.original_name.clone(),
        size_bytes: a.size_bytes,
        sha256: a.sha256.clone(),
        relative_path: a.relative_path.clone(),
    }
}

fn to_json_finding(f: &Finding) -> JsonFinding {
    JsonFinding {
        finding_id: f.finding_id.to_string(),
        title: f.title.clone(),
        summary: f.summary.clone(),
        severity: f.severity,
        confidence: f.confidence,
        status: f.status,
        evidence_ids: f.evidence_ids.clone(),
    }
}

/// Collect execution failures from `<run>/run.json` records if present.
///
/// Runs written by later workflow execution carry task results here; MVP run
/// persistence is minimal, so absence yields an empty list rather than an error.
fn collect_execution_failures(ws: &Workspace) -> StorageResult<Vec<JsonExecutionFailure>> {
    // Contain the runs directory by canonicalizing it via resolve_within; a
    // symlinked `runs/` that escapes the workspace is rejected, not followed.
    let runs_dir = match crate::storage::resolve_within(ws.root(), std::path::Path::new("runs")) {
        Ok(p) => p,
        Err(_) => return Ok(Vec::new()),
    };
    if !runs_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(&runs_dir) {
        Ok(e) => e,
        Err(_) => return Ok(out),
    };
    for entry in entries.flatten() {
        let run = entry.path();
        if !run.is_dir() {
            continue;
        }
        // Skip entries whose real path escapes the workspace (symlink defense).
        if crate::storage::resolve_within(ws.root(), &run).is_err() {
            continue;
        }
        let run_id = run
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let summary = run.join("run.json");
        if !summary.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&summary) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        if let Some(tasks) = value.get("tasks").and_then(|t| t.as_array()) {
            for task in tasks {
                let status = task.get("status").and_then(|s| s.as_str()).unwrap_or("");
                if status == "succeeded" || status == "skipped_condition_false" {
                    continue;
                }
                if status.is_empty() {
                    continue;
                }
                out.push(JsonExecutionFailure {
                    run_id: run_id.clone(),
                    task_key: task
                        .get("key")
                        .and_then(|k| k.as_str())
                        .unwrap_or("")
                        .to_string(),
                    status: status.to_string(),
                    detail: task
                        .get("note")
                        .and_then(|n| n.as_str())
                        .map(str::to_string),
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_workspace_report_is_versioned() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let report = build_report(&ws).unwrap();
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert!(report.challenges.is_empty());
        assert!(report.execution_failures.is_empty());
    }

    #[test]
    fn report_includes_artifact_and_validates_as_json() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("a.bin");
        std::fs::write(&src, b"data").unwrap();
        storage::add_challenge(&ws, &src, "A").unwrap();

        let json = render_json(&ws).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["schema_version"], SCHEMA_VERSION);
        assert_eq!(v["challenges"].as_array().unwrap().len(), 1);
        assert_eq!(v["challenges"][0]["artifacts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn execution_failures_are_included_when_present() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let run_id = "run-xyz";
        let run_dir = ws.root().join("runs").join(run_id);
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(
            run_dir.join("run.json"),
            br#"{"tasks":[{"key":"strings","status":"failed","note":"boom"},{"key":"file","status":"succeeded"}]}"#,
        )
        .unwrap();
        let report = build_report(&ws).unwrap();
        assert_eq!(report.execution_failures.len(), 1);
        assert_eq!(report.execution_failures[0].task_key, "strings");
        assert_eq!(report.execution_failures[0].detail.as_deref(), Some("boom"));
    }
}
