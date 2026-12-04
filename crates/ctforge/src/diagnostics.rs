//! Workspace health diagnostics and corruption reporting (T063).
//!
//! `Workspace::diagnose` inspects a workspace and reports actionable problems —
//! a missing manifest, an unreadable/corrupt document, an invalid schema version
//! — without crashing. A partial run left after an interruption stays inspectable
//! (`06-user-workflows.md` §8).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::domain::SCHEMA_VERSION;
use crate::storage::{StorageResult, Workspace};

#[cfg(test)]
use crate::storage;

/// Severity of a single diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Warning,
    Error,
}

/// One diagnostic observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub component: String,
    pub message: String,
    /// Workspace-relative path, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Result of inspecting a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceHealth {
    pub diagnostics: Vec<Diagnostic>,
}

impl WorkspaceHealth {
    pub fn is_healthy(&self) -> bool {
        self.diagnostics
            .iter()
            .all(|d| d.severity != Severity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
}

/// Inspect a workspace directory for structural health.
pub fn diagnose(path: &Path) -> StorageResult<WorkspaceHealth> {
    let mut health = WorkspaceHealth::default();

    if !path.is_dir() {
        health.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            component: "workspace".into(),
            message: format!("not a directory: {}", path.display()),
            path: None,
        });
        return Ok(health);
    }

    let manifest = path.join("ctforge.json");
    if !manifest.is_file() {
        health.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            component: "manifest".into(),
            message: "ctforge.json missing — run `ctforge init` to create a workspace".into(),
            path: Some("ctforge.json".into()),
        });
        return Ok(health);
    }

    match Workspace::open(path) {
        Ok(ws) => {
            health.diagnostics.push(Diagnostic {
                severity: Severity::Ok,
                component: "manifest".into(),
                message: format!(
                    "workspace `{}` (schema {SCHEMA_VERSION})",
                    ws.manifest().name
                ),
                path: Some("ctforge.json".into()),
            });
            inspect_challenges(&ws, &mut health);
            inspect_runs(&ws, &mut health);
        }
        Err(err) => health.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            component: "manifest".into(),
            message: format!(
                "manifest is unreadable or invalid: {err}; fix the file or restore a backup"
            ),
            path: Some("ctforge.json".into()),
        }),
    }

    Ok(health)
}

/// Validate every challenge document; corrupt ones are reported, not fatal.
fn inspect_challenges(ws: &Workspace, health: &mut WorkspaceHealth) {
    // Contain the challenges directory so a symlinked `challenges/` cannot make
    // us read outside the workspace.
    let dir = match crate::storage::resolve_within(ws.root(), Path::new("challenges")) {
        Ok(p) => p,
        Err(_) => return,
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        // Skip entries whose real path escapes the workspace (symlink defense).
        if crate::storage::resolve_within(ws.root(), &path).is_err() {
            continue;
        }
        let doc = path.join("challenge.json");
        if !doc.is_file() {
            continue;
        }
        let name = rel(ws, &doc);
        match std::fs::read(&doc)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        {
            Some(v) => {
                let version = v.get("schema_version").and_then(|s| s.as_u64());
                if version != Some(SCHEMA_VERSION as u64) {
                    health.diagnostics.push(Diagnostic {
                        severity: Severity::Warning,
                        component: "challenge".into(),
                        message: format!(
                            "challenge document has schema version {version:?}, this build expects {SCHEMA_VERSION}"
                        ),
                        path: Some(name),
                    });
                }
            }
            None => health.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                component: "challenge".into(),
                message: "challenge.json is corrupt (not valid JSON); restore or remove it".into(),
                path: Some(name),
            }),
        }
    }
}

/// Ensure partial runs remain inspectable (a run dir without run.json is fine).
fn inspect_runs(ws: &Workspace, health: &mut WorkspaceHealth) {
    let dir = ws.root().join("runs");
    if !dir.is_dir() {
        return;
    }
    let count = std::fs::read_dir(&dir)
        .map(|e| e.flatten().filter(|r| r.path().is_dir()).count())
        .unwrap_or(0);
    if count > 0 {
        health.diagnostics.push(Diagnostic {
            severity: Severity::Ok,
            component: "runs".into(),
            message: format!("{count} run record(s) present; partial runs remain inspectable"),
            path: Some("runs".into()),
        });
    }
}

fn rel(ws: &Workspace, target: &Path) -> String {
    target
        .strip_prefix(ws.root())
        .unwrap_or(target)
        .to_string_lossy()
        .to_string()
}

/// Convenience: diagnose a path and render human text.
pub fn render_text(health: &WorkspaceHealth) -> String {
    let mut out = if health.is_healthy() {
        "Workspace status: OK\n".to_string()
    } else {
        "Workspace status: PROBLEMS\n".to_string()
    };
    for d in &health.diagnostics {
        let tag = match d.severity {
            Severity::Ok => "[ok]".to_string(),
            Severity::Warning => "[warn]".to_string(),
            Severity::Error => "[error]".to_string(),
        };
        let path = d
            .path
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        out.push_str(&format!("{tag} {}: {}{}\n", d.component, d.message, path));
    }
    out
}

/// Path helper for callers that need the runs dir under a workspace.
pub fn runs_dir(root: &Path) -> PathBuf {
    root.join("runs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_directory_is_error() {
        let health = diagnose(Path::new("/no/such/ws")).unwrap();
        assert!(!health.is_healthy());
        assert_eq!(health.errors().count(), 1);
    }

    #[test]
    fn missing_manifest_is_error() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("ws")).unwrap();
        let health = diagnose(&base.path().join("ws")).unwrap();
        assert!(!health.is_healthy());
        assert!(
            health
                .errors()
                .any(|d| d.path.as_deref() == Some("ctforge.json"))
        );
    }

    #[test]
    fn healthy_workspace_passes() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let health = diagnose(ws.root()).unwrap();
        assert!(health.is_healthy(), "{health:?}");
        assert!(render_text(&health).starts_with("Workspace status: OK"));
    }

    #[test]
    fn corrupt_manifest_is_actionable_error() {
        let base = tempfile::tempdir().unwrap();
        let ws_dir = base.path().join("ws");
        storage::init(&ws_dir, "WS").unwrap();
        std::fs::write(ws_dir.join("ctforge.json"), "{ not json").unwrap();
        let health = diagnose(&ws_dir).unwrap();
        assert!(!health.is_healthy());
        let err = health.errors().find(|d| d.component == "manifest").unwrap();
        assert!(err.message.contains("unreadable or invalid"), "{err:?}");
        assert!(err.message.contains("restore"), "{err:?}");
    }

    #[test]
    fn wrong_schema_version_is_warning() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("a.bin");
        std::fs::write(&src, b"x").unwrap();
        storage::add_challenge(&ws, &src, "A").unwrap();
        // Corrupt the challenge document's version.
        let doc = ws
            .root()
            .join("challenges")
            .join(
                storage::list_challenges(&ws).unwrap()[0]
                    .challenge_id
                    .to_string(),
            )
            .join("challenge.json");
        let bytes = std::fs::read(&doc).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["schema_version"] = serde_json::json!(999);
        std::fs::write(&doc, serde_json::to_vec(&v).unwrap()).unwrap();

        let health = diagnose(ws.root()).unwrap();
        assert!(health.is_healthy(), "wrong version is a warning not error");
        assert!(
            health
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Warning)
        );
    }

    #[test]
    fn partial_run_is_inspectable_not_error() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        std::fs::create_dir_all(ws.root().join("runs").join("run-partial")).unwrap();
        let health = diagnose(ws.root()).unwrap();
        assert!(health.is_healthy());
        assert!(
            health
                .diagnostics
                .iter()
                .any(|d| d.component == "runs" && d.message.contains("partial"))
        );
    }
}
