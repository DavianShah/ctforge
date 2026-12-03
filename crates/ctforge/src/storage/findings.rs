//! Findings persistence and lookup.
//!
//! Each run owns a `findings.json` document. A finding is stored only with its
//! evidence, so the on-disk invariant (every finding has evidence) matches the
//! domain validation.

use std::path::PathBuf;

use super::document::{load_versioned, store_versioned};
use super::{LoadOutcome, StorageError, StorageResult, Workspace};
use crate::domain::{Evidence, Finding, FindingId, SCHEMA_VERSION};

/// A run's persisted findings document.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FindingsDocument {
    pub schema_version: u32,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
}

impl FindingsDocument {
    pub fn new() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            findings: Vec::new(),
            evidence: Vec::new(),
        }
    }

    /// Add a finding with its evidence, enforcing the evidence invariant.
    pub fn add(&mut self, finding: Finding, evidence: Vec<Evidence>) -> StorageResult<()> {
        finding
            .validate_with(&evidence)
            .map_err(StorageError::Finding)?;
        self.findings.push(finding);
        self.evidence.extend(evidence);
        Ok(())
    }
}

impl Default for FindingsDocument {
    fn default() -> Self {
        Self::new()
    }
}

fn findings_rel(run_id: impl std::fmt::Display) -> PathBuf {
    std::path::Path::new("runs")
        .join(run_id.to_string())
        .join("findings.json")
}

/// Store a run's findings document.
pub fn store_findings(
    ws: &Workspace,
    run_id: impl std::fmt::Display,
    doc: &FindingsDocument,
) -> StorageResult<()> {
    store_versioned(ws.root(), &findings_rel(run_id), doc)
}

/// Load a run's findings document.
pub fn load_findings(
    ws: &Workspace,
    run_id: impl std::fmt::Display,
) -> StorageResult<FindingsDocument> {
    match load_versioned(ws.root(), &findings_rel(run_id))? {
        LoadOutcome::Loaded(doc) => Ok(doc),
        LoadOutcome::Missing => Ok(FindingsDocument::new()),
    }
}

/// Load every finding across all runs (optionally filtered by severity).
pub fn list_findings(
    ws: &Workspace,
    severity: Option<crate::domain::Severity>,
) -> StorageResult<Vec<Finding>> {
    let runs_dir = std::path::Path::new("runs");
    let resolved = super::paths::resolve_within(ws.root(), runs_dir)?;
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&resolved) else {
        return Ok(out);
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(run_id) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Ok(doc) = load_findings(ws, run_id) {
            for f in doc.findings {
                match severity {
                    Some(s) if s != f.severity => {}
                    _ => out.push(f),
                }
            }
        }
    }
    out.sort_by_key(|f| f.created_at);
    Ok(out)
}

/// Load one finding and its evidence by ID, scanning all runs.
pub fn show_finding(
    ws: &Workspace,
    finding_id: FindingId,
) -> StorageResult<(Finding, Vec<Evidence>)> {
    let runs_dir = std::path::Path::new("runs");
    let resolved = super::paths::resolve_within(ws.root(), runs_dir)?;
    let Ok(entries) = std::fs::read_dir(&resolved) else {
        return Err(StorageError::FindingNotFound(finding_id));
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let run_id = match path.file_name().and_then(|n| n.to_str()) {
            Some(s) => s.to_string(),
            None => continue,
        };
        if let Ok(doc) = load_findings(ws, &run_id)
            && let Some(f) = doc.findings.iter().find(|f| f.finding_id == finding_id)
        {
            let evidence: Vec<Evidence> = doc
                .evidence
                .iter()
                .filter(|e| e.finding_id == finding_id)
                .cloned()
                .collect();
            return Ok((f.clone(), evidence));
        }
    }
    Err(StorageError::FindingNotFound(finding_id))
}
