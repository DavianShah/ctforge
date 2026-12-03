//! Markdown report rendering.
//!
//! Escapes Markdown-sensitive characters and caps embedded excerpts so a
//! hostile tool output cannot inject content (`08-security-model.md` §9).

use crate::domain::{Artifact, Finding};
use crate::storage::{self, StorageResult, Workspace};

/// Longest single excerpt line emitted into a report.
const MAX_EXCERPT_LINE: usize = 2000;

/// Render a Markdown report for a whole workspace.
///
/// Reads only persisted records; executes nothing.
pub fn render_report_markdown(ws: &Workspace) -> StorageResult<String> {
    let mut out = String::new();
    out.push_str("# CTFORGE report\n\n");
    out.push_str(&format!(
        "Workspace: `{}` (id `{}`)\n\n",
        escape(&ws.manifest().name),
        ws.manifest().workspace_id
    ));

    let challenges = storage::list_challenges(ws)?;
    if challenges.is_empty() {
        out.push_str("_No challenges yet._\n\n");
        out.push_str("_Report generated from persisted records; no tool was re-executed._\n");
        return Ok(out);
    }

    for challenge in &challenges {
        out.push_str(&render_challenge_markdown(ws, challenge.challenge_id)?);
        out.push('\n');
    }
    Ok(out)
}

/// Render a Markdown section for one challenge.
pub fn render_challenge_markdown(
    ws: &Workspace,
    challenge_id: crate::domain::ChallengeId,
) -> StorageResult<String> {
    let index = storage::open_challenge(ws, challenge_id)?;
    let Some(challenge) = index.challenge else {
        return Ok(String::new());
    };

    let mut out = String::new();
    out.push_str(&format!("## Challenge: {}\n\n", escape(&challenge.name)));
    if let Some(category) = &challenge.category {
        out.push_str(&format!("Category: {}\n", escape(category)));
    }
    out.push_str(&format!("ID: `{}`\n\n", challenge.challenge_id));

    out.push_str("### Artifacts\n\n");
    if index.artifacts.is_empty() {
        out.push_str("_None._\n\n");
    } else {
        out.push_str("| Name | Size (bytes) | SHA-256 |\n|---|---:|---|\n");
        for artifact in &index.artifacts {
            out.push_str(&format!(
                "| {} | {} | `{}` |\n",
                escape(&artifact.original_name),
                artifact.size_bytes,
                artifact.sha256
            ));
        }
        out.push('\n');
    }

    // Findings that belong to this challenge.
    let all_findings = storage::list_findings(ws, None)?;
    let findings: Vec<&Finding> = all_findings
        .iter()
        .filter(|f| f.challenge_id == challenge.challenge_id)
        .collect();
    out.push_str("### Findings\n\n");
    if findings.is_empty() {
        out.push_str("_None._\n\n");
    } else {
        for finding in findings {
            out.push_str(&format!(
                "- **{}** (severity `{:?}`, confidence `{:?}`) — {}\n",
                escape(&finding.title),
                finding.severity,
                finding.confidence,
                escape(&finding.summary)
            ));
        }
        out.push('\n');
    }

    out.push_str("_Report generated from persisted records; no tool was re-executed._\n");
    Ok(out)
}

/// Escape Markdown-sensitive characters in untrusted text.
fn escape(text: &str) -> String {
    let capped: String = text.chars().take(MAX_EXCERPT_LINE).collect();
    capped
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('*', "\\*")
        .replace('_', "\\_")
        .replace('`', "\\`")
        .replace('#', "\\#")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Convenience for reporting a single artifact row outside a challenge.
#[allow(dead_code)]
fn artifact_row(artifact: &Artifact) -> String {
    format!(
        "| {} | {} | `{}` |\n",
        escape(&artifact.original_name),
        artifact.size_bytes,
        artifact.sha256
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> (tempfile::TempDir, Workspace) {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS <name>").unwrap();
        (base, ws)
    }

    #[test]
    fn empty_workspace_report_mentions_no_challenges() {
        let (_b, ws) = workspace();
        let md = render_report_markdown(&ws).unwrap();
        assert!(md.contains("# CTFORGE report"));
        assert!(md.contains("No challenges yet"));
        assert!(md.contains("no tool was re-executed"));
    }

    #[test]
    fn report_includes_artifact_and_escapes_untrusted() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let src = base.path().join("a.bin");
        std::fs::write(&src, b"data").unwrap();
        // A hostile original name with Markdown/control characters.
        let hostile = base.path().join("*evil*_name|`x`.bin");
        std::fs::write(&hostile, b"\x7fELF").unwrap();
        let _ = storage::add_challenge(&ws, &src, "ok").unwrap();
        let _ = storage::add_challenge(&ws, &hostile, "evil * name").unwrap();

        let md = render_report_markdown(&ws).unwrap();
        // The hostile name is escaped, not raw.
        assert!(md.contains("\\*evil\\*\\_name\\|\\`x\\`"), "{md}");
        // An artifact sha is present.
        assert!(md.contains("artifact") || md.contains("SHA-256"));
        assert!(!md.contains("|*evil*"));
    }

    #[test]
    fn findings_appear_with_severity() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        // Add a challenge so the report has a section to attach findings to.
        let src = base.path().join("a.bin");
        std::fs::write(&src, b"data").unwrap();
        let added = storage::add_challenge(&ws, &src, "A").unwrap();
        let run_id = crate::domain::RunId::new();
        let fid = crate::domain::FindingId::new();
        let challenge_id = added.challenge.challenge_id;
        let art = added.artifact.artifact_id;
        let f = crate::domain::Finding {
            finding_id: fid,
            run_id,
            challenge_id,
            artifact_id: Some(art),
            rule_id: None,
            category: "reverse".into(),
            kind: "observation".into(),
            title: "Interesting *string*".into(),
            summary: "referenced comparison".into(),
            severity: crate::domain::Severity::Info,
            confidence: crate::domain::Confidence::Medium,
            status: crate::domain::FindingStatus::New,
            evidence_ids: vec!["e".into()],
            created_at: time::OffsetDateTime::now_utc(),
        };
        let e = crate::domain::Evidence {
            evidence_id: "e".into(),
            finding_id: fid,
            source_artifact_id: art,
            execution_id: None,
            evidence_type: crate::domain::EvidenceType::RuleMatch,
            location: crate::domain::EvidenceLocation::Line { line: 1 },
            excerpt: None,
            raw_ref: None,
            provenance: crate::domain::EvidenceProvenance {
                source: "elf.strings".into(),
                tool_version: None,
                detection_quality: None,
            },
        };
        // Store findings under a run document tied to this challenge.
        let mut doc = storage::FindingsDocument::new();
        doc.add(f, vec![e]).unwrap();
        storage::store_findings(&ws, run_id, &doc).unwrap();

        let md = render_report_markdown(&ws).unwrap();
        assert!(md.contains("Interesting \\*string\\*"), "{md}");
        assert!(md.contains("Info"), "{md}");
    }
}
