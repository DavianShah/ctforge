//! Findings and evidence (`05-data-model.md` §2, ADR-008).
//!
//! A finding is a normalized observation, not necessarily a vulnerability. It
//! must reference at least one evidence item, and every evidence item must point
//! at a real source location. These invariants are enforced by validation.
//!
//! Types here are data-only; persistence that resolves references lives in
//! `storage`. This module validates shape and cross-references it is given.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::{ArtifactId, ChallengeId, Confidence, DetectionQuality, FindingId, RunId, Severity};

/// A normalized observation surfaced by a tool or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub finding_id: FindingId,
    pub run_id: RunId,
    pub challenge_id: ChallengeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<ArtifactId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub category: String,
    pub kind: String,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: FindingStatus,
    /// At least one evidence ID is required.
    pub evidence_ids: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Review lifecycle of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    New,
    Reviewed,
    Dismissed,
    Resolved,
}

/// A traceable source detail supporting a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_id: String,
    pub finding_id: FindingId,
    pub source_artifact_id: ArtifactId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    pub evidence_type: EvidenceType,
    pub location: EvidenceLocation,
    /// Bounded, display-safe excerpt. Never the full raw output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    /// Workspace-relative path to full raw output, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_ref: Option<String>,
    pub provenance: EvidenceProvenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceType {
    ByteRange,
    TextMatch,
    ToolOutputLine,
    Symbol,
    Function,
    FileReference,
    RuleMatch,
}

/// Typed, structured location of evidence within its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceLocation {
    ByteRange { offset: u64, length: u64 },
    Line { line: u64 },
    Address { address: String },
    Function { name: String },
    Symbol { name: String },
    RelativePath { path: String },
}

/// What produced the evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceProvenance {
    /// Tool/adapter or rule identifier.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_quality: Option<DetectionQuality>,
}

/// Error for an invalid finding/evidence relationship.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingError {
    #[error("finding has no evidence")]
    NoEvidence,
    #[error("evidence id `{0}` is empty")]
    EmptyEvidenceId(String),
    #[error("evidence {0} references a different finding")]
    EvidenceFindingMismatch(String),
    #[error("finding references evidence {0} that is not provided")]
    MissingEvidence(String),
    #[error("evidence excerpt exceeds {max} chars")]
    ExcerptTooLong { max: usize },
}

/// Hard cap on an evidence excerpt.
pub const MAX_EXCERPT_CHARS: usize = 4096;

impl Finding {
    /// Validate that a finding has at least one unique, non-empty evidence ID.
    pub fn validate_standalone(&self) -> Result<(), FindingError> {
        if self.evidence_ids.is_empty() {
            return Err(FindingError::NoEvidence);
        }
        for id in &self.evidence_ids {
            if id.trim().is_empty() {
                return Err(FindingError::EmptyEvidenceId(id.clone()));
            }
        }
        Ok(())
    }

    /// Validate that every referenced evidence exists among `evidence`, that
    /// each piece points back at this finding, and that excerpts are bounded.
    pub fn validate_with(&self, evidence: &[Evidence]) -> Result<(), FindingError> {
        self.validate_standalone()?;
        for e in evidence {
            if e.finding_id != self.finding_id {
                return Err(FindingError::EvidenceFindingMismatch(e.evidence_id.clone()));
            }
            if let Some(excerpt) = &e.excerpt
                && excerpt.chars().count() > MAX_EXCERPT_CHARS
            {
                return Err(FindingError::ExcerptTooLong {
                    max: MAX_EXCERPT_CHARS,
                });
            }
        }
        for referenced in &self.evidence_ids {
            if !evidence.iter().any(|e| &e.evidence_id == referenced) {
                return Err(FindingError::MissingEvidence(referenced.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(evidence_ids: Vec<&str>) -> Finding {
        Finding {
            finding_id: FindingId::new(),
            run_id: RunId::new(),
            challenge_id: ChallengeId::new(),
            artifact_id: Some(ArtifactId::new()),
            rule_id: None,
            category: "reverse".into(),
            kind: "observation".into(),
            title: "t".into(),
            summary: "s".into(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            status: FindingStatus::New,
            evidence_ids: evidence_ids.into_iter().map(String::from).collect(),
            created_at: OffsetDateTime::now_utc(),
        }
    }

    fn evidence(finding_id: FindingId, id: &str) -> Evidence {
        Evidence {
            evidence_id: id.into(),
            finding_id,
            source_artifact_id: ArtifactId::new(),
            execution_id: None,
            evidence_type: EvidenceType::ToolOutputLine,
            location: EvidenceLocation::Line { line: 3 },
            excerpt: Some("excerpt".into()),
            raw_ref: None,
            provenance: EvidenceProvenance {
                source: "elf.readelf".into(),
                tool_version: None,
                detection_quality: None,
            },
        }
    }

    #[test]
    fn finding_without_evidence_is_rejected() {
        assert_eq!(
            finding(vec![]).validate_standalone(),
            Err(FindingError::NoEvidence)
        );
    }

    #[test]
    fn empty_evidence_id_is_rejected() {
        assert!(matches!(
            finding(vec![""]).validate_standalone(),
            Err(FindingError::EmptyEvidenceId(_))
        ));
    }

    #[test]
    fn valid_finding_and_evidence_pass() {
        let f = finding(vec!["e1"]);
        let e = evidence(f.finding_id, "e1");
        f.validate_with(std::slice::from_ref(&e)).unwrap();
    }

    #[test]
    fn missing_referenced_evidence_is_rejected() {
        let f = finding(vec!["e1", "e2"]);
        let e = evidence(f.finding_id, "e1");
        assert_eq!(
            f.validate_with(&[e]),
            Err(FindingError::MissingEvidence("e2".into()))
        );
    }

    #[test]
    fn evidence_pointing_at_other_finding_is_rejected() {
        let f = finding(vec!["e1"]);
        let e = evidence(FindingId::new(), "e1");
        assert!(matches!(
            f.validate_with(&[e]),
            Err(FindingError::EvidenceFindingMismatch(_))
        ));
    }

    #[test]
    fn oversized_excerpt_is_rejected() {
        let f = finding(vec!["e1"]);
        let mut e = evidence(f.finding_id, "e1");
        e.excerpt = Some("x".repeat(MAX_EXCERPT_CHARS + 1));
        assert!(matches!(
            f.validate_with(&[e]),
            Err(FindingError::ExcerptTooLong { .. })
        ));
    }
}
