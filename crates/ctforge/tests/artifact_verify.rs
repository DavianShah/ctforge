//! Integration tests for artifact list / show / verify (T014).
//!
//! Acceptance: hash mismatch is detected and reported.

use ctforge::{domain, storage};

fn setup() -> (tempfile::TempDir, storage::Workspace) {
    let base = tempfile::tempdir().unwrap();
    let ws = storage::init(base.path().join("ws"), "WS").unwrap();
    (base, ws)
}

#[test]
fn verify_detects_untouched_artifact() {
    let (base, ws) = setup();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"stable content").unwrap();
    let added = storage::add_challenge(&ws, &src, "A").unwrap();

    let outcome = storage::verify_artifact(&ws, &added.artifact).unwrap();
    assert!(outcome.matches, "untouched artifact must verify");
    assert_eq!(outcome.recorded_sha256, outcome.actual_sha256);
}

#[test]
fn verify_detects_hash_mismatch_after_mutation() {
    let (base, ws) = setup();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"original").unwrap();
    let added = storage::add_challenge(&ws, &src, "A").unwrap();

    // Simulate a workspace file being tampered with or truncated.
    let stored = ws.root().join(&added.artifact.relative_path);
    std::fs::write(&stored, b"tampered").unwrap();

    let outcome = storage::verify_artifact(&ws, &added.artifact).unwrap();
    assert!(!outcome.matches, "mutated artifact must fail verification");
    assert_ne!(outcome.recorded_sha256, outcome.actual_sha256);
}

#[test]
fn verify_detects_truncation() {
    let (base, ws) = setup();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"long original content").unwrap();
    let added = storage::add_challenge(&ws, &src, "A").unwrap();

    let stored = ws.root().join(&added.artifact.relative_path);
    std::fs::write(&stored, b"lon").unwrap();

    let outcome = storage::verify_artifact(&ws, &added.artifact).unwrap();
    assert!(!outcome.matches);
}

#[test]
fn list_and_show_by_id() {
    let (base, ws) = setup();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"payload").unwrap();
    let added = storage::add_challenge(&ws, &src, "A").unwrap();

    let artifacts = storage::list_artifacts(&ws, added.challenge.challenge_id).unwrap();
    assert_eq!(artifacts.len(), 1);

    let shown = storage::show_artifact(&ws, added.artifact.artifact_id).unwrap();
    assert_eq!(shown.artifact_id, added.artifact.artifact_id);
    assert_eq!(shown.sha256, added.artifact.sha256);
}

#[test]
fn show_unknown_artifact_is_typed_error() {
    let (_base, ws) = setup();
    let err = storage::show_artifact(&ws, domain::ArtifactId::new()).unwrap_err();
    assert!(
        matches!(err, storage::StorageError::ArtifactNotFound(_)),
        "{err:?}"
    );
}

#[test]
fn verify_missing_file_is_typed_error() {
    let (base, ws) = setup();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"x").unwrap();
    let added = storage::add_challenge(&ws, &src, "A").unwrap();

    // Remove the workspace copy entirely.
    std::fs::remove_file(ws.root().join(&added.artifact.relative_path)).unwrap();
    let err = storage::verify_artifact(&ws, &added.artifact).unwrap_err();
    assert!(
        matches!(err, storage::StorageError::InvalidPath(_)),
        "{err:?}"
    );
}
