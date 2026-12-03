//! Integration tests for challenge add / list / show (T013).
//!
//! Acceptance: the input is copied by default, the original is not modified,
//! the copy is hashed and recorded, and challenges can be listed and shown.

use ctforge::storage;

fn setup_workspace() -> (tempfile::TempDir, storage::Workspace) {
    let base = tempfile::tempdir().unwrap();
    let ws = storage::init(base.path().join("ws"), "WS").unwrap();
    (base, ws)
}

#[test]
fn add_copies_hashes_and_records_input() {
    let (base, ws) = setup_workspace();
    let src = base.path().join("sample.bin");
    std::fs::write(&src, b"\x7fELF-not-really").unwrap();
    let original_bytes = std::fs::read(&src).unwrap();

    let outcome = storage::add_challenge(&ws, &src, "AgriHack - duar").unwrap();

    // Original untouched.
    assert_eq!(std::fs::read(&src).unwrap(), original_bytes);

    // Copy exists inside the workspace and matches.
    assert!(outcome.artifact.relative_path.starts_with("challenges/"));
    let copy = ws.root().join(&outcome.artifact.relative_path);
    assert!(copy.is_file());
    assert_eq!(std::fs::read(&copy).unwrap(), original_bytes);

    // Recorded hash matches the content and size is correct.
    assert_eq!(
        outcome.artifact.sha256,
        storage::sha256_file(&copy).unwrap()
    );
    assert_eq!(outcome.artifact.size_bytes, original_bytes.len() as u64);
    assert!(outcome.artifact.is_original);
}

#[test]
fn list_and_show_round_trip() {
    let (base, ws) = setup_workspace();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"data").unwrap();
    let added = storage::add_challenge(&ws, &src, "Challenge A").unwrap();

    let listed = storage::list_challenges(&ws).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].challenge_id, added.challenge.challenge_id);

    let idx = storage::open_challenge(&ws, added.challenge.challenge_id).unwrap();
    assert_eq!(idx.challenge.unwrap().name, "Challenge A");
    assert_eq!(idx.artifacts.len(), 1);
    assert_eq!(idx.artifacts[0].artifact_id, added.artifact.artifact_id);
}

#[test]
fn missing_challenge_is_typed_not_found() {
    let (_base, ws) = setup_workspace();
    let id = ctforge::domain::ChallengeId::new();
    let err = storage::open_challenge(&ws, id).unwrap_err();
    assert!(
        matches!(err, storage::StorageError::ChallengeNotFound(_)),
        "{err:?}"
    );
}

#[test]
fn rejects_control_characters_in_name() {
    let (base, ws) = setup_workspace();
    let src = base.path().join("a.bin");
    std::fs::write(&src, b"x").unwrap();
    let err = storage::add_challenge(&ws, &src, "bad\u{1b}name").unwrap_err();
    assert!(
        matches!(err, storage::StorageError::InvalidPath(_)),
        "{err:?}"
    );
}

#[test]
fn rejects_missing_source() {
    let (_base, ws) = setup_workspace();
    let err = storage::add_challenge(&ws, "/definitely/not/here.bin", "x").unwrap_err();
    assert!(
        matches!(err, storage::StorageError::InvalidPath(_)),
        "{err:?}"
    );
}
