//! Integration tests for workspace initialization.
//!
//! These use the real filesystem through `tempfile` so they exercise the
//! documented layout and atomic-write behavior end to end.

use ctforge::domain::SCHEMA_VERSION;
use ctforge::storage::{self, StorageError};

#[test]
fn init_creates_documented_layout_and_manifest() {
    let base = tempfile::tempdir().unwrap();
    let ws_path = base.path().join("ws");

    let ws = storage::init(&ws_path, "CTF Workspace").unwrap();

    // Manifest exists and validates on reopen.
    assert_eq!(ws.manifest().schema_version, SCHEMA_VERSION);
    assert_eq!(ws.manifest().name, "CTF Workspace");

    for required in ["ctforge.json", "challenges", "cache", "logs", "exports"] {
        assert!(
            ws_path.join(required).exists(),
            "missing {required} after init"
        );
    }

    let reopened = storage::Workspace::open(&ws_path).unwrap();
    assert_eq!(reopened.id(), ws.id());
    assert_eq!(reopened.manifest().workspace_id, ws.manifest().workspace_id);
}

#[test]
fn init_refuses_non_empty_directory() {
    let base = tempfile::tempdir().unwrap();
    let ws_path = base.path().join("ws");
    std::fs::create_dir_all(&ws_path).unwrap();
    std::fs::write(ws_path.join("unrelated.txt"), "keep me").unwrap();

    let err = storage::init(&ws_path, "x").unwrap_err();
    assert!(
        matches!(err, StorageError::InitConflict { .. }),
        "expected conflict, got {err:?}"
    );
    // Unrelated file untouched.
    assert_eq!(
        std::fs::read_to_string(ws_path.join("unrelated.txt")).unwrap(),
        "keep me"
    );
}

#[test]
fn open_fails_when_manifest_missing() {
    let base = tempfile::tempdir().unwrap();
    let err = storage::Workspace::open(base.path()).unwrap_err();
    assert!(matches!(err, StorageError::ManifestMissing(_)), "{err:?}");
}

#[test]
fn init_into_existing_workspace_is_rejected() {
    let base = tempfile::tempdir().unwrap();
    let ws_path = base.path().join("ws");
    storage::init(&ws_path, "first").unwrap();

    let err = storage::init(&ws_path, "second").unwrap_err();
    assert!(
        matches!(err, StorageError::AlreadyInitialized(_)),
        "{err:?}"
    );
}
