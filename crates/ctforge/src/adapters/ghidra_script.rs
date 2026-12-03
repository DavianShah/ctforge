//! Ghidra post-script registration and hashing (T056).
//!
//! Records the script's identity by content hash so an execution's evidence can
//! name the exact script version that produced an export.

use std::path::{Path, PathBuf};

use crate::storage::{self, StorageResult};

/// Where the bundled post-script lives, relative to the crate root.
pub const SCRIPT_RELATIVE_PATH: &str = "scripts/ghidra/ctforge_export.py";

/// Resolve the bundled script path relative to a repository root.
pub fn bundled_script_path(repo_root: &Path) -> PathBuf {
    repo_root.join(SCRIPT_RELATIVE_PATH)
}

/// SHA-256 of the script file, for recording in execution metadata.
pub fn script_hash(path: &Path) -> StorageResult<String> {
    storage::sha256_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_script_exists_and_hashes() {
        // CARGO_MANIFEST_DIR is crates/ctforge; the repo root is two levels up.
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest.parent().unwrap().parent().unwrap();
        let script = bundled_script_path(repo_root);
        assert!(script.is_file(), "missing {}", script.display());
        let hash = script_hash(&script).unwrap();
        assert_eq!(hash.len(), 64, "expected a sha256 hex digest");
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn script_has_no_network_or_shell_calls() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest.parent().unwrap().parent().unwrap();
        let script = bundled_script_path(repo_root);
        let body = std::fs::read_to_string(&script).unwrap();
        for forbidden in [
            "subprocess",
            "os.system",
            "socket",
            "urllib",
            "requests",
            "http",
        ] {
            assert!(
                !body.contains(forbidden),
                "post-script must not contain `{forbidden}`"
            );
        }
    }
}
