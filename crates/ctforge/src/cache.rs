//! Deterministic result cache (T064).
//!
//! Caches only deterministic static operations, keyed by a *complete* key
//! (`05-data-model.md` §6): input SHA-256, adapter id+version, tool version,
//! normalized argument array, config hash, task/workflow version and parser
//! version. Any change to one of these produces a different key, so a stale
//! entry can never be served (`11-implementation-tasks.md` T064).
//!
//! Negative caching and dynamic/remote results are deliberately unsupported.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::storage::{self, StorageResult, Workspace};

/// The complete cache key for a deterministic static task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheKey {
    pub input_sha256: String,
    pub adapter_id: String,
    pub adapter_version: String,
    /// `None` when the tool version could not be determined — such entries are
    /// never cached (unknown version ⇒ non-reproducible).
    pub tool_version: Option<String>,
    /// Normalized argument array (joined with a NUL separator for the digest).
    pub args: Vec<String>,
    pub config_hash: String,
    pub workflow_version: String,
    pub parser_version: String,
}

impl CacheKey {
    /// Whether this key is eligible for caching.
    ///
    /// A key with an unknown tool version is not deterministic enough.
    pub fn is_cacheable(&self) -> bool {
        self.tool_version.is_some() && !self.input_sha256.is_empty() && !self.adapter_id.is_empty()
    }

    /// Stable hex digest of all key components.
    pub fn digest(&self) -> String {
        // Build a canonical, unambiguous string. Length-prefix each field so a
        // separator cannot appear inside a value and collide two keys.
        let mut canon = String::new();
        let mut push = |s: &str| {
            canon.push_str(&s.len().to_string());
            canon.push(':');
            canon.push_str(s);
            canon.push('|');
        };
        push(&self.input_sha256);
        push(&self.adapter_id);
        push(&self.adapter_version);
        push(self.tool_version.as_deref().unwrap_or("<unknown>"));
        for a in &self.args {
            push(a);
        }
        push(&self.config_hash);
        push(&self.workflow_version);
        push(&self.parser_version);
        storage::sha256_bytes(canon.as_bytes())
    }
}

/// A cached parse result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedResult {
    pub digest: String,
    pub parser_version: String,
    pub value: Option<String>,
    pub limitation: Option<String>,
    pub stdout: String,
    pub stderr: String,
}

fn cache_path(ws: &Workspace) -> PathBuf {
    ws.root().join("cache").join("results.json")
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    schema_version: u32,
    entries: BTreeMap<String, CachedResult>,
}

/// Look up a cached result. Returns `None` on a miss or non-cacheable key.
pub fn lookup(ws: &Workspace, key: &CacheKey) -> StorageResult<Option<CachedResult>> {
    if !key.is_cacheable() {
        return Ok(None);
    }
    let path = cache_path(ws);
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(None);
    };
    let Ok(file) = serde_json::from_slice::<CacheFile>(&bytes) else {
        // Corrupt cache is treated as a miss, never a hard failure.
        return Ok(None);
    };
    if file.schema_version != crate::domain::SCHEMA_VERSION {
        return Ok(None);
    }
    Ok(file.entries.get(&key.digest()).cloned())
}

/// Store a result under a key. Non-cacheable keys are ignored.
pub fn store(ws: &Workspace, key: &CacheKey, result: CachedResult) -> StorageResult<()> {
    if !key.is_cacheable() {
        return Ok(());
    }
    let path = cache_path(ws);
    let mut file = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<CacheFile>(&bytes).unwrap_or(CacheFile {
            schema_version: crate::domain::SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }),
        Err(_) => CacheFile {
            schema_version: crate::domain::SCHEMA_VERSION,
            entries: BTreeMap::new(),
        },
    };
    let mut entry = result;
    entry.digest = key.digest();
    file.entries.insert(entry.digest.clone(), entry);
    let bytes = serde_json::to_vec_pretty(&file)
        .map_err(|e| storage::StorageError::InvalidPath(format!("cache json: {e}")))?;
    write_bytes_atomic(&path, &bytes)
}

/// Cache statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub path: PathBuf,
}

/// Report cache statistics.
pub fn stats(ws: &Workspace) -> StorageResult<CacheStats> {
    let path = cache_path(ws);
    let entries = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<CacheFile>(&b).ok())
        .map(|f| f.entries.len())
        .unwrap_or(0);
    Ok(CacheStats { entries, path })
}

/// Clear the cache. When `dry_run`, report what would be removed without acting.
pub fn clear(ws: &Workspace, dry_run: bool) -> StorageResult<usize> {
    let path = cache_path(ws);
    let entries = stats(ws)?.entries;
    if !dry_run && path.is_file() {
        std::fs::remove_file(&path).map_err(|source| storage::StorageError::Io { path, source })?;
    }
    Ok(entries)
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> StorageResult<()> {
    // Reuse storage's atomic write by writing text (JSON is UTF-8).
    let text = std::str::from_utf8(bytes)
        .map_err(|e| storage::StorageError::InvalidPath(format!("cache utf8: {e}")))?;
    storage::write_text_atomic_public(path, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(input: &str, args: &[&str], tool: Option<&str>) -> CacheKey {
        CacheKey {
            input_sha256: input.into(),
            adapter_id: "bin.strings".into(),
            adapter_version: "0.1.0".into(),
            tool_version: tool.map(str::to_string),
            args: args.iter().map(|s| s.to_string()).collect(),
            config_hash: "cfg1".into(),
            workflow_version: "0.1.0".into(),
            parser_version: "strings-lines-1".into(),
        }
    }

    #[test]
    fn identical_keys_share_a_digest() {
        assert_eq!(
            key("abc", &["-n", "4"], Some("1.0")).digest(),
            key("abc", &["-n", "4"], Some("1.0")).digest()
        );
    }

    #[test]
    fn any_component_change_changes_the_digest() {
        let base = key("abc", &["-n", "4"], Some("1.0")).digest();
        assert_ne!(base, key("abd", &["-n", "4"], Some("1.0")).digest());
        assert_ne!(base, key("abc", &["-n", "5"], Some("1.0")).digest());
        assert_ne!(base, key("abc", &["-n", "4"], Some("2.0")).digest());
        assert_ne!(base, key("abc", &["-n", "4"], None).digest());
    }

    #[test]
    fn unknown_tool_version_is_not_cacheable() {
        assert!(!key("abc", &[], None).is_cacheable());
        assert!(key("abc", &[], Some("1.0")).is_cacheable());
    }

    #[test]
    fn store_then_lookup_hits() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let k = key("abc", &["-n", "4"], Some("1.0"));
        let r = CachedResult {
            digest: String::new(),
            parser_version: "strings-lines-1".into(),
            value: Some("out".into()),
            limitation: None,
            stdout: "out".into(),
            stderr: String::new(),
        };
        store(&ws, &k, r.clone()).unwrap();
        let hit = lookup(&ws, &k).unwrap().unwrap();
        assert_eq!(hit.value.as_deref(), Some("out"));
        assert_eq!(hit.digest, k.digest());
    }

    #[test]
    fn different_key_is_a_miss() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let k1 = key("abc", &[], Some("1.0"));
        let k2 = key("xyz", &[], Some("1.0"));
        let r = CachedResult {
            digest: String::new(),
            parser_version: "v".into(),
            value: Some("v".into()),
            limitation: None,
            stdout: "v".into(),
            stderr: String::new(),
        };
        store(&ws, &k1, r).unwrap();
        assert!(lookup(&ws, &k2).unwrap().is_none());
    }

    #[test]
    fn non_cacheable_key_is_never_stored() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let k = key("abc", &[], None);
        let r = CachedResult {
            digest: String::new(),
            parser_version: "v".into(),
            value: None,
            limitation: None,
            stdout: String::new(),
            stderr: String::new(),
        };
        store(&ws, &k, r).unwrap();
        assert_eq!(stats(&ws).unwrap().entries, 0);
    }

    #[test]
    fn clear_respects_dry_run() {
        let base = tempfile::tempdir().unwrap();
        let ws = storage::init(base.path().join("ws"), "WS").unwrap();
        let k = key("abc", &[], Some("1.0"));
        store(
            &ws,
            &k,
            CachedResult {
                digest: String::new(),
                parser_version: "v".into(),
                value: None,
                limitation: None,
                stdout: String::new(),
                stderr: String::new(),
            },
        )
        .unwrap();
        assert_eq!(clear(&ws, true).unwrap(), 1);
        assert_eq!(stats(&ws).unwrap().entries, 1, "dry-run must not delete");
        assert_eq!(clear(&ws, false).unwrap(), 1);
        assert_eq!(stats(&ws).unwrap().entries, 0);
    }
}
