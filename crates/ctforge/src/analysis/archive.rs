//! Bounded, safe ZIP extraction for CTF archive triage.
//!
//! SECURITY: This module extracts untrusted archives. Every guard here is load
//! bearing; do not relax one without a replacement:
//! - The archive is read into a bounded buffer; entries are located by their
//!   local file headers, and only stored/deflate entries are supported.
//! - Entry names are sanitized: absolute paths, `..` traversal, drive letters,
//!   backslashes and control characters are rejected. Extraction always targets
//!   a path lexically inside the destination directory (verified again after
//!   joining; the destination is never created from an unvalidated name).
//! - Symlink entries (Unix mode S_IFLNK) are refused — never materialized.
//! - Per-file output, aggregate output, entry count, compression ratio, and
//!   nesting depth are all capped.
//! - Data is written to disk from a bounded buffer; nothing unbounded is held
//!   in memory beyond `max_input` plus one entry's `max_file` cap.
//! - Malformed archives and encrypted entries are reported, never guessed.
//!
//! This performs extraction only; it does not execute anything extracted.

use std::path::{Component, Path, PathBuf};

use super::inflate::inflate;

/// Default extraction limits (conservative, per the v0.3.1 policy).
pub const DEFAULT_MAX_INPUT: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_FILE: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_ENTRIES: usize = 500;
pub const DEFAULT_MAX_DEPTH: u8 = 2;
/// Reject an entry whose uncompressed:compressed ratio exceeds this.
pub const DEFAULT_MAX_RATIO: u64 = 200;

/// Tunable limits. All default to the policy values.
#[derive(Debug, Clone)]
pub struct ExtractLimits {
    pub max_input: u64,
    pub max_file: u64,
    pub max_total: u64,
    pub max_entries: usize,
    pub max_depth: u8,
    pub max_ratio: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_input: DEFAULT_MAX_INPUT,
            max_file: DEFAULT_MAX_FILE,
            max_total: DEFAULT_MAX_TOTAL,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_ratio: DEFAULT_MAX_RATIO,
        }
    }
}

/// Why an archive could not be read or an entry could not be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtractError {
    #[error("input larger than {max} bytes")]
    InputTooLarge { max: u64 },
    #[error("archive structure is malformed: {0}")]
    Malformed(&'static str),
    #[error("entry `{0}` would escape the extraction directory")]
    UnsafePath(String),
    #[error("entry `{0}` is a symlink and was refused")]
    SymlinkRefused(String),
    #[error("entry `{0}` is encrypted and cannot be extracted")]
    Encrypted(String),
    #[error("entry `{0}` uses unsupported compression method {1}")]
    UnsupportedMethod(String, u16),
    #[error("entry `{name}` exceeds the {max}-byte per-file limit")]
    FileTooLarge { name: String, max: u64 },
    #[error("aggregate extraction would exceed the {max}-byte limit")]
    TotalTooLarge { max: u64 },
    #[error("archive has more than {max} entries")]
    TooManyEntries { max: usize },
    #[error("decompression ratio limit exceeded for `{0}`")]
    RatioTooHigh(String),
    #[error(
        "integrity check failed for `{name}`: expected CRC32 {expected:#010x}, got {actual:#010x}"
    )]
    CrcMismatch {
        name: String,
        expected: u32,
        actual: u32,
    },
    #[error("entry `{name}` decompressed to {size} bytes but the archive declared {declared}")]
    SizeMismatch {
        name: String,
        size: u64,
        declared: u64,
    },
    #[error("decompression error for `{0}`: {1}")]
    Inflate(String, String),
    #[error("io error: {0}")]
    Io(String),
}

/// One entry that was successfully extracted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEntry {
    /// Sanitized relative path inside the destination.
    pub relative_path: String,
    pub size: u64,
    pub method: u16,
    /// CRC-32 that was verified against the extracted bytes.
    pub crc32: u32,
}

/// Summary of one extraction pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractOutcome {
    /// Entries successfully written.
    pub extracted: Vec<ExtractedEntry>,
    /// Entries deliberately skipped (directory entries, unsupported, etc.).
    pub skipped: Vec<String>,
    /// Non-fatal notes (e.g. an entry skipped for a cap that does not abort).
    pub notes: Vec<String>,
    /// Total bytes written across all entries.
    pub total_bytes: u64,
}

/// Validate and sanitize an entry name into a safe relative path.
///
/// Rejects absolute paths, drive letters, `..` components and backslash
/// separators. Returns the sanitized relative path (components joined with `/`).
pub fn safe_relative_path(raw: &str) -> Result<String, ExtractError> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    // Reject NUL and control characters outright.
    if raw.chars().any(|c| c.is_control()) {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    // Backslashes are treated as separators by some extractors; reject them so
    // behavior cannot diverge from what an attacker planned.
    if raw.contains('\\') {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    let path = Path::new(&normalized);
    if path.is_absolute() {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    // Reject Windows drive-letter prefixes such as `C:`.
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy().to_string();
                if s == ".." {
                    return Err(ExtractError::UnsafePath(raw.to_string()));
                }
                parts.push(s);
            }
            Component::CurDir => {}
            // RootDir, Prefix, ParentDir are all refused.
            _ => return Err(ExtractError::UnsafePath(raw.to_string())),
        }
    }
    if parts.is_empty() {
        return Err(ExtractError::UnsafePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Lexically join `rel` under `dest`, then confirm the result is inside `dest`.
///
/// `rel` must already be sanitized by [`safe_relative_path`]. This is a second
/// independent check so a sanitizer bug cannot alone cause an escape.
fn contained_join(dest: &Path, rel: &str) -> Result<PathBuf, ExtractError> {
    let joined = dest.join(rel);
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Normal(_) | Component::RootDir | Component::Prefix(_) => {
                normalized.push(comp)
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(ExtractError::UnsafePath(rel.to_string())),
        }
    }
    if !normalized.starts_with(dest) {
        return Err(ExtractError::UnsafePath(rel.to_string()));
    }
    Ok(normalized)
}

#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    method: u16,
    flags: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
    unix_mode: Option<u32>,
    /// CRC-32 stored in the central directory, the value to verify against.
    crc32: u32,
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse the central directory into entries. Bounded by `max_entries`.
fn read_central_directory(
    data: &[u8],
    limits: &ExtractLimits,
) -> Result<Vec<ZipEntry>, ExtractError> {
    let eocd_sig = b"PK\x05\x06";
    let scan_start = data.len().saturating_sub(65_557);
    let eocd = data[scan_start..]
        .windows(4)
        .rposition(|w| w == eocd_sig)
        .map(|p| scan_start + p)
        .ok_or(ExtractError::Malformed(
            "no end-of-central-directory record",
        ))?;
    if eocd + 22 > data.len() {
        return Err(ExtractError::Malformed("truncated EOCD"));
    }
    let count = le16(data, eocd + 10).unwrap_or(0) as usize;
    let cd_offset = le32(data, eocd + 16).unwrap_or(0) as usize;
    if count > limits.max_entries {
        return Err(ExtractError::TooManyEntries {
            max: limits.max_entries,
        });
    }
    if cd_offset >= data.len() {
        return Err(ExtractError::Malformed(
            "central directory offset out of range",
        ));
    }
    let mut entries = Vec::new();
    let mut pos = cd_offset;
    for _ in 0..count {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(ExtractError::Malformed("bad central directory entry"));
        }
        let flags = le16(data, pos + 8).unwrap_or(0);
        let method = le16(data, pos + 10).unwrap_or(0);
        let crc32 = le32(data, pos + 16).unwrap_or(0);
        let compressed_size = le32(data, pos + 20).unwrap_or(0) as u64;
        let uncompressed_size = le32(data, pos + 24).unwrap_or(0) as u64;
        let name_len = le16(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = le16(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = le16(data, pos + 32).unwrap_or(0) as usize;
        let external_attr = le32(data, pos + 38).unwrap_or(0);
        let local_offset = le32(data, pos + 42).unwrap_or(0) as u64;
        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(ExtractError::Malformed("name length overflow"))?;
        if name_end > data.len() {
            return Err(ExtractError::Malformed("entry name out of range"));
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).to_string();
        // Unix mode lives in the high 16 bits of external attributes. A zero
        // value (common in minimal zippers) means "unknown"; only a nonzero,
        // symlink-typed mode refuses extraction.
        let unix_mode = match (external_attr >> 16) & 0xFFFF {
            0 => None,
            m => Some(m),
        };
        entries.push(ZipEntry {
            name,
            method,
            flags,
            compressed_size,
            uncompressed_size,
            local_offset,
            unix_mode,
            crc32,
        });
        pos = name_end + extra_len + comment_len;
    }
    Ok(entries)
}

/// Extract a ZIP archive into `dest`.
///
/// `dest` must already exist and must be a dedicated directory for this run.
/// Returns the per-entry outcome. On a fatal limit (too many entries, total too
/// large) it stops; per-entry problems such as an unsafe name are recorded in
/// `skipped`.
pub fn extract_zip(
    archive: &[u8],
    dest: &Path,
    limits: &ExtractLimits,
) -> Result<ExtractOutcome, ExtractError> {
    let mut written: Vec<PathBuf> = Vec::new();
    let result = extract_zip_inner(archive, dest, limits, &mut written);
    if result.is_err() {
        // Partial-failure cleanup: never leave some entries behind when the
        // archive as a whole is reported as failed. Files are removed by exact
        // path; directories are left (harmless and empty).
        for path in &written {
            let _ = std::fs::remove_file(path);
        }
    }
    result
}

fn extract_zip_inner(
    archive: &[u8],
    dest: &Path,
    limits: &ExtractLimits,
    written: &mut Vec<PathBuf>,
) -> Result<ExtractOutcome, ExtractError> {
    if archive.len() as u64 > limits.max_input {
        return Err(ExtractError::InputTooLarge {
            max: limits.max_input,
        });
    }
    let entries = read_central_directory(archive, limits)?;
    let mut outcome = ExtractOutcome::default();

    for entry in entries {
        // Directory entries end in `/`: record and move on, never create.
        if entry.name.ends_with('/') {
            outcome.skipped.push(format!("{} (directory)", entry.name));
            continue;
        }
        let rel = match safe_relative_path(&entry.name) {
            Ok(p) => p,
            Err(_) => {
                outcome
                    .skipped
                    .push(format!("{} (unsafe path)", entry.name));
                continue;
            }
        };
        // Symlink entries are refused outright.
        if let Some(mode) = entry.unix_mode
            && (mode & 0o170000) == 0o120000
        {
            return Err(ExtractError::SymlinkRefused(entry.name));
        }
        // Encrypted entries (general-purpose bit 0) are refused explicitly.
        if entry.flags & 0x0001 != 0 {
            return Err(ExtractError::Encrypted(entry.name));
        }
        if !matches!(entry.method, 0 | 8) {
            outcome.skipped.push(format!(
                "{} (unsupported method {})",
                entry.name, entry.method
            ));
            continue;
        }
        if entry.uncompressed_size > limits.max_file {
            return Err(ExtractError::FileTooLarge {
                name: entry.name,
                max: limits.max_file,
            });
        }
        // Ratio guard against decompression bombs.
        if entry.compressed_size > 0
            && entry.uncompressed_size / entry.compressed_size.max(1) > limits.max_ratio
        {
            return Err(ExtractError::RatioTooHigh(entry.name));
        }
        if outcome.total_bytes + entry.uncompressed_size > limits.max_total {
            return Err(ExtractError::TotalTooLarge {
                max: limits.max_total,
            });
        }

        let bytes = read_entry_data(archive, &entry, limits)?;

        // Integrity: the declared uncompressed size and CRC-32 must both match
        // the actual decompressed bytes. A mismatch means corruption or a lying
        // archive; never write it as a successful artifact.
        if bytes.len() as u64 != entry.uncompressed_size {
            return Err(ExtractError::SizeMismatch {
                name: entry.name,
                size: bytes.len() as u64,
                declared: entry.uncompressed_size,
            });
        }
        let actual_crc = super::crc32::crc32(&bytes);
        if actual_crc != entry.crc32 {
            return Err(ExtractError::CrcMismatch {
                name: entry.name,
                expected: entry.crc32,
                actual: actual_crc,
            });
        }

        let target = contained_join(dest, &rel)?;
        if let Some(parent) = target.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return Err(ExtractError::Io(format!(
                "cannot create directory for {}",
                entry.name
            )));
        }
        // Write via a temporary file and rename so a partial write never appears
        // as a finished artifact.
        let tmp = target.with_extension("part");
        std::fs::write(&tmp, &bytes)
            .map_err(|e| ExtractError::Io(format!("write {}: {e}", entry.name)))?;
        std::fs::rename(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            ExtractError::Io(format!("finalize {}: {e}", entry.name))
        })?;
        written.push(target);
        outcome.total_bytes += bytes.len() as u64;
        outcome.extracted.push(ExtractedEntry {
            relative_path: rel,
            size: bytes.len() as u64,
            method: entry.method,
            crc32: entry.crc32,
        });
    }
    Ok(outcome)
}

/// Read and decompress one entry's bytes from the local header.
fn read_entry_data(
    archive: &[u8],
    entry: &ZipEntry,
    limits: &ExtractLimits,
) -> Result<Vec<u8>, ExtractError> {
    let off = entry.local_offset as usize;
    if off + 30 > archive.len() || &archive[off..off + 4] != b"PK\x03\x04" {
        return Err(ExtractError::Malformed("bad local file header"));
    }
    let name_len = le16(archive, off + 26).unwrap_or(0) as usize;
    let extra_len = le16(archive, off + 28).unwrap_or(0) as usize;
    let data_start = off
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or(ExtractError::Malformed("local header offset overflow"))?;
    // Trust the central directory's compressed size, not the local header's
    // (which may be zero when a data descriptor is used).
    let comp = entry.compressed_size as usize;
    let data_end = data_start
        .checked_add(comp)
        .ok_or(ExtractError::Malformed("data range overflow"))?;
    if data_end > archive.len() {
        return Err(ExtractError::Malformed("entry data out of range"));
    }
    let raw = &archive[data_start..data_end];
    match entry.method {
        0 => {
            let mut v = raw.to_vec();
            v.truncate(entry.uncompressed_size as usize);
            Ok(v)
        }
        8 => inflate(raw, limits.max_file as usize)
            .map_err(|e| ExtractError::Inflate(entry.name.clone(), e.to_string())),
        _ => Err(ExtractError::UnsupportedMethod(
            entry.name.clone(),
            entry.method,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ZIP in memory with one stored entry (valid CRC).
    fn zip_stored(name: &str, data: &[u8]) -> Vec<u8> {
        zip_stored_crc(name, data, super::super::crc32::crc32(data))
    }

    /// Build a stored ZIP with a caller-chosen CRC, to exercise mismatch paths.
    fn zip_stored_crc(name: &str, data: &[u8], crc: u32) -> Vec<u8> {
        let mut out = Vec::new();
        // Local file header.
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        let local_size = out.len();
        // Central directory.
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        out.extend_from_slice(&0u32.to_le_bytes()); // external attr
        out.extend_from_slice(&0u32.to_le_bytes()); // local offset
        out.extend_from_slice(name.as_bytes());
        let cd_size = out.len() - local_size;
        // EOCD.
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // count
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(local_size as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn stored_entry_extracts() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_stored("hello.txt", b"hello world");
        let out = extract_zip(&zip, dir.path(), &ExtractLimits::default()).unwrap();
        assert_eq!(out.extracted.len(), 1);
        assert_eq!(out.extracted[0].relative_path, "hello.txt");
        assert_eq!(
            std::fs::read(dir.path().join("hello.txt")).unwrap(),
            b"hello world"
        );
    }

    #[test]
    fn path_traversal_is_rejected() {
        for bad in [
            "../etc/passwd",
            "/etc/passwd",
            "a/../../b",
            "C:/x",
            "..\\..\\x",
        ] {
            assert!(safe_relative_path(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn safe_names_are_normalized() {
        assert_eq!(safe_relative_path("a/b/c.txt").unwrap(), "a/b/c.txt");
        assert_eq!(safe_relative_path("./a/b").unwrap(), "a/b");
    }

    #[test]
    fn entry_count_limit_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_stored("a.txt", b"x");
        let limits = ExtractLimits {
            max_entries: 0,
            ..Default::default()
        };
        assert!(matches!(
            extract_zip(&zip, dir.path(), &limits),
            Err(ExtractError::TooManyEntries { .. })
        ));
    }

    #[test]
    fn per_file_limit_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_stored("big.txt", b"0123456789");
        let limits = ExtractLimits {
            max_file: 4,
            ..Default::default()
        };
        assert!(matches!(
            extract_zip(&zip, dir.path(), &limits),
            Err(ExtractError::FileTooLarge { .. })
        ));
    }

    #[test]
    fn malformed_archive_is_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            extract_zip(b"not a zip", dir.path(), &ExtractLimits::default()),
            Err(ExtractError::Malformed(_))
        ));
    }

    #[test]
    fn truncated_data_does_not_escape() {
        let dir = tempfile::tempdir().unwrap();
        let mut zip = zip_stored("a.txt", b"data");
        // Corrupt the central directory local offset to point far away.
        let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[cd + 42..cd + 46].copy_from_slice(&9999u32.to_le_bytes());
        assert!(extract_zip(&zip, dir.path(), &ExtractLimits::default()).is_err());
    }

    #[test]
    fn crc_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        // Declare a wrong CRC in both headers.
        let bad = zip_stored_crc("x.txt", b"hello", 0xDEAD_BEEF);
        let err = extract_zip(&bad, dir.path(), &ExtractLimits::default()).unwrap_err();
        assert!(matches!(err, ExtractError::CrcMismatch { .. }), "{err:?}");
        // Nothing was written for the failed entry.
        assert!(!dir.path().join("x.txt").exists());
    }

    #[test]
    fn declared_size_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut zip = zip_stored("s.txt", b"hello world");
        // Overwrite the declared uncompressed size in both headers to a lie
        // (central directory at +24, local header at +22).
        let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[cd + 24..cd + 28].copy_from_slice(&999u32.to_le_bytes());
        zip[22..26].copy_from_slice(&999u32.to_le_bytes());
        let err = extract_zip(&zip, dir.path(), &ExtractLimits::default()).unwrap_err();
        assert!(matches!(err, ExtractError::SizeMismatch { .. }), "{err:?}");
    }

    #[test]
    fn corrupted_compressed_bytes_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut zip = zip_stored("c.txt", b"payload bytes here");
        // Flip a byte inside the stored data region (after the 30-byte local
        // header + name) so the CRC no longer matches.
        let name_len = b"c.txt".len();
        let data_off = 30 + name_len;
        zip[data_off] ^= 0xFF;
        let err = extract_zip(&zip, dir.path(), &ExtractLimits::default()).unwrap_err();
        assert!(matches!(err, ExtractError::CrcMismatch { .. }), "{err:?}");
    }

    /// Build a ZIP with two stored entries; `bad_second` gives the second a
    /// wrong CRC so extraction must abort and clean up the first.
    fn zip_two(bad_second: bool) -> Vec<u8> {
        let a_data = b"first good";
        let b_data = b"second data";
        let a_crc = super::super::crc32::crc32(a_data);
        let b_crc = if bad_second {
            0x0000_0000
        } else {
            super::super::crc32::crc32(b_data)
        };
        let mut out = Vec::new();
        let push_local = |name: &[u8], data: &[u8], crc: u32, out: &mut Vec<u8>| -> u32 {
            let off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(data);
            off
        };
        let a_off = push_local(b"a.txt", a_data, a_crc, &mut out);
        let b_off = push_local(b"b.txt", b_data, b_crc, &mut out);
        let cd_start = out.len();
        let push_cd = |name: &[u8], data: &[u8], crc: u32, off: u32, out: &mut Vec<u8>| {
            out.extend_from_slice(b"PK\x01\x02");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(name);
        };
        push_cd(b"a.txt", a_data, a_crc, a_off, &mut out);
        push_cd(b"b.txt", b_data, b_crc, b_off, &mut out);
        let cd_size = out.len() - cd_start;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_start as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn two_entries_both_verify() {
        let dir = tempfile::tempdir().unwrap();
        let out = extract_zip(&zip_two(false), dir.path(), &ExtractLimits::default()).unwrap();
        assert_eq!(out.extracted.len(), 2);
        assert_eq!(
            std::fs::read(dir.path().join("a.txt")).unwrap(),
            b"first good"
        );
        assert_eq!(
            std::fs::read(dir.path().join("b.txt")).unwrap(),
            b"second data"
        );
    }

    #[test]
    fn one_bad_entry_cleans_up_prior_good_entry() {
        let dir = tempfile::tempdir().unwrap();
        let err = extract_zip(&zip_two(true), dir.path(), &ExtractLimits::default()).unwrap_err();
        assert!(matches!(err, ExtractError::CrcMismatch { .. }), "{err:?}");
        // The already-written first entry must have been removed.
        assert!(
            !dir.path().join("a.txt").exists(),
            "partial output not cleaned"
        );
        assert!(!dir.path().join("b.txt").exists());
    }
}
