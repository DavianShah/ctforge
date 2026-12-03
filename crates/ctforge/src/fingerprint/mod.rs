//! File fingerprinting: bounded metadata and native signature checks.
//!
//! Only a small header is read into memory; the hash is streamed. No external
//! tool is required (`02-architecture-design.md` §9). Signature matches carry a
//! [`DetectionQuality`], never a fabricated probability.

mod elf;
mod signature;

pub use elf::{ElfClass, ElfEndian, ElfFacts, machine_name, parse_elf_facts, read_elf_facts};
pub use signature::{DetectedFormat, detect_format};

use std::io::Read;

use crate::domain::DetectionQuality;
use crate::storage::{self, StorageError, StorageResult};

/// Bytes read for signature detection. ELF/PE magic live in the first bytes.
pub const HEADER_READ_BYTES: usize = 1024;

/// Facts derived from a single artifact without executing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    pub size_bytes: u64,
    pub sha256: String,
    pub format: DetectedFormat,
    pub detection_quality: DetectionQuality,
}

/// Collect bounded facts about a file.
///
/// Reads at most [`HEADER_READ_BYTES`] for signature detection and streams the
/// hash, so peak memory is independent of file size.
pub fn collect_facts(path: impl AsRef<std::path::Path>) -> StorageResult<FileFacts> {
    let path = path.as_ref();
    let size_bytes = storage::file_size(path)?;
    let sha256 = storage::sha256_file(path)?;

    let mut header = vec![0u8; HEADER_READ_BYTES];
    let read = {
        let mut file = std::fs::File::open(path).map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        file.read(&mut header).map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?
    };
    header.truncate(read);

    let (format, detection_quality) = detect_format(&header);
    Ok(FileFacts {
        size_bytes,
        sha256,
        format,
        detection_quality,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn elf64_header() -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = 2; // 64-bit
        h[5] = 1; // little-endian
        h[16] = 3; // ET_DYN (PIE)
        h[18] = 0x3e; // x86-64
        h
    }

    #[test]
    fn detects_elf_and_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.elf");
        fs::write(&path, elf64_header()).unwrap();
        let facts = collect_facts(&path).unwrap();
        assert_eq!(
            facts.format,
            DetectedFormat::Elf {
                class: 2,
                endian: 1,
                e_type: 3,
                machine: 0x3e,
            }
        );
        assert_eq!(facts.detection_quality, DetectionQuality::ExactMagic);
        assert_eq!(facts.size_bytes, 64);
    }

    #[test]
    fn hashes_large_file_without_reading_all_for_header() {
        // A 4 MiB file: facts still only read the 1 KiB header for detection.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        let mut data = vec![0u8; 4 * 1024 * 1024];
        data[0..4].copy_from_slice(b"\x7fELF");
        fs::write(&path, &data).unwrap();
        let facts = collect_facts(&path).unwrap();
        assert_eq!(facts.size_bytes, data.len() as u64);
        assert!(matches!(facts.format, DetectedFormat::Elf { .. }));
    }

    #[test]
    fn truncated_file_is_unknown_but_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tiny");
        fs::write(&path, b"\x7fE").unwrap();
        let facts = collect_facts(&path).unwrap();
        assert_eq!(facts.format, DetectedFormat::Unknown);
        assert_eq!(facts.size_bytes, 2);
    }
}
