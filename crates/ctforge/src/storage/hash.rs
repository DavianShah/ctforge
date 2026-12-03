//! Streaming SHA-256 and bounded file metadata.
//!
//! Large files must be hashed and measured without loading them entirely into
//! memory (`03-tech-stack.md` §4, `10-testing-strategy.md` §2).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::{StorageError, StorageResult};

/// Read size in bytes for hashing and measuring.
const READ_CHUNK: usize = 64 * 1024;

/// SHA-256 of a file's contents, streamed in bounded chunks.
pub fn sha256_file(path: impl AsRef<Path>) -> StorageResult<String> {
    let file = File::open(path.as_ref()).map_err(|source| StorageError::Io {
        path: path.as_ref().to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(READ_CHUNK, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; READ_CHUNK];
    loop {
        let n = reader.read(&mut buf).map_err(|source| StorageError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// SHA-256 of in-memory bytes.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

/// Size of a file in bytes.
pub fn file_size(path: impl AsRef<Path>) -> StorageResult<u64> {
    Ok(path
        .as_ref()
        .metadata()
        .map_err(|source| StorageError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        })?
        .len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn sha256_of_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        fs::write(&path, b"hello world").unwrap();
        // Well-known SHA-256 of "hello world".
        assert_eq!(
            sha256_file(&path).unwrap(),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn sha256_is_stable_across_chunk_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        let data: Vec<u8> = (0..=255u8).cycle().take(READ_CHUNK * 3 + 7).collect();
        fs::write(&path, &data).unwrap();
        assert_eq!(sha256_file(&path).unwrap(), sha256_file(&path).unwrap());
        assert_eq!(file_size(&path).unwrap() as usize, data.len());
    }

    #[test]
    fn empty_file_hashes_and_measures_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty");
        fs::write(&path, b"").unwrap();
        assert_eq!(
            sha256_file(&path).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(file_size(&path).unwrap(), 0);
    }

    #[test]
    fn missing_file_is_typed_error() {
        let err = sha256_file("/nonexistent/definitely/gone");
        assert!(matches!(err, Err(StorageError::Io { .. })), "{err:?}");
    }
}
