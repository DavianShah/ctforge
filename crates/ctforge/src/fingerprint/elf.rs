//! ELF header facts (T050).
//!
//! Parses the fixed ELF header fields from a bounded header read. Handles
//! 32/64-bit, both endiannesses, and reports truncated/invalid input as an
//! explicit error rather than a guess (`02-architecture-design.md` §9).

use crate::storage::{StorageError, StorageResult};

/// Minimum bytes needed for the fixed ELF header through `e_machine`.
const ELF_MIN_HEADER: usize = 20;

/// Class byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

/// Byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfEndian {
    Little,
    Big,
}

/// Parsed ELF header facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFacts {
    pub class: ElfClass,
    pub endian: ElfEndian,
    pub e_type: u16,
    pub machine: u16,
}

/// Human-readable architecture from `e_machine`.
pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x03 => "x86",
        0x3e => "x86-64",
        0x28 => "arm",
        0xb7 => "aarch64",
        0x08 => "mips",
        0x14 => "ppc",
        0x15 => "ppc64",
        0x32 => "riscv",
        _ => "unknown",
    }
}

/// Parse ELF facts from the first bytes of a file.
pub fn parse_elf_facts(header: &[u8]) -> StorageResult<ElfFacts> {
    if header.len() < 4 || &header[0..4] != b"\x7fELF" {
        return Err(StorageError::InvalidPath("not an ELF file".into()));
    }
    if header.len() < ELF_MIN_HEADER {
        return Err(StorageError::InvalidPath(format!(
            "truncated ELF header: {} bytes",
            header.len()
        )));
    }
    let class = match header[4] {
        1 => ElfClass::Elf32,
        2 => ElfClass::Elf64,
        other => {
            return Err(StorageError::InvalidPath(format!(
                "invalid ELF class {other}"
            )));
        }
    };
    let endian = match header[5] {
        1 => ElfEndian::Little,
        2 => ElfEndian::Big,
        other => {
            return Err(StorageError::InvalidPath(format!(
                "invalid ELF endianness {other}"
            )));
        }
    };

    let read_u16 = |offset: usize| -> u16 {
        let bytes = [header[offset], header[offset + 1]];
        match endian {
            ElfEndian::Little => u16::from_le_bytes(bytes),
            ElfEndian::Big => u16::from_be_bytes(bytes),
        }
    };

    Ok(ElfFacts {
        class,
        endian,
        e_type: read_u16(16),
        machine: read_u16(18),
    })
}

/// Read only the bounded ELF header from a path and parse it.
pub fn read_elf_facts(path: impl AsRef<std::path::Path>) -> StorageResult<ElfFacts> {
    use std::io::Read;
    let path = path.as_ref();
    let mut header = vec![0u8; ELF_MIN_HEADER];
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
    parse_elf_facts(&header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(class: u8, endian: u8, e_type: u16, machine: u16, big: bool) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = endian;
        let (t, m) = if big {
            (e_type.to_be_bytes(), machine.to_be_bytes())
        } else {
            (e_type.to_le_bytes(), machine.to_le_bytes())
        };
        h[16..18].copy_from_slice(&t);
        h[18..20].copy_from_slice(&m);
        h
    }

    #[test]
    fn elf64_little_endian_x86_64() {
        let f = parse_elf_facts(&elf(2, 1, 3, 0x3e, false)).unwrap();
        assert_eq!(f.class, ElfClass::Elf64);
        assert_eq!(f.endian, ElfEndian::Little);
        assert_eq!(f.e_type, 3);
        assert_eq!(machine_name(f.machine), "x86-64");
    }

    #[test]
    fn elf32_big_endian_mips() {
        let f = parse_elf_facts(&elf(1, 2, 2, 0x08, true)).unwrap();
        assert_eq!(f.class, ElfClass::Elf32);
        assert_eq!(f.endian, ElfEndian::Big);
        assert_eq!(f.e_type, 2);
        assert_eq!(machine_name(f.machine), "mips");
    }

    #[test]
    fn aarch64_reported() {
        let f = parse_elf_facts(&elf(2, 1, 3, 0xb7, false)).unwrap();
        assert_eq!(machine_name(f.machine), "aarch64");
    }

    #[test]
    fn truncated_is_error() {
        let err = parse_elf_facts(b"\x7fELF\x02\x01").unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)));
    }

    #[test]
    fn not_elf_is_error() {
        assert!(parse_elf_facts(b"MZxx").is_err());
    }

    #[test]
    fn invalid_class_is_error() {
        let mut h = elf(2, 1, 3, 0x3e, false);
        h[4] = 9;
        assert!(parse_elf_facts(&h).is_err());
    }

    #[test]
    fn read_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.elf");
        std::fs::write(&path, elf(2, 1, 3, 0x3e, false)).unwrap();
        let f = read_elf_facts(&path).unwrap();
        assert_eq!(machine_name(f.machine), "x86-64");
    }
}
