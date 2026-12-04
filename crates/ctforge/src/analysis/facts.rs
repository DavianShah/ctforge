//! Typed facts produced by native analysis, and the analysis error type.
//!
//! These facts are *observations*, not conclusions. A rule layer decides what
//! they mean (`rules`). Every fact set records how it was obtained.

use serde::{Deserialize, Serialize};

/// Why native analysis could not produce facts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnalysisError {
    #[error("not an ELF file")]
    NotElf,
    #[error("truncated ELF: needs {needed} bytes at offset {offset}, file is {len}")]
    Truncated { offset: u64, needed: u64, len: u64 },
    #[error("malformed ELF: {0}")]
    Malformed(String),
    #[error("unsupported ELF class {0}")]
    UnsupportedClass(u8),
    #[error("unsupported ELF endianness {0}")]
    UnsupportedEndian(u8),
    #[error("io error: {0}")]
    Io(String),
}

/// RELRO strength derived from `PT_GNU_RELRO` plus a `BIND_NOW`-style flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relro {
    None,
    Partial,
    Full,
    Unknown,
}

impl Relro {
    pub fn as_str(self) -> &'static str {
        match self {
            Relro::None => "none",
            Relro::Partial => "partial",
            Relro::Full => "full",
            Relro::Unknown => "unknown",
        }
    }
}

/// One imported symbol (undefined entry in `.dynsym`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFact {
    pub name: String,
    /// Symbol type as an ELF `STT_*` name lowercase (`func`, `object`, ...).
    pub kind: String,
}

/// One defined dynamic symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolFact {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: String,
}

/// One relocation naming the symbol it resolves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationFact {
    pub symbol: Option<String>,
    pub offset: u64,
    /// Relocation type number (architecture-specific).
    #[serde(rename = "type")]
    pub reloc_type: u32,
}

/// A section with the metadata that matters for exploitation analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionFact {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub writable: bool,
    pub executable: bool,
}

/// Everything native analysis learned about one ELF file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfFacts {
    /// Human architecture name (`x86-64`, `aarch64`, ...).
    pub arch: String,
    pub bits: u8,
    /// `little` or `big`.
    pub endian: String,
    /// `exec`, `dyn` (PIE/shared), `rel`, `core`, or `unknown(n)`.
    pub elf_type: String,
    pub entry: u64,
    pub pie: bool,
    /// `None` when the file has no `PT_GNU_STACK` (status genuinely unknown).
    pub nx: Option<bool>,
    pub relro: Relro,
    pub canary: bool,
    /// Imports ending in `_chk` (FORTIFY_SOURCE instrumented).
    pub fortify_imports: Vec<String>,
    pub statically_linked: bool,
    pub interpreter: Option<String>,
    pub imports: Vec<ImportFact>,
    pub exports: Vec<SymbolFact>,
    pub plt: Option<SectionFact>,
    pub got: Option<SectionFact>,
    pub got_plt: Option<SectionFact>,
    pub relocations: Vec<RelocationFact>,
    pub sections: Vec<SectionFact>,
    /// Non-fatal parsing notes (caps hit, unknown tags, ...).
    pub warnings: Vec<String>,
}

impl ElfFacts {
    /// Import names, sorted and deduplicated (deterministic for rules).
    pub fn import_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.imports.iter().map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names
    }
}
