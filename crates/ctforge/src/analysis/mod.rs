//! Native, dependency-free binary analysis.
//!
//! CTFORGE parses ELF itself where the result is structural and deterministic
//! (header, program headers, sections, dynamic tags, dynamic symbols,
//! relocations). External tools remain corroboration, never the source of truth
//! for these facts (`14-architecture-decisions.md` ADR-014).
//!
//! Everything here is bounded and bounds-checked: hostile input produces a typed
//! error, never a panic.

pub mod archive;
pub mod artifact;
pub mod crc32;
pub mod elf;
pub mod facts;
pub mod inflate;
pub mod limits;
pub mod text;
pub mod triage;

pub use elf::analyze_path;
pub use facts::{
    AnalysisError, ElfFacts, ImportFact, RelocationFact, Relro, SectionFact, SymbolFact,
};

use std::path::Path;

/// Read at most `limit` bytes from a file, never loading the whole artifact.
///
/// Uses a read loop: a single `read` may legally return fewer bytes than the
/// buffer (short read), and treating that as EOF would silently analyze a
/// truncated prefix and misreport entropy/structure.
pub fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; limit];
    let mut filled = 0usize;
    while filled < limit {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Whether a bounded prefix looks like text (≥90% printable/whitespace, not ELF).
pub fn looks_textual(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && !bytes.starts_with(b"\x7fELF")
        && bytes
            .iter()
            .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            .count()
            * 100
            >= bytes.len() * 90
}

/// Native category facts for one artifact: structural always, text when the
/// prefix is textual. Bounded by [`limits::MAX_CATEGORY_BYTES`].
///
/// Returns `(text, artifact)`; either may be `None` when the file cannot be
/// read. Both `run` and `triage` go through here so they cannot disagree.
pub fn category_facts(
    path: &Path,
    size_bytes: u64,
) -> (Option<text::TextFacts>, Option<artifact::ArtifactFacts>) {
    let Ok(bytes) = read_bounded(path, limits::MAX_CATEGORY_BYTES) else {
        return (None, None);
    };
    let artifact = Some(artifact::analyze_artifact(&bytes, size_bytes));
    let text = if looks_textual(&bytes) {
        Some(text::analyze_text(&bytes, &text::Budget::default()))
    } else {
        None
    };
    (text, artifact)
}
