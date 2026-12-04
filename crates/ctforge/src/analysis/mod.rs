//! Native, dependency-free binary analysis.
//!
//! CTFORGE parses ELF itself where the result is structural and deterministic
//! (header, program headers, sections, dynamic tags, dynamic symbols,
//! relocations). External tools remain corroboration, never the source of truth
//! for these facts (`14-architecture-decisions.md` ADR-014).
//!
//! Everything here is bounded and bounds-checked: hostile input produces a typed
//! error, never a panic.

pub mod elf;
pub mod facts;

pub use elf::analyze_path;
pub use facts::{
    AnalysisError, ElfFacts, ImportFact, RelocationFact, Relro, SectionFact, SymbolFact,
};
