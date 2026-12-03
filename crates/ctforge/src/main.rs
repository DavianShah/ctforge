//! CTFORGE — AI-free, local-first CTF reconnaissance and analysis orchestrator.
//!
//! Rust is the control plane only. Specialist analysis stays in external tools
//! (readelf, strings, checksec, Ghidra Headless, ...) invoked through bounded,
//! argument-vector process execution. See `ctforge-docs/` for the specification.

fn main() {
    // T001 bootstrap slice: a buildable binary. The Clap command tree arrives in T020.
    println!("ctforge {}", env!("CARGO_PKG_VERSION"));
}
