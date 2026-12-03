//! Optional Ghidra integration test (T057).
//!
//! Runs only when a real Ghidra install is configured via `GHIDRA_HOME`; marked
//! `#[ignore]` so CI never requires Ghidra (`10-testing-strategy.md` §6). Run
//! locally with:
//!
//! ```text
//! GHIDRA_HOME=/opt/ghidra cargo test --test ghidra_integration -- --ignored
//! ```

use std::path::PathBuf;

use ctforge::adapters::ToolAdapter;
use ctforge::adapters::ghidra::GhidraAdapter;

fn resolved() -> Option<PathBuf> {
    GhidraAdapter::default().resolve_executable()
}

#[test]
#[ignore = "requires GHIDRA_HOME or an explicit analyzeHeadless path"]
fn ghidra_executable_resolves_when_configured() {
    let exe = resolved().expect("GHIDRA_HOME must point at a Ghidra install");
    assert!(exe.is_file(), "resolved analyzeHeadless is not a file");
    assert!(
        exe.to_string_lossy().ends_with("analyzeHeadless"),
        "unexpected executable: {}",
        exe.display()
    );
}

#[test]
#[ignore = "requires GHIDRA_HOME or an explicit analyzeHeadless path"]
fn ghidra_invocation_builds_against_real_install() {
    let adapter = GhidraAdapter::default();
    let spec = adapter.plan(
        std::path::Path::new("/tmp/synthetic.bin"),
        std::path::Path::new("/tmp"),
    );
    // Program must be the resolved analyzeHeadless, never a shell.
    assert_ne!(spec.program, PathBuf::from("sh"));
    assert!(spec.program.is_file());
    // Arguments are individual entries (project_location, name, -import, file).
    assert!(spec.args.len() >= 4);
    assert_eq!(spec.args[2].to_string_lossy(), "-import");
}

/// When Ghidra is absent, resolution must cleanly return `None` (not panic).
#[test]
fn absent_ghidra_is_none() {
    if std::env::var_os(ctforge::adapters::ghidra::GHIDRA_HOME_VAR).is_some() {
        return; // configured environment; covered by the ignored tests
    }
    assert!(resolved().is_none());
}
