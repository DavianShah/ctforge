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

/// Full end-to-end: build a real ELF, run the adapter's exact planned invocation
/// through the process runner against a real Ghidra install, and validate the
/// produced export against the Rust schema. Runs only with `GHIDRA_HOME` +
/// `JAVA_HOME` set and `GF_TEST_ELF` (a real ELF path) provided.
///
/// ```text
/// GHIDRA_HOME=/opt/ghidra JAVA_HOME=... GF_TEST_ELF=/path/to/elf \
///   cargo test --test ghidra_integration -- --ignored --nocapture
/// ```
#[test]
#[ignore = "requires a real Ghidra install (GHIDRA_HOME, JAVA_HOME) and GF_TEST_ELF"]
fn ghidra_endtoend_produces_schema_valid_export() {
    use ctforge::adapters::ghidra_export::GhidraExport;
    use ctforge::runtime::ProcessRunner;

    let gh = std::env::var("GHIDRA_HOME").expect("GHIDRA_HOME required");
    let elf = std::env::var("GF_TEST_ELF").expect("GF_TEST_ELF (a real ELF path) required");
    let headless = PathBuf::from(&gh).join("support/analyzeHeadless");

    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .join("scripts/ghidra/ctforge_export.py");
    assert!(
        script.is_file(),
        "export script missing: {}",
        script.display()
    );

    let export_dir = tempfile::tempdir().unwrap();
    let adapter = GhidraAdapter {
        analyze_headless: Some(headless),
        launcher: None,
        script_path: Some(script),
        project_dir: Some(export_dir.path().join("ghidra")),
        export_dir: Some(export_dir.path().to_path_buf()),
    };
    let mut spec = adapter.plan(std::path::Path::new(&elf), export_dir.path());
    // The executor normally creates these; this test drives the runner directly.
    std::fs::create_dir_all(export_dir.path().join("ghidra")).unwrap();
    spec.timeout = std::time::Duration::from_secs(600);
    // Provide the JDK/PATH Ghidra needs (the child env is otherwise empty).
    if let Ok(java) = std::env::var("JAVA_HOME") {
        spec.env.insert("JAVA_HOME".into(), java.into());
    }
    spec.env.insert(
        "PATH".into(),
        std::env::var("PATH")
            .unwrap_or_else(|_| "/usr/bin:/bin".into())
            .into(),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let out = rt
        .block_on(ProcessRunner::static_only().run(&spec))
        .expect("runner");
    assert!(!out.timed_out, "analysis timed out");

    let export_path = adapter.export_path();
    let raw = std::fs::read_to_string(&export_path)
        .unwrap_or_else(|e| panic!("export not produced at {}: {e}", export_path.display()));
    let parsed: GhidraExport = serde_json::from_str(&raw).expect("export deserializes");
    parsed.validate().expect("export validates against schema");
    assert!(!parsed.functions.is_empty(), "analysis found functions");
}
