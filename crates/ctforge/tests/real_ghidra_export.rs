//! Real Ghidra 11.4.2 export validation (B2).
//!
//! This fixture was produced by an actual `analyzeHeadless` run with the
//! bundled `ctforge_export.py` post-script against a real ELF
//! (`ghidra_11.4.2_PUBLIC`, Jython 2.7.4). It validates the Python export
//! contract against the Rust schema — a real-tool check that does not need
//! Ghidra at test time (the JSON is committed).

use ctforge::adapters::ghidra_export::GhidraExport;

#[test]
fn real_ghidra_11_4_2_export_validates_against_schema() {
    let raw = include_str!("fixtures/ghidra_export_real_11.4.2.json");
    let export: GhidraExport = serde_json::from_str(raw).expect("real export deserializes");
    export.validate().expect("real export validates");

    assert_eq!(export.schema_version, 1);
    assert_eq!(export.program_name, "gh_target");
    assert!(
        !export.functions.is_empty(),
        "real Ghidra analysis produced functions"
    );
    // Every function record has the fields the schema requires.
    for f in &export.functions {
        assert!(!f.name.is_empty());
        assert!(!f.address.is_empty());
    }
}
