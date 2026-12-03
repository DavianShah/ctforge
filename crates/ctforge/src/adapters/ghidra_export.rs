//! Ghidra export JSON schema (T056).
//!
//! Defines the `ctforge_export.py` output contract in Rust types and validates a
//! representative fixture, so the adapter can parse an export without a Ghidra
//! install (`schemas/README.md`: "define schemas in Rust types with serde and
//! validate representative JSON fixtures").

use serde::{Deserialize, Serialize};

use crate::domain::{DomainError, DomainResult, SCHEMA_VERSION};

/// The `ctforge_export.py` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraExport {
    pub schema_version: u32,
    pub program_name: String,
    pub image_base: String,
    pub language: String,
    pub compiler: String,
    pub functions: Vec<GhidraFunction>,
    pub exports: Vec<GhidraExportedSymbol>,
}

impl GhidraExport {
    /// Validate the document.
    ///
    /// Rejects the wrong schema version and empty program names.
    pub fn validate(&self) -> DomainResult<()> {
        DomainError::check_schema_version(self.schema_version, SCHEMA_VERSION)?;
        if self.program_name.trim().is_empty() {
            return Err(DomainError::invalid_field(
                "program_name",
                "must not be empty",
            ));
        }
        Ok(())
    }
}

/// One function record exported by the post-script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraFunction {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub is_external: bool,
    pub is_thunk: bool,
    /// May be absent in some Ghidra versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calling_convention: Option<String>,
}

/// One exported entry-point symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraExportedSymbol {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub address: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Committed representative fixture must validate, so the Rust schema and
    /// the Python export contract cannot drift silently.
    #[test]
    fn committed_fixture_validates() {
        let raw = include_str!("../../tests/fixtures/ghidra_export_v1.json");
        let export: GhidraExport = serde_json::from_str(raw).unwrap();
        export.validate().unwrap();
        assert_eq!(export.functions.len(), 2);
    }

    const FIXTURE: &str = r#"{
      "schema_version": 1,
      "program_name": "synthetic_fixture",
      "image_base": "0x00400000",
      "language": "x86:LE:64:default",
      "compiler": "gcc",
      "functions": [
        {"name":"_start","address":"00401000","size":32,"is_external":false,"is_thunk":false,"calling_convention":"unknown"},
        {"name":"__libc_start_main","address":"1000a000","size":0,"is_external":true,"is_thunk":false}
      ],
      "exports": [
        {"name":"main","address":"00401040"}
      ]
    }"#;

    #[test]
    fn fixture_deserializes_and_validates() {
        let export: GhidraExport = serde_json::from_str(FIXTURE).unwrap();
        assert_eq!(export.schema_version, 1);
        assert_eq!(export.program_name, "synthetic_fixture");
        assert_eq!(export.functions.len(), 2);
        assert_eq!(export.exports.len(), 1);
        export.validate().unwrap();
    }

    #[test]
    fn wrong_version_is_rejected() {
        let json = FIXTURE.replace("\"schema_version\": 1", "\"schema_version\": 99");
        let export: GhidraExport = serde_json::from_str(&json).unwrap();
        assert!(export.validate().is_err());
    }

    #[test]
    fn round_trips() {
        let export: GhidraExport = serde_json::from_str(FIXTURE).unwrap();
        let json = serde_json::to_string(&export).unwrap();
        let back: GhidraExport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, export);
    }

    #[test]
    fn calling_convention_is_optional() {
        let json = r#"{"schema_version":1,"program_name":"p","image_base":"0x0","language":"l","compiler":"c","functions":[{"name":"f","address":"0","size":0,"is_external":false,"is_thunk":false}],"exports":[]}"#;
        let export: GhidraExport = serde_json::from_str(json).unwrap();
        assert!(export.functions[0].calling_convention.is_none());
    }
}
