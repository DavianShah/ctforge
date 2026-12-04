//! Built-in workflow profiles.
//!
//! A profile is a deterministic, static-only DAG plus its scheduler settings.
//! Profiles are resolved by name here and nowhere else, so `plan` and `run`
//! cannot disagree about what a profile contains.
//!
//! PWN profiles make every external step optional, so the run is useful with no
//! tools installed (native analysis does the work). Reverse profiles keep
//! `identify` required, matching their original contract: without `file` there
//! is no confirmation the artifact is an ELF, and the run reports failure.

use super::{TaskDef, WORKFLOW_SCHEMA_VERSION, Workflow};
use crate::domain::ExecutionClass;
use crate::storage::StorageError;

/// Static ELF triage (v0.1 surface, kept stable).
pub const ELF_TRIAGE_ID: &str = "reverse.elf-triage";
/// Deep reverse-engineering profile with Ghidra.
pub const ELF_DEEP_ID: &str = "reverse.elf-deep";
/// PWN triage: protections, imports, structures.
pub const PWN_TRIAGE_ID: &str = "pwn.elf-triage";
/// PWN deep: triage plus Ghidra call/function context.
pub const PWN_DEEP_ID: &str = "pwn.elf-deep";
/// Crypto: encoding, classical, XOR and hash-format analysis (native only).
pub const CRYPTO_TRIAGE_ID: &str = "crypto.text-triage";
/// Forensics: format, metadata, archive, embedded and capture structure.
pub const FORENSIC_TRIAGE_ID: &str = "forensic.artifact-triage";
/// Steganography: image/audio structural signals.
pub const STEGO_TRIAGE_ID: &str = "stego.artifact-triage";
/// Misc: format/entropy/strings/encoding triage across shapes.
pub const MISC_TRIAGE_ID: &str = "misc.artifact-triage";

/// A resolved profile: the DAG plus its scheduling policy.
#[derive(Debug, Clone)]
pub struct ProfileSpec {
    pub workflow: Workflow,
    pub max_concurrency: usize,
}

/// Names accepted for a profile, including short aliases.
const ALIASES: &[(&str, &str)] = &[
    ("elf-triage", ELF_TRIAGE_ID),
    ("reverse.elf-triage", ELF_TRIAGE_ID),
    ("elf-deep", ELF_DEEP_ID),
    ("reverse.elf-deep", ELF_DEEP_ID),
    ("pwn.elf-triage", PWN_TRIAGE_ID),
    ("pwn-triage", PWN_TRIAGE_ID),
    ("pwn.elf-deep", PWN_DEEP_ID),
    ("pwn-deep", PWN_DEEP_ID),
    ("crypto.text-triage", CRYPTO_TRIAGE_ID),
    ("crypto-triage", CRYPTO_TRIAGE_ID),
    ("forensic.artifact-triage", FORENSIC_TRIAGE_ID),
    ("forensic-triage", FORENSIC_TRIAGE_ID),
    ("stego.artifact-triage", STEGO_TRIAGE_ID),
    ("stego-triage", STEGO_TRIAGE_ID),
    ("misc.artifact-triage", MISC_TRIAGE_ID),
    ("misc-triage", MISC_TRIAGE_ID),
];

/// All profile ids, for listing.
pub fn profile_ids() -> &'static [&'static str] {
    &[
        ELF_TRIAGE_ID,
        ELF_DEEP_ID,
        PWN_TRIAGE_ID,
        PWN_DEEP_ID,
        CRYPTO_TRIAGE_ID,
        FORENSIC_TRIAGE_ID,
        STEGO_TRIAGE_ID,
        MISC_TRIAGE_ID,
    ]
}

/// Arch-aware profile metadata for command listings.
pub fn describe(id: &str) -> Option<&'static str> {
    match id {
        ELF_TRIAGE_ID => Some("ELF triage: file, strings, readelf, checksec"),
        ELF_DEEP_ID => Some("ELF deep: triage plus Ghidra function inventory"),
        PWN_TRIAGE_ID => Some("PWN triage: protections, imports, PLT/GOT, structures"),
        PWN_DEEP_ID => Some("PWN deep: triage plus Ghidra function context"),
        CRYPTO_TRIAGE_ID => Some("Crypto: encodings, classical ciphers, XOR, hash format"),
        FORENSIC_TRIAGE_ID => Some("Forensics: format, metadata, archive, embedded, capture"),
        STEGO_TRIAGE_ID => Some("Stego: image/audio structural signals (no extraction)"),
        MISC_TRIAGE_ID => Some("Misc: format, entropy, strings, encoding, compression"),
        _ => None,
    }
}

/// Effective concurrency for a run: a requested job count may lower the cap but
/// never raise it above the profile's declared safe ceiling.
pub fn effective_concurrency(requested: Option<usize>, ceiling: usize) -> usize {
    requested.unwrap_or(ceiling).min(ceiling).max(1)
}

/// Resolve a profile name (or `None` for the default) to a spec.
pub fn resolve(name: Option<&str>) -> Result<ProfileSpec, StorageError> {
    let Some(requested) = name else {
        return Ok(ProfileSpec {
            workflow: elf_triage().workflow,
            max_concurrency: 2,
        });
    };
    let canonical = ALIASES
        .iter()
        .find(|(alias, _)| *alias == requested)
        .map(|(_, id)| *id)
        .ok_or_else(|| {
            StorageError::InvalidPath(format!(
                "unknown profile: {requested} (known: {})",
                profile_ids().join(", ")
            ))
        })?;
    match canonical {
        ELF_TRIAGE_ID => Ok(ProfileSpec {
            workflow: elf_triage().workflow,
            max_concurrency: 2,
        }),
        ELF_DEEP_ID => Ok(ProfileSpec {
            workflow: elf_deep().workflow,
            max_concurrency: 1,
        }),
        PWN_TRIAGE_ID => Ok(ProfileSpec {
            workflow: pwn_triage().workflow,
            max_concurrency: 2,
        }),
        PWN_DEEP_ID => Ok(ProfileSpec {
            workflow: pwn_deep().workflow,
            max_concurrency: 1,
        }),
        CRYPTO_TRIAGE_ID => Ok(ProfileSpec {
            workflow: crypto_triage().workflow,
            max_concurrency: 2,
        }),
        FORENSIC_TRIAGE_ID => Ok(ProfileSpec {
            workflow: forensic_triage().workflow,
            max_concurrency: 2,
        }),
        STEGO_TRIAGE_ID => Ok(ProfileSpec {
            workflow: stego_triage().workflow,
            max_concurrency: 2,
        }),
        MISC_TRIAGE_ID => Ok(ProfileSpec {
            workflow: misc_triage().workflow,
            max_concurrency: 2,
        }),
        _ => unreachable!("canonical id checked against profile_ids"),
    }
}

fn optional_task(adapter_id: &str, deps: &[&str], timeout_seconds: u64) -> TaskDef {
    TaskDef {
        adapter_id: adapter_id.to_string(),
        depends_on: deps.iter().map(|s| s.to_string()).collect(),
        input: "$primary_artifact".to_string(),
        optional: true,
        timeout_seconds,
        stdout_limit_bytes: 16 * 1024 * 1024,
        stderr_limit_bytes: 1024 * 1024,
        max_concurrency: None,
        execution_class: None,
    }
}

fn required_task(adapter_id: &str, timeout_seconds: u64) -> TaskDef {
    TaskDef {
        adapter_id: adapter_id.to_string(),
        depends_on: Vec::new(),
        input: "$primary_artifact".to_string(),
        optional: false,
        timeout_seconds,
        stdout_limit_bytes: 1024 * 1024,
        stderr_limit_bytes: 256 * 1024,
        max_concurrency: None,
        execution_class: None,
    }
}

fn workflow(id: &str, version: &str, title: &str, tasks: Vec<(&str, TaskDef)>) -> ProfileSpec {
    ProfileSpec {
        workflow: Workflow {
            schema_version: WORKFLOW_SCHEMA_VERSION,
            workflow_id: id.to_string(),
            workflow_version: version.to_string(),
            title: title.to_string(),
            execution_class: ExecutionClass::Static,
            tasks: tasks.into_iter().map(|(k, t)| (k.to_string(), t)).collect(),
        },
        max_concurrency: 2,
    }
}

/// The static ELF triage workflow.
pub fn elf_triage() -> ProfileSpec {
    workflow(
        ELF_TRIAGE_ID,
        "0.2.0",
        "Static ELF Triage",
        vec![
            ("identify", required_task("system.file", 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
            (
                "elf_headers",
                optional_task("elf.readelf", &["identify"], 20),
            ),
            ("checksec", optional_task("elf.checksec", &["identify"], 15)),
        ],
    )
}

/// Reverse deep: triage plus Ghidra export.
pub fn elf_deep() -> ProfileSpec {
    let mut spec = workflow(
        ELF_DEEP_ID,
        "0.2.0",
        "ELF Deep Analysis",
        vec![
            ("identify", required_task("system.file", 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
            (
                "elf_headers",
                optional_task("elf.readelf", &["identify"], 20),
            ),
            ("checksec", optional_task("elf.checksec", &["identify"], 15)),
            (
                "ghidra",
                optional_task("reverse.ghidra-headless", &["identify"], 600),
            ),
        ],
    );
    // Ghidra is memory-heavy: run at most one at a time across the profile.
    spec.max_concurrency = 1;
    spec
}

/// PWN triage: no required external tool at all.
///
/// Protection, import, PLT/GOT and structure facts come from native analysis,
/// which runs regardless. The two external steps only corroborate.
pub fn pwn_triage() -> ProfileSpec {
    workflow(
        PWN_TRIAGE_ID,
        "0.2.0",
        "PWN ELF Triage",
        vec![
            ("identify", optional_task("system.file", &[], 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
            ("checksec", optional_task("elf.checksec", &["identify"], 15)),
            (
                "elf_headers",
                optional_task("elf.readelf", &["identify"], 20),
            ),
        ],
    )
}

/// PWN deep: triage plus Ghidra for function-level context.
pub fn pwn_deep() -> ProfileSpec {
    let mut spec = workflow(
        PWN_DEEP_ID,
        "0.2.0",
        "PWN ELF Deep Analysis",
        vec![
            ("identify", optional_task("system.file", &[], 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
            ("checksec", optional_task("elf.checksec", &["identify"], 15)),
            (
                "elf_headers",
                optional_task("elf.readelf", &["identify"], 20),
            ),
            (
                "ghidra",
                optional_task("reverse.ghidra-headless", &["identify"], 600),
            ),
        ],
    );
    spec.max_concurrency = 1;
    spec
}

/// Crypto triage: native text/encoding/crypto analysis does all the work. The
/// `identify`/`strings` steps are optional corroboration and are skipped when
/// their tools are absent, so the run is useful on a bare host.
pub fn crypto_triage() -> ProfileSpec {
    direct_profile(CRYPTO_TRIAGE_ID, "0.3.0", "Crypto Text Triage")
}

/// Forensics triage: native format/metadata/archive/capture structure, with
/// optional tool corroboration.
pub fn forensic_triage() -> ProfileSpec {
    workflow(
        FORENSIC_TRIAGE_ID,
        "0.3.2",
        "Forensic Artifact Triage",
        vec![
            ("identify", optional_task("system.file", &[], 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
            // Optional metadata extraction; skipped cleanly when exiftool is absent.
            (
                "metadata",
                optional_task("forensics.exiftool", &["identify"], 20),
            ),
        ],
    )
}

/// Steganography triage: native structural image/audio signals (no extraction),
/// with optional tool corroboration.
pub fn stego_triage() -> ProfileSpec {
    direct_profile(STEGO_TRIAGE_ID, "0.3.0", "Stego Artifact Triage")
}

/// Misc triage: cross-shape format/entropy/strings/encoding triage, with
/// optional tool corroboration.
pub fn misc_triage() -> ProfileSpec {
    direct_profile(MISC_TRIAGE_ID, "0.3.0", "Misc Artifact Triage")
}

/// A profile whose useful work is native analysis. `identify` and `strings` are
/// optional corroboration: they run when `file`/`strings` are installed and are
/// skipped (`skipped_tool_missing`) otherwise, so the profile never fails on a
/// host without those tools. Native facts are produced by the run pipeline
/// regardless of which external tasks run.
fn direct_profile(id: &str, version: &str, title: &str) -> ProfileSpec {
    workflow(
        id,
        version,
        title,
        vec![
            ("identify", optional_task("system.file", &[], 10)),
            ("strings", optional_task("bin.strings", &["identify"], 30)),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn every_profile() -> Vec<ProfileSpec> {
        vec![
            elf_triage(),
            elf_deep(),
            pwn_triage(),
            pwn_deep(),
            crypto_triage(),
            forensic_triage(),
            stego_triage(),
            misc_triage(),
        ]
    }

    #[test]
    fn every_profile_validates_and_is_static_only() {
        for spec in every_profile() {
            spec.workflow.validate().unwrap();
            assert_eq!(spec.workflow.execution_class, ExecutionClass::Static);
            for task in spec.workflow.tasks.values() {
                assert!(matches!(
                    task.execution_class.unwrap_or(ExecutionClass::Static),
                    ExecutionClass::Static
                ));
            }
        }
    }

    #[test]
    fn profile_ids_are_unique_and_described() {
        let ids = profile_ids();
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len());
        for id in ids {
            assert!(describe(id).is_some(), "missing description for {id}");
            assert!(resolve(Some(id)).is_ok());
        }
    }

    #[test]
    fn aliases_resolve_to_canonical_ids() {
        assert_eq!(
            resolve(Some("pwn-triage")).unwrap().workflow.workflow_id,
            PWN_TRIAGE_ID
        );
        assert_eq!(
            resolve(Some("elf-triage")).unwrap().workflow.workflow_id,
            ELF_TRIAGE_ID
        );
        assert_eq!(
            resolve(Some("reverse.elf-deep"))
                .unwrap()
                .workflow
                .workflow_id,
            ELF_DEEP_ID
        );
    }

    #[test]
    fn default_profile_is_elf_triage() {
        assert_eq!(resolve(None).unwrap().workflow.workflow_id, ELF_TRIAGE_ID);
    }

    #[test]
    fn unknown_profile_lists_known_ones() {
        let err = resolve(Some("nope")).unwrap_err().to_string();
        assert!(err.contains("unknown profile"), "{err}");
        assert!(err.contains(PWN_TRIAGE_ID), "{err}");
    }

    #[test]
    fn requested_jobs_cannot_exceed_profile_ceiling() {
        assert_eq!(effective_concurrency(Some(8), 1), 1);
        assert_eq!(effective_concurrency(Some(2), 4), 2);
        assert_eq!(effective_concurrency(None, 3), 3);
        assert_eq!(effective_concurrency(Some(0), 4), 1);
    }

    #[test]
    fn pwn_triage_requires_no_external_tool() {
        let spec = pwn_triage();
        assert!(
            spec.workflow.tasks.values().all(|t| t.optional),
            "pwn triage must not fail when tools are absent"
        );
    }

    #[test]
    fn deep_profiles_include_ghidra_limited_to_one_at_a_time() {
        for spec in [elf_deep(), pwn_deep()] {
            assert!(spec.workflow.tasks.contains_key("ghidra"));
            assert_eq!(spec.max_concurrency, 1, "Ghidra is memory-heavy");
            assert!(spec.workflow.tasks["ghidra"].optional);
        }
    }
}
