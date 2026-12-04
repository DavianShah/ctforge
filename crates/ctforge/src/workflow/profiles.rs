//! Built-in workflow profiles.
//!
//! A profile is a deterministic, static-only DAG plus its scheduler settings.
//! Profiles are resolved by name here and nowhere else, so `plan` and `run`
//! cannot disagree about what a profile contains.
//!
//! Every external step is optional: a missing tool degrades to
//! `skipped_tool_missing` and the run still completes. Native analysis (which
//! needs no external tool) is what makes a profile useful on a bare host.

use std::collections::BTreeMap;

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
];

/// All profile ids, for listing.
pub fn profile_ids() -> &'static [&'static str] {
    &[ELF_TRIAGE_ID, ELF_DEEP_ID, PWN_TRIAGE_ID, PWN_DEEP_ID]
}

/// Arch-aware profile metadata for command listings.
pub fn describe(id: &str) -> Option<&'static str> {
    match id {
        ELF_TRIAGE_ID => Some("ELF triage: file, strings, readelf, checksec"),
        ELF_DEEP_ID => Some("ELF deep: triage plus Ghidra function inventory"),
        PWN_TRIAGE_ID => Some("PWN triage: protections, imports, PLT/GOT, structures"),
        PWN_DEEP_ID => Some("PWN deep: triage plus Ghidra function context"),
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
        _ => unreachable!("canonical id checked against profile_ids"),
    }
}

/// Back-compat helper: resolve a name to a workflow only.
pub fn resolve_profile(name: &str) -> Option<Workflow> {
    resolve(Some(name)).ok().map(|s| s.workflow)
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

/// Every built-in profile, for listing.
pub fn all() -> BTreeMap<&'static str, ProfileSpec> {
    [
        (ELF_TRIAGE_ID, elf_triage()),
        (ELF_DEEP_ID, elf_deep()),
        (PWN_TRIAGE_ID, pwn_triage()),
        (PWN_DEEP_ID, pwn_deep()),
    ]
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_profile() -> Vec<ProfileSpec> {
        vec![elf_triage(), elf_deep(), pwn_triage(), pwn_deep()]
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
