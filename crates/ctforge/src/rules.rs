//! Deterministic finding rules (ADR-015).
//!
//! Rules consume typed facts produced elsewhere (native ELF analysis, Ghidra
//! export, tool text) and emit *observations*, never exploitability claims.
//! Every outcome names its rule and carries evidence that points at the exact
//! symbol, function, address or line that triggered it.
//!
//! There is no rule pack format, no eval and no dynamic code: rules are typed
//! Rust functions plus small static tables. Ordering and evidence identifiers
//! are deterministic (sorted by rule id, then title); the generated finding
//! UUIDs and timestamps are not, by design.
//!
//! Confidence vocabulary (documented, not numeric):
//! - `High` — a structural fact read directly from the binary.
//! - `Medium` — a fact reported by an external tool or a direct string match.
//! - `Low` — a weak heuristic; treat as a lead.

use std::collections::BTreeMap;

use crate::adapters::ghidra_export::GhidraExport;
use crate::analysis::{ElfFacts, Relro};
use crate::domain::{
    ArtifactId, ChallengeId, Confidence, DetectionQuality, Evidence, EvidenceLocation,
    EvidenceProvenance, EvidenceType, Finding, FindingId, FindingStatus, RunId, Severity,
};
use time::OffsetDateTime;

/// One finding draft, before it is bound to IDs and persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    pub rule_id: &'static str,
    pub category: &'static str,
    pub kind: &'static str,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence: Vec<EvidenceDraft>,
}

/// Evidence without the finding binding (filled in by [`materialize`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceDraft {
    pub evidence_type: EvidenceType,
    pub location: EvidenceLocation,
    pub excerpt: Option<String>,
    pub raw_ref: Option<String>,
    pub source: String,
    pub detection_quality: DetectionQuality,
    /// Tool version that produced the evidence, when known (e.g. Ghidra).
    pub tool_version: Option<String>,
}

/// Everything rules may look at for one artifact in one run.
#[derive(Debug, Clone, Default)]
pub struct FactBundle {
    /// Native ELF facts, when analysis succeeded.
    pub elf: Option<ElfFacts>,
    /// Parsed tool output values, keyed by adapter id.
    pub tool_text: BTreeMap<String, String>,
    /// Workspace-relative raw output paths, keyed by adapter id.
    pub raw_refs: BTreeMap<String, String>,
    /// Ghidra export, when the deep profile ran.
    pub ghidra: Option<GhidraExport>,
    /// Ghidra export path (workspace-relative), when present.
    pub ghidra_ref: Option<String>,
    /// Ghidra version reported by the installed launcher, when known.
    pub ghidra_version: Option<String>,
}

/// A dangerous or notable imported function and why it matters.
struct ImportRule {
    name: &'static str,
    kind: &'static str,
    severity: Severity,
    rationale: &'static str,
}

/// Imports whose presence is worth surfacing. Presence is never proof that the
/// function is reachable or misused; the summary says so.
const IMPORT_RULES: &[ImportRule] = &[
    // Severity is a lead-strength, not an exploitability claim. A single
    // imported symbol says nothing about reachability; the summaries say so.
    ImportRule {
        name: "gets",
        kind: "dangerous_import",
        severity: Severity::Medium,
        rationale: "gets cannot bound its input and is unsafe by construction",
    },
    ImportRule {
        name: "system",
        kind: "command_exec_import",
        severity: Severity::Medium,
        rationale: "system invokes a shell with a command string",
    },
    ImportRule {
        name: "popen",
        kind: "command_exec_import",
        severity: Severity::Medium,
        rationale: "popen invokes a shell with a command string",
    },
    ImportRule {
        name: "execve",
        kind: "command_exec_import",
        severity: Severity::Low,
        rationale: "execve launches a program directly",
    },
    ImportRule {
        name: "strcpy",
        kind: "unbounded_copy",
        severity: Severity::Low,
        rationale: "strcpy copies without a length bound",
    },
    ImportRule {
        name: "strcat",
        kind: "unbounded_copy",
        severity: Severity::Low,
        rationale: "strcat appends without a length bound",
    },
    ImportRule {
        name: "sprintf",
        kind: "unbounded_copy",
        severity: Severity::Low,
        rationale: "sprintf writes formatted output without a length bound",
    },
    ImportRule {
        name: "__isoc99_scanf",
        kind: "unbounded_input",
        severity: Severity::Low,
        rationale: "scanf-family conversions such as %s have no width bound",
    },
    ImportRule {
        name: "scanf",
        kind: "unbounded_input",
        severity: Severity::Low,
        rationale: "scanf-family conversions such as %s have no width bound",
    },
    ImportRule {
        name: "read",
        kind: "input_handling",
        severity: Severity::Info,
        rationale: "read is a common raw-input entry point; the bound is caller-supplied",
    },
    ImportRule {
        name: "fgets",
        kind: "input_handling",
        severity: Severity::Info,
        rationale: "fgets is a line-input entry point",
    },
    ImportRule {
        name: "memcpy",
        kind: "input_handling",
        severity: Severity::Info,
        rationale: "memcpy copies a caller-specified length",
    },
];

/// Imports that usually indicate input validation / comparison logic.
const COMPARISON_IMPORTS: &[&str] = &["strcmp", "strncmp", "memcmp", "strcasecmp"];

/// Strings that look like a planted flag. Deterministic literal prefixes only.
const FLAG_PREFIXES: &[&str] = &[
    "flag{", "FLAG{", "ctf{", "CTF{", "picoCTF{", "HTB{", "uiuctf{",
];

/// Function-name fragments worth reading in a decompiler.
const INTERESTING_FUNCTIONS: &[&str] = &[
    "check", "verify", "validate", "win", "flag", "secret", "pass", "auth", "main",
];

/// Whether a recovered function name suggests validation/control logic.
///
/// Matches whole identifier tokens, not substrings: `__libc_start_main` must not
/// match `main`, and C runtime helpers (`__*`) are excluded outright.
fn is_interesting_function(name: &str) -> bool {
    if name.starts_with("__") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if INTERESTING_FUNCTIONS.contains(&lower.as_str()) {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .any(|token| INTERESTING_FUNCTIONS.contains(&token))
}

/// Evaluate all rules over the facts. Deterministic order.
pub fn evaluate(facts: &FactBundle) -> Vec<RuleOutcome> {
    let mut out = Vec::new();
    if let Some(elf) = facts.elf.as_ref() {
        protection_rules(elf, &mut out);
        import_rules(elf, &mut out);
        structure_rules(elf, &mut out);
    }
    if let Some(ghidra) = &facts.ghidra {
        ghidra_rules(
            ghidra,
            facts.ghidra_ref.as_deref(),
            facts.ghidra_version.as_deref(),
            &mut out,
        );
    }
    string_rules(facts, &mut out);
    out.sort_by(|a, b| (a.rule_id, &a.title).cmp(&(b.rule_id, &b.title)));
    out
}

fn elf_evidence(name: &str) -> EvidenceDraft {
    EvidenceDraft {
        evidence_type: EvidenceType::Symbol,
        location: EvidenceLocation::Symbol {
            name: name.to_string(),
        },
        excerpt: None,
        raw_ref: None,
        source: "native.elf".to_string(),
        detection_quality: DetectionQuality::ExactMagic,
        tool_version: None,
    }
}

fn protection_rules(elf: &ElfFacts, out: &mut Vec<RuleOutcome>) {
    // Protection facts are read from the ELF header and program headers, not
    // from bytes at a single offset. A typed RuleMatch carrying the field and
    // its value is honest about that; a fabricated byte range would not be.
    let structural = |what: &str, detail: String| EvidenceDraft {
        evidence_type: EvidenceType::RuleMatch,
        location: EvidenceLocation::Symbol {
            name: format!("ELF:{what}"),
        },
        excerpt: Some(format!("{what}: {detail}")),
        raw_ref: None,
        source: "native.elf".to_string(),
        detection_quality: DetectionQuality::ExactMagic,
        tool_version: None,
    };

    if elf.nx == Some(false) {
        out.push(RuleOutcome {
            rule_id: "elf.protection.nx_missing",
            category: "pwn",
            kind: "security_feature",
            title: "Executable stack (NX disabled)".into(),
            summary: "The GNU_STACK program header permits an executable stack, so \
                      injected shellcode on the stack can run. Reaching a stack write \
                      is still required; this is a property, not a proof of exploitability."
                .into(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            evidence: vec![structural("PT_GNU_STACK", "flags lack PF_X".into())],
        });
    }

    // Canary detection reads `.dynsym` imports. A statically linked binary has
    // none regardless of whether it was built with stack protection, so the
    // fact is genuinely unknown there — report it as such, not as "absent".
    if !elf.canary {
        let (confidence, summary) = if elf.statically_linked {
            (
                Confidence::Low,
                "No __stack_chk_fail import was found, but the binary is statically \
                 linked so dynamic imports cannot answer whether a canary is present. \
                 Treat canary status as unknown; check the disassembly."
                    .to_string(),
            )
        } else {
            (
                Confidence::High,
                "No reference to __stack_chk_fail was found, so stack overflows are \
                 not detected by the compiler. A canary's absence only makes a buffer \
                 overflow easier to exploit if one exists."
                    .to_string(),
            )
        };
        out.push(RuleOutcome {
            rule_id: "elf.protection.no_canary",
            category: "pwn",
            kind: "security_feature",
            title: if elf.statically_linked {
                "Stack canary unknown (static binary)".into()
            } else {
                "No stack canary".into()
            },
            summary,
            severity: Severity::Low,
            confidence,
            evidence: vec![structural("imports", "__stack_chk_fail absent".into())],
        });
    }

    if !elf.pie {
        out.push(RuleOutcome {
            rule_id: "elf.protection.no_pie",
            category: "pwn",
            kind: "security_feature",
            title: "Non-PIE executable (fixed load address)".into(),
            summary: "The ELF is a fixed-address executable, so code addresses are \
                      stable across runs. This supports ROP and ret2code, but the \
                      binary still needs a control-flow primitive."
                .into(),
            severity: Severity::Low,
            confidence: Confidence::High,
            evidence: vec![structural("e_type", elf.elf_type.clone())],
        });
    }

    if matches!(elf.relro, Relro::None | Relro::Partial) {
        out.push(RuleOutcome {
            rule_id: "elf.protection.relro_weak",
            category: "pwn",
            kind: "security_feature",
            title: format!("Weak RELRO ({})", elf.relro.as_str()),
            summary: "Partial or absent RELRO leaves part of the GOT writable, so a \
                      write primitive can redirect an imported call. This is a \
                      technique enabler, not a vulnerability by itself."
                .into(),
            severity: Severity::Low,
            confidence: Confidence::High,
            evidence: vec![structural("PT_GNU_RELRO", elf.relro.as_str().into())],
        });
    }

    if elf.got_plt.is_some() && !matches!(elf.relro, Relro::Full) {
        out.push(RuleOutcome {
            rule_id: "pwn.structure.writable_got_plt",
            category: "pwn",
            kind: "exploit_surface",
            title: "Writable .got.plt".into(),
            summary: "The .got.plt section exists and RELRO is not full, so lazy-bound \
                      slots can be overwritten. Combined with an arbitrary write this \
                      redirects imported function calls."
                .into(),
            severity: Severity::Low,
            confidence: Confidence::High,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::RuleMatch,
                location: EvidenceLocation::Address {
                    address: format!(
                        "0x{:x}",
                        elf.got_plt.as_ref().map(|s| s.address).unwrap_or(0)
                    ),
                },
                excerpt: Some(".got.plt present".into()),
                raw_ref: None,
                source: "native.elf".into(),
                detection_quality: DetectionQuality::ExactMagic,
                tool_version: None,
            }],
        });
    }
}

fn import_rules(elf: &ElfFacts, out: &mut Vec<RuleOutcome>) {
    let names = elf.import_names();
    for rule in IMPORT_RULES {
        if names.contains(&rule.name) {
            out.push(RuleOutcome {
                rule_id: match rule.kind {
                    "dangerous_import" => "elf.import.dangerous_function",
                    "command_exec_import" => "elf.import.command_execution",
                    "unbounded_copy" => "elf.import.unbounded_copy",
                    "unbounded_input" => "elf.import.unbounded_input",
                    _ => "elf.import.input_handling",
                },
                category: "pwn",
                kind: rule.kind,
                title: format!("Imports {}", rule.name),
                summary: format!(
                    "{} is imported. Reason: {}. Presence is not proof of use; \
                     confirm reachability with readelf/xrefs before treating it as a bug.",
                    rule.name, rule.rationale
                ),
                severity: rule.severity,
                confidence: Confidence::High,
                evidence: vec![elf_evidence(rule.name)],
            });
        }
    }

    let comparisons: Vec<&str> = COMPARISON_IMPORTS
        .iter()
        .copied()
        .filter(|c| names.contains(c))
        .collect();
    if !comparisons.is_empty() {
        out.push(RuleOutcome {
            rule_id: "elf.import.comparison_routine",
            category: "reverse",
            kind: "input_validation",
            title: "Comparison routines imported".into(),
            summary: format!(
                "Imports {} — the binary likely compares user input against a value. \
                 Locate the call sites in the decompiler to recover the expected input.",
                comparisons.join(", ")
            ),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: comparisons.iter().map(|c| elf_evidence(c)).collect(),
        });
    }

    if !elf.fortify_imports.is_empty() {
        out.push(RuleOutcome {
            rule_id: "elf.protection.fortify",
            category: "pwn",
            kind: "security_feature",
            title: "FORTIFY_SOURCE instrumentation present".into(),
            summary: format!(
                "Checked variants are imported ({}), so some unbounded calls are \
                 compiled with runtime bounds checks.",
                elf.fortify_imports.join(", ")
            ),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: elf
                .fortify_imports
                .iter()
                .map(|n| elf_evidence(n))
                .collect(),
        });
    }
}

fn structure_rules(elf: &ElfFacts, out: &mut Vec<RuleOutcome>) {
    // Writable + executable allocated sections (rare, and a strong signal).
    let wx: Vec<&str> = elf
        .sections
        .iter()
        .filter(|s| s.writable && s.executable)
        .map(|s| s.name.as_str())
        .collect();
    if !wx.is_empty() {
        out.push(RuleOutcome {
            rule_id: "elf.section.writable_executable",
            category: "pwn",
            kind: "exploit_surface",
            title: "Writable and executable section".into(),
            summary: format!(
                "Sections {} are both writable and executable, so a write there \
                 becomes directly executable. Check whether input can reach them.",
                wx.join(", ")
            ),
            severity: Severity::Medium,
            confidence: Confidence::High,
            evidence: wx
                .iter()
                .map(|name| EvidenceDraft {
                    evidence_type: EvidenceType::RuleMatch,
                    location: EvidenceLocation::RelativePath {
                        path: (*name).to_string(),
                    },
                    excerpt: Some(format!("{name}: W|X")),
                    raw_ref: None,
                    source: "native.elf".into(),
                    detection_quality: DetectionQuality::ExactMagic,
                    tool_version: None,
                })
                .collect(),
        });
    }

    if !elf.exports.is_empty() && elf.elf_type == "dyn" {
        let shown: Vec<String> = elf
            .exports
            .iter()
            .take(20)
            .map(|s| format!("{}@0x{:x}", s.name, s.address))
            .collect();
        out.push(RuleOutcome {
            rule_id: "elf.symbol.exported_functions",
            category: "reverse",
            kind: "symbol_inventory",
            title: format!("{} exported dynamic symbols", elf.exports.len()),
            summary: "The shared object exports these symbols; they are stable entry \
                      points worth reviewing first."
                .into(),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: elf
                .exports
                .iter()
                .take(20)
                .map(|s| EvidenceDraft {
                    evidence_type: EvidenceType::Symbol,
                    location: EvidenceLocation::Symbol {
                        name: s.name.clone(),
                    },
                    excerpt: Some(shown.join(", ")),
                    raw_ref: None,
                    source: "native.elf".into(),
                    detection_quality: DetectionQuality::ExactMagic,
                    tool_version: None,
                })
                .collect(),
        });
    }

    if elf.statically_linked {
        out.push(RuleOutcome {
            rule_id: "elf.link.static",
            category: "pwn",
            kind: "linkage",
            title: "Statically linked".into(),
            summary: "No dynamic interpreter or NEEDED entries were found. Static \
                      binaries often embed helper routines and a syscall path, which \
                      changes which exploitation techniques apply."
                .into(),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::RuleMatch,
                location: EvidenceLocation::Symbol {
                    name: "ELF:PT_INTERP".into(),
                },
                excerpt: Some("no PT_INTERP / DT_NEEDED".into()),
                raw_ref: None,
                source: "native.elf".into(),
                detection_quality: DetectionQuality::ExactMagic,
                tool_version: None,
            }],
        });
    }
}

fn ghidra_rules(
    export: &GhidraExport,
    raw_ref: Option<&str>,
    version: Option<&str>,
    out: &mut Vec<RuleOutcome>,
) {
    let tool_version = version.map(str::to_string);
    let candidates: Vec<&crate::adapters::ghidra_export::GhidraFunction> = export
        .functions
        .iter()
        .filter(|f| is_interesting_function(&f.name) && !f.is_external && !f.is_thunk)
        .collect();

    if !candidates.is_empty() {
        out.push(RuleOutcome {
            rule_id: "reverse.function.candidate",
            category: "reverse",
            kind: "function_candidate",
            title: format!("{} function(s) worth decompiling", candidates.len()),
            summary: format!(
                "Ghidra recovered {} functions whose names suggest validation or \
                 control logic (matched: {}). Open them in the decompiler; the name \
                 is a hint, not a conclusion.",
                export.functions.len(),
                INTERESTING_FUNCTIONS.join(", ")
            ),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: candidates
                .iter()
                .take(50)
                .map(|f| EvidenceDraft {
                    evidence_type: EvidenceType::Function,
                    location: EvidenceLocation::Function {
                        name: f.name.clone(),
                    },
                    excerpt: Some(format!("{} @ {}", f.name, f.address)),
                    raw_ref: raw_ref.map(str::to_string),
                    source: "reverse.ghidra-headless".into(),
                    detection_quality: DetectionQuality::ToolReported,
                    tool_version: tool_version.clone(),
                })
                .collect(),
        });
    }

    if !export.exports.is_empty() {
        out.push(RuleOutcome {
            rule_id: "reverse.symbol.entry_points",
            category: "reverse",
            kind: "symbol_inventory",
            title: format!("{} Ghidra entry-point symbols", export.exports.len()),
            summary: "These addresses are marked as entry points in the analyzed \
                      program; they are the first places to inspect."
                .into(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: export
                .exports
                .iter()
                .take(50)
                .map(|s| EvidenceDraft {
                    evidence_type: EvidenceType::Symbol,
                    location: EvidenceLocation::Address {
                        address: s.address.clone(),
                    },
                    excerpt: s.name.clone(),
                    raw_ref: raw_ref.map(str::to_string),
                    source: "reverse.ghidra-headless".into(),
                    detection_quality: DetectionQuality::ToolReported,
                    tool_version: tool_version.clone(),
                })
                .collect(),
        });
    }
}

fn string_rules(facts: &FactBundle, out: &mut Vec<RuleOutcome>) {
    let Some(strings) = facts.tool_text.get("bin.strings") else {
        return;
    };
    let raw_ref = facts.raw_refs.get("bin.strings").cloned();
    let mut hits: Vec<(usize, String)> = Vec::new();
    for (idx, line) in strings.lines().enumerate() {
        let trimmed = line.trim();
        if FLAG_PREFIXES.iter().any(|p| trimmed.contains(p)) {
            hits.push((idx + 1, trimmed.chars().take(200).collect()));
            if hits.len() >= 10 {
                break;
            }
        }
    }
    if hits.is_empty() {
        return;
    }
    out.push(RuleOutcome {
        rule_id: "reverse.string.flag_like",
        category: "reverse",
        kind: "interesting_string",
        title: "Flag-like strings found".into(),
        summary: "Printable strings contain a flag-shaped prefix. This may be the \
                  planted flag, an example, or a decoy; verify by reading the \
                  surrounding code."
            .into(),
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        evidence: hits
            .iter()
            .map(|(line, text)| EvidenceDraft {
                evidence_type: EvidenceType::TextMatch,
                location: EvidenceLocation::Line { line: *line as u64 },
                excerpt: Some(text.clone()),
                raw_ref: raw_ref.clone(),
                source: "bin.strings".into(),
                detection_quality: DetectionQuality::ToolReported,
                tool_version: None,
            })
            .collect(),
    });
}

/// Bind drafts to a run/challenge/artifact and produce persisted entities.
///
/// Evidence excerpts are bounded and every finding cites at least one evidence
/// item; the domain layer re-validates this before storage.
pub fn materialize(
    outcomes: Vec<RuleOutcome>,
    run_id: RunId,
    challenge_id: ChallengeId,
    artifact_id: ArtifactId,
) -> (Vec<Finding>, Vec<Evidence>) {
    let mut findings = Vec::new();
    let mut evidence = Vec::new();
    for outcome in outcomes {
        let finding_id = FindingId::new();
        let mut ids = Vec::new();
        for (i, draft) in outcome.evidence.into_iter().enumerate() {
            // Title disambiguates rules that share an id (e.g. several dangerous
            // imports), keeping evidence ids unique across the document.
            let evidence_id = format!(
                "{}-{}-{i}",
                outcome.rule_id.replace('.', "-"),
                slug(&outcome.title)
            );
            ids.push(evidence_id.clone());
            evidence.push(Evidence {
                evidence_id,
                finding_id,
                source_artifact_id: artifact_id,
                execution_id: None,
                evidence_type: draft.evidence_type,
                location: draft.location,
                excerpt: draft.excerpt.map(|e| {
                    e.chars()
                        .take(crate::domain::finding::MAX_EXCERPT_CHARS)
                        .collect()
                }),
                raw_ref: draft.raw_ref,
                provenance: EvidenceProvenance {
                    source: draft.source,
                    tool_version: draft.tool_version,
                    detection_quality: Some(draft.detection_quality),
                },
            });
        }
        findings.push(Finding {
            finding_id,
            run_id,
            challenge_id,
            artifact_id: Some(artifact_id),
            rule_id: Some(outcome.rule_id.to_string()),
            category: outcome.category.to_string(),
            kind: outcome.kind.to_string(),
            title: outcome.title,
            summary: outcome.summary,
            severity: outcome.severity,
            confidence: outcome.confidence,
            status: FindingStatus::New,
            evidence_ids: ids,
            created_at: OffsetDateTime::now_utc(),
        });
    }
    (findings, evidence)
}

/// Lowercase ASCII slug for stable evidence identifiers.
fn slug(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::ImportFact;

    fn elf() -> ElfFacts {
        ElfFacts {
            arch: "x86-64".into(),
            bits: 64,
            endian: "little".into(),
            elf_type: "exec".into(),
            entry: 0x400000,
            pie: false,
            nx: Some(true),
            relro: Relro::Partial,
            canary: false,
            fortify_imports: vec![],
            statically_linked: false,
            interpreter: Some("/lib64/ld-linux.so.2".into()),
            imports: vec![
                ImportFact {
                    name: "gets".into(),
                    kind: "func".into(),
                },
                ImportFact {
                    name: "strcmp".into(),
                    kind: "func".into(),
                },
            ],
            exports: vec![],
            plt: None,
            got: None,
            got_plt: None,
            relocations: vec![],
            sections: vec![],
            warnings: vec![],
        }
    }

    fn bundle(elf: Option<ElfFacts>) -> FactBundle {
        FactBundle {
            elf,
            ..Default::default()
        }
    }

    #[test]
    fn dangerous_import_produces_evidence_backed_finding() {
        let outcomes = evaluate(&bundle(Some(elf())));
        let gets = outcomes
            .iter()
            .find(|o| o.title.contains("gets"))
            .expect("gets rule fired");
        assert_eq!(gets.rule_id, "elf.import.dangerous_function");
        // Severity is a lead, not an exploitability claim: a single import caps
        // at Medium; confidence is High because the import is a structural fact.
        assert_eq!(gets.severity, Severity::Medium);
        assert_eq!(gets.confidence, Confidence::High);
        assert!(gets.summary.contains("not proof"));
        assert!(matches!(
            gets.evidence[0].location,
            EvidenceLocation::Symbol { .. }
        ));
    }

    #[test]
    fn protections_are_reported_as_facts_not_proofs() {
        let outcomes = evaluate(&bundle(Some(elf())));
        let no_pie = outcomes
            .iter()
            .find(|o| o.rule_id == "elf.protection.no_pie")
            .unwrap();
        assert!(no_pie.summary.contains("still needs"));
        assert!(
            outcomes
                .iter()
                .any(|o| o.rule_id == "elf.protection.no_canary")
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.rule_id == "elf.protection.relro_weak")
        );
    }

    #[test]
    fn comparison_imports_are_grouped_into_one_finding() {
        let outcomes = evaluate(&bundle(Some(elf())));
        let cmp = outcomes
            .iter()
            .find(|o| o.rule_id == "elf.import.comparison_routine")
            .unwrap();
        assert_eq!(cmp.evidence.len(), 1);
        assert!(cmp.summary.contains("strcmp"));
    }

    #[test]
    fn static_binary_canary_is_unknown_not_absent() {
        let mut f = elf();
        f.statically_linked = true;
        f.interpreter = None;
        let outcomes = evaluate(&bundle(Some(f)));
        let canary = outcomes
            .iter()
            .find(|o| o.rule_id == "elf.protection.no_canary")
            .expect("canary rule still fires with unknown status");
        assert_eq!(canary.confidence, Confidence::Low);
        assert!(canary.title.contains("unknown"), "{}", canary.title);
        assert!(canary.summary.contains("unknown"));
    }

    #[test]
    fn protection_evidence_names_the_elf_field() {
        let outcomes = evaluate(&bundle(Some(elf())));
        let no_pie = outcomes
            .iter()
            .find(|o| o.rule_id == "elf.protection.no_pie")
            .unwrap();
        // No fabricated byte range; the field name is the location.
        match &no_pie.evidence[0].location {
            EvidenceLocation::Symbol { name } => assert!(name.starts_with("ELF:")),
            other => panic!("unexpected location {other:?}"),
        }
    }

    #[test]
    fn no_facts_yields_no_findings() {
        assert!(evaluate(&bundle(None)).is_empty());
    }

    #[test]
    fn ordering_is_deterministic_and_sorted() {
        let outcomes = evaluate(&bundle(Some(elf())));
        assert!(outcomes.len() > 1, "need several outcomes to test ordering");
        // The result must be sorted by (rule_id, title): removing the sort would
        // reorder it, because rule groups are pushed in a different order.
        for pair in outcomes.windows(2) {
            let a = (pair[0].rule_id, &pair[0].title);
            let b = (pair[1].rule_id, &pair[1].title);
            assert!(a <= b, "not sorted: {a:?} then {b:?}");
        }
    }

    #[test]
    fn flag_like_strings_are_detected_with_line_evidence() {
        let mut facts = FactBundle::default();
        facts.tool_text.insert(
            "bin.strings".into(),
            "libc.so.6\nflag{not_really}\nmore".into(),
        );
        facts
            .raw_refs
            .insert("bin.strings".into(), "runs/r/x/stdout.log".into());
        let outcomes = evaluate(&facts);
        let hit = outcomes
            .iter()
            .find(|o| o.rule_id == "reverse.string.flag_like")
            .unwrap();
        assert_eq!(hit.evidence.len(), 1);
        assert!(matches!(
            hit.evidence[0].location,
            EvidenceLocation::Line { line: 2 }
        ));
        assert_eq!(
            hit.evidence[0].raw_ref.as_deref(),
            Some("runs/r/x/stdout.log")
        );
    }

    #[test]
    fn materialize_binds_ids_and_keeps_evidence_valid() {
        let outcomes = evaluate(&bundle(Some(elf())));
        let run = RunId::new();
        let ch = ChallengeId::new();
        let art = ArtifactId::new();
        let (findings, evidence) = materialize(outcomes, run, ch, art);
        assert!(!findings.is_empty());
        for f in &findings {
            let mine: Vec<_> = evidence
                .iter()
                .filter(|e| e.finding_id == f.finding_id)
                .cloned()
                .collect();
            f.validate_with(&mine).unwrap();
            assert!(f.rule_id.is_some());
        }
        // Evidence ids are unique across the whole document.
        let mut ids: Vec<&str> = evidence.iter().map(|e| e.evidence_id.as_str()).collect();
        ids.sort_unstable();
        let unique = ids.len();
        ids.dedup();
        assert_eq!(unique, ids.len(), "duplicate evidence ids");
        assert_eq!(
            evidence.len(),
            findings.iter().map(|f| f.evidence_ids.len()).sum::<usize>()
        );
    }

    #[test]
    fn runtime_helpers_are_not_flagged_as_interesting_functions() {
        let json = include_str!("../tests/fixtures/ghidra_export_v1.json");
        let export: GhidraExport = serde_json::from_str(json).unwrap();
        let facts = FactBundle {
            ghidra: Some(export),
            ghidra_ref: Some("runs/r/ctforge_export.json".into()),
            ..Default::default()
        };
        let outcomes = evaluate(&facts);
        // `__libc_start_main` contains "main" but is a runtime helper: must not
        // be surfaced as a validation candidate.
        assert!(
            outcomes
                .iter()
                .all(|o| o.rule_id != "reverse.function.candidate")
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o.rule_id == "reverse.symbol.entry_points")
        );
    }

    #[test]
    fn named_validation_function_is_flagged_with_function_evidence() {
        let export: GhidraExport = serde_json::from_str(
            r#"{"schema_version":1,"program_name":"p","image_base":"0x400000","language":"x86:LE:64:default","compiler":"gcc",
                "functions":[
                  {"name":"check_flag","address":"00401100","size":40,"is_external":false,"is_thunk":false},
                  {"name":"__libc_start_main","address":"00100000","size":0,"is_external":true,"is_thunk":false}
                ],"exports":[]}"#,
        )
        .unwrap();
        let facts = FactBundle {
            ghidra: Some(export),
            ghidra_ref: Some("runs/r/ctforge_export.json".into()),
            ..Default::default()
        };
        let outcomes = evaluate(&facts);
        let cands = outcomes
            .iter()
            .find(|o| o.rule_id == "reverse.function.candidate")
            .expect("check_flag must be flagged");
        assert_eq!(cands.evidence.len(), 1);
        assert!(matches!(
            cands.evidence[0].location,
            EvidenceLocation::Function { .. }
        ));
        assert_eq!(
            cands.evidence[0].raw_ref.as_deref(),
            Some("runs/r/ctforge_export.json")
        );
    }
}
