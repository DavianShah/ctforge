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
    /// Text/encoding/crypto facts, when the artifact was text-shaped.
    pub text: Option<crate::analysis::text::TextFacts>,
    /// Structural container/media facts, always attempted.
    pub artifact: Option<crate::analysis::artifact::ArtifactFacts>,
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
    text_rules(facts, &mut out);
    artifact_rules(facts, &mut out);
    out.sort_by(|a, b| (a.rule_id, &a.title).cmp(&(b.rule_id, &b.title)));
    out
}

/// Rules over text/encoding/crypto facts.
fn text_rules(facts: &FactBundle, out: &mut Vec<RuleOutcome>) {
    let Some(text) = &facts.text else {
        return;
    };

    if !text.encodings.is_empty() {
        let described: Vec<String> = text
            .encodings
            .iter()
            .map(|e| format!("{} ({})", e.encoding, e.reason))
            .collect();
        out.push(RuleOutcome {
            rule_id: "crypto.encoding.candidate",
            category: "crypto",
            kind: "encoding",
            title: format!("{} encoding candidate(s)", text.encodings.len()),
            summary: format!(
                "The input parses as: {}. Decoding is a hypothesis until the output \
                 reads as intended text.",
                described.join("; ")
            ),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: text
                .encodings
                .iter()
                .map(|e| EvidenceDraft {
                    evidence_type: EvidenceType::RuleMatch,
                    location: EvidenceLocation::Symbol {
                        name: format!("encoding:{}", e.encoding),
                    },
                    excerpt: e.preview.clone().or(Some(e.reason.clone())),
                    raw_ref: None,
                    source: "native.text".into(),
                    detection_quality: DetectionQuality::Heuristic,
                    tool_version: None,
                })
                .collect(),
        });
    }

    // Best-ranked classical candidate, only when it is a plausible plaintext.
    if let Some(best) = text.classical.first() {
        let words = best
            .factors
            .iter()
            .find(|(n, _)| n == "common_words")
            .map(|(_, p)| *p)
            .unwrap_or(0);
        if words > 0 {
            out.push(RuleOutcome {
                rule_id: "crypto.classical.candidate",
                category: "crypto",
                kind: "classical_cipher",
                title: format!("Top classical candidate: {}", best.method),
                summary: format!(
                    "Transforming with {} ({}) scored highest on English-likeness. \
                     This is a ranked guess: read the output before trusting it.",
                    best.method,
                    best.parameter.as_deref().unwrap_or("no parameter")
                ),
                severity: Severity::Info,
                confidence: Confidence::Low,
                evidence: vec![EvidenceDraft {
                    evidence_type: EvidenceType::TextMatch,
                    location: EvidenceLocation::Symbol {
                        name: format!("candidate:{}", best.method),
                    },
                    excerpt: Some(best.output.chars().take(200).collect()),
                    raw_ref: None,
                    source: "native.text".into(),
                    detection_quality: DetectionQuality::Heuristic,
                    tool_version: None,
                }],
            });
        }
    }

    if let Some(best) = text.xor.first() {
        let words = best
            .factors
            .iter()
            .find(|(n, _)| n == "common_words")
            .map(|(_, p)| *p)
            .unwrap_or(0);
        if words > 0 {
            out.push(RuleOutcome {
                rule_id: "crypto.xor.candidate",
                category: "crypto",
                kind: "xor",
                title: format!("XOR candidate: {}", best.parameter.as_deref().unwrap_or("")),
                summary: format!(
                    "Applying {} produced the highest-scoring readable text. XOR keys \
                     above one byte are inferred from key-length statistics; verify \
                     against known plaintext.",
                    best.method
                ),
                severity: Severity::Info,
                confidence: Confidence::Low,
                evidence: vec![EvidenceDraft {
                    evidence_type: EvidenceType::TextMatch,
                    location: EvidenceLocation::Symbol {
                        name: format!("candidate:{}", best.method),
                    },
                    excerpt: Some(best.output.chars().take(200).collect()),
                    raw_ref: None,
                    source: "native.text".into(),
                    detection_quality: DetectionQuality::Heuristic,
                    tool_version: None,
                }],
            });
        }
    }

    if !text.hash_hints.is_empty() {
        out.push(RuleOutcome {
            rule_id: "crypto.hash.format",
            category: "crypto",
            kind: "hash",
            title: "Hash-format match".into(),
            summary: format!(
                "The input has the shape of {}: a fixed-length hex digest. This \
                 identifies the likely algorithm from length alone; it says nothing \
                 about the preimage.",
                text.hash_hints
                    .iter()
                    .map(|h| h.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: text
                .hash_hints
                .iter()
                .map(|h| EvidenceDraft {
                    evidence_type: EvidenceType::TextMatch,
                    location: EvidenceLocation::Line { line: 1 },
                    excerpt: Some(h.name.clone()),
                    raw_ref: None,
                    source: "native.text".into(),
                    detection_quality: DetectionQuality::Heuristic,
                    tool_version: None,
                })
                .collect(),
        });
    }
}

/// Rules over structural container/media facts.
fn artifact_rules(facts: &FactBundle, out: &mut Vec<RuleOutcome>) {
    let Some(af) = &facts.artifact else {
        return;
    };

    // Embedded/append candidates: only signatures strong enough to mean
    // something past offset 0. A stray "ustar" or 3-byte JPEG magic inside
    // unrelated data is `Heuristic` and is deliberately NOT surfaced as an
    // embedded payload, which would overstate.
    let embedded: Vec<&crate::analysis::artifact::MagicHit> = af
        .magic_hits
        .iter()
        .filter(|h| !h.at_start && h.quality == DetectionQuality::ExactMagic)
        .collect();
    if !embedded.is_empty() {
        out.push(RuleOutcome {
            rule_id: "forensic.embedded.signature",
            category: "forensics",
            kind: "embedded_payload",
            title: format!("{} embedded signature(s)", embedded.len()),
            summary: format!(
                "Signatures appear past offset 0 ({}). Appended or embedded data is a \
                 common hiding place; inspect the surrounding bytes before extracting.",
                embedded
                    .iter()
                    .take(8)
                    .map(|h| format!("{}@0x{:x}", h.name, h.offset))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            evidence: embedded
                .iter()
                .take(32)
                .map(|h| EvidenceDraft {
                    evidence_type: EvidenceType::ByteRange,
                    location: EvidenceLocation::ByteRange {
                        offset: h.offset,
                        length: 0,
                    },
                    excerpt: Some(h.name.clone()),
                    raw_ref: None,
                    source: "native.artifact".into(),
                    detection_quality: h.quality,
                    tool_version: None,
                })
                .collect(),
        });
    }

    if let Some(zip) = &af.zip {
        let nested: Vec<&crate::analysis::artifact::ZipEntry> =
            zip.iter().filter(|e| e.nested_archive).collect();
        let ratio_bomb = zip.iter().any(|e| {
            e.compressed_size > 0
                && e.uncompressed_size > 50 * 1024 * 1024
                && e.uncompressed_size / e.compressed_size.max(1) > 100
        });
        out.push(RuleOutcome {
            rule_id: "forensic.archive.contents",
            category: "forensics",
            kind: "archive",
            title: format!("Archive lists {n} entries", n = zip.len()),
            summary: format!(
                "The ZIP central directory lists {} entries{}.",
                zip.len(),
                if nested.is_empty() {
                    String::new()
                } else {
                    format!(", {} of them nested archives", nested.len())
                }
            ),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: zip
                .iter()
                .take(64)
                .map(|e| EvidenceDraft {
                    evidence_type: EvidenceType::FileReference,
                    location: EvidenceLocation::RelativePath {
                        path: e.name.clone(),
                    },
                    excerpt: Some(format!(
                        "{} (method {}, {} -> {} bytes)",
                        e.name, e.method, e.compressed_size, e.uncompressed_size
                    )),
                    raw_ref: None,
                    source: "native.artifact".into(),
                    detection_quality: DetectionQuality::ExactMagic,
                    tool_version: None,
                })
                .collect(),
        });
        if ratio_bomb {
            out.push(RuleOutcome {
                rule_id: "forensic.archive.ratio_bomb",
                category: "forensics",
                kind: "decompression_bomb",
                title: "High-compression entry (possible bomb)".into(),
                summary: "An entry has a very high uncompressed:compressed ratio and a \
                          large expanded size. Extraction limits must apply before \
                          decompressing."
                    .into(),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                evidence: zip
                    .iter()
                    .filter(|e| e.uncompressed_size > 50 * 1024 * 1024)
                    .take(8)
                    .map(|e| EvidenceDraft {
                        evidence_type: EvidenceType::FileReference,
                        location: EvidenceLocation::RelativePath {
                            path: e.name.clone(),
                        },
                        excerpt: Some(format!(
                            "{}: {} -> {} bytes",
                            e.name, e.compressed_size, e.uncompressed_size
                        )),
                        raw_ref: None,
                        source: "native.artifact".into(),
                        detection_quality: DetectionQuality::Heuristic,
                        tool_version: None,
                    })
                    .collect(),
            });
        }
    }

    if let Some(png) = &af.png {
        let mut signals = Vec::new();
        if png.has_text_chunks {
            signals.push("tEXt/zTXt chunks");
        }
        if let Some(n) = png.appended_bytes {
            signals.push(if n > 0 { "bytes after IEND" } else { "" });
        }
        let signals: Vec<&str> = signals.into_iter().filter(|s| !s.is_empty()).collect();
        if !signals.is_empty() {
            out.push(RuleOutcome {
                rule_id: "stego.image.png_anomaly",
                category: "stego",
                kind: "image_metadata",
                title: format!(
                    "PNG {}x{} carries {}",
                    png.width,
                    png.height,
                    signals.join(" + ")
                ),
                summary: "PNG structure contains metadata or trailing data worth \
                          inspecting. Its presence is a lead, not proof of hidden \
                          content."
                    .into(),
                severity: Severity::Info,
                confidence: Confidence::Medium,
                evidence: vec![EvidenceDraft {
                    evidence_type: EvidenceType::RuleMatch,
                    location: EvidenceLocation::Symbol {
                        name: "PNG:IEND".into(),
                    },
                    excerpt: Some(signals.join(", ")),
                    raw_ref: None,
                    source: "native.artifact".into(),
                    detection_quality: DetectionQuality::ExactMagic,
                    tool_version: None,
                }],
            });
        }
    }

    if let Some(jpeg) = &af.jpeg
        && (jpeg.has_exif || jpeg.comment.is_some())
    {
        out.push(RuleOutcome {
            rule_id: "forensic.image.metadata",
            category: "forensics",
            kind: "image_metadata",
            title: "JPEG metadata present".into(),
            summary: format!(
                "JPEG has {}{}. Metadata often carries flags or hints.",
                if jpeg.has_exif { "EXIF" } else { "" },
                if jpeg.comment.is_some() {
                    " a comment segment"
                } else {
                    ""
                }
            ),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::RuleMatch,
                location: EvidenceLocation::Symbol {
                    name: "JPEG:APP1/COM".into(),
                },
                excerpt: jpeg.comment.clone(),
                raw_ref: None,
                source: "native.artifact".into(),
                detection_quality: DetectionQuality::ExactMagic,
                tool_version: None,
            }],
        });
    }

    if let Some(gif) = &af.gif
        && gif.has_comment
    {
        out.push(RuleOutcome {
            rule_id: "stego.image.gif_comment",
            category: "stego",
            kind: "image_metadata",
            title: "GIF comment block present".into(),
            summary: "The GIF contains a comment extension, a classic place to hide text.".into(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::RuleMatch,
                location: EvidenceLocation::Symbol {
                    name: "GIF:COMMENT".into(),
                },
                excerpt: None,
                raw_ref: None,
                source: "native.artifact".into(),
                detection_quality: DetectionQuality::ExactMagic,
                tool_version: None,
            }],
        });
    }

    if let Some(pdf) = &af.pdf
        && pdf.has_javascript
    {
        out.push(RuleOutcome {
            rule_id: "forensic.pdf.javascript",
            category: "forensics",
            kind: "active_content",
            title: "PDF contains JavaScript".into(),
            summary: "A /JavaScript action is present. Do not open the PDF in a viewer \
                      that executes scripts to inspect it."
                .into(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::RuleMatch,
                location: EvidenceLocation::Symbol {
                    name: "PDF:/JavaScript".into(),
                },
                excerpt: None,
                raw_ref: None,
                source: "native.artifact".into(),
                detection_quality: DetectionQuality::Heuristic,
                tool_version: None,
            }],
        });
    }

    if let Some(pcap) = &af.pcap
        && pcap.packet_count > 0
    {
        out.push(RuleOutcome {
            rule_id: "forensic.pcap.summary",
            category: "forensics",
            kind: "capture",
            title: format!("Capture: {} packets", pcap.packet_count),
            summary: format!(
                "{} with link type {}. Protocols: {}.",
                pcap.format,
                pcap.link_type,
                pcap.protocols
                    .iter()
                    .take(6)
                    .map(|(p, n)| format!("{p}={n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            severity: Severity::Info,
            confidence: Confidence::High,
            evidence: pcap
                .packets
                .iter()
                .take(32)
                .map(|p| EvidenceDraft {
                    evidence_type: EvidenceType::RuleMatch,
                    location: EvidenceLocation::Line {
                        line: p.index as u64,
                    },
                    excerpt: Some(format!(
                        "{} {} -> {}",
                        p.protocol,
                        p.src.as_deref().unwrap_or("?"),
                        p.dst.as_deref().unwrap_or("?")
                    )),
                    raw_ref: None,
                    source: "native.artifact".into(),
                    detection_quality: DetectionQuality::ExactMagic,
                    tool_version: None,
                })
                .collect(),
        });
    }

    // A signature at offset 0 that is not ELF is worth naming for triage. The
    // confidence follows the signature's own strength: a short ASCII signature
    // ("RIFF", "BZh", "ID3") at offset 0 is a lead, not a confirmed format.
    if let Some(first) = af
        .magic_hits
        .iter()
        .find(|h| h.at_start && h.name != "ELF binary")
    {
        let (confidence, qualifier) = match first.quality {
            DetectionQuality::ExactMagic => (Confidence::High, "Magic match at offset 0"),
            _ => (
                Confidence::Low,
                "Short signature match at offset 0; confirm the container type",
            ),
        };
        out.push(RuleOutcome {
            rule_id: "misc.format.identified",
            category: "misc",
            kind: "format",
            title: format!("Format: {}", first.name),
            summary: format!(
                "{} identifies a possible {}. Entropy {:.2} bits/byte.",
                qualifier, first.name, af.entropy
            ),
            severity: Severity::Info,
            confidence,
            evidence: vec![EvidenceDraft {
                evidence_type: EvidenceType::ByteRange,
                location: EvidenceLocation::ByteRange {
                    offset: 0,
                    length: 0,
                },
                excerpt: Some(first.name.clone()),
                raw_ref: None,
                source: "native.artifact".into(),
                detection_quality: first.quality,
                tool_version: None,
            }],
        });
    }

    metadata_rule(facts, out);
}

/// Surface exiftool metadata as one Info finding, when the adapter produced any.
fn metadata_rule(facts: &FactBundle, out: &mut Vec<RuleOutcome>) {
    let Some(meta) = facts.tool_text.get("forensics.exiftool") else {
        return;
    };
    if meta.trim().is_empty() {
        return;
    }
    let raw_ref = facts.raw_refs.get("forensics.exiftool").cloned();
    let shown: Vec<String> = meta.lines().take(20).map(str::to_string).collect();
    out.push(RuleOutcome {
        rule_id: "forensic.metadata.exiftool",
        category: "forensics",
        kind: "metadata",
        title: "File metadata (exiftool)".into(),
        summary: "ExifTool reported metadata fields. These are observations: a GPS \
                  tag, author, or comment can hint at a challenge's origin or hide a \
                  clue, but presence alone is not proof of hidden content."
            .into(),
        severity: Severity::Info,
        confidence: Confidence::Medium,
        evidence: vec![EvidenceDraft {
            evidence_type: EvidenceType::ToolOutputLine,
            location: EvidenceLocation::RelativePath {
                path: "exiftool".into(),
            },
            excerpt: Some(shown.join("\n")),
            raw_ref,
            source: "forensics.exiftool".into(),
            detection_quality: DetectionQuality::ToolReported,
            tool_version: None,
        }],
    });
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
