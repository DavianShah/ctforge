# Phase 1 — Architectural Contracts (v0.2.0)

Interfaces frozen before implementation. All were derived from the existing code,
not invented; the independent architecture audit (Agent 01) and the source were
the inputs.

## 1. Native ELF analysis → rules

```rust
// analysis::facts
pub struct ElfFacts {
    arch, bits, endian, elf_type, entry, pie,
    nx: Option<bool>,            // None when PT_GNU_STACK is absent
    relro: Relro,                // None | Partial | Full | Unknown
    canary, fortify_imports, statically_linked, interpreter,
    imports: Vec<ImportFact>, exports: Vec<SymbolFact>,
    plt/got/got_plt: Option<SectionFact>,
    relocations: Vec<RelocationFact>, sections: Vec<SectionFact>,
    warnings: Vec<String>,
}
pub fn analyze_path(path) -> Result<ElfFacts, AnalysisError>
pub fn analyze_bytes(bytes) -> Result<ElfFacts, AnalysisError>  // pure, testable
```

Contract: pure data, serde, no I/O in `facts`; `elf` reads at most
`MAX_ELF_BYTES`. Every failure is a typed `AnalysisError`. `None` means "the
file does not say", never "assume unsafe/absent".

## 2. Facts → findings

```rust
pub struct FactBundle { elf: Option<ElfFacts>, tool_text, raw_refs,
                        ghidra: Option<GhidraExport>, ghidra_ref }
pub struct RuleOutcome { rule_id, category, kind, title, summary,
                         severity, confidence, evidence: Vec<EvidenceDraft> }
pub struct EvidenceDraft { evidence_type, location, excerpt, raw_ref,
                           source, detection_quality }
pub fn evaluate(&FactBundle) -> Vec<RuleOutcome>       // deterministic
pub fn materialize(outcomes, RunId, ChallengeId, ArtifactId)
    -> (Vec<Finding>, Vec<Evidence>)
```

Contract: a finding must cite ≥1 evidence item; evidence must name a `source`
and `detection_quality`; ordering is `(rule_id, title)`; `created_at` is set
only at materialisation.

## 3. Adapter registry

```rust
pub struct AdapterContext { cwd: PathBuf, ghidra_script: Option<PathBuf> }
pub fn adapter_for(id: &str, ctx: &AdapterContext) -> Option<Box<dyn ToolAdapter + Send>>
pub const ADAPTER_IDS: &[&str]
```

Contract: the planner and the executor both resolve through here; `plan()` is
side-effect free; every adapter id in `ADAPTER_IDS` must construct.

## 4. Profiles

```rust
pub struct ProfileSpec { workflow: Workflow, max_concurrency: usize }
pub fn resolve(name: Option<&str>) -> Result<ProfileSpec, StorageError>
pub fn effective_concurrency(requested, ceiling) -> usize
pub fn profile_ids() -> &'static [&'static str]
```

Ids: `reverse.elf-triage` (default), `reverse.elf-deep`, `pwn.elf-triage`,
`pwn.elf-deep`. Unknown names are typed errors listing known ids. Concurrency can
be lowered but never raised above the profile ceiling.

## 5. Run pipeline and persisted shape

```
challenge → native analysis → schedule(profile) → collect tool facts
          → read Ghidra export → rules::evaluate → materialize → persist
```

`run.json` (schema v1) gains two backward-compatible fields:
`native_analysis` (string) and `findings` (count). Existing fields unchanged.
`findings.json` unchanged (schema v1); `rule_id` was already optional and is now
populated.

## 6. Ghidra

```rust
pub enum GhidraLauncher { AnalyzeHeadless, PyGhidraRun }
pub struct GhidraInstall { launcher, executable, version, python_scripts }
GhidraAdapter::resolve_install() -> Option<GhidraInstall>
GhidraAdapter::read_export() -> Result<Option<GhidraExport>, String>
```

Contract: launcher precedence `pyghidraRun` (when a Python script is configured)
then `analyzeHeadless`; project/export directories live under the run directory;
export is validated against the existing `GhidraExport` v1 schema (unchanged).

## Deferred (explicitly)

- `task:<key>:<output>` chains in the scheduler (Ghidra runs as a leaf task).
- Rule packs as data (T101).
- ROP gadget discovery.
- Cache wiring (unchanged from v0.1, still unused by the run path).
