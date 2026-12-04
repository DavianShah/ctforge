# Implementation Tasks

Task status legend: `[ ]` not started, `[-]` in progress, `[x]` done and verified. These checkboxes are intentionally empty in the planning baseline.

## Phase 0 — Repository bootstrap

- [x] **T000** Inspect existing repository, choose final package/binary name, record current baseline and create initial ADR if needed.
  - Acceptance: repo structure and constraints documented; no existing user code overwritten.
- [x] **T001** Create Cargo workspace using Rust 2024 edition and stable toolchain.
  - Acceptance: `cargo check --workspace` passes on supported Linux.
- [x] **T002** Add CI/local quality commands for fmt, check, test, clippy.
  - Acceptance: CI runs on a clean checkout without challenge-specific external tools.
- [x] **T003** Add root `AGENTS.md`, documentation index and package documentation.
  - Acceptance: coding agent entry points are clear and docs cross-links resolve.

## Phase 1 — Domain and workspace foundation

- [x] **T010** Define domain IDs, enums, typed error categories and schema versions.
  - Acceptance: pure unit tests for validation and serialization.
- [x] **T011** Implement workspace initialization and manifest validation.
  - Acceptance: init creates documented layout; malformed/unsupported manifest fails with actionable error.
- [x] **T012** Implement atomic JSON read/write and path containment checks.
  - Acceptance: traversal and escaping symlink tests pass.
- [x] **T013** Implement challenge add/list/show.
  - Acceptance: input is copied by default, not modified, hashed and recorded.
- [x] **T014** Implement artifact list/show/verify and provenance fields.
  - Acceptance: hash mismatch is detected and reported.

## Phase 2 — CLI and process runtime

- [x] **T020** Define Clap command tree and global output conventions.
  - Acceptance: help text, invalid input and exit codes match CLI spec.
- [x] **T021** Implement central process supervisor.
  - Acceptance: args are passed literally; timeout, capture caps, cancellation, exit status and logs work.
- [x] **T022** Implement structured logging and JSON output separation.
  - Acceptance: JSON stdout stays parseable; logs go to stderr/files.
- [x] **T023** Implement tool executable resolver and version probe abstraction.
  - Acceptance: available/missing/misconfigured/version-unsupported states distinguished.
- [x] **T024** Add fake-process integration test harness.
  - Acceptance: no test requires a real external analyzer.

## Phase 3 — Fingerprinting and findings

- [x] **T030** Implement streaming SHA-256 and bounded file metadata collection.
  - Acceptance: large file tests do not read entire file into memory.
- [x] **T031** Implement native signature checks for a small initial format set.
  - Acceptance: exact signatures and truncated/ambiguous/unknown cases covered.
- [x] **T032** Add optional `file` adapter and parser.
  - Acceptance: raw output preserved and parser version/limitations documented.
- [x] **T033** Define normalized Finding and Evidence entities.
  - Acceptance: every finding validates evidence references.
- [x] **T034** Implement findings list/show and severity/confidence vocabulary.
  - Acceptance: no finding is emitted without provenance/evidence.

## Phase 4 — Workflow engine

- [x] **T040** Define versioned workflow/task schema.
  - Acceptance: unknown adapters/refs/conditions rejected before run.
- [x] **T041** Implement DAG validation and deterministic planning.
  - Acceptance: cycle and dependency tests pass.
- [x] **T042** Implement bounded scheduler and per-adapter concurrency.
  - Acceptance: synthetic workflow never exceeds configured process limit.
- [x] **T043** Implement partial failure, skip semantics and cancellation recovery.
  - Acceptance: independent branches complete when an optional task fails.
- [x] **T044** Implement dry-run plan output.
  - Acceptance: exact executable and argument arrays shown; no child command invoked.

## Phase 5 — First static ELF workflow

- [x] **T050** Implement ELF fingerprint facts and architecture metadata.
  - Acceptance: test fixtures cover 32/64-bit, endianness, invalid/truncated ELF.
- [x] **T051** Add `strings` adapter.
  - Acceptance: bounded output, path-with-spaces, non-zero and parser errors covered.
- [x] **T052** Add `readelf` adapter for headers/sections/symbols.
  - Acceptance: supported versions tested; raw output preserved.
- [x] **T053** Add `checksec` adapter with implementation/version detection.
  - Acceptance: unknown implementation is reported unsupported, not misparsed.
- [x] **T054** Define `reverse.elf-triage` workflow profile.
  - Acceptance: dry-run is deterministic and missing tools are shown.
- [x] **T055** Add Ghidra Headless adapter detection and invocation builder.
  - Acceptance: unit tests for invocation, timeout, version, unique project path.
- [x] **T056** Write Ghidra post-script to export versioned JSON.
  - Acceptance: fixture validates program metadata/function records; script hash recorded.
- [x] **T057** Add optional Ghidra integration test.
  - Acceptance: runs only when an explicit Ghidra path is configured.

## Phase 6 — Reporting and hardening

- [x] **T060** Implement Markdown report from persisted records.
  - Acceptance: report generation does not execute tools.
- [x] **T061** Implement versioned JSON report.
  - Acceptance: JSON validates against fixture/schema and includes execution failures.
- [x] **T062** Add terminal-output sanitization and safe excerpts.
  - Acceptance: escape-sequence/log-injection tests pass.
- [x] **T063** Add workspace recovery and corruption diagnostics.
  - Acceptance: partial run after interruption remains inspectable.
- [x] **T064** Add cache only for deterministic static adapters.
  - Acceptance: complete cache key invalidates on file/tool/parser/config changes.
- [x] **T065** Conduct security review and release checklist.
  - Acceptance: all P0 security gates pass.

## Phase 7 — MVP release

- [x] **T070** Complete clean Linux installation/build documentation.
- [x] **T071** Run end-to-end workflow against synthetic ELF fixture.
- [x] **T072** Record baseline performance and resource behavior.
- [-] **T073** Tag first MVP release after Definition of Done passes.
- [x] **T074** Interactive REPL mode (banner, module/workspace context, line
  editing, meta-commands) over the same dispatcher.
  - Acceptance: bare `ctforge` on a TTY opens the REPL; non-TTY prints usage and
    exits 2 without blocking; commands reuse `app::run`; only implemented modules
    advertised; quoted paths and workspace switching work; one-shot CLI unchanged.

## Phase 8 — v0.2.0 PWN & Reverse intelligence

- [x] **T080** Native ELF analysis (`analysis::elf`): ELF32/64, both endians,
  protections, imports, exports, PLT/GOT, relocations, sections; typed errors,
  bounded reads, no new dependency (ADR-014).
  - Acceptance: typed errors on truncation/invalid class/endian; 8 real binaries
    match checksec; every truncation point errors cleanly.
- [x] **T081** Single adapter registry; dry-run uses the adapter's own `plan()`
  (ADR-016). Fixes the checksec argv drift and the Ghidra-input-path defect.
  - Acceptance: planned argv equals executed argv; `plan()` has no side effects.
- [x] **T082** Deterministic rule layer with typed evidence (ADR-015).
  - Acceptance: every outcome has a rule id and ≥1 evidence item; ordering
    deterministic; no exploitability claims.
- [x] **T083** PWN profiles `pwn.elf-triage` / `pwn.elf-deep`; reverse
  `reverse.elf-deep`; profile names honoured by `plan`/`run` (previously
  discarded).
  - Acceptance: unknown profile is a typed error listing known ids; triage runs
    with no external tools.
- [x] **T084** Ghidra launcher discovery (`analyzeHeadless` vs `pyghidraRun`),
  export parsing and validation, run-directory products (ADR-017).
  - Acceptance: real Ghidra 12.1.2 end-to-end produces a schema-valid export and
    findings; absent Ghidra degrades to a skip.
- [x] **T085** checksec prefers `--format=json`; columnar text is reported
  unrecognized rather than misparsed; ANSI stripped.
  - Acceptance: real v2.6.0 JSON parses; columnar text never produces values.
- [x] **T086** REPL registers `pwn` as available; `profiles` lists all four.
- [x] **T087** Real-challenge validation on eight local binaries, with an honest
  provenance limit; determinism verified (`real-challenge-validation/`).
- [x] **T088** Security and integration review; P1/P2 findings fixed and
  regression-tested.
  - Acceptance: Ghidra script is exe-relative only; ELF parser bounded under
    crafted overlapping sections; checked offset arithmetic; export size cap. All
    covered by tests.

## Post-MVP backlog

- [ ] **T100** Artifact relationship graph and recursive extraction with quotas.
- [ ] **T101** Deterministic rule-pack system and rule pack validation.
- [ ] **T102** Forensics profile: ExifTool, Binwalk, YARA, PCAP/tshark.
- [ ] **T103** Crypto profile: encodings, classical ciphers, frequency analysis, hash identification and local solvers.
- [-] **T104** PWN profile — static triage/deep delivered in v0.2.0 (T083);
  dynamic steps (GDB/pwntools, cyclic offsets, ROPgadget) remain backlog.
- [ ] **T105** Steganography and audio/image helpers.
- [ ] **T106** Web challenge profile with explicit endpoint scope and no broad scanning.
- [ ] **T107** Mobile and Hardware profiles.
- [ ] **T108** Optional Ratatui TUI.
- [ ] **T109** External plugin process protocol and SDK.
- [ ] **T110** SQLite evaluation if filesystem indexing becomes a bottleneck.
- [ ] **T111** Dynamic local sandbox backend.
- [ ] **T112** Scoped remote challenge session manager.
- [ ] **T113** Advanced deterministic solvers (Z3, symbolic execution, fuzzing integrations).

## Task execution policy

- Do tasks in dependency order; do not jump to T055 before runtime and workflow contracts exist.
- One task may be split into small subtasks, but keep its acceptance criteria intact.
- Update a checkbox only after tests pass.
- Any scope change requires an ADR and PRD/roadmap update.
- The owner may reprioritize for deadline, but must preserve the security and evidence foundations.

## Recommended critical path

T000–T003 → T010–T014 → T020–T024 → T030–T034 → T040–T044 → T050–T057 → T060–T065 → T070–T073.

For a tight deadline, defer Ratatui, plugin SDK, database, remote workflows, and advanced solver integrations.
