# Architecture Decision Records (ADRs)

This file records baseline decisions. New decisions should be appended with date, status and supersedes links. Do not silently rewrite the rationale of an accepted decision.

## ADR-001 — Rust is the orchestration/control plane

- Status: Accepted
- Context: The project needs a fast, reliable CLI without rewriting mature CTF analyzers.
- Decision: Rust owns CLI, workspace, tool registry, workflow planning/scheduling, process supervision, evidence normalization and reporting. Specialist tools remain external.
- Consequences: Adapter interfaces and subprocess safety are foundational. Rust is not required to implement the same algorithms as Ghidra/Binwalk/GDB.

## ADR-002 — Product is AI-free

- Status: Accepted
- Context: The user intends to use the product in CTF competitions where AI may be prohibited.
- Decision: No LLM, generative AI, model API, remote inference or AI-backed feature is included in product scope.
- Consequences: Analysis uses deterministic scripts, heuristics, signatures, algorithms, rules and external non-AI tools. Do not add AI dependencies.

## ADR-003 — Linux-first MVP

- Status: Accepted
- Context: Initial user environment is Linux/Kali and time is constrained.
- Decision: Prioritize Linux x86_64. Keep platform-specific process handling isolated.
- Consequences: Other operating systems may be added later; do not claim support until tested.

## ADR-004 — File-based JSON workspace for MVP

- Status: Accepted
- Context: A database adds migration/operational complexity before relationships and scale require it.
- Decision: Use versioned JSON and raw files with atomic writes for MVP.
- Consequences: Design IDs and references carefully; evaluate SQLite only when supported by evidence.

## ADR-005 — Static analysis by default

- Status: Accepted
- Context: Challenge files are untrusted and should not be executed accidentally.
- Decision: `inspect`, `plan`, and default `run` perform static analysis only. Dynamic local execution and remote actions are separate authorization-gated capabilities.
- Consequences: Some workflows require manual user action; safe defaults take precedence over one-command convenience.

## ADR-006 — Ghidra Headless is an optional external adapter

- Status: Accepted
- Context: Ghidra provides headless project creation/import, analysis and scripting. It should not become a hard dependency for every user.
- Decision: Invoke `analyzeHeadless` as an external process and use custom scripts to export versioned structured data.
- Consequences: Detect installation/version; isolate project directories; cap concurrency/time; preserve logs; test without requiring Ghidra in CI.

## ADR-007 — Bounded process orchestration

- Status: Accepted
- Context: Workflows may invoke memory-heavy tools and process untrusted files.
- Decision: Centralize subprocess handling, argument vectors, timeouts, output caps, cancellation and bounded concurrency.
- Consequences: Adapters return invocation plans rather than spawning processes themselves.

## ADR-008 — Findings are evidence-backed observations

- Status: Accepted
- Context: Tool output is often heuristic and may contain false positives.
- Decision: Findings must have provenance and evidence. Severity and confidence are distinct. Findings must not overstate what a detector proved.
- Consequences: The report may show candidates and limitations instead of definitive conclusions.

## ADR-009 — TUI is not MVP-critical

- Status: Accepted
- Context: Deadline is constrained and functional workflows matter more than interface polish.
- Decision: Start with CLI commands and stable application services. Ratatui TUI is post-MVP.
- Consequences: Keep presentation separated so TUI can be added without rewriting use cases.

## ADR-010 — Plugins are deferred

- Status: Accepted
- Context: A plugin SDK can introduce security, compatibility and support burden.
- Decision: MVP uses built-in adapters. Future plugins run out-of-process over a versioned protocol.
- Consequences: No dynamic library loading or automatic plugin downloads.

## ADR-011 — No automatic tool installation

- Status: Accepted
- Context: Silent installation can violate distro packaging assumptions, consume bandwidth, change system state and licensing terms.
- Decision: CTFORGE detects tools and gives installation guidance, but does not install/update them.
- Consequences: Missing adapters are gracefully skipped and documented.

## ADR-012 — Initial package and binary name is `ctforge`

- Date: 2026-12-04
- Status: Accepted
- Context: T000 requires choosing the final package/binary name. The working name `CTFORGE` was flagged in `README.md` as provisional pending owner confirmation. The repository at T000 contains only the `ctforge-docs/` planning package (no source, no git history, no Cargo manifest), so the name choice carries no migration cost yet.
- Decision: Use `ctforge` (lowercase) as the Cargo package name and the single user-facing binary name, matching the command tree in `04-cli-specification.md` (`ctforge init`, `ctforge run`, ...). Begin as one binary crate named `ctforge` with internal modules mirroring the documented boundaries (`cli`, `domain`, `application`, `orchestrator`, `runtime`, `storage`, `fingerprint`, `adapters`, `reporting`), splitting into `ctforge-*` workspace crates only when a boundary becomes hard to keep testable in one crate.
- Alternatives considered:
  - Keep `CTFORGE` uppercase — invalid for a crate/binary name and awkward on case-sensitive filesystems.
  - Bootstrap directly as a nine-crate `ctforge-*` workspace — rejected for T000; ADR-001/`02-architecture-design.md` §3 permit a single crate with module boundaries first, and the smaller slice reaches a working vertical build sooner.
  - Different product name — not chosen; owner may still rebrand via a superseding ADR before first release.
- Consequences: Module boundaries must be enforced by review/lint until crates split, since the compiler will not stop a `cli` -> `orchestrator` shortcut inside one crate. Dependency direction in `02-architecture-design.md` §4 stays the reference even while un-enforced by Cargo.
- Security impact: None. No behavior depends on the name yet.
- Migration/compatibility impact: Renaming later (rebrand) means one `Cargo.toml` edit plus docs; no persisted data exists at T000.
- Supersedes: none.

## ADR-013 — Interactive REPL is a presentation layer over the same dispatcher

- Date: 2026-12-04
- Status: Accepted
- Context: Users want an interactive terminal experience (banner, prompt,
  module context) like traditional cyber CLI frameworks, without forking the
  command logic or breaking the one-shot CLI. ADR-009 deferred a full TUI; a
  line-oriented REPL is a smaller, safer subset.
- Decision: Add an interactive REPL (`src/repl`) launched by a bare `ctforge` on
  an interactive stdin. It tokenizes input (quote-aware, no shell), parses into
  the **same** `cli::Cli`, and calls the **same** `app::run`. Meta-commands
  (`modules`, `use`, `back`, `workspace`, `profiles`, `clear`, `exit`) only
  mutate session context (prompt module, injected `-w` workspace). Line editing
  and history use `rustyline` (established, narrow feature set); no heavy TUI.
- Alternatives considered:
  - Duplicate command logic in the REPL — rejected (would drift from the CLI).
  - Ratatui full-screen TUI — rejected for MVP weight; ADR-009 still governs.
  - Blocks with custom terminal handling — rejected in favor of `rustyline`.
- Consequences: Two entry paths (one-shot, interactive) share one dispatcher.
  Non-TTY bare invocation must not block: it prints usage and exits 2.
  Interactive-only context (module/workspace) is presentation state, not domain
  state, and is not persisted.
- Security impact: REPL input is never shell-interpreted; every dispatched
  command preserves argument-vector execution, workspace containment, and the
  no-execute/no-network defaults.
- Migration/compatibility impact: One-shot usage is unchanged; the only change
  is that bare `ctforge` on a TTY now opens the REPL instead of printing usage.
- Supersedes: none (refines ADR-009 for the CLI subset).

## ADR template

```text
## ADR-NNN — <title>
- Date: YYYY-MM-DD
- Status: Proposed / Accepted / Rejected / Superseded
- Context:
- Decision:
- Alternatives considered:
- Consequences:
- Security impact:
- Migration/compatibility impact:
- Supersedes: (optional)
```

## ADR-014 — Native ELF fact extraction

- Date: 2026-12-04
- Status: Accepted
- Context: v0.2.0 must report protections, imports, PLT/GOT and structure without
  requiring external tools, and must work on a bare host. `checksec`/`readelf`
  output formats vary between implementations and versions, and checksec's text
  mode misattributed columns (observed: `RELRO=\x1b[m \x1b[32mcanary`).
- Decision: Parse ELF natively in `analysis::elf` — a bounded, bounds-checked,
  dependency-free reader for ELF32/ELF64 in both byte orders. It reads only the
  fixed header, program headers, section headers, `.dynamic`, `.dynsym` and
  relocations, with hard caps (`MAX_ELF_BYTES` 256 MiB, bounded phnum/shnum/
  symbol/relocation counts) and typed `AnalysisError`. External tools remain
  corroboration; native facts take precedence for these fields.
- Alternatives considered:
  - Depend on `object`/`goblin` — rejected for v0.2.0: the needed field set is
    fixed and small, and a new dependency must be justified (09-development-rules
    §10). Revisit only if ELF scope grows substantially.
  - Parse only `readelf` output — rejected: version-dependent, needs the tool
    installed, and text parsing is exactly the fragility the docs forbid.
- Consequences: Scope is deliberately finite (no disassembly). Unknown machines
  and ELF class/endian values are typed errors, not guesses. Every future fact
  must be added to the parser with a fixture.
- Security impact: The parser processes untrusted binaries in-process. All reads
  go through a single bounds-checked `Reader`; tests cover every truncation
  point, lying counts, and invalid class/endian. No `unsafe`, no panics.
- Migration/compatibility impact: None; additive module, no schema change.
- Supersedes: none.

## ADR-015 — Deterministic built-in rules, evidence-backed

- Date: 2026-12-04
- Status: Accepted
- Context: Findings were placeholder `"<task> output"` observations with no rule,
  no rationale, and no typed evidence. v0.2.0 needs real PWN/RE findings that do
  not overstate.
- Decision: A typed rule layer (`rules.rs`) consumes a `FactBundle` (native ELF
  facts, tool text, Ghidra export) and emits `RuleOutcome`s with a stable
  `rule_id`, severity, confidence and typed `EvidenceDraft`s. Rules are Rust
  functions plus static tables — no rule-pack format, no eval, no dynamic code.
  Ordering is deterministic (rule id, then title). Confidence is a documented
  vocabulary: `High` = structural fact read from the binary, `Medium` = external
  tool / literal string match, `Low` = weak heuristic.
- Alternatives considered:
  - Versioned JSON rule packs (T101) — deferred; a pack format implies a
    validator, versioning and a loader whose security surface is not justified
    yet. The typed layer can materialise into packs later.
  - Emitting findings per tool output — rejected; it produced no intelligence
    (see ADR-008).
- Consequences: Adding a rule is a code change with tests. Rule text must state
  what was observed and what would still be required before calling something
  exploitable; several rules' summaries explicitly say "not proof".
- Security impact: No untrusted rule input; excerpts are capped at
  `MAX_EXCERPT_CHARS`; evidence always names its source and detection quality.
- Migration/compatibility impact: `findings.json` keeps schema v1; `rule_id` was
  already optional and now populated. Existing workspaces remain readable.
- Supersedes: none.

## ADR-016 — Single adapter registry; profiles are honoured

- Date: 2026-12-04
- Status: Accepted
- Context: Three defects found in audit: (a) `workflow/planner.rs` kept a second
  adapter→argv table that had already drifted from the real adapters (checksec
  `--file <path>` vs the real `--file=<path>`), so dry-run lied; (b)
  `app::run` discarded `--profile`, so a user selecting pwn silently got ELF
  triage; (c) adapter construction was a hardcoded match in `run.rs`.
- Decision: One registry (`adapters::registry::adapter_for`) constructs every
  adapter from an `AdapterContext` (run dir, Ghidra script). Dry-run calls the
  adapter's own `plan()`. `profiles::resolve` is the only profile name resolver
  and returns a `ProfileSpec` (workflow + concurrency) threaded from `app` into
  `run`.
- Alternatives considered: Keep the planner table and add a test — rejected; the
  drift class would recur with every adapter.
- Consequences: Dry-run and execution cannot disagree. Unknown profiles are a
  typed error listing known ids. `--jobs` validates non-zero.
- Security impact: None negative; the single spawn point is unchanged.
- Migration/compatibility impact: `build_plan` and `run_static_workflow` gained a
  profile/cwd parameter (internal API). No persisted-format change.
- Supersedes: the argv-table portion of T044.

## ADR-017 — Ghidra launcher strategy and run-directory products

- Date: 2026-12-04
- Status: Accepted
- Context: Real-Ghidra validation in this session showed stock `analyzeHeadless`
  on Ghidra 12.1.2 has no Jython, so a `.py` post-script fails with "Ghidra was
  not started with PyGhidra". `support/pyghidraRun --headless` works and produced
  a schema-valid export. The adapter also wrote project directories next to the
  *input* (inside immutable `challenges/<id>/inputs/`) and created them during
  `plan()`, breaking dry-run purity.
- Decision: The adapter discovers both launchers and prefers `pyghidraRun` when a
  Python post-script is configured. `plan()` is side-effect free; project and
  export directories come from the run directory and are created by the executor.
  `read_export` parses and validates the output against the Rust schema.
- Alternatives considered: Require Jython (Ghidra ≤11) — rejected; would exclude
  current Ghidra. Bundle a Jython — rejected (no redistribution, ADR-011).
- Consequences: Ghidra remains optional; a missing launcher or missing `pyghidra`
  module degrades to `skipped_tool_missing`. Version support is documented as
  "11.4.2 (Jython) and 12.1.2 (PyGhidra)" — both validated in this environment.
- Security impact: Launcher is resolved by explicit path or `$GHIDRA_HOME`
  only; argv is built as separate elements; no shell; child env stays empty
  except what the caller supplies.
- Migration/compatibility impact: `GhidraAdapter` gained fields; `export_path`
  and `project_location` no longer take the input path. Export schema unchanged.
- Supersedes: parts of T055 (invocation shape).

## ADR-018 — Shared bounded category analysis and universal triage

- Date: 2026-12-04
- Status: Accepted
- Context: v0.3.0 adds Crypto, Forensics, Steganography and Misc. These
  categories are mostly *native* (encoding detection, container structure,
  entropy, archive listing, capture summaries) and must work on a
  resource-constrained laptop without unbounded reads, extraction or fuzzing.
  PWN/Reverse already have a native ELF path (ADR-014) and a typed rule layer
  (ADR-015). The risk is four parallel implementations that each read whole
  files and each invent their own scoring.
- Decision: One bounded analysis layer under `analysis`:
  - `limits` — a single set of caps (`MAX_CATEGORY_BYTES` 8 MiB prefix,
    string/entropy/zip/pcap/magic caps, `MAX_XOR_KEY_LEN` 32).
  - `text` — encoding, classical-cipher (Caesar/ROT/Atbash), single- and
    repeating-key XOR, hash-format and index-of-coincidence facts, with a
    `Budget` (candidate cap, key cap, cancellation flag) and explainable
    `(reason, points)` score factors.
  - `artifact` — magic scan, entropy profile, ZIP central directory, PNG/GIF/
    JPEG/WAV/PDF structure, classic-PCAP packet summaries. No extraction, no
    decompression, no writes.
  - `triage` — deterministic multi-category scoring over those facts; several
    categories may be recommended together and a result is always labelled a
    lead, never a confirmed classification.
  `run` and the `triage` command share `analysis::category_facts`, so they
  cannot diverge. Findings for the new categories flow through the existing
  `rules.rs`/`FactBundle`/`materialize` pipeline (schema v1 unchanged). New
  profiles (`crypto.text-triage`, `forensic.artifact-triage`,
  `stego.artifact-triage`, `misc.artifact-triage`) are native-only DAGs with an
  optional `identify` step, resolved through the single profile resolver.
- Alternatives considered:
  - Per-category crates — rejected: no boundary is hard to test yet, and
    splitting early duplicates the limits/evidence plumbing (ADR-012).
  - Driving external tools (binwalk, exiftool, zsteg, tshark) as the primary
    path — rejected for v0.3.0 P0: those tools are absent on this host and the
    categories must work offline and without them. Native facts first; external
    adapters remain additive later.
  - Unbounded brute force / extraction — rejected by the resource-safety policy.
- Consequences: Analysis is deterministic and bounded; a malformed artifact
  yields typed facts plus warnings, never a panic. Adding a heuristic means a
  code change with a unit test. Web/OSINT/Hardware stay deferred and
  unreferenced by the new profiles.
- Security impact: Untrusted files are read in-process with hard prefix caps and
  every length is bounds-checked; no `unsafe`; no child process is spawned by
  these modules; no network. Candidate outputs are clipped before storage and
  findings cite byte ranges, paths or symbols.
- Migration/compatibility impact: Additive. `FactBundle` gained `text` and
  `artifact` (`Option`, defaulted to `None`), so older callers and tests compile
  with `..Default` or explicit `None`. Persisted findings keep schema v1.
- Supersedes: none.
