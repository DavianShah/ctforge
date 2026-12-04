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
