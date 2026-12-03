# Product Requirements Document (PRD)

- Product: CTFORGE (working name)
- Document status: Draft baseline for MVP implementation
- Product type: Local-first CTF reconnaissance and analysis orchestrator
- Primary interface: Rust CLI
- AI policy: No AI/LLM capabilities, now or in planned product scope

## 1. Product summary

CTFORGE helps CTF players perform repeatable reconnaissance and first-pass analysis of challenge artifacts. It identifies artifacts, checks available tools, builds a deterministic analysis plan, invokes specialist tools through controlled adapters, collects evidence and findings, and produces reports. Rust provides the CLI, workspace, tool registry, process lifecycle, scheduling, result normalization, and reporting pipeline. Existing specialist tools remain responsible for domain-specific analysis.

CTFORGE is an assistant for the player's workflow, not a replacement for the player's reasoning. It may automate deterministic steps and known patterns. It must not claim that arbitrary challenges can be solved automatically.

## 2. Problem statement

CTF players commonly repeat initial steps across tools and categories: identify file types, inspect metadata, check binary protections, extract strings, inspect archive contents, run decompilers, preserve outputs, and correlate clues. Existing tools are powerful but fragmented. A weak wrapper can add fragility through unchecked dependencies, brittle output parsing, shell injection, lost evidence, or one failed tool aborting the entire analysis.

CTFORGE addresses the orchestration and evidence-management problem without reimplementing mature tools.

## 3. Target users

### Primary
- Individual CTF players using Linux (especially Kali, Ubuntu, Debian-based systems).
- Beginner-to-intermediate players who know basic CLI usage but want a consistent reconnaissance workflow.
- Experienced players who want repeatable triage and organized evidence.

### Secondary
- CTF teams sharing local workflow conventions.
- Developers who want to write deterministic tool adapters or rule packs.

### Not a target for MVP
- Enterprise security operations or production penetration-testing management.
- Unscoped internet reconnaissance.
- A replacement for Ghidra, GDB, Wireshark, Burp Suite, or other specialist applications.

## 4. Product goals

1. Provide one consistent CLI for challenge workspace and analysis operations.
2. Reduce repeated manual setup and repetitive initial triage.
3. Detect artifact types and recommend relevant installed tools.
4. Execute independent analysis tasks safely and with bounded resource use.
5. Preserve raw output and normalize findings into a common evidence model.
6. Continue independent workflow branches when one optional tool fails.
7. Make every result reproducible from artifact hash, tool version, arguments, and workflow version.
8. Work offline for local-file workflows after tools are installed.
9. Support an AI-free workflow that is acceptable in competitions where AI is prohibited.

## 5. Non-goals

- No AI, LLM, generative model, API inference, or AI-based plugin.
- No guaranteed autonomous flag solving.
- No automatic exploitation of challenge binaries or remote services.
- No arbitrary network scanning, target discovery, stealth, persistence, or out-of-scope activity.
- No reimplementation of Ghidra, GDB, Binwalk, ExifTool, YARA, Wireshark, or other mature tools.
- No large plugin marketplace or remote plugin download in MVP.
- No graphical desktop application in MVP.
- No automatic flag submission to competition platforms.
- No telemetry or cloud account requirement.

## 6. MVP definition

### 6.1 Platform
- Linux x86_64 first; other Linux architectures are best-effort until explicitly tested.
- Rust Edition 2024.
- Terminal environment with UTF-8 support recommended.
- No root privileges required for ordinary file-based analysis.

### 6.2 First release scope

**Core platform**
- Initialize/open a project workspace.
- Add challenge artifacts without modifying originals.
- Record SHA-256, size, path, and fingerprint results.
- List and inspect challenges/artifacts.
- Detect installed tools and versions.
- Run a dry-run plan before execution.
- Execute a bounded DAG of tasks with status tracking.
- Capture stdout/stderr to files and preserve exit status, duration, timeout, and truncation metadata.
- Normalize findings and evidence.
- Export Markdown and JSON reports.

**Initial analyzers/workflows**
- General file triage: `file`, SHA-256, basic metadata, strings where available.
- ELF triage: `file`, `readelf`, `checksec` when present, `strings`, symbol/section metadata.
- Optional Ghidra Headless analysis and a versioned custom post-script to export functions and pseudocode metadata.
- Basic static-only archive/file inspection where a safe tool adapter is available.

MVP adapters are optional integrations. Missing tools must be reported as `unavailable` and must not crash the application.

### 6.3 MVP CLI use cases
- `ctforge init`
- `ctforge challenge add`
- `ctforge challenge list/show`
- `ctforge inspect`
- `ctforge tools list/check`
- `ctforge plan`
- `ctforge run --dry-run`
- `ctforge run`
- `ctforge findings list/show`
- `ctforge report`

See `04-cli-specification.md` for exact syntax.

## 7. Functional requirements

Priority: P0 = must ship in MVP, P1 = next milestone, P2 = later.

| ID | Priority | Requirement | Acceptance summary |
|---|---:|---|---|
| FR-001 | P0 | Workspace initialization | Creates documented directory structure and versioned manifest |
| FR-002 | P0 | Challenge management | Add/list/show challenges with stable IDs |
| FR-003 | P0 | Artifact intake | Copies or safely references input; never overwrites original |
| FR-004 | P0 | Fingerprinting | Reports detected type, MIME when known, size, hash, and uncertainty |
| FR-005 | P0 | Tool registry | Lists adapters, executable paths, availability, and versions |
| FR-006 | P0 | Plan generation | Produces deterministic plan from artifact facts and installed tools |
| FR-007 | P0 | Dry run | Shows every planned task and exact argument vector without executing |
| FR-008 | P0 | Process supervision | Timeout, cancellation, output cap, exit-code tracking, cleanup |
| FR-009 | P0 | Workflow execution | Runs dependency-aware tasks with bounded concurrency |
| FR-010 | P0 | Partial failure | Independent steps continue; dependent steps are skipped with reason |
| FR-011 | P0 | Evidence collection | Stores raw output and stable references to source and execution |
| FR-012 | P0 | Findings model | Normalized findings with category, severity, confidence, evidence |
| FR-013 | P0 | Reporting | Markdown and JSON reports from persisted data |
| FR-014 | P0 | Logging | Structured logs to stderr/log files; no secret leakage |
| FR-015 | P0 | Safe defaults | No automatic binary execution or network access |
| FR-016 | P0 | Offline local workflow | No mandatory network access or external account |
| FR-017 | P1 | Artifact graph | Tracks derived files and parent/child provenance |
| FR-018 | P1 | Cache | Cache static deterministic results using complete cache key |
| FR-019 | P1 | Rule packs | Versioned deterministic rules for matching and recommendations |
| FR-020 | P1 | Interactive/TUI | Interactive workflow dashboard using Ratatui |
| FR-021 | P1 | Plugin protocol | External plugins via versioned JSON protocol |
| FR-022 | P2 | Crypto toolkit | Additional deterministic decoders and cryptanalysis helpers |
| FR-023 | P2 | Forensics expansion | PCAP, YARA, stego, nested extraction, entropy visualization |
| FR-024 | P2 | PWN expansion | GDB, pwntools, ROPgadget, controlled dynamic debugging |
| FR-025 | P2 | Web/OSINT/Mobile/Hardware | Scoped, optional category adapters |

## 8. Non-functional requirements

| ID | Requirement | Target/behavior |
|---|---|---|
| NFR-001 | Reliability | Missing/broken external tool is a typed, actionable state, not a crash |
| NFR-002 | Performance | Core CLI startup and fingerprinting should remain lightweight; profile before optimizing |
| NFR-003 | Resource bounds | Every child process has timeout and output caps; concurrency is configurable and bounded |
| NFR-004 | Reproducibility | Persist input hash, tool version, adapter version, arguments, config and workflow version |
| NFR-005 | Portability | Linux-first; OS-specific behavior isolated behind process/platform modules |
| NFR-006 | Maintainability | Clear crate boundaries, typed domain model, testable adapters |
| NFR-007 | Usability | Useful `--help`, actionable errors, dry-run, stable command names |
| NFR-008 | Accessibility | Do not rely on color alone; respect `NO_COLOR` and non-TTY output |
| NFR-009 | Privacy | No telemetry; redact secrets; keep workspace local |
| NFR-010 | Safety | Static analysis first; dynamic actions opt-in and scoped |
| NFR-011 | Output stability | JSON schema is versioned; human output is not a machine API |
| NFR-012 | Maintainability of dependencies | Commit `Cargo.lock`; review new crates and their maintenance/license status |

## 9. Success metrics

Measure only in local tests/benchmarks; do not collect telemetry.
- A user can initialize a workspace and add a challenge using documented commands.
- An ELF file can be fingerprinted and a dry-run plan generated with no external tool execution.
- At least the core ELF workflow can run with any subset of optional tools installed.
- A failed/missing adapter does not erase successful findings from other steps.
- Every finding links to at least one evidence item.
- A report can be regenerated from persisted workspace data without rerunning tools.
- Tests prove user arguments are never interpreted by a shell.
- Static workflows do not execute the supplied ELF or open remote connections.

## 10. User experience principles

- Explain what will run before running it.
- Show missing tools before a run and explain installation sources without silently installing anything.
- Distinguish `not installed`, `failed`, `timed out`, `unsupported`, `skipped`, and `success`.
- Prefer concise summaries with paths to full raw output.
- Never label an artifact malicious or vulnerable solely from a weak heuristic.
- Let the user inspect and override the plan.

## 11. Release acceptance gate

MVP is releasable only if all P0 requirements pass, security review finds no shell invocation or automatic target execution path, the README quick start works on a clean supported Linux environment, and all tests and release checks in `15-definition-of-done.md` pass.
