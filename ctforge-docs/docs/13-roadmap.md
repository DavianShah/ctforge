# Roadmap

Roadmap is capability-oriented, not date-based. The owner can set calendar deadlines separately. The shortest path to a useful product is a small, reliable CLI and one excellent static ELF workflow.

## Milestone M0 — Buildable skeleton

Deliver:
- Cargo workspace and stable build.
- CLI help and version.
- Workspace init/status.
- Structured logging and error conventions.

Exit: clean Linux checkout builds and tests.

## Milestone M1 — Artifact and tool foundation

Deliver:
- Challenge/artifact workspace model.
- Hashing and fingerprinting.
- Tool registry and safe version probes.
- Process supervisor and fake-tool test harness.

Exit: artifact can be added and inspected without executing it.

## Milestone M2 — Deterministic workflow core

Deliver:
- Workflow DAG and validation.
- Planner and dry-run.
- Bounded execution, failure isolation and cancellation.
- Findings/evidence persistence.

Exit: fake-tool workflow demonstrates complete end-to-end orchestration.

## Milestone M3 — ELF / Reverse MVP

Deliver:
- ELF fingerprinting.
- `strings`, `readelf`, `checksec` adapters.
- Optional Ghidra Headless adapter and structured export script.
- ELF triage workflow profile.

Exit: user can inspect an ELF, plan, run static analysis, inspect findings and generate report without executing target binary.

## Milestone M4 — MVP quality and release

Deliver:
- Markdown/JSON report.
- Security hardening and regression suite.
- Performance baseline.
- Installation and usage docs.

Exit: all P0 requirements and DoD checks pass.

## Milestone M5 — Coverage expansion

Prioritize based on team usage and competition needs:
- Forensics and Crypto.
- PWN helpers and dynamic local debugging (only after sandbox/authorization design).
- Steganography and archive/PCAP analysis.
- Deterministic rule packs.

## Milestone M6 — Extensibility and UX

- Ratatui TUI.
- External plugin protocol and SDK.
- Artifact graph explorer.
- Team-shared workflow packs.

## Milestone M7 — Advanced analysis

- Constraint solving with Z3.
- Symbolic execution and fuzzing integrations.
- Controlled remote challenge sessions.
- Mobile and Hardware workflows.

## Deadline strategy

If time is short, preserve in this order:
1. Correct process invocation and safe defaults.
2. Workspace + artifact provenance.
3. Process supervisor and typed statuses.
4. Workflow planning and dry-run.
5. Findings/evidence and report.
6. One complete ELF static profile.

Defer visual polish, plugin marketplaces, databases, remote automation, and advanced solving. A smaller reproducible tool is preferable to a broad but fragile wrapper.
