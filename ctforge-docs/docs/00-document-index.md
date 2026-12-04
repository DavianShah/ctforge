# Documentation Index

Read `README.md` and `AGENTS.md` first. This index describes which document governs which decision.

| Concern | Source of truth | Notes |
|---|---|---|
| Product goals, scope, requirements | `01-product-requirements.md` | Product owner changes scope here first |
| Component boundaries and data flow | `02-architecture-design.md` | Architecture changes require ADR |
| Languages, crates, external tools | `03-tech-stack.md` | Versions must be checked at implementation time |
| Command names, flags, exit codes | `04-cli-specification.md` | CLI contract is user-facing and should be stable |
| Persisted entities and JSON structure | `05-data-model.md` | Schema changes require versioning/migration tests |
| Main journeys | `06-user-workflows.md` | Acceptance scenarios should become integration tests |
| External tool lifecycle | `07-tool-adapter-contract.md` | Adapters must implement the shared contract |
| Threats and safe defaults | `08-security-model.md` | Security requirements override convenience |
| Code style and review constraints | `09-development-rules.md` | Applies to all implementation work |
| Test levels and coverage | `10-testing-strategy.md` | Do not rely only on manual tests |
| Work ordering and completion | `11-implementation-tasks.md` | Task status is updated during development |
| Agent operating procedure | `12-coding-agent-protocol.md` + `AGENTS.md` | Vendor-neutral instructions |
| Release milestones | `13-roadmap.md` | Scope changes must be intentional |
| Decisions and tradeoffs | `14-architecture-decisions.md` | Append; do not rewrite history silently |
| Completion criteria | `15-definition-of-done.md` | Required for PR/release |
| Terminology | `16-glossary.md` | Use terms consistently |
| Performance baseline | `performance-baseline.md` | Measured local results; no invented claims |
| Real-challenge validation | `real-challenge-validation/` | Actual runs on local binaries; provenances stated |
| v0.2.0 release readiness | `release-readiness-v0.2.0.md` | Gates, validation, review outcomes |
| v0.3.0 release readiness | `release-readiness-v0.3.0.md` | Multi-category gates, validation, limits |
| Competition use | `competition-quickstart.md`, `competition-validation-template.md` | Time-pressured workflow; per-challenge record |
| v0.3.1 stabilization | `stabilization/` | duar investigation, archive-extraction security, validation matrix, readiness |
| v0.3.2 readiness | `stabilization-v0.3.2/` | gap audit, CRC/PCAP/exiftool validation, release readiness |
| Operational readiness audit | `operational-readiness/` | Reliability, resource, cache, integrity, compatibility, daily-use simulation, open risks, final verdict |

## Conflict resolution

1. Security constraints in `08-security-model.md` and root `AGENTS.md` take precedence.
2. Product scope in `01-product-requirements.md` takes precedence over aspirational roadmap notes.
3. Architecture decisions recorded in `14-architecture-decisions.md` explain why a choice was made. If the implementation needs to change, add a superseding ADR.
4. If two documents conflict, do not guess. Propose a correction and update all affected sources in the same change.

## Document status

All files in this package are planning documents. Mark a feature as implemented only after code and tests verify it.
