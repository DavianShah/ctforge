# CTFORGE

**CTFORGE** is an AI-free, local-first CTF reconnaissance and analysis orchestrator. Its Rust application manages projects, artifacts, tool discovery, process execution, deterministic workflows, evidence, findings, and reports. Specialized analyzers remain external tools such as Ghidra Headless, GDB, Binwalk, YARA, ExifTool, Wireshark CLI utilities, and existing Python scripts.

> Working name: `CTFORGE`. Treat the name as provisional until the repository owner confirms branding.

## Product principles

1. **AI-free by design** — no LLM, generative AI, remote inference, AI API, or AI-powered dependency.
2. **Orchestrate, do not rewrite** — Rust is the control plane, not a replacement for mature specialist tools.
3. **Evidence-first** — every finding must link to the source artifact, execution, tool, and evidence location.
4. **Deterministic and reproducible** — record tool versions, arguments, hashes, configuration, and workflow version.
5. **Safe by default** — never execute a challenge binary or contact a remote endpoint automatically.
6. **Composable** — new tools and workflows must not require changes to unrelated core modules.
7. **Honest automation** — report uncertainty and coverage gaps; never claim that a challenge is solved without verifiable evidence.

## What the MVP is

The MVP is a Linux-first CLI for challenge workspace management, artifact intake and fingerprinting, tool availability checks, controlled subprocess execution, deterministic workflow planning, findings/evidence collection, and Markdown/JSON reports. Its first deep workflow is ELF triage and reverse-engineering reconnaissance, with optional Ghidra Headless integration.

The MVP does **not** promise autonomous exploitation or universal flag solving. Web, Crypto, Steganography, OSINT, Mobile, Hardware, TUI, third-party plugin SDK, and advanced symbolic/fuzzing integrations are later phases unless the project owner explicitly reorders the roadmap.

## Documentation map

| Document | Purpose |
|---|---|
| [Product Requirements](docs/01-product-requirements.md) | Product goals, users, scope, requirements, acceptance criteria |
| [Architecture & Design](docs/02-architecture-design.md) | Components, boundaries, execution model, data flow |
| [Tech Stack](docs/03-tech-stack.md) | Rust and external tool choices, dependency policy |
| [CLI Specification](docs/04-cli-specification.md) | Commands, flags, output and exit-code contracts |
| [Data Model](docs/05-data-model.md) | Workspace layout, entities, findings and evidence schema |
| [User Workflows](docs/06-user-workflows.md) | Main user journeys and operational examples |
| [Tool Adapter Contract](docs/07-tool-adapter-contract.md) | How external tools are detected, invoked, parsed and tested |
| [Security Model](docs/08-security-model.md) | Threat model, safe defaults, process isolation and network boundaries |
| [Development Rules](docs/09-development-rules.md) | Coding conventions, architecture constraints and quality gates |
| [Testing Strategy](docs/10-testing-strategy.md) | Unit, integration, fixture, golden, regression and performance tests |
| [Implementation Tasks](docs/11-implementation-tasks.md) | Dependency-ordered work breakdown and MVP exit criteria |
| [Coding Agent Protocol](docs/12-coding-agent-protocol.md) | Instructions for Claude Code, OpenCode, Codex, Pi or other agents |
| [Roadmap](docs/13-roadmap.md) | MVP and post-MVP milestones |
| [Architecture Decision Records](docs/14-architecture-decisions.md) | Decisions and rationale |
| [Definition of Done](docs/15-definition-of-done.md) | Completion checklist for changes and releases |
| [Glossary](docs/16-glossary.md) | Shared terms and naming |

## Quick start for a coding agent

1. Read this README and the root [`AGENTS.md`](AGENTS.md).
2. Read `docs/00-document-index.md` and the task's linked design documents.
3. Inspect the actual repository before assuming files, APIs, or implementation state exist.
4. Pick one unblocked task from `docs/11-implementation-tasks.md`.
5. Implement the smallest complete vertical slice, add tests, run the quality gates, and update task status.
6. Do not silently change product scope or architecture. Record an ADR or ask the owner when a decision materially changes the contract.

## Initial build contract

- Target OS for MVP: Linux (Kali/Ubuntu/Debian-family environments first).
- Language: Rust, Edition 2024.
- CLI: Clap.
- Runtime: Tokio for bounded asynchronous process orchestration; keep the application itself lightweight.
- Serialization: Serde + JSON.
- Primary workspace persistence for MVP: filesystem + versioned JSON. SQLite may be introduced only when an evidenced query/concurrency need justifies it.
- Core outputs: readable terminal text by default, clean JSON on request, Markdown/JSON reports.
- No AI features, AI libraries, hidden telemetry, or mandatory network service.

## Status

This package is the planning baseline, not an implementation. Checked task boxes, actual command behavior, crate versions, and tool versions must be updated only after implementation and tests verify them.
