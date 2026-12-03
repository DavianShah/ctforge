# AGENTS.md

Authoritative agent instructions for this repository are
[`ctforge-docs/AGENTS.md`](ctforge-docs/AGENTS.md). Read that file first; it is the
source of truth for scope, safety constraints, engineering rules and the task
workflow. This root file only points at the entry points.

## Read order

1. [`ctforge-docs/AGENTS.md`](ctforge-docs/AGENTS.md)
2. [`ctforge-docs/README.md`](ctforge-docs/README.md)
3. [`ctforge-docs/docs/00-document-index.md`](ctforge-docs/docs/00-document-index.md)
4. [`ctforge-docs/docs/11-implementation-tasks.md`](ctforge-docs/docs/11-implementation-tasks.md)
5. [`ctforge-docs/docs/development-progress.md`](ctforge-docs/docs/development-progress.md) — current state

## Non-negotiables (summary)

- AI-free product: no LLM, generative AI, inference API or AI dependency.
- Rust is the control plane; specialist analysis stays in external tools.
- No shell invocation. Argument vectors only (`Command` with program + args).
- Never execute challenge binaries automatically.
- No network/telemetry by default.
- Every finding must trace to evidence; missing tools are typed states, not crashes.

## Build and quality gates

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Layout

- `crates/ctforge/` — the Rust application (see ADR-012).
- `ctforge-docs/` — specification, task plan and development log.
