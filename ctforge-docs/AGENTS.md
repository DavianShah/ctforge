# AGENTS.md — Repository Instructions for Coding Agents

These instructions apply to all agents and contributors working in this repository.

## 1. Required context

Before editing code, read:

1. `README.md`
2. `AGENTS.md`
3. `docs/00-document-index.md`
4. The relevant sections of `docs/01-product-requirements.md`, `docs/02-architecture-design.md`, `docs/03-tech-stack.md`, `docs/04-cli-specification.md`, `docs/05-data-model.md`, `docs/08-security-model.md`, and `docs/11-implementation-tasks.md`.

Then inspect the repository and current git diff. Documentation is a specification, not proof that a feature already exists. Never claim a command, module, test, or tool adapter exists without checking the code.

## 2. Non-negotiable product constraints

- CTFORGE is **AI-free**. Do not add LLMs, model clients, prompt frameworks, generative AI, inference APIs, AI plugins, or hidden AI-backed services.
- Rust is the CLI/orchestration/control plane. Do not port mature third-party analysis engines into Rust just to avoid invoking external tools.
- Keep specialist engines external and replaceable through adapters.
- Linux is the MVP target. Do not compromise Linux correctness to prematurely support every operating system.
- No automatic execution of challenge binaries. Dynamic execution requires an explicit, visible user action and per-run authorization.
- No unsolicited scanning or connections to arbitrary networks. Remote workflows must be explicitly configured for the competition-provided target and scope.
- Every finding must be traceable to evidence. Do not fabricate severity, certainty, tool output, or successful solves.
- No telemetry or external network calls by default.

## 3. Mandatory engineering behavior

- Work in small, reviewable slices. Do not implement multiple unrelated roadmap phases in one change.
- Prefer existing conventions and dependencies over introducing new frameworks.
- Do not add a dependency without documenting why the standard library or existing dependencies are insufficient.
- Never interpolate user-controlled values into a shell command. Invoke executables with an argument vector (`Command`/Tokio `Command`), never `sh -c`, `bash -c`, or equivalent.
- Do not use `unwrap()` or `expect()` in ordinary production paths. Use typed errors and contextual messages. Tests may use them when appropriate.
- Avoid `unsafe`. Any necessary `unsafe` requires a narrowly scoped wrapper, a written safety argument, and focused tests.
- Validate paths, IDs, numeric limits, and manifest fields at boundaries.
- Do not swallow errors. Preserve tool exit status, stderr location, timeout state, truncation state, and parser errors.
- Do not parse human-readable output with fragile assumptions when a structured output mode exists.
- Do not make a tool adapter report success solely because the process launched. Validate exit code and expected output.
- Do not silently discard unknown fields in versioned persisted data unless backward compatibility policy explicitly permits it.
- Never log secrets, environment values, authentication tokens, or private challenge credentials.

## 4. Required workflow for each task

1. State the task ID and expected behavior.
2. Inspect relevant code and tests.
3. Identify constraints and likely failure cases.
4. Implement the smallest end-to-end slice.
5. Add/update tests, fixtures, docs, and error handling.
6. Run `cargo fmt --all -- --check`, `cargo check --workspace`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D warnings` when the workspace supports them. For a focused iteration, at minimum run the affected tests and `cargo check`.
7. Update the task checkbox only when acceptance criteria are met.
8. Report changed files, behavior, tests run, test results, and remaining limitations.

If a command cannot run because a required external tool is absent, report that explicitly and run a deterministic mock/fake-tool integration test instead.

## 5. Architecture boundaries

- `cli` parses arguments and renders output; it must not own business logic.
- `domain` defines stable entities and IDs; it must not spawn processes or access terminal UI.
- `application` coordinates use cases and workflows.
- `orchestrator` plans and schedules tasks; it must not know Ghidra/GDB-specific parsing details.
- `tool-adapters` own tool discovery, command construction, invocation metadata, and tool-specific parsing.
- `storage` owns workspace persistence and schema migrations/version handling.
- `reporting` renders existing data; it must not rerun tools.
- Ghidra scripts are separate artifacts and communicate through documented files/JSON contracts.

Use dependency direction toward domain types. Avoid circular crate dependencies.

## 6. Definition of a complete change

A change is not complete until:

- acceptance criteria are met;
- errors and edge cases are handled;
- tests cover success and failure paths;
- user-visible behavior is documented;
- output formats remain valid;
- security constraints are preserved;
- no unrelated files or generated artifacts are accidentally committed.

## 7. Scope control

If a task requires an undocumented architectural decision, do not invent one silently. Propose a short ADR with options, recommendation, consequences, and migration impact. If the decision blocks implementation, stop at the smallest safe boundary and report the blocker.
