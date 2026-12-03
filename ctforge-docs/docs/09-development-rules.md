# Development Rules

## 1. General principles

- Favor small, explicit modules over generic abstractions too early.
- Keep Rust core responsible for orchestration, not domain-engine reimplementation.
- Use clear types for statuses, categories, execution classes, and errors.
- Prefer immutable data structures at application boundaries.
- Make side effects explicit: process execution, filesystem writes, network use, and dynamic execution must be visible in APIs.
- Keep business logic independent from terminal presentation.

## 2. Rust rules

- Use Rust Edition 2024 and stable Rust only.
- Run rustfmt and Clippy.
- Avoid `unwrap()`/`expect()` in production code.
- Avoid `unsafe`; justify any use in code comments and ADR when architectural.
- Avoid unnecessary clones of large buffers; stream files and outputs.
- Avoid panics for invalid user input; return typed errors.
- Do not create catch-all `String` errors where an enum can preserve meaning.
- Make enums exhaustive where future behavior should be consciously handled.
- Use `PathBuf`/`OsString` for OS paths/arguments.
- Keep public API surface minimal until needed.
- Do not expose Tokio types from domain crates.

## 3. Error conventions

Errors should answer:
- What operation failed?
- Which artifact/task/tool was involved?
- Was it a user/configuration error or an external process failure?
- Where are stdout/stderr logs?
- What can the user do next?

Do not swallow tool exit codes. A non-zero process exit is a process result; the adapter may interpret it but must document the interpretation.

## 4. Naming conventions

- Rust modules/types/functions: standard Rust snake_case/PascalCase.
- Stable IDs: lowercase namespace-like names, e.g. `ghidra.headless`, `elf.triage`.
- Workflow IDs: `<category>.<purpose>`, e.g. `reverse.elf-triage`.
- Rule IDs: `<domain>.<subject>.<detector>`, e.g. `elf.import.strcmp_candidate`.
- Persisted JSON: `snake_case` keys.
- CLI options: kebab-case.

## 5. Filesystem rules

- All workspace writes must go through storage APIs.
- Validate that relative paths remain within workspace boundaries after canonicalization/normalization.
- Use atomic writes for manifests and JSON.
- Never overwrite original inputs.
- Use unique execution directories; no shared output filename among concurrent tasks.
- Restrict cleanup to directories created by CTFORGE and owned by the current operation.

## 6. Process rules

- All child processes go through one runtime/supervisor abstraction.
- No adapter directly invokes `Command`.
- Arguments must be typed arrays, not strings.
- Timeouts and output caps are mandatory fields, with centrally enforced upper bounds.
- Capture stdout/stderr to execution-specific files.
- Child process environment must be explicit and minimal.
- Dynamic and remote execution classes require separate authorization checks.

## 7. Parser rules

- Treat external output as untrusted.
- Parse structured output when possible.
- Version-gate text parsers when output format changes between tool versions.
- Preserve raw output on parse failure.
- Use bounded line/string lengths and robust malformed-data handling.
- Never silently turn a parse failure into an empty successful result.

## 8. Documentation rules

- New CLI command: update CLI spec, README usage, and integration tests.
- New entity or persisted field: update data model and schema fixtures.
- New adapter: add adapter spec and fake-tool tests.
- New safety-sensitive behavior: update security model and add tests before enabling it.
- Architectural change: add an ADR.
- Task complete: update `11-implementation-tasks.md` only when acceptance criteria pass.

## 9. Git and change management

- Do not commit unless asked by repository owner or project convention.
- Do not rewrite unrelated files or format the entire repository unnecessarily.
- Do not add build outputs, local workspace data, binaries, or challenge files to git.
- Keep secrets, competition credentials, and private challenge material out of the repository.
- Keep commits logically scoped when committing is authorized.

## 10. Dependency rules

Before adding a dependency, record its purpose and verify maintenance, license, MSRV, features, and transitive dependencies. Prefer narrow feature sets. Avoid dependencies that introduce AI, telemetry, cloud services, or runtime downloads.

## 11. Performance rules

- Measure before optimizing.
- Use streaming hashing and bounded output capture.
- Concurrency is bounded by both global and adapter-specific budgets.
- Avoid spawning multiple memory-heavy decompilers by default.
- Cache only deterministic static operations with complete cache keys.
- Provide a reproducible benchmark fixture before claiming a performance improvement.
