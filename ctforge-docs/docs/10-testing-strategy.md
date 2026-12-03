# Testing Strategy

## 1. Test pyramid

1. Unit tests for pure logic and validation.
2. Component tests for storage, fingerprinting, scheduler and rule engine.
3. Adapter tests with fake executables.
4. CLI integration tests against temporary workspaces.
5. Optional smoke tests using installed real tools.
6. Performance/regression tests for representative file sizes and task DAGs.

No CI test should require internet access or a proprietary/unavailable external tool.

## 2. Unit test requirements

- Workspace path normalization and traversal rejection.
- Manifest schema version validation.
- SHA-256 correctness and streaming behavior.
- File signature handling for known, ambiguous, truncated and unknown files.
- Rule evaluation for equals/contains/exists/all/any/not and malformed rules.
- DAG cycle detection and topological ordering.
- Task status transitions.
- Cache key stability and invalidation.
- Findings/evidence reference validation.
- Report escaping and output formatting.

## 3. Process runtime tests

Use tiny fake executables/scripts in a temporary directory. Cover:
- executable missing;
- non-executable file;
- executable path containing spaces;
- argument containing spaces, semicolons, `$()`, quotes, backticks and leading dashes;
- stdout/stderr capture;
- non-zero exit status;
- process timeout;
- cancellation;
- output byte cap and truncation metadata;
- child descendant cleanup on Linux;
- environment allowlist behavior;
- working directory and file permissions.

A critical regression test must prove that a user-controlled argument is passed literally and cannot execute a second command.

## 4. Workflow tests

- Independent tasks run concurrently but never exceed configured limit.
- Dependencies run in order.
- A failed optional task does not stop independent tasks.
- A failed required dependency causes dependent task to skip with reason.
- Cyclic plans are rejected before execution.
- Dynamic tasks are rejected without explicit authorization.
- Static plans contain no implicit binary execution or network activity.
- Ctrl-C/cancellation leaves a readable partial run record.

## 5. Adapter tests

Each adapter must have:
- fixtures for at least one supported tool version;
- version-probe fixtures;
- success/non-zero output fixtures;
- malformed and truncated output fixtures;
- unavailable-tool behavior;
- paths with spaces;
- input immutability check;
- parser regression tests.

Use fake tool outputs for CI. Real-tool smoke tests are optional and may be marked ignored or feature-gated.

## 6. Ghidra tests

- Test command argument construction without installing Ghidra.
- Test missing path, invalid installation, unsupported version, timeout, non-zero exit and missing JSON export.
- Check exported JSON against a versioned fixture/schema.
- Verify project paths are unique per execution.
- Verify script version/hash is recorded.
- Optional integration test runs only when `GHIDRA_HOME` or explicit executable path is configured.
- Do not commit challenge binaries or competition secrets. Use synthetic/minimal fixtures or licensed training binaries.

## 7. CLI integration tests

Test user workflows in temporary directories:
1. init workspace;
2. add a fixture artifact;
3. inspect artifact;
4. generate dry-run plan;
5. run workflow with fake tools;
6. list findings;
7. export report;
8. reload workspace and validate persisted state.

Also test JSON mode to ensure stdout is valid JSON and logs are sent to stderr.

## 8. Golden/snapshot tests

Use snapshots only for stable presentation or normalized parser output. Strip volatile fields such as timestamps, temporary paths, run IDs, and durations. Never snapshot huge raw tool outputs.

## 9. Performance tests

Track:
- CLI startup time;
- time and peak memory for hashing files of representative sizes;
- fingerprinting large artifacts;
- scheduler overhead for synthetic DAGs;
- memory behavior when a tool emits large stdout/stderr;
- Ghidra concurrency caps (when available).

Set budgets after measuring baseline on target hardware. Do not invent performance claims in README.

## 10. Required quality gates

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Optional release checks:
```bash
cargo build --workspace --release
cargo audit
```

The actual CI pipeline should pin/test a supported toolchain and avoid requiring network access for runtime tests. If `cargo audit` is used, its database update should be a separate CI concern rather than an app runtime dependency.

## 11. Test data policy

- Prefer synthetic artifacts and minimal fixtures.
- Avoid committing full CTF challenge binaries unless license and redistribution permission are clear.
- Store expected tool output with attribution/version and remove sensitive content.
- Keep fixtures deterministic.
