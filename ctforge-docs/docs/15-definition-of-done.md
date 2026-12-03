# Definition of Done

## 1. For every code task

- [ ] Task acceptance criteria are met.
- [ ] Code follows crate/module boundaries.
- [ ] No AI functionality or unwanted network behavior was added.
- [ ] No shell command string or shell interpolation is used.
- [ ] Errors are typed/actionable; production paths do not panic on expected invalid input.
- [ ] Success and failure tests are included.
- [ ] Paths and external output are treated as untrusted.
- [ ] No original artifact is modified.
- [ ] User-visible behavior and relevant documentation are updated.
- [ ] Formatting, check, tests and Clippy pass (or failures are explicitly documented).
- [ ] Final diff contains no secrets, challenge inputs, temp output, binaries or unrelated edits.

## 2. For a new adapter

- [ ] Adapter has stable ID and capability declaration.
- [ ] Executable discovery and version probe are tested.
- [ ] Invocation uses executable + argument vector.
- [ ] Execution class and authorization requirements are declared.
- [ ] Timeout, output limits and per-adapter concurrency are set.
- [ ] Raw outputs are preserved.
- [ ] Parser is version-aware and tested with fixtures.
- [ ] Parser failure does not erase process metadata or raw evidence.
- [ ] Evidence references exact source/output locations.
- [ ] Missing tool is handled as unavailable, not fatal to unrelated tasks.
- [ ] Input immutability is tested.

## 3. For a new workflow

- [ ] Workflow ID/version is stable.
- [ ] DAG has no cycles.
- [ ] All task dependencies and outputs validate before execution.
- [ ] Plan is deterministic.
- [ ] Dry-run shows all task commands and does not execute them.
- [ ] Default profile has no dynamic/network tasks.
- [ ] Required vs optional task semantics are explicit.
- [ ] Partial failures and cancellation are tested.
- [ ] All findings are evidence-backed.

## 4. For MVP release

- [ ] Clean Linux build succeeds from documented instructions.
- [ ] Workspace init/add/inspect workflow works.
- [ ] Tool discovery and version reporting work.
- [ ] Dry-run plan is accurate and side-effect-free.
- [ ] ELF static triage works with at least one complete supported tool path and degrades gracefully when optional tools are missing.
- [ ] Ghidra Headless is optional and its integration is tested with a configured installation or fake process tests.
- [ ] No challenge binary is executed during default analysis.
- [ ] No local file workflow creates network traffic.
- [ ] Markdown and JSON reports are generated from persisted records.
- [ ] Every finding links to evidence and source provenance.
- [ ] Output capture, timeout, cancellation and bounded concurrency work.
- [ ] Security checks from `08-security-model.md` pass.
- [ ] Performance baseline is recorded without unsupported claims.
- [ ] README, CLI spec, limitations and supported tool versions are accurate.
