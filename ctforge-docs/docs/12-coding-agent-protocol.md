# Coding Agent Protocol

This document is for coding agents (Claude Code, OpenCode, Codex, Pi, or similar). Root `AGENTS.md` is authoritative; this file describes the repeatable operating protocol.

## 1. Mission

Implement CTFORGE according to the repository's PRD and architecture. The agent is an implementation tool, not the product owner. Preserve the AI-free product constraint: the application being built must contain no AI functionality, even though a coding agent may be used during development.

## 2. Start-of-session checklist

1. Read `AGENTS.md` and `docs/00-document-index.md`.
2. Read relevant specification documents for the selected task.
3. Inspect `git status`, current branch and diff; do not overwrite user changes.
4. Inspect the codebase structure and current tests.
5. Read the task ID and acceptance criteria from `docs/11-implementation-tasks.md`.
6. Identify missing requirements or contradictions before coding.

## 3. Task selection

- Select one task whose dependencies are complete.
- Do not select a post-MVP task while P0 tasks remain unless the owner explicitly requests it.
- Do not mark a task complete from code presence alone; run acceptance tests.
- If no task is unblocked, propose the smallest prerequisite task.

## 4. Implementation loop

For every task:

1. Summarize intended change and files likely affected.
2. Inspect existing abstractions before adding a new one.
3. Implement a vertical slice with success and failure behavior.
4. Add tests before or alongside implementation.
5. Run formatting, checks, tests, and Clippy as feasible.
6. Inspect the final diff for accidental scope creep, secrets, generated files and unsafe behavior.
7. Update docs/tasks if the public contract changed.
8. Return a report: task, files, behavior, tests, result, limitations, follow-up.

## 5. Agent must not

- Add AI/LLM/model dependencies or any AI feature.
- Add telemetry, automatic cloud update checks or runtime downloads.
- Run challenge binaries to “see what happens”.
- Add implicit network connections or broad scans.
- Use shell command strings or interpolate challenge-controlled arguments.
- Skip timeouts, output limits, validation or error handling to make a demo work.
- Fake tool results or mark unavailable optional tools as successful.
- Replace mature external engines with rushed partial reimplementations.
- Add a dependency just for a trivial helper.
- Rewrite the entire architecture or rename commands without an ADR/owner approval.
- Claim tests pass if they were not run.

## 6. Research and version verification

When an implementation depends on an external API/CLI that may have changed:
- inspect official documentation or installed `--help`/version output;
- record the tested version;
- isolate version-specific behavior in the adapter;
- add a fixture for the output format;
- do not assume blog snippets or old examples still work.

For Ghidra, verify the installed `analyzeHeadless` CLI arguments and script API against the actual installed Ghidra version. Keep version checks and script schema compatibility explicit.

## 7. Architecture change protocol

If a task suggests a change to crate boundaries, persistence, process runtime, workflow format, CLI contract, security behavior, or plugin protocol:
1. Stop before implementing a sweeping change.
2. Create a short ADR proposal with context, options, recommendation, tradeoffs and migration effects.
3. Ask the owner only if the choice cannot be safely inferred from the existing documents. Otherwise choose the least disruptive option and record it.
4. Update all affected documents in the same change.

## 8. Handoff format

Every agent response at the end of a task should include:

```text
Task: Txxx — title
Status: complete / partial / blocked
Implemented:
- ...
Files changed:
- ...
Tests run:
- command — pass/fail/not run (reason)
Security considerations:
- ...
Known limitations:
- ...
Next unblocked task:
- Txxx — title
```

## 9. Prompt template for a coding agent

```text
Read AGENTS.md and docs/00-document-index.md first. Inspect the repository and git diff.
Work only on task TXXX from docs/11-implementation-tasks.md. Follow its acceptance criteria and
all relevant architecture/security documents. Do not add AI features. Do not execute challenge
binaries or make network requests. Use safe argument-vector process invocation only. Add tests for
success and failure paths. Run the required quality gates. Do not mark the task complete unless
acceptance criteria pass. Report files changed, tests and limitations.
```
