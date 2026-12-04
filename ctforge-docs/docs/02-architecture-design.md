# Architecture & Design

## 1. Architectural style

Use a modular monolith with strict internal boundaries. Do not split into microservices. The process runner launches external tools as child processes. The application remains a single local CLI binary for MVP.

The Rust application is the **control plane**. External programs are **analysis engines**. The core owns lifecycle, safety, scheduling, normalization, storage, and presentation; adapters own tool-specific detection, arguments, and output interpretation.

## 2. Logical layers

```text
┌─────────────────────────────────────────────────────┐
│ CLI / Presentation                                   │
│ Clap commands · terminal output · JSON · REPL        │
├─────────────────────────────────────────────────────┤
│ Application Use Cases                                │
│ init · add artifact · plan · run · findings · report │
├─────────────────────────────────────────────────────┤
│ Orchestration                                        │
│ workflow DAG · scheduler · cancellation · budgets    │
├──────────────────────┬──────────────────────────────┤
│ Domain               │ Tool Adapter Boundary         │
│ entities · findings  │ detection · invocations       │
│ evidence · rules     │ parsers · capability metadata │
├──────────────────────┴──────────────────────────────┤
│ Infrastructure                                      │
│ process supervisor · filesystem · hashing · storage │
├─────────────────────────────────────────────────────┤
│ External tools                                      │
│ Ghidra · GDB · readelf · strings · Binwalk · YARA   │
└─────────────────────────────────────────────────────┘
```

## 3. Suggested workspace crates

Start with one Cargo workspace. Crate split is a boundary, not an excuse to over-engineer. If the repo starts small, some modules can initially live in one crate with the same module boundaries, then split when stable.

```text
crates/
  ctforge-cli/          # Clap definitions, command dispatch, renderers
  ctforge-domain/       # IDs, entities, findings, evidence, statuses, schemas
  ctforge-application/  # use cases and orchestration-facing ports
  ctforge-orchestrator/ # workflow planning, DAG scheduling, budgets
  ctforge-runtime/      # child process execution and cancellation
  ctforge-storage/      # workspace files, atomic writes, versioning
  ctforge-fingerprint/  # file facts and signature detection
  ctforge-adapters/     # built-in external tool adapters
  ctforge-reporting/    # Markdown and JSON reports
```

Do not create all crates in one enormous initial commit if that delays a working vertical slice. A single `ctforge` crate with internal modules is acceptable for the first commit, provided dependency direction is preserved and boundaries are testable.

## 4. Dependency direction

Allowed direction:
- CLI -> application, domain, reporting.
- Application -> domain, orchestrator ports, storage ports, adapter registry ports.
- Orchestrator -> domain and runtime interfaces.
- Adapters -> domain and runtime interfaces.
- Storage -> domain.
- Reporting -> domain and storage read models.
- Domain -> standard library only where practical.

Forbidden:
- Domain importing CLI, Tokio process APIs, Ghidra scripts, or concrete adapters.
- A Ghidra adapter importing the CLI crate.
- Reporting executing tools.
- A tool parser mutating challenge source files.

### 4.1 Interactive REPL boundary

The interactive REPL (`src/repl`) is a **presentation** layer, not a second
application. It:
- tokenizes a line (quote-aware, no shell interpretation),
- parses the tokens into the **same** `cli::Cli` the one-shot binary uses,
- calls the **same** `app::run` dispatcher (and therefore the same storage,
  runtime and adapter code paths).

It adds only presentation concerns: line editing/history (rustyline), a
module/workspace-aware prompt, and a small set of meta-commands (`modules`,
`use`, `back`, `workspace`, `profiles`, `clear`, `exit`). Meta-commands mutate
session *context* only (active module for the prompt, active workspace injected
as the global `-w`). No business logic is duplicated. The REPL never executes a
shell and never runs a challenge binary; all dispatched commands keep their
existing safety checks.

Entry-point selection lives in the binary (`src/repl_entry.rs`): a bare `ctforge`
on an interactive stdin launches the REPL; otherwise Clap handles the one-shot
path. Non-TTY bare invocation prints usage and exits `2` without blocking.

## 5. Main data flow

1. User initializes a workspace.
2. User adds an artifact. CTFORGE copies it into a managed input area by default, calculates a hash, and records provenance. A read-only reference option may be offered later.
3. Fingerprinting records facts: file size, hash, file signature, detected format, architecture when available, MIME/type confidence, and source path.
4. Planner evaluates deterministic workflow rules and tool capabilities.
5. Dry-run displays the workflow DAG and exact executable/arguments.
6. User explicitly starts the static analysis run.
7. Scheduler starts ready tasks up to the configured concurrency limit.
8. Runtime supervises each subprocess, captures bounded output, and records status/duration/exit code.
9. Adapter parser produces structured facts/findings and evidence references.
10. Storage persists task results and findings atomically.
11. Reporting reads persisted records; it never reruns analysis.

## 6. Workflow model

A workflow is a directed acyclic graph (DAG) of task definitions.

Each task definition contains:
- Stable `task_key` within the workflow.
- `adapter_id` and adapter capability/version requirement.
- Input artifact IDs or upstream output references.
- Argument values as an array of individual OS arguments, never a shell string.
- Declared outputs and parser identifier.
- Dependencies on other task keys.
- Timeout and output budgets.
- Execution class: `static`, `dynamic_local`, or `remote_scoped`.
- Condition rules evaluated using the deterministic rule engine.
- Whether absence/failure is optional or blocks downstream tasks.

Validation before execution:
- Reject cycles.
- Reject unknown adapters, task IDs, output references, and conditions.
- Reject path traversal outside allowed workspace roots.
- Reject a dynamic/remote task unless user authorization is present.
- Reject a workflow whose resource budgets exceed configured caps.

### Scheduler behavior
- Execute only tasks whose dependencies succeeded or are explicitly marked as satisfiable after optional failure.
- Bound total concurrent processes and per-adapter concurrency.
- Avoid running multiple memory-heavy Ghidra instances by default; configurable per adapter.
- If one optional task fails, continue independent branches.
- Mark dependent tasks `skipped_dependency_failed` with an explanation.
- On Ctrl-C, stop scheduling, request graceful termination, then kill remaining process groups after a short grace period.
- Persist run state frequently enough to recover a readable partial report after interruption.

## 7. Tool adapter interface

Conceptual contract (adapt names to the actual code):

```rust
trait ToolAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn detect(&self, ctx: &DetectionContext) -> ToolAvailability;
    fn capabilities(&self) -> Vec<ToolCapability>;
    fn plan(&self, input: &AdapterInput, config: &AdapterConfig)
        -> Result<PlannedInvocation, AdapterError>;
    fn parse(&self, execution: &ExecutionRecord, output: &OutputRefs)
        -> Result<AdapterResult, AdapterError>;
}
```

This is a design sketch, not a requirement to copy verbatim. Avoid trait methods that expose global mutable state. Process execution belongs to the runtime. The adapter returns a typed plan and parser output; it does not spawn a process directly.

## 8. Process runtime design

A `PlannedInvocation` must include:
- executable path or adapter-resolved executable ID;
- `Vec<OsString>` arguments;
- working directory;
- allowlisted environment variables;
- stdin policy;
- timeout;
- max stdout/stderr capture bytes;
- expected output paths;
- execution class and authorization requirement.

Runtime responsibilities:
- resolve and verify executable path;
- spawn with argument vector, never shell;
- capture stdout and stderr without unbounded in-memory buffering;
- save raw output to per-execution files;
- record exit code/signal, duration, timeout, cancellation, output truncation;
- kill child process group on timeout/cancellation on supported Unix platforms;
- clean temporary files only when safe and configured;
- never treat non-zero exit as success unless adapter-specific semantics explicitly document it.

## 9. Fingerprinting and analysis facts

Fingerprinting should combine:
- Native lightweight checks (magic bytes, bounded header reads, hashes, metadata).
- Optional external `file` command for broader classification.
- Tool-specific facts from adapters (ELF class, architecture, PE machine, archive members).

Every fact should record source and method. A signature match is not absolute proof; store a detection confidence/quality category (`exact_magic`, `tool_reported`, `heuristic`, `unknown`) rather than inventing a numeric probability.

## 10. Rule engine

MVP rules must be deterministic, data-driven where practical, and non-executable. Implement a small typed condition set such as:
- exists / missing;
- equals / not equals;
- contains / starts with;
- greater than / less than for typed numeric values;
- all / any / not composition.

Do not use `eval`, dynamic code execution, shell expressions, arbitrary Rust code from rule packs, or untrusted plugin code in the core process. Rules should identify indicators and recommend the next analysis task; they must not claim exploitability without supporting evidence.

## 11. Findings and provenance

A finding is a normalized observation, not necessarily a vulnerability. It must point to one or more evidence records. Evidence may reference:
- input artifact hash and byte offset/range;
- raw tool output file and line/byte range;
- Ghidra function name/address and export file;
- derived artifact parent ID;
- rule ID and rule-pack version.

Findings are append-only per run where possible. New analysis creates new records; it should not rewrite the historical outcome of an older run.

## 12. Persistence

MVP: filesystem workspace with versioned JSON documents and raw output/artifacts. Use atomic write strategy: write temp file, flush/sync where applicable, then rename. Protect against partial JSON on crash.

Do not introduce a database until there is a demonstrated need for concurrent queries, large workspaces, or complex relationships. If SQLite is introduced later, preserve export/import and migration tests.

## 13. Ghidra Headless integration

- Ghidra is an optional external adapter.
- Detect `analyzeHeadless` from configured path, `GHIDRA_HOME`, or known installation paths; do not assume one hard-coded installation directory.
- Check Ghidra version and script compatibility before running.
- Create a unique temporary/project directory per execution to prevent project-lock collisions.
- Pass file paths and arguments as separate process arguments.
- Use a custom post-script for structured exports. Prefer stable JSON with a schema version; keep Ghidra logs separately.
- Store the Ghidra version, script version/hash, analysis options, and binary SHA-256.
- Set per-file analysis timeout and bounded job concurrency.
- Treat decompiler output as untrusted text. Escape it in terminal/report renderers.
- Do not automatically execute the imported target program.

## 14. Failure isolation

Classify failures:
- `tool_missing`
- `tool_version_unsupported`
- `spawn_failed`
- `timed_out`
- `cancelled`
- `nonzero_exit`
- `output_limit_exceeded`
- `parse_failed`
- `invalid_output`
- `storage_failed`
- `dependency_failed`

Store raw output and metadata even if parsing fails, as long as capture succeeded. Parser failure must not discard the process execution record.

## 15. Observability

- Structured logs with run ID, task ID, adapter ID, duration and status.
- Human-readable logs to stderr.
- JSON output to stdout must remain valid JSON without log noise.
- Keep debug/verbose logging opt-in.
- Never record full environment, credentials, tokens, or user home path in public reports unless explicitly requested.

## 16. Performance approach

Prioritize measurement:
- Avoid loading full large files for metadata/fingerprinting; stream hashes and bounded header reads.
- Keep process output streaming and bounded.
- Use bounded concurrency rather than spawning every task.
- Cache only deterministic static work with complete cache keys.
- Do not parallelize memory-heavy tools by default.
- Profile startup, fingerprinting, scheduler overhead, and large-file behavior before micro-optimizing.
