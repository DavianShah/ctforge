# Development Progress

Autonomous development log. Newest entries at the bottom. Each completed task
records implementation, files, tests, verification and the checkpoint commit.

Baseline toolchain: `rustc 1.95.0` / `cargo 1.95.0` (stable, Edition 2024).
Network access is available in this environment; `Cargo.lock` is committed.

---

## T000 — Repository audit and naming decision

- Status: complete
- Implementation: Audited all 17 docs, `schemas/`, `examples/`, `PACKAGE-MANIFEST.md`.
  Confirmed the repository was documentation-only (no source, no git). Chose
  `ctforge` as package/binary name and recorded ADR-012 (single binary crate
  first, split into `ctforge-*` crates only when a boundary gets hard to test).
- Files changed: `docs/14-architecture-decisions.md` (ADR-012).
- Tests executed: none (documentation task).
- Verification: full recursive listing confirmed no pre-existing code; toolchain
  and external-tool availability probed.
- Remaining issues: `03-tech-stack.md` records Rust 1.100.1 but actual stable is
  1.95.0; corrected expectation noted here, doc left for an owner-scoped fix.

## T001 — Cargo workspace bootstrap

- Status: complete
- Implementation: Created workspace root `Cargo.toml` (resolver 3, edition 2024
  via `workspace.package`), single member `crates/ctforge` producing binary
  `ctforge`. Added `.gitignore` (`/target`) and `rust-toolchain.toml` (stable +
  rustfmt + clippy). No external dependencies yet — added per-task as needed.
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`,
  `crates/ctforge/src/main.rs`, `.gitignore`, `rust-toolchain.toml`,
  `Cargo.lock`, `docs/11-implementation-tasks.md`.
- Tests executed: `cargo fmt --all -- --check`, `cargo check --workspace`,
  `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`.
- Verification: all four gates exit 0. `cargo run` prints `ctforge 0.1.0`.
- Remaining issues: none.

## T002 — CI quality commands

- Status: complete
- Implementation: Added GitHub Actions workflow running fmt / clippy / check / test
  on every push and PR. Uses `dtolnay/rust-toolchain@stable` (honoring
  `rust-toolchain.toml`) and `Swatinem/rust-cache`. No external analyzer needed.
- Files changed: `.github/workflows/ci.yml`.
- Tests executed: local gates re-run (see below); CI workflow itself runs on push.
- Verification: `cargo fmt --all -- --check`, `cargo check --workspace`,
  `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`
  all exit 0.
- Remaining issues: CI result observable only after push to GitHub.

## T003 — Root agent entry points

- Status: complete
- Implementation: Added root `AGENTS.md` (authoritative pointer to
  `ctforge-docs/AGENTS.md` + constraints + gates) and root `README.md` (build
  instructions, doc links). Package docs, index and cross-links already existed.
- Files changed: `AGENTS.md`, `README.md`, `docs/11-implementation-tasks.md`.
- Tests executed: verified every linked path resolves on disk.
- Verification: `ls` confirmed each documented entry point exists.
- Remaining issues: none.

## T010 — Domain IDs, enums, typed errors, schema version

- Status: complete
- Implementation: Added `domain` module (pure, no I/O). Typed newtype IDs via a
  macro (`WorkspaceId`, `ChallengeId`, `ArtifactId`, `RunId`, `ExecutionId`,
  `FindingId`) serialize as UUID strings and support `parse`. Added status enums
  (`TaskStatus`, `ToolAvailability`, `ExecutionClass`, `ArtifactOrigin`,
  `Severity`, `Confidence`, `DetectionQuality`) with snake_case serde and helper
  predicates. Added `SCHEMA_VERSION = 1` and `DomainError` (`InvalidId`,
  `UnsupportedSchemaVersion`, `InvalidField`) with `check_schema_version`.
  Deps: serde, serde_json, uuid (v4), thiserror.
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/lib.rs`,
  `src/main.rs`, `src/domain/{mod,ids,error}.rs`.
- Tests executed: `cargo test --workspace` — 7 unit tests pass (serde round-trip,
  skip/success semantics, ID parse rejection, schema-version mismatch).
- Verification: fmt / clippy (-D warnings) / check / test all exit 0.
- Remaining issues: none.

---

## T011 — Workspace init and manifest validation

- Status: complete
- Implementation: `domain::WorkspaceManifest` (schema_version, workspace_id,
  name, created_at via RFC 3339 `time`, ctforge version, default config) with
  validation (schema version, non-empty / bounded / control-char-free name).
  `storage::init` creates the documented layout (`challenges`, `cache`, `logs`,
  `exports`, `ctforge.json`), refuses non-empty unrelated dirs and re-init, and
  writes the manifest atomically. `Workspace::open` reloads and validates.
  Added `atomic` writes (temp + fsync + rename) and `resolve_within` path
  containment (lexical traversal + symlink-escape rejection).
  Deps: time, tempfile (dev). ADR-012 layout unchanged.
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/lib.rs`,
  `src/domain/{mod,workspace}.rs`, `src/storage/{mod,atomic,paths}.rs`,
  `tests/workspace_init.rs`.
- Tests executed: `cargo test --workspace` — 21 tests (17 unit + 4 integration).
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Fixed a
  real bug found by tests: init validated layout before creating the root, so
  canonicalization failed; root is now created first.
- Remaining issues: none.

## T012 — Versioned JSON read/write and path containment

- Status: complete
- Implementation: `storage::document` adds `load_versioned` / `store_versioned`
  over the atomic writer. Reads probe `schema_version` first so a wrong-version
  document is a hard, actionable error (never silently read as empty then
  rewritten), corrupt JSON is a typed `CorruptDocument`, missing is
  `LoadOutcome::Missing`, and every access is contained within the workspace
  root via `resolve_within`.
- Files changed: `src/storage/{mod,document,paths}.rs`, `docs/11-*.md`.
- Tests executed: `cargo test --workspace` — 26 tests (22 unit + 4 integration).
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Fixed a
  real bug the round-trip test caught: `resolve_within` appended a trailing
  slash when the target already existed (`join("")`), turning a file path into
  a directory reference so every `load` returned `Missing`. Now only joins a
  non-empty remainder.
- Remaining issues: none.

## T013 — Challenge add / list / show

- Status: complete
- Implementation: Domain `Challenge` and `Artifact` entities. Streaming
  `sha256_file` / `file_size` (bounded 64 KiB chunks). `storage::add_challenge`
  copies the input into `challenges/<id>/inputs/<name>`, refuses non-files,
  oversize inputs (2 GiB cap), control-char names and unsafe filenames, hashes
  and sizes the copy, and writes a versioned `challenge.json` index.
  `open_challenge` / `list_challenges` load by ID and scan the workspace.
  Input is copied, never modified; no reference mode yet (deferred).
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`,
  `src/domain/{mod,challenge}.rs`, `src/storage/{mod,hash,challenge}.rs`,
  `tests/challenge_intake.rs`.
- Tests executed: `cargo test --workspace` — 35 tests (26 unit + 9 integration).
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Fixed two
  real bugs caught by tests: `ChallengeIndex` persisted without `schema_version`
  so every reload failed as corrupt (added the field + constructor), and clippy
  flagged a collapsible if / non-key sort.
- Remaining issues: `relative_path` uses `to_string_lossy`; non-UTF-8 workspace
  paths would be lossy. Acceptable for MVP (UTF-8 workspaces recommended), worth
  revisiting if non-UTF-8 support is required.

## T014 — Artifact list / show / verify

- Status: complete
- Implementation: `storage::artifact` adds `list_artifacts`,
  `show_artifact` (by ID across challenges), and `verify_artifact` which
  recomputes SHA-256 of the stored file and compares to the recorded hash,
  returning a `VerifyOutcome { recorded, actual, matches }`. Missing workspace
  file is a typed error; unknown artifact is `ArtifactNotFound`. Provenance
  fields (origin, parent, is_original, size, hash) already on `Artifact`.
- Files changed: `src/storage/{mod,artifact}.rs`, `tests/artifact_verify.rs`.
- Tests executed: `cargo test --workspace` — 41 tests (26 unit + 15 integration).
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Six
  integration tests cover verify-clean, hash-mismatch, truncation, list/show,
  typed not-found and missing-file errors.
- Remaining issues: none.

## T020 — Clap command tree and exit codes

- Status: complete
- Implementation: `cli` declares the full documented command tree and global
  options (`-w/--workspace`, `-v`, `-q`, `--json`, `--no-color`). `app` dispatches
  implemented commands (init, challenge add/list/show, artifact list/show/verify)
  to storage use cases; unbacked commands return typed `NotImplemented` (exit 2)
  so no command pretends to work. `exit` maps errors to the documented codes
  (0 ok, 1 general, 2 usage, 3 workspace). `main` wires parse → run → exit code;
  JSON mode writes valid JSON to stdout only, errors to stderr.
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/{lib,main,cli,app,exit}.rs`,
  `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 52 tests (31 unit + 21 integration).
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Clap
  `debug_assert` passes. E2E tests cover help/version, usage exit 2, init→add→list,
  valid JSON stdout, workspace-missing exit 3, unimplemented exit 2.
- Remaining issues: `app.rs` JSON rendering is hand-assembled `serde_json::json!`;
  acceptable for MVP, revisit if output surface grows.

## T021 — Central process supervisor

- Status: complete
- Implementation: `runtime::ProcessRunner` executes an `InvocationSpec`
  (program + `Vec<OsString>` args, cwd, explicit env, stdin=null, timeout,
  stdout/stderr byte caps, execution class). Guarantees: argument vector only
  (never a shell); `env_clear` + explicit env map; capped capture with
  `*_truncated` flags; a wall-clock deadline races `child.wait()` and kills the
  whole process group (`process_group(0)` + `kill(-pid, SIGKILL)`) on timeout;
  exit code / signal / duration preserved. Dynamic/remote invocations are
  refused unless the runner has authorization. Deps: tokio (narrow features),
  libc (unix).
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/lib.rs`,
  `src/runtime/{mod,spec,supervisor}.rs`.
- Tests executed: `cargo test --workspace` — 60 tests.
- Verification: fmt / clippy `-D warnings` / check / test all exit 0. Fixed a
  real timeout bug caught by test: the deadline wrapped only `child.wait()`
  while `join!`-ed pipe reads blocked until the child died, so a timeout never
  fired. Now the whole wait races the deadline and pipe reads run as tasks
  collected after the child is reaped. Regression tests cover literal-argument
  shell-injection, truncation, timeout, missing program, authorization and
  env-allowlist.
- Remaining issues: descendant cleanup beyond the process group (e.g. a tool
  that double-forks into a new session) is not guaranteed; documented ceiling.

## T022 — Structured logging and stdout/stderr separation

- Status: complete
- Implementation: `logging::init(verbose, quiet)` installs a `tracing_subscriber`
  fmt subscriber writing **only to stderr**, with `RUST_LOG` override and
  verbose→debug / quiet→error / default→info. Idempotent (ignores the
  already-installed case). `main` initializes it from global flags; `app`
  emits a structured `challenge added` event. Deps: tracing, tracing-subscriber
  (fmt, env-filter).
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/{lib,main,app,logging}.rs`,
  `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 61 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0. New E2E test
  proves `--json -v` stdout stays valid JSON while the log line lands on stderr.
- Remaining issues: logs are human-formatted, not JSON; structured JSON log
  output is not required for MVP and can be added later.

## T023 — Tool resolver and version probe

- Status: complete
- Implementation: `tools::resolve_executable` resolves from an explicit path or
  `PATH` (no shell), requiring a regular file with an executable bit on Unix.
  `probe_tool` runs a version command through the `ProcessRunner` (bounded
  timeout, 64 KiB caps) and returns a `ToolStatus` distinguishing
  `Available` / `NotFound` / `Misconfigured` / `ProbeFailed`, capturing the
  first version line. Non-zero exit and timeout are `ProbeFailed`, not errors.
- Files changed: `src/lib.rs`, `src/tools.rs`.
- Tests executed: `cargo test --workspace` — 68 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  absolute/PATH resolution, missing tool, available version parse and non-zero
  probe failure.
- Remaining issues: `version_unsupported` state exists in the enum but no
  adapter has a compatibility policy yet — set per adapter in later tasks.

## T024 — Fake-process test harness

- Status: complete
- Implementation: shared `tests/common/mod.rs` provides `FakeTools`, which writes
  real executable shell scripts into a temp dir: `fake` (fixed stdout + exit
  code), `echo_args` (prints each argument on its own line), `sleeper` (for
  timeout tests), and `script` for arbitrary bodies. Placed under `tests/` so it
  is not shipped in the library.
- Files changed: `crates/ctforge/tests/common/mod.rs`, `crates/ctforge/tests/fake_process.rs`.
- Tests executed: `cargo test --workspace` — 73 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Four runner
  tests prove arbitrary arguments (spaces, `$()`, backticks, `;`, leading dash)
  reach the fake tool verbatim, output/exit flow correctly, and a sleeper times
  out — with zero real external tools.
- Remaining issues: harness scripts are shell-based; a cross-platform (non-shell)
  fake would be needed before any non-Unix target.

## T030 — Streaming hash and bounded metadata

- Status: complete
- Implementation: `fingerprint::collect_facts` reads at most 1 KiB for signature
  detection and streams the SHA-256, so peak memory is independent of file size.
  Native `detect_format` recognizes a narrow set (ELF w/ class/endian/e_type/
  machine, PE via its MZ+offset signature, PNG, ZIP, gzip, PDF) and assigns a
  `DetectionQuality` — `ExactMagic` only on unambiguous magic; truncated ELF and
  bare MZ are `Heuristic`/`Unknown`, never a confident guess.
- Files changed: `src/lib.rs`, `src/fingerprint/{mod,signature}.rs`.
- Tests executed: `cargo test --workspace` — 76 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  ELF detection, a 4 MiB file (header stays bounded), truncated inputs, PE
  signature validation, all magics and unknown bytes.
- Remaining issues: `T031` (native signature checks) is substantially met by
  `signature.rs` here; remaining gaps are the optional `file` adapter (T032) and
  ELF-specific facts (T050).

## T031 — Native signature checks + `inspect` wiring

- Status: complete
- Implementation: signature detection landed in T030 (`fingerprint::signature`);
  this task exposes it through the CLI. `app::inspect` fingerprints a path or
  artifact ID and renders facts + detection quality; it never executes the
  input. `ctforge inspect <path|id> [--deep]` and `--json` are wired.
- Files changed: `src/app/mod.rs` (converted to module dir), `src/app/inspect.rs`,
  `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 84 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0; full suite run
  repeatedly with no failures. New E2E tests cover text inspect (reports PET/ELF
  magic, "No challenge binary was executed") and JSON inspect.
- Remaining issues: also fixed a real flaky-test bug found while running the
  suite: the fake-tool harness intermittently hit ETXTBSY ("Text file busy")
  because one test forked while another held a script's write fd. Fixed by
  serializing the write→spawn window with an async mutex (`common::serial_guard`),
  not by loosening assertions.

## T033 — Finding and Evidence entities

- Status: complete
- Implementation: `domain::finding` defines `Finding` (normalized observation with
  severity/confidence/status) and `Evidence` (typed `EvidenceType`,
  tagged `EvidenceLocation`, bounded excerpt, `raw_ref`, `EvidenceProvenance`).
  Validation enforces ADR-008 invariants: a finding must have unique non-empty
  evidence IDs, every referenced evidence must exist, evidence must point back
  at its finding, and excerpts are capped at 4096 chars. Data-only; persistence
  that resolves run references comes with workflow execution.
- Files changed: `src/domain/{mod,finding}.rs`.
- Tests executed: `cargo test --workspace` — 90 tests (+6 finding validation).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  no-evidence rejection, empty IDs, missing references, cross-finding mismatch
  and oversized excerpts.
- Remaining issues: `findings list/show` CLI (T034) needs run persistence; the
  domain model is ready for it.

## T034 — Findings list/show CLI

- Status: complete
- Implementation: `storage::findings` persists a run's `findings.json`
  (`FindingsDocument` = findings + evidence). `add()` re-validates the evidence
  invariant before persisting. `list_findings` scans all runs (optional severity
  filter, sorted by time); `show_finding` loads a finding and its evidence.
  CLI `findings list [--severity]` and `findings show <id>` render text or JSON.
  Severity/confidence vocabulary comes from the T010 enums (snake_case, stable).
- Files changed: `src/storage/{mod,findings}.rs`, `src/app/mod.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 92 tests (+2 CLI findings).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. E2E tests cover
  persist→show (JSON evidence count) and list + severity filter returning only
  matching findings.
- Remaining issues: findings come only from a run document; nothing produces
  them yet until adapters/workflow run (T032, T050+). `findings list` does not
  yet filter by challenge (needs run→challenge resolution).

## T040 — Versioned workflow/task schema

- Status: complete
- Implementation: `workflow` defines `Workflow` (id/version/execution class) with
  `BTreeMap`-keyed `TaskDef`s (adapter, deps, input, optionality, timeout, byte
  caps, concurrency, class). `validate()` rejects wrong schema version, empty or
  control-char ids, empty task sets, unknown/self dependencies, malformed input
  refs, and cycles, returning a deterministic topological order (Kahn with
  `BTreeSet` frontier). Input refs allow `$primary_artifact` and
  `task:<key>:<output>`.
- Files changed: `src/lib.rs`, `src/workflow/mod.rs`.
- Tests executed: `cargo test --workspace` — 99 tests (+7 workflow).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  linear ordering, cycles, self-cycles, unknown deps, bad input refs, wrong
  version and task-output references.
- Remaining issues: cycle detection initially inverted indegree semantics; fixed
  (indegree now counts a task's own unemitted dependencies). Scheduler and
  dry-run planner come in T041–T044.

## T032 — `file` adapter and parser

- Status: complete
- Implementation: `adapters::file::FileAdapter` (static class, id `system.file`)
  builds `file -b -- <path>` (path after `--` so a leading-dash path is not a
  flag; never a shell) and parses the first non-empty output line as a
  `tool_reported` description. Non-zero exit, empty output and timeout each
  yield an explicit limitation; raw stdout/stderr are always retained alongside
  the parse result. Parser version is recorded.
- Files changed: `src/adapters/{mod,file}.rs`, `src/runtime/spec.rs`, `src/lib.rs`.
- Tests executed: `cargo test --workspace` — 104 tests (+5 adapter).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  argument-vector construction (no shell), first-line parsing, non-zero exit,
  empty output and timeout, each preserving raw output.
- Remaining issues: also deduplicated `ExecutionClass` (runtime now re-exports
  `domain::ExecutionClass` instead of defining a second enum). A real `file`
  binary is present in this environment but CI tests use fixtures; a fake-`file`
  integration via `FakeTools` is covered by the T024 harness.

## T041 — DAG validation and deterministic planning

- Status: complete
- Implementation: delivered with T040. `Workflow::validate()` performs cycle
  detection and returns a deterministic topological order (Kahn, `BTreeSet`
  frontier). Scheduler (T042) reuses it and rejects invalid workflows before any
  task runs.
- Files changed: `src/workflow/mod.rs`.
- Tests executed: `cargo test --workspace`.
- Verification: cycle/self-cycle/ordering tests pass (see T040 + T042).
- Remaining issues: none.

## T042 — Bounded scheduler and per-adapter concurrency

- Status: complete
- Implementation: `workflow::scheduler::run` executes a validated workflow through
  a `TaskExecutor` abstraction. Honors dependencies (a task runs only when all
  deps succeeded), a global concurrency cap and per-adapter caps (via Tokio
  semaphores), and recomputes readiness each round. Executor uses boxed `Send`
  futures so tasks can be spawned on the runtime. Rejects zero concurrency and
  invalid workflows.
- Files changed: `src/workflow/{mod,scheduler}.rs`.
- Tests executed: `cargo test --workspace` — 111 tests (+7 scheduler).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  dependency ordering, required-failure skips dependents, optional failure does
  not block independent branches, missing-tool skip, bounded concurrency (peak
  ≤ cap), cyclic rejection and zero-cap rejection.
- Remaining issues: readiness recomputed per round is O(tasks²) — fine for MVP
  DAG sizes; optimize only if a measured need appears.

## T043 — Partial failure and skip semantics

- Status: complete
- Implementation: covered by the T042 scheduler. Required-dependency failure →
  dependents `skipped_dependency_failed` with a reason; optional failure records
  `failed` without blocking independent branches; missing tool →
  `skipped_tool_missing`. Status vocabulary from T010 preserves the distinction
  (`NFR-001`, `04-cli-specification.md` §5).
- Files changed: `src/workflow/scheduler.rs` (tests).
- Tests executed: `cargo test --workspace`.
- Verification: scheduler tests `required_failure_skips_dependents`,
  `optional_failure_does_not_block_independent_branch`,
  `missing_tool_skips_but_independent_continues` pass.
- Remaining issues: Ctrl-C cancellation *recovery* (readable partial run record)
  needs run persistence and is deferred to the run-execution task; the scheduler
  itself is cancellation-safe (spawned tasks are dropped).

## T044 — Dry-run plan output

- Status: complete
- Implementation: `workflow::planner::build_plan` renders a validated workflow as
  a deterministic `Plan` (topological order) of `PlannedTask`s showing adapter,
  resolved executable, exact argument array, deps, optionality, class and
  timeout. A central adapter table drives arg rendering so it cannot drift from
  run-time invocation. Unknown adapters are planned but marked
  `adapter_known: false`. No child process runs.
- Files changed: `src/workflow/{mod,planner}.rs`.
- Tests executed: `cargo test --workspace` — 116 tests (+5 planner).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  deterministic ordering, exact args/executable, unknown-adapter marking, cycle
  rejection and arg-array (not shell string) serialization.
- Remaining issues: `ctforge plan` CLI wiring (needs a profile→workflow source)
  lands with the ELF workflow profile (T054).

## T050 — ELF fingerprint facts

- Status: complete
- Implementation: `fingerprint::elf` parses the fixed ELF header (class 32/64,
  endianness, e_type, e_machine) from a bounded read, with an architecture
  name table. Truncated headers, non-ELF input and invalid class/endianness are
  typed errors, never guesses.
- Files changed: `src/fingerprint/{mod,elf}.rs`.
- Tests executed: `cargo test --workspace` — 123 tests (+7 ELF).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  ELF64/LE/x86-64, ELF32/BE/mips, aarch64, truncated, non-ELF, invalid class and
  on-disk read.
- Remaining issues: current `signature::detect_format` computes ELF fields with
  `from_le_bytes` only; `elf::parse_elf_facts` is endian-correct. A later
  refactor should route signature ELF detection through `parse_elf_facts` so
  big-endian ELF is reported correctly. Noted for T051+ when facts are surfaced.

## T051 — `strings` adapter

- Status: complete
- Implementation: `adapters::strings::StringsAdapter` (static, `bin.strings`)
  plans `strings -n <min> -- <path>` (argument vector, path after `--` so
  leading-dash/space paths are safe) and parses non-empty lines, capped at
  `MAX_LINES` (20k) with an explicit truncation marker. Non-zero exit / timeout
  yield a limitation and no value; raw output is always retained. Docs state
  strings are leads, not program logic.
- Files changed: `src/adapters/{mod,strings}.rs`.
- Tests executed: `cargo test --workspace` — 128 tests (+4 strings).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  argument-vector shape, line parsing, non-zero-exit raw retention and line-cap
  truncation.
- Remaining issues: line cap is a fixed constant; make it configurable when a
  config system exists.

## T052 — `readelf` adapter

- Status: complete
- Implementation: `adapters::readelf::ReadelfAdapter` (static, `elf.readelf`)
  plans `readelf -a -- <path>` and preserves full output, capped at 50k lines
  with a truncation marker. Non-zero exit (invalid ELF) is a limitation; raw
  stdout/stderr retained. Detailed ELF facts come from `fingerprint::elf`; this
  adapter's role is the raw section/symbol listing.
- Files changed: `src/adapters/{mod,readelf}.rs`.
- Tests executed: `cargo test --workspace` — 132 tests (+4 readelf).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  argument shape, valid output, non-ELF non-zero and empty-success handling.
- Remaining issues: parser is intentionally shallow (text preserved for later
  structured extraction); a version-gated section/symbol parser is a future task
  if findings need structured ELF symbols.

## T053 — `checksec` adapter

- Status: complete
- Implementation: `adapters::checksec::ChecksecAdapter` (static, `elf.checksec`)
  plans `checksec --file <path>` (Python-CLI form) and parses only a small known
  text shape: it looks for RELRO/Canary/NX/PIE labels and requires at least two
  to claim a recognized format. Unrecognized output → `unsupported` limitation
  with raw output retained (never misparsed). Non-zero exit / timeout are
  limitations. Tests use fixtures so no real checksec is required.
- Files changed: `src/adapters/{mod,checksec}.rs`.
- Tests executed: `cargo test --workspace` — 137 tests (+5 checksec).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  Python-style pairs, bash-style columns, unknown-format fallback, non-zero exit
  and argument-vector shape.
- Remaining issues: the bash `checksec.sh` uses positional args and a single
  tabular value line; the shared shallow parser recognizes the format but does
  not map columns precisely. Because the environment's `checksec` is a Python
  shim, the Python form is primary. A per-implementation arg/format matrix is a
  future refinement when a real run proves necessary.

## T054 — `reverse.elf-triage` profile and plan CLI

- Status: complete
- Implementation: `workflow::profiles::elf_triage()` returns the static ELF triage
  DAG — required `identify` (system.file) then optional parallel
  strings/elf_headers/checksec, all depending on `identify`. Every external step
  is optional so a missing tool degrades to a skip. `resolve_profile` maps names
  to workflows. Wired `ctforge plan` and `ctforge run --dry-run` to resolve the
  profile (default ELF triage), pick the challenge's original artifact, build the
  plan and render text/JSON. Dry-run never executes a task.
- Files changed: `src/workflow/{mod,profiles}.rs`, `src/app/mod.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 141 tests (+3 profiles, +1 CLI plan).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Profile tests
  assert static-only classes and identify-required/optional-others. E2E `plan`
  test asserts ≥4 tasks, dependency graph, args-as-arrays. Updated the
  unimplemented-exit-2 test to use `cache stats` now that `plan` works.
- Remaining issues: profile args come from the planner's central table; the ELF
  triage profile does not yet emit structured ELF facts into findings until run
  execution persists them (T033 model ready). Ghidra optional step (T055+) not
  yet added to this profile.

## T055 — Ghidra Headless adapter (invocation builder)

- Status: complete
- Implementation: `adapters::ghidra::GhidraAdapter` (static,
  `reverse.ghidra-headless`). `resolve_executable` checks an explicit path then
  `$GHIDRA_HOME/support/analyzeHeadless`; a missing install is `None`, not a
  crash. `plan()` builds the documented `analyzeHeadless <project_location>
  <project_name> -import <file> -overwrite` invocation as an argument vector,
  with a unique per-execution project name (pid + nanosecond) to avoid project-lock
  collisions and a long-but-finite timeout. `parse` records timeout/non-zero as
  limitations while retaining raw output. Validated by fixtures — no Ghidra in CI.
- Files changed: `src/adapters/{mod,ghidra}.rs`.
- Tests executed: `cargo test --workspace` — 147 tests (+6 ghidra).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  argument-vector (no shell), per-call project-name uniqueness, finite timeout,
  missing/explicit-path resolution and timeout-failure raw retention.
- Remaining issues: `plan()` uses a placeholder executable when Ghidra is absent
  so it is total; a real run requires the executable to resolve. The JSON export
  post-script (T056) and its parse are separate. Running analysis is gated behind
  an explicit configured path and is not in the default profile.

## T056 — Ghidra post-script and export schema

- Status: complete
- Implementation: `scripts/ghidra/ctforge_export.py` (PyGhidra) takes output
  path + schema version and writes a versioned JSON document (program name, image
  base, language, compiler, functions, exported symbols) with caps on function/
  export counts; no network/shell calls. Rust schema `adapters::ghidra_export`
  (`GhidraExport`/`GhidraFunction`/`GhidraExportedSymbol`) validates a committed
  fixture (`tests/fixtures/ghidra_export_v1.json`); `ghidra_script` records the
  script's SHA-256 and asserts the script contains no network/shell calls.
- Files changed: `scripts/ghidra/ctforge_export.py`,
  `src/adapters/{mod,ghidra_export,ghidra_script}.rs`,
  `crates/ctforge/tests/fixtures/ghidra_export_v1.json`.
- Tests executed: `cargo test --workspace` — 154 tests (+7 schema/script).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover the
  committed fixture, version rejection, round-trip, optional field, script hash
  and no-network/shell scan.
- Remaining issues: the Python script is validated structurally (hash + static
  scan) but not executed without Ghidra; a real Ghidra run is gated (T057). The
  schema is validated in Rust; formal JSON Schema generation is a later release
  concern per `schemas/README.md`.

## T057 — Optional Ghidra integration test

- Status: complete
- Implementation: `tests/ghidra_integration.rs` with two `#[ignore]`d tests that
  run only when `GHIDRA_HOME`/an explicit path resolves `analyzeHeadless`
  (assert the executable is a real file and the invocation is an argument vector
  ending in `-import`), plus a non-ignored test asserting resolution returns
  `None` when Ghidra is absent. CI never requires Ghidra.
- Files changed: `crates/ctforge/tests/ghidra_integration.rs`.
- Tests executed: `cargo test --workspace` — 155 passed (2 ignored).
- Verification: fmt / clippy `-D warnings` / test exit 0; ignored tests listed
  with their gating reason.
- Remaining issues: the ignored tests need a local Ghidra install to execute;
  `ctforge-export` post-script execution is validated structurally only.

## T060 — Markdown report

- Status: complete
- Implementation: `reporting::markdown` renders a whole-workspace report and a
  per-challenge section from **persisted** records only (never reruns tools):
  workspace header, artifacts table (name/size/sha256), findings with
  severity/confidence. Untrusted text is Markdown-escaped (`|`, `*`, `_`, `` ` ``,
  `#`, `<`, `>`, `\`) and excerpt lines capped. Wired `ctforge report <challenge>
  [--format md] [--output PATH]` (JSON report is T061).
- Files changed: `src/lib.rs`, `src/reporting/{mod,markdown}.rs`, `src/app/mod.rs`,
  `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 160 tests (+3 unit, +2 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  empty workspace footer, hostile-name escaping, findings-with-severity, E2E
  stdout render and file output.
- Remaining issues: fixed two real bugs tests caught: empty-workspace path
  returned before the "no tool was re-executed" footer, and the findings test
  never added a challenge. JSON report + schema validation next (T061).

## T061 — Versioned JSON report

- Status: complete
- Implementation: `reporting::json` builds a `JsonReport` (`schema_version`,
  workspace id/name, per-challenge artifacts + findings) from persisted records
  only, and collects execution failures from `<run>/run.json` documents when
  present. `render_json` serializes pretty JSON. Wired `report --format json`
  (whole workspace or a single challenge). Validated as JSON by E2E tests.
- Files changed: `src/reporting/{mod,json}.rs`, `src/app/mod.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 164 tests (+3 unit, +1 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover the
  versioned empty report, artifact inclusion + JSON validity, execution-failure
  collection (failed vs succeeded filtering) and an E2E versioned report.
- Remaining issues: `run.json` persistence format for task results is provisional
  until the run-execution path writes it; `collect_execution_failures` tolerates
  its absence (empty list). Formal JSON Schema generation is a later concern.

## T062 — Terminal-output sanitization

- Status: complete
- Implementation: `sanitize::sanitize_terminal` strips ANSI CSI/OSC/two-char
  escape sequences and C0/C1/DEL control characters while preserving `\n`/`\t`.
  Applied at the terminal rendering boundary in `main`: human output and error
  messages are sanitized; `--json` stdout is left as-is (JSON escaping handles
  content and must stay valid). Raw logs on disk remain untouched.
- Files changed: `src/lib.rs`, `src/{sanitize,main}.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 172 tests (+6 unit, +2 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Unit tests cover
  color, clear/cursor, OSC title, preserved newline/tab, embedded controls and
  log-injection. E2E proves a hostile filename's ESC is neutralized on the
  terminal (delivered via `challenge show`, since the challenge *name* is already
  control-rejected at the boundary) and that JSON mode stays valid JSON.
- Remaining issues: excerpt capping already enforced in the findings domain
  (4096 chars) and report renderers; sanitization is terminal-only by design.

## T063 — Workspace recovery and corruption diagnostics

- Status: complete
- Implementation: `diagnostics::diagnose` inspects a workspace and returns a
  `WorkspaceHealth` of typed `Diagnostic`s: missing directory / manifest are
  errors with a "run `ctforge init`" hint; a corrupt manifest is an actionable
  error ("unreadable or invalid ... restore or remove"); a wrong challenge schema
  version is a warning (not a hard error); partial `runs/` are reported as
  inspectable. Wired to `ctforge status` (text + JSON), exit 1 when problems.
- Files changed: `src/lib.rs`, `src/{diagnostics,app/mod}.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 179 tests (+6 diagnostics, +1 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  missing dir/manifest, healthy workspace, corrupt manifest, wrong-version
  warning, partial-run inspectability, and an E2E healthy→corrupt status.
- Remaining issues: recovery is read-only advice (restore/remove); no automated
  repair. A corrupt challenge.json blocks that challenge only — other challenges
  still load. Run resumption (resume vs new-run) is an explicit MVP "new-run-only"
  choice per `06-user-workflows.md` §8.

## T064 — Deterministic static cache

- Status: complete
- Implementation: `cache` stores parse results under a complete `CacheKey`
  (input sha256, adapter id+version, tool version, normalized args, config hash,
  workflow version, parser version). The digest length-prefixes each field so a
  separator cannot collide keys. Keys with an unknown tool version are never
  cached (non-reproducible); a corrupt cache is a miss, not an error. Added
  `storage::sha256_bytes` and a public atomic text-writer for the cache file.
  Wired `cache stats` and `cache clear [--dry-run]`.
- Files changed: `src/lib.rs`, `src/{cache,app/mod}.rs`,
  `src/storage/{mod,hash}.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 187 tests (+7 cache, +1 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests cover
  key stability, invalidation on every component change, non-cacheable keys,
  store/lookup, miss on different key, and dry-run clear.
- Remaining issues: nothing yet consumes the cache (no run-execution path calls
  lookup/store); the API is ready for it. Negative caching is intentionally absent.

## T065 — Security review and release checklist

- Status: complete (MVP-scope review)
- Review performed (P0 gates from `08-security-model.md` §12):
  - **No shell interpolation**: production code has zero `sh -c`/`bash -c`/
    command-string sites. All `/bin/sh` occurrences are test fixtures inside the
    supervisor tests (which prove argument-vector semantics).
  - **Single spawn point**: exactly one `Command::new`/`.spawn(` — the central
    `runtime::ProcessRunner`. No adapter spawns directly.
  - **No implicit network/telemetry/AI**: no network, HTTP, telemetry, or AI
    crates in `Cargo.lock`; no such code in `src/`.
  - **Environment**: `env_clear()` + explicit `envs(...)`; no inheritance.
  - **Timeouts/caps**: every invocation carries a timeout and stdout/stderr byte
    caps; the deadline kills the process group on Unix.
  - **No challenge execution**: default analysis is static; dynamic/remote
    require `ProcessRunner::with_authorization()` and are absent from profiles.
  - **Path containment**: `resolve_within` rejects traversal and symlink escapes.
  - **Untrusted output**: terminal output sanitized; findings excerpts capped;
    Markdown escaped.
  - **No panics on expected input**: production `unwrap` audit found one
    logically-infallible `get_mut` in topological sort; replaced with a safe
    `if let` (this commit).
- Files changed: `src/workflow/mod.rs`.
- Tests executed: `cargo test --workspace` — 187 tests.
- Verification: fmt / clippy `-D warnings` / check / test exit 0.
- Remaining issues: this is a static/code review, not a third-party audit.
  `cargo audit` was not run (network advisory DB); recommend it in release CI.
  A full threat-model exercise is a future task.

## T071 — End-to-end static ELF workflow

- Status: complete
- Implementation: `run::run_static_workflow` plans → schedules → persists the
  ELF triage workflow with real adapters through the central runner.
  `RealExecutor` (TaskExecutor) plans each task, runs it `static_only`, writes
  `executions/<task>/{stdout,stderr,execution}.log/json`, and collects parsed
  output. `create_findings` turns outputs into evidence-backed findings
  (`ToolReported`, raw_ref to the log). `run.json` records status/tasks; a
  missing optional tool degrades to `skipped_tool_missing` and the run still
  completes. Wired `ctforge run <challenge> [--profile]` via a per-command
  current-thread tokio runtime.
- Files changed: `src/{lib,app/mod,run}.rs`, `tests/cli.rs`.
- Tests executed: `cargo test --workspace` — 190 tests (+2 run, +1 CLI).
- Verification: fmt / clippy `-D warnings` / check / test exit 0. Tests assert
  `identify` succeeds, run.json + execution logs persist, findings are
  evidence-backed, optional-tool absence degrades gracefully, and the E2E CLI
  run treats the ELF as data (never executes it). Also verified manually via the
  real binary against `/tmp/synth.elf` (plan + run).
- Remaining issues: run is new-run-only per `06-user-workflows.md` §8; findings
  come from adapter stdout observation, not structured ELF symbol extraction.
  Ghidra step not yet in the profile (T055 adapter + T056 script exist; a run
  profile wiring them is future work).

## T072 — Performance baseline

- Status: complete
- Implementation: measured the release binary locally and recorded real numbers
  in `docs/performance-baseline.md` (no invented claims): ~3.6 MiB binary,
  negligible startup, ~0.01s for 10 MiB intake, ~0.13s for 100 MiB at ~4 MiB
  peak RSS. Peak RSS staying flat proves streaming hash + bounded header reads.
  Indexed the doc.
- Files changed: `docs/performance-baseline.md`, `docs/00-document-index.md`,
  `docs/11-implementation-tasks.md`.
- Tests executed: `cargo build --release`; manual `/usr/bin/time` measurements.
- Verification: numbers captured from the built binary in this environment.
- Remaining issues: scheduler O(tasks²) readiness and large-output memory ceilings
  not measured (MVP DAGs small); re-measure before optimizing.

## T073 — MVP release gate (partial — tag pending owner)

- Status: partial (verification complete; release **tag** deliberately deferred)
- What was verified against `15-definition-of-done.md` §4:
  - Clean **repository** checkout builds and tests green (190 tests). Note: the
    `ghidra_script` test needs the bundled `scripts/ghidra/` fixture present in
    the checkout — a full `git checkout`/`git archive` includes it.
  - `init` / `add` / `inspect` / `plan` / `run` / `findings` / `report` all work
    against a synthetic ELF through the real binary (verified manually).
  - Tool discovery reports availability; missing optional tools degrade to skips.
  - Dry-run is side-effect-free; no task runs during plan/dry-run.
  - Default analysis is static; `with_authorization()` is defined but never
    enabled, so no challenge binary executes and no network path exists.
  - Markdown + JSON reports render from persisted records only.
  - Output capture / timeout / cancellation / bounded concurrency work.
  - Performance baseline recorded with real measurements.
- Deliberately NOT done without owner confirmation:
  - Creating a git tag / declaring a public "v0.1.0 release". Tagging a release
    is an outward-facing act beyond autonomous checkpoint commits, so it is left
    for the owner.
  - `cargo audit` (needs the advisory DB / network) — recommended in release CI.
  - A clean *VM/container* build (this environment is the dev box; "clean" here
    means a fresh `git`-sourced tree).
- Files changed: `docs/11-implementation-tasks.md`.
- Remaining issues: to ship, the owner should (1) run `cargo audit`, (2) build
  in a fresh container, (3) `git tag v0.1.0` when satisfied.

---

## Release blocker remediation sprint (post-audit)

Addresses B1/B2/B3 and the security findings from the release-readiness audit.

### B1 — Non-hermetic run test (FIXED, commit 11a4a09)
- Root cause: `run::tests::run_executes_workflow_and_persists_records` asserted the
  required `identify` task succeeded, which needs a host `file`. With `env_clear()`,
  `Command` resolves bare names via the *child's* PATH or the default system PATH
  (never the parent's) — so a fake `file` on the parent PATH never helped, and a
  slim image without `file` failed the test.
- Fix: added `run_static_workflow_in_env` (public `run_static_workflow` passes an
  empty env — production unchanged). Tests inject an explicit child PATH pointing
  at a deterministic fake `file`. Added `run_without_file_tool_fails_required_but_persists`
  and made the CLI run test assert structure/persistence, not tool presence.
- Also fixed a real semantic gap: a *required* tool missing (`skipped_tool_missing`)
  now fails the run instead of reporting "completed".
- Verified: clean `rust:1.95-slim` container (no `file`) — all tests pass.

### B2 — Ghidra integration (VALIDATED, commit 2a04b83)
- Downloaded and ran a real Ghidra. Ghidra 12.2 requires Java 25 (not present);
  used **Ghidra 11.4.2** (Java 21, Jython 2.7.4).
- Found two real bugs the structural tests missed:
  1. `ctforge_export.py` used PyGhidra-only APIs (`os.makedirs(exist_ok=...)`,
     `@runtime PyGhidra`) → failed under stock Ghidra. Rewrote to run under
     Jython 2.7 and PyGhidra.
  2. The adapter's `plan()` omitted `-postScript`, so analysis never exported
     JSON; and it referenced a project dir that didn't exist. Added
     `script_path`/`export_dir`, emit `-postScript <script> <out> <v>`, and
     create the project location.
- Verified end-to-end: real `analyzeHeadless` → 18 functions/12 exports →
  validates against `GhidraExport`. Committed the real export as a fixture and
  added a gated E2E integration test (`GHIDRA_HOME`/`JAVA_HOME`/`GF_TEST_ELF`).

### B3 — Missing CLI commands (IMPLEMENTED, commit 8bc5aba)
- `tools list` / `tools check` / `tools info` via a built-in registry with bounded
  version probes; `config show` / `config validate` (reuses diagnostics);
  `challenge remove [--purge]` with containment checks (refuses without `--purge`
  when artifacts exist; purge requires the target be a direct child of the
  canonical `challenges/` dir). JSON output stays valid.

### Security findings (commit df94632)
- #3 execution_class advisory: added `ExecutionClass::most_restrictive`; the run
  executor applies it so a task declared dynamic cannot be downgraded to static;
  the static-only runner refuses it. Regression test added.
- #1/#2 UUID-path reads / TOCTOU: routed `runs/` and `challenges/` scans through
  `resolve_within` and skip symlinked entries that escape the workspace.
- #4 descendant cleanup: added a regression test proving a grandchild in the same
  process group is killed on timeout; `setsid` escape documented as accepted residual.

### Verification
- Host: fmt / clippy --all-features -D warnings / check --all-features /
  test --all-features (202 passed) / build --release — all OK.
- Clean container `rust:1.95-slim` (no `file`): fmt/clippy/check/release-build OK;
  tests all pass.
- `cargo audit`: 0 vulnerabilities, 0 warnings.

## T074 — Interactive REPL mode

- Status: complete
- Implementation: new `src/repl` (presentation layer) + `src/repl_entry.rs`
  (entry selection). Bare `ctforge` on an interactive stdin launches the REPL;
  `--help`/`--version` still go to Clap; non-TTY bare invocation prints usage to
  stderr and exits 2 without blocking. Each REPL line is tokenized (quote-aware,
  no shell/globbing/variable expansion) into the **same** `cli::Cli` and
  dispatched through the **same** `app::run` — no duplicated logic. Meta-commands
  (`help`, `modules`, `use`, `back`, `workspace show|use`, `profiles`, `clear`,
  `exit`/`quit`) mutate session context only: active module (prompt) and active
  workspace (injected as `-w`). Line editing/history/arrows/tab-completion via
  `rustyline` (narrow features: with-file-history, custom-bindings). Banner +
  AI-free/local-first identity + welcome. Ctrl+C clears the line without exiting;
  Ctrl+D/`exit` leaves. Only `reverse` is `available`; other modules show
  `planned` and `use` refuses them. Dep: rustyline 19.
- Files changed: `Cargo.toml`, `crates/ctforge/Cargo.toml`, `src/lib.rs`,
  `src/main.rs`, `src/repl/{mod,banner,session}.rs`, `src/repl_entry.rs`,
  `tests/{repl_dispatch,repl_tty}.rs`, docs (04, 02, 06, 11, 14 ADR-013),
  `AGENTS.md`/`CLAUDE.md` not required (layout unchanged).
- Tests executed: `cargo test --workspace --all-features` — 228 passed
  (+13 REPL unit, +4 dispatch integration, +3 TTY/startup, +1 parse/entry).
- Verification: fmt / clippy `--all-features -D warnings` / check / test all
  pass; release build OK. Manual pty session verified banner, `modules`
  availability, `use reverse` contextual prompt `CTFORGE(reverse)[agrihack]>`,
  `challenge add` with a space-containing quoted path, workspace switch.
- Remaining issues: tab completion covers first-word command/module names only;
  `profiles` lists the single built-in profile. TUI (Ratatui, T108) remains a
  separate post-MVP item.

## Branding — ANSI-Shadow startup banner

- Status: complete
- Implementation: replaced the interactive REPL startup banner with a large
  ANSI-Shadow-style Unicode block-letter wordmark spelling **CTFORGE** (embedded
  static string, 6 rows, 69 columns; no figlet/toilet/Python at runtime).
  Rendering respects terminal width (`ioctl(TIOCGWINSZ)`, overridable via
  `CTFORGE_TERM_WIDTH`) and falls back to the previous ASCII banner when the
  terminal is narrower than the wordmark or when `CTFORGE_ASCII_BANNER` is set.
  Product identity and subtitle preserved. Isolated in `repl/banner.rs`; REPL
  behavior unchanged (prompt still appears exactly once).
- Files changed: `crates/ctforge/src/repl/banner.rs`, `crates/ctforge/tests/repl_tty.rs`.
- Tests added: exact per-letter reconstruction (guards C-T-F-O-R-G-E spelling),
  6-row/width structure, 80/120-column fit, ASCII-only fallback, render identity,
  width/override style selection, and a pty test asserting the block wordmark
  renders and the startup prompt appears exactly once.
- Verification: rendered at 80 and 120 columns (Unicode, no wrap) and 50 columns
  (ASCII fallback) in a real pty; fmt / clippy --all-features / check / test
  (235 passed) / release build all OK.

## v0.2.0 — PWN & Reverse intelligence

Baseline before this milestone: 235 tests, fmt/check/clippy clean. Full audit in
`development/phase-0-baseline.md`.

### Defects fixed

- **D1 — Ghidra unvalidated.** Stock `analyzeHeadless` on Ghidra 12.1.2 has no
  Jython; `.py` post-scripts aborted. Adapter now discovers `pyghidraRun` and
  prefers it when a Python script is configured. Verified end-to-end: real
  Ghidra 12.1.2 produced a schema-valid 22-function export through the normal
  `run` path.
- **D2 — checksec misparse.** Text parsing attributed the `STACK CANARY` header
  as a canary value and kept ANSI escapes. Now requests `--format=json` (verified
  v2.6.0) and parses it precisely; columnar text is reported unrecognized, not
  guessed.
- **D3 — placeholder findings.** Replaced by a typed rule layer.
- **D4/D5 — no PWN path.** Native ELF analysis + `pwn.*` profiles added.
- **D6 — argv drift and ignored `--profile`.** Single registry; profile threaded
  through `plan` and `run`.
- **D7 — Ghidra wrote into immutable inputs and during plan().** Project/export
  dirs now live under the run directory and are created by the executor.

### Added

- `analysis::{facts,elf}` — bounded, bounds-checked ELF parser (ELF32/64, both
  endians) for protections, imports, exports, PLT/GOT, relocations, sections.
  `MAX_ELF_BYTES` 256 MiB; every count/size capped; typed `AnalysisError`.
- `rules.rs` — deterministic rules over a `FactBundle`; typed evidence with
  source + detection quality; whole-token function matching.
- `adapters/registry.rs` — one construction point used by planner and executor.
- `workflow::profiles::{ProfileSpec, resolve, describe, profile_ids}` with
  `reverse.elf-triage`, `reverse.elf-deep`, `pwn.elf-triage`, `pwn.elf-deep`.
- `run.rs` — new pipeline: native analysis → schedule → collect → rules →
  persist; `run.json` records profile and native-analysis status.
- REPL: `pwn` module available; `profiles` lists all four. Tools registry adds
  `reverse.pyghidra`.

### Bugs found and fixed by tests during development

- `parse_header` dropped `shoff`, so sections would never parse.
- Rule false positive: `__libc_start_main` matched the "main" keyword; fixed with
  whole-token matching and exclusion of `__*` runtime helpers (regression test).
- Evidence ids could collide across rules sharing an id; now include a slug of
  the title.

### Verification

- `cargo fmt --check`, `cargo check --all-targets --all-features`,
  `cargo clippy --all-targets --all-features -D warnings`: pass.
- `cargo test --all-features`: **281 passed, 0 failed** (was 235).
- Real corpus: 8 binaries, protections agree with checksec 8/8; findings match
  ground truth, including correct silence on the hardened `duar`.
- Deep profile on `duar` with Ghidra 12.1.2: 6/6 tasks succeeded, export
  validated, findings evidence-backed. Two consecutive runs produced identical
  findings and task statuses.
- Failure injection: non-ELF, truncated ELF and absent Ghidra all produce typed
  statuses/skips and never panic or execute the target.

### Remaining limitations

- ROP gadget discovery not integrated (ROPgadget/ropper absent).
- PWN native scope is ELF metadata; no disassembly or decompilation in Rust.
- Provenance unverified for most local corpus binaries (documented).
- `--jobs` is validated but does not yet override the profile concurrency.
- Dynamic/remote execution still absent by design.

## v0.3.0 — Multi-category reconnaissance (Crypto, Forensics, Stego, Misc)

- Status: complete (P0 native scope); Web/OSINT/Hardware deferred by scope revision.
- Implementation:
  - `analysis::limits` — one set of resource caps (8 MiB read prefix, string /
    entropy / zip / pcap / magic / XOR-key caps).
  - `analysis::text` — encoding detection (base64/base32/hex/binary/url/
    percent), classical ciphers (Caesar/ROT13/Atbash), single- and repeating-key
    XOR, hash-format hints, index of coincidence, all with an explainable
    `(reason, points)` score, a `Budget` (candidate/key caps + cancellation), and
    per-method ranking so one family cannot crowd out another.
  - `analysis::artifact` — magic scan, entropy profile, ZIP central directory,
    PNG/GIF/JPEG/WAV/PDF structure, classic-PCAP packet summaries; bounded, no
    extraction, no decompression.
  - `analysis::triage` — deterministic multi-category scoring with named reasons;
    several categories may be recommended; result labelled a lead, never a
    confirmed classification.
  - `analysis::category_facts` — single helper shared by `run` and `triage`.
  - `rules.rs` — new `text_rules` and `artifact_rules` over `FactBundle.text` /
    `.artifact`; findings keep schema v1 and cite typed evidence.
  - Profiles: `crypto.text-triage`, `forensic.artifact-triage`,
    `stego.artifact-triage`, `misc.artifact-triage` (native-only, optional
    `identify`). CLI: `ctforge triage <challenge|PATH> [--path]`. REPL modules
    `crypto`, `forensics`, `stego`, `misc` now `available`; `web` deferred.
- Files changed: `analysis/{limits,text,artifact,triage}.rs` (new),
  `analysis/mod.rs`, `rules.rs`, `run.rs`, `app/mod.rs`, `cli.rs`,
  `workflow/profiles.rs`, `repl/{mod,session}.rs`, `tests/categories_v03.rs`
  (new), `tests/repl_dispatch.rs`; docs `04-cli-specification.md`,
  `14-architecture-decisions.md` (ADR-018), `competition-quickstart.md`,
  `competition-validation-template.md`, `real-challenge-validation/v0.3.0-categories.md`.
- Tests executed (under `MemoryMax=3G`, `CARGO_BUILD_JOBS=2`, serial):
  `cargo fmt --check` pass; `cargo check --workspace --all-targets
  --all-features` pass; `cargo clippy --workspace --all-targets --all-features
  -D warnings` pass; `cargo test --workspace --all-features` → **318 passed,
  0 failed** (3 Ghidra-gated ignored); `cargo build --release` pass (26.4s);
  `cargo audit --no-fetch` → 0 vulnerabilities (1597 cached advisories; the
  opportunistic DB refresh failed with a network error).
- Real-artifact validation: see `real-challenge-validation/v0.3.0-categories.md`.
  `duar` PWN regression unchanged (0 findings, completed); real PNG/ZIP triaged
  and forensic-listed correctly; 31 MiB ZIP handled by prefix bounding.
- Bugs found and fixed during development: PNG `appended_bytes` returned the
  IEND offset instead of bytes-after-IEND; repeating-XOR candidates were crowded
  out of the global cap by single-byte candidates (fixed with per-method quota);
  clippy `manual_is_multiple_of`/collapsible-if nits.
- Independent review (fresh-context subagent) found 8 issues; four were
  truthfulness overclaims and all were fixed with regressions: GIF GCT not
  skipped (missed comments/appended data); embedded-signature rule claimed
  `ExactMagic`/High for incidental 3–5 byte substring hits (now signature-quality
  gated, verified against `/usr/bin/perl` and prose); `RIFF` mislabelled
  "RIFF/WAVE" at High; "binary" encoding mislabelled decimals; PDF `/JS`
  substring overclaimed; ineffective PCAP cap; profile doc mismatch; `read_bounded`
  short-read. Findings schema remains v1.
- Remaining limitations: Crypto/Stego/PCAP validated on synthetic fixtures, not
  real challenges; no archive extraction, no external stego/forensic tools wired
  as adapters yet; Web/OSINT/Hardware deferred.

## v0.3.1 — Competition stabilization & gap closure

- Status: complete for P0 items implemented; P1 external adapters deferred.
- duar investigation: historical 4 findings were pre-v0.2 placeholder
  per-tool observations (removed by the rule-layer rewrite in `5078353`); 0 is
  correct for a hardened, no-dangerous-import binary. Regression test
  `tests/duar_regression.rs` (skips if the binary is absent).
- Safe archive extraction (ZIP, stored+deflate) implemented with an in-house
  bounded DEFLATE decoder (no new dependency), full security guard set, and a
  `ctforge extract` command. Validated byte-exact against real `chall.zip` and
  `chall(1).zip` (MD5 == Python `zipfile`); traversal/absolute/symlink/encrypted
  all refused. See `stabilization/archive-extraction-security.md`.
- Fixed: WAV was labelled "RIFF container (uncertain)" even when its structure
  parsed; triage now prefers a confirmed structural parse (`WAV audio 44100`),
  while a real AVI stays "RIFF container (uncertain)". Regression test added.
- Resource safety: serial gates under `MemoryMax=3G`, `CARGO_BUILD_JOBS=2`; no
  fuzzing. Audited the prior "2,300-artifact" claim — it was a bounded seeded
  corpus smoke test (one process at a time), not a fuzz engine; no RAM measured;
  `/tmp` corpora cleaned.
- Real-category validation: PNG/ZIP×2/PDF/WAV/AVI validated; crypto and PCAP are
  synthetic-only (no suitable local artifact). Provenance stated in
  `stabilization/category-validation-matrix.md`.
- Deferred (honest): external forensic/stego adapters, TAR/GZIP extraction,
  ZIP64, CRC verification, clean-container test.
- Files: `analysis/{inflate,archive}.rs` (new), `analysis/mod.rs`,
  `analysis/triage.rs`, `app/mod.rs`, `cli.rs`, `tests/{archive_extract,
  duar_regression}.rs` (new); docs under `docs/stabilization/`, CLI spec,
  quickstart, this log.
- Gates (serial, `MemoryMax=3G`, `CARGO_BUILD_JOBS=2`): fmt pass; clippy
  `-D warnings` pass; check pass; test **337 passed, 0 failed** (+1 duar
  regression = 338 total across binaries); build release pass (24.4s);
  `cargo audit --no-fetch` 0 vulns.
- Not tagged, not pushed, not released.

## v0.3.2 — Competition readiness

- Status: P0 complete; P1 partial (external adapters honest-deferred).
- ZIP CRC-32 + declared-size verification added (`analysis/crc32.rs`,
  `analysis/archive.rs`); corrupt/truncated entries refused with typed errors;
  partial output cleaned on failure. Real `chall.zip` CRC `0xA862FAE1` matches
  Python. 12 archive unit tests + 6 CLI tests.
- PCAP linktype-aware decoding (Ethernet/raw-IP-101/SLL-113). Bug fixed: raw-IP
  captures previously decoded as "unknown". Cross-checked vs tcpdump: tcp=1,
  udp=1, packet count 2 == capinfos.
- exiftool adapter (`forensics.exiftool`) with exact argv, JSON parse, volatile-key
  drop, metadata finding, tool-registry entry; validated on real PNG + 4 contract
  tests (missing-tool path included).
- Full pipeline verified across all six categories on real artifacts; duar PWN
  unchanged (0 findings, analyzed).
- Gates (serial, `MemoryMax=3G`): fmt pass, clippy `-D warnings` pass, check pass,
  test **354 passed, 0 failed**, release pass (24.9s). `cargo audit` fresh DB
  fetch failed (network reset); `--no-fetch` 0 vulns (cache may be stale).
- Honest deferrals: binwalk/zsteg/steghide adapters unwired; crypto real-challenge
  validation blocked (no offline artifact); TAR/GZIP, ZIP64 unsupported;
  clean-container test skipped.
- Docs: `docs/stabilization-v0.3.2/`. Not tagged/pushed/released.

## Operational readiness audit (2026-12-04)

- Status: audit complete; **four P1 defects open and unfixed** (resource gate
  barred compile/test, so fixes were specified, not applied).
- Constraint: MemAvailable stayed 2.4–4.2 GiB (< the 6 GiB gate), so fresh
  `fmt/check/clippy/test/build` and `cargo audit` were **deferred**, not passed.
  Prebuilt (current) test binaries were run under a 3 GiB cgroup and pass except
  two stale builds.
- Verified good: startup/CLI/exit codes, workspace lifecycle, corrupt-metadata
  recovery, artifact verify, all six categories end-to-end, graceful missing-tool
  and Ghidra-absent behaviour, ZIP extraction guards, no orphan processes,
  bounded memory (100 MB intake ~5 MB RSS; 20 MB triage ~13 MB RSS), binary runs
  outside the repo. `duar` zero-finding regression still correct.
- Open P1: (R1) `relative_path` read-containment bypass via tampered manifest —
  empirically reads outside-workspace bytes into findings; (R2) run records the
  stored hash without re-hashing and reports `completed` over a tampered or
  vanished input; (R3) `findings list <CHALLENGE>` ignored; (R4) per-challenge
  report leaks other challenges' execution failures. Cache is inert (key correct,
  not wired). Several P2/P3 documented.
- Files: `operational-readiness/` (operational-audit, reliability-matrix,
  performance-benchmarks, resource-usage, cache-correctness, data-integrity,
  external-tool-compatibility, daily-usage-simulation, known-operational-risks,
  final-readiness-report); index + task tracker updated (T220–T228).
- Verdict: usable today via challenge ids + explicit profiles; **not** release
  ready until P1s are fixed and the deferred gates pass. Not tagged/pushed.
