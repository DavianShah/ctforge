# CLI Specification

This is the proposed user-facing command contract. Names may be adjusted before the first public release, but should then be kept stable.

## 1. Global behavior

```text
ctforge [GLOBAL OPTIONS] <COMMAND>
```

Global options:
- `-w, --workspace <PATH>` — override workspace discovery.
- `-v, --verbose` — verbose logs to stderr.
- `-q, --quiet` — suppress nonessential human output.
- `--json` — machine-readable JSON to stdout for supported commands.
- `--no-color` — disable terminal colors.
- `--version` — print version/build information.
- `-h, --help` — help.

`--json` output must be valid JSON only. Logs and diagnostics go to stderr. Respect `NO_COLOR` and non-TTY output. Do not print progress spinners in JSON mode.

## 2. Proposed command tree

```text
ctforge
├── init <PATH> [--name <NAME>]
├── status
├── challenge
│   ├── add <PATH> [--name <NAME>] [--copy|--reference]
│   ├── list
│   ├── show <CHALLENGE_ID|NAME>
│   └── remove <CHALLENGE_ID> [--purge]
├── artifact
│   ├── list [CHALLENGE]
│   ├── show <ARTIFACT_ID>
│   └── verify <ARTIFACT_ID>
├── inspect <PATH|ARTIFACT_ID> [--deep]
├── triage <CHALLENGE|PATH> [--path]
├── extract <CHALLENGE> [--out <DIR>] [--max-file <BYTES>] [--max-total <BYTES>]
├── tools
│   ├── list
│   ├── check [--category <CATEGORY>]
│   └── info <TOOL_ID>
├── plan <CHALLENGE> [--profile <PROFILE>] [--format text|json]
├── run <CHALLENGE> [--profile <PROFILE>] [--jobs <N>] [--dry-run] [--yes]
├── findings
│   ├── list [CHALLENGE] [--severity <LEVEL>]
│   └── show <FINDING_ID>
├── report <CHALLENGE> [--format md|json] [--output <PATH>]
├── cache
│   ├── stats
│   └── clear [--dry-run]
└── config
    ├── show
    └── validate
```

The first working slice may implement fewer subcommands, but command naming and output behavior should follow this specification. Do not expose a command before its behavior is implemented and tested.

## 3. Command behavior

### `ctforge init <PATH>`
- Creates a workspace at the specified path.
- Fails safely if a non-empty unrelated directory exists; require an explicit `--force` only if later approved.
- Writes manifest with schema version and workspace ID.
- Prints next steps.

### `ctforge challenge add <PATH>`
- Default behavior copies the file/directory into workspace-managed `inputs/` and hashes files.
- `--reference` may be supported only if the referenced path is canonicalized and its mutability risk is clearly shown. It should remain read-only and may be deferred.
- Never executes the supplied file.
- Directory intake must enforce maximum file count, recursion depth, symlink policy, and total bytes.
- Duplicate content may be deduplicated by hash in a later phase; the first implementation can keep explicit copies.

### `ctforge inspect`
- Static fingerprinting only.
- Outputs facts, detected category, confidence/quality, and available next tools.
- Must not execute the input or make network connections.

### `ctforge triage <CHALLENGE|PATH> [--path]`
- Scores the artifact's fit against every in-scope category (crypto, forensics,
  stego, misc, pwn, reverse) using native facts only.
- Each category shows a deterministic score and its named contributing reasons,
  plus the profiles that fit. Several categories may be recommended together.
- The result is a **lead ranking**, never a confirmed challenge classification.
- Reads a bounded prefix (8 MiB); executes nothing; makes no network calls.
- With `--path`, treats the argument as a filesystem path instead of a workspace
  challenge.

### `ctforge extract <CHALLENGE>`
- Safely extracts the challenge's original artifact when it is a ZIP archive.
- **Only ZIP** (stored + deflate) is supported; TAR/GZIP/BZIP2/XZ/7z/RAR are not.
- Writes into `<workspace>/exports/extract/<run-id>/` by default, or `--out <DIR>`
  which must resolve inside the workspace (`storage::resolve_within`).
- Guards (all enforced before writing): rejects absolute paths, `..` traversal,
  drive letters, backslashes and control chars; refuses symlink and encrypted
  entries; enforces per-file (`--max-file`, default 32 MiB), aggregate
  (`--max-total`, default 128 MiB), entry-count (500) and compression-ratio
  (200:1) limits. Malformed archives produce a typed error.
- Writes files only; **never executes** anything extracted.
- Exit `3` (workspace/storage) on a refused entry (symlink, encryption, size).

### `ctforge tools check`- Checks configured executable paths and versions using safe version probes.
- Must not install tools.
- A version command is an external process and is subject to timeout/output caps.

### `ctforge plan`
- Creates a deterministic workflow plan without executing tools.
- Shows unavailable tools, required/optional status, dependencies, execution class, and estimated resource class (not fabricated duration).
- In JSON mode, emit the planned DAG and schema version.

### `ctforge run --dry-run`
- Equivalent to plan with invocation details, including executable and argument array.
- Redact environment variables and secrets.
- Never execute any child process except optional harmless version checks if explicitly requested; default dry-run should not run anything.

### `ctforge run`
- Runs static tasks by default.
- Requires explicit confirmation for dynamic local execution or remote-scoped actions.
- `--yes` must never bypass dynamic/remote authorization unless a separate explicit authorization flag and scope are provided.
- Reports partial results even when tasks fail.

### `ctforge report`
- Renders persisted run data only.
- Does not rerun tools.
- JSON report schema must be versioned.

## 4. Exit codes

Proposed codes:
- `0` — command completed successfully; workflow can still contain optional skipped tasks if documented in report.
- `1` — general/unexpected application error.
- `2` — invalid CLI usage or configuration.
- `3` — workspace/storage error.
- `4` — one or more required analysis tasks failed.
- `5` — requested tool or capability unavailable.
- `6` — operation cancelled by user.
- `7` — authorization/scope requirement not met.

For `--json`, include an `ok` field, `status`, and structured `error` object. Avoid changing exit-code meanings after 1.0 without a compatibility note.

## 5. Output statuses

Task status enum:
- `planned`
- `queued`
- `running`
- `succeeded`
- `failed`
- `timed_out`
- `cancelled`
- `skipped_tool_missing`
- `skipped_condition_false`
- `skipped_dependency_failed`
- `requires_authorization`
- `unsupported`

Tool availability enum:
- `available`
- `not_found`
- `version_unsupported`
- `misconfigured`
- `probe_failed`

Do not collapse all non-success cases into a generic `failed` label.

## 6. JSON output conventions

- Include `schema_version` on persisted and machine-readable structures.
- Use stable snake_case field names.
- Use UTC RFC 3339 timestamps.
- Represent paths as strings. Keep paths workspace-relative where possible.
- Use arrays for arguments; never serialize a shell command string as the source of truth.
- Include stable IDs, not only display names.
- Unknown optional fields may be added compatibly; breaking changes require schema version increment and migration/export tests.

## 7. Interactive mode

A REPL/TUI is not an MVP blocker. Later interactive mode must be a UI over the same application use cases; it must not implement separate business logic. All actions available in the TUI should have command equivalents where practical.

### 7.1 Interactive REPL (implemented)

Running `ctforge` with **no subcommand on an interactive terminal** launches a
REPL. `ctforge --help` still prints standard Clap help. When stdin is **not** a
TTY, a bare `ctforge` prints usage to stderr and exits `2` — it never blocks
waiting for input.

Startup shows the CTFORGE banner, the AI-free / local-first identity, a welcome
message, and the prompt `CTFORGE>`. Inside a module the prompt becomes
`CTFORGE(<module>)>`; with an active workspace it appends `[<name>]`
(e.g. `CTFORGE(reverse)[agrihack]>`).

Commands reuse the same dispatcher and service layer as the one-shot CLI. Each
REPL command is parsed into the same `Cli` and run through `app::run`; there is
no separate interactive business logic.

Meta-commands:
- `help` — list commands (context-aware).
- `modules` — list modules with availability (`available` / `planned`).
- `use <module>` — enter an available module; unavailable modules are refused.
- `back` — leave the module context.
- `workspace` / `workspace show` — show the active workspace.
- `workspace use <path>` — set the active workspace for the session (`~` expands).
- `profiles` — list workflow profiles (typically inside a module).
- `clear` — clear the screen.
- `exit` / `quit` — leave the REPL.

All other commands (`status`, `tools`, `challenge`, `artifact`, `inspect`,
`triage`, `plan`, `run`, `findings`, `report`, `config`) accept the same
arguments as the CLI and are dispatched unchanged against the active workspace. Line editing,
history (persisted), arrow-key navigation and tab completion for command/module
names are provided. Ctrl+C abandons the current line without leaving the REPL;
Ctrl+D or `exit` leaves it.

Only implemented modules and profiles are presented as usable. Modules without
an implementation are marked `planned` and cannot be entered.
