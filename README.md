# CTFORGE

AI-free, local-first CTF reconnaissance and analysis orchestrator. Rust is the
control plane; specialist analyzers (`file`, `strings`, `readelf`, `checksec`,
Ghidra Headless) stay external and are invoked through bounded, argument-vector
process runs — never a shell, never executing the challenge binary.

## Status

Early MVP. Static ELF triage works end to end: initialize a workspace, add a
challenge artifact (copied and hashed, never executed), inspect it, plan, run
the static workflow, review evidence-backed findings, and export Markdown/JSON
reports. See [`ctforge-docs/docs/11-implementation-tasks.md`](ctforge-docs/docs/11-implementation-tasks.md)
for task state and [`ctforge-docs/docs/development-progress.md`](ctforge-docs/docs/development-progress.md)
for the running log.

## Build

Requires stable Rust (`rust-toolchain.toml`).

```bash
cargo build --release
./target/release/ctforge --help
```

## Quick start

```bash
# Create a workspace
ctforge init ~/ctf/ws --name "My CTF"

# Add a challenge (input is copied into the workspace and SHA-256 hashed)
ctforge -w ~/ctf/ws challenge add ./challenge.bin --name "Web/rev task"

# Static fingerprint (never executes the file)
ctforge inspect ./challenge.bin

# Dry-run the ELF triage plan (no task executes)
ctforge -w ~/ctf/ws plan <CHALLENGE_ID> --profile reverse.elf-triage

# Run the static ELF triage workflow
ctforge -w ~/ctf/ws run <CHALLENGE_ID> --profile reverse.elf-triage

# Review findings and evidence, then report
ctforge -w ~/ctf/ws findings list
ctforge -w ~/ctf/ws report <CHALLENGE_ID> --format md --output report.md
ctforge -w ~/ctf/ws report <CHALLENGE_ID> --format json
```

Global options: `-w/--workspace`, `-v/--verbose`, `-q/--quiet`, `--json`,
`--no-color`.

## Safety defaults

- Static analysis only; the challenge binary is never executed.
- No shell: every external process runs with an argument vector.
- Every child process has a timeout and output caps; timeouts kill the process
  group.
- No network access or telemetry.
- Missing optional tools degrade to a typed skip, never a crash.
- Every finding cites evidence (artifact hash, execution, raw output location).

## External tools

Optional; CTFORGE detects but never installs them. `file` is the minimum for the
triage workflow; `strings`, `readelf`, `checksec` are optional, and Ghidra
Headless is optional and configured via `GHIDRA_HOME` or an explicit path.

## Documentation

Start at [`ctforge-docs/README.md`](ctforge-docs/README.md). Agent instructions:
[`AGENTS.md`](AGENTS.md).

## License

MIT
