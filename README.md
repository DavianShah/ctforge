# CTFORGE

AI-free, local-first CTF reconnaissance and analysis orchestrator. Rust is the
control plane; specialist analyzers (`file`, `strings`, `readelf`, `checksec`,
Ghidra Headless) stay external and are invoked through bounded, argument-vector
process runs — never a shell, never executing the challenge binary.

## Status

v0.2.0 development. Static ELF triage and PWN analysis work end to end:
initialize a workspace, add a challenge artifact (copied and hashed, never
executed), inspect it, plan, run a profile, review evidence-backed findings, and
export Markdown/JSON reports.

Profiles: `reverse.elf-triage`, `reverse.elf-deep` (Ghidra),
`pwn.elf-triage`, `pwn.elf-deep` (Ghidra). PWN triage needs no external tool —
protections, imports, PLT/GOT and structure come from CTFORGE's own ELF parser. See [`ctforge-docs/docs/11-implementation-tasks.md`](ctforge-docs/docs/11-implementation-tasks.md)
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

# Dry-run a plan (no task executes; shows the exact argv that will run)
ctforge -w ~/ctf/ws plan <CHALLENGE_ID> --profile pwn.elf-triage

# Run static PWN triage (works with no external tools installed)
ctforge -w ~/ctf/ws run <CHALLENGE_ID> --profile pwn.elf-triage

# Deeper reverse analysis with Ghidra (optional; needs GHIDRA_HOME)
ctforge -w ~/ctf/ws run <CHALLENGE_ID> --profile reverse.elf-deep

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

Optional; CTFORGE detects but never installs them. No external tool is required
for PWN triage or for the integrity checks. `file`, `strings`, `readelf`,
`checksec` add corroborating evidence and degrade to a typed skip when absent.
Ghidra is optional: set `GHIDRA_HOME`; CTFORGE uses `pyghidraRun` on Ghidra ≥ 12
(Python scripts, requires the `pyghidra` Python package) and `analyzeHeadless` on
Ghidra ≤ 11 (Jython). Both launcher paths and their tested versions are recorded
in `ctforge-docs/docs/14-architecture-decisions.md` (ADR-017).

AI-free: no model, inference API or generative feature exists in the product.

## Installation notes

- The release binary is self-contained and runs outside the repository directory;
  `init`/`add`/`run`/`report` need no repository-only files.
- Example: `cargo build --release && cp target/release/ctforge ~/.local/bin/`.
- Before a scored event, run `ctforge tools check` and `ctforge status` on your
  workspace. See [`ctforge-docs/docs/competition-quickstart.md`](ctforge-docs/docs/competition-quickstart.md)
  (Troubleshooting section) and the operational audit in
  [`ctforge-docs/docs/operational-readiness/`](ctforge-docs/docs/operational-readiness/).

## Documentation

Start at [`ctforge-docs/README.md`](ctforge-docs/README.md). Agent instructions:
[`AGENTS.md`](AGENTS.md).

## License

MIT
