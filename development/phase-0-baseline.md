# Phase 0 — Baseline Audit (v0.2.0)

- Date: 2026-12-04
- Branch `master`, HEAD `bc8e71a`, clean tree at start.
- Toolchain: `rustc`/`cargo` 1.95.0, Edition 2024, 115 locked crates.

## Baseline gates (before any change)

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo check --workspace --all-targets --all-features` | pass |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| `cargo test --workspace --all-features` | 235 passed, 0 failed, 3 ignored |

The three ignored tests require a real Ghidra install (GHIDRA_HOME).

## What already worked

Workspace init, challenge/artifact management, inspect, tools/config, plan,
static run, findings list/show, reports (md/json), cache, REPL + banner.

A real run against `duar` succeeded on all four tasks with evidence-backed
observations.

## Defects found (with evidence)

| id | defect | evidence |
|---|---|---|
| D1 | Real Ghidra e2e failed: stock `analyzeHeadless` on Ghidra 12.1.2 has no Jython, so a `.py` post-script aborts with "Ghidra was not started with PyGhidra". | `cargo test --test ghidra_integration -- --ignored` failed: export not produced. `support/pyghidraRun --headless` + a venv with `pyghidra` produced a valid 22-function export. |
| D2 | checksec text parse corrupted output: header row treated as a canary value, ANSI escapes retained. | persisted finding summary `RELRO=\u{1b}[m \u{1b}[32mcanary Canary=? NX=? PIE=?`. |
| D3 | Findings were placeholders: one `"<task> output"` Info observation per task, no rule ids, no structured facts. | `runs/<id>/findings.json`. |
| D4 | Ghidra adapter unreachable: not in any profile, not in `adapter_for`. | `run.rs` match, `profiles.rs`. |
| D5 | No PWN module, no native ELF analysis beyond 4 header fields. | `fingerprint/elf.rs`, REPL marked pwn planned. |
| D6 | Dry-run argv drifted from real argv (checksec `--file <path>` vs `--file=<path>`), and `--profile` was silently discarded. | `workflow/planner.rs` table; `app/mod.rs` `profile: _`. |
| D7 | Ghidra `plan()` created directories and put the project inside immutable challenge inputs. | `adapters/ghidra.rs` `unique_project_location`. |

## Environment

Present: file, strings, readelf, objdump, nm, checksec v2.6.0, java 21,
python3, Ghidra 12.1.2 (with PyGhidra launcher). Absent: ROPgadget, ropper,
pwntools.

Real artifacts available locally: `duar` (+ `duar.c`), `format-string-0`
(+ `.c`), `blunder`, `chall`, `chall(1)`, `chall(2)`, `flagchecker`, `lariiii`.

## Architectural conflicts identified

The independent architecture audit (Agent 01, read-only) confirmed:

1. `fingerprint/elf.rs` imports `storage` for errors — a dependency inversion;
   native facts cannot be produced from a byte slice without faking a path.
2. `workflow/planner.rs` duplicated the adapter argv table and had already
   drifted (D6).
3. `run.rs` hardcoded the profile and `app` ignored `--profile`.
4. `ParseOutcome.value` was a string-only channel with no typed facts.
5. `adapter_for` was a hardcoded match spread across four files.

These were the first things addressed in Phase 2.
