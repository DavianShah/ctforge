# Reliability Matrix

- Date: 2026-12-04
- Base: `1f5a31b` + uncommitted v0.3.x working tree
- Binary: `target/release/ctforge` (0.2.0)

Legend: **PASS** = verified working · **FAIL** = defect (see
`operational-audit.md`) · **PARTIAL** = works with a documented caveat ·
**DEFERRED** = not verified this session (resource gate) · **N/A** = not
applicable to this host.

Scratch workspace: `/tmp/ctf-audit.3wbljX/ws`. Real artifacts: `/bin/true`,
`/bin/ls`, a text file, 4 KiB random bytes, real PNG text, real ZIPs (stored and
deflated), a traversal ZIP. All runs static-only; no challenge binary executed.

## A. Startup and CLI

| Scenario | Result | Evidence |
|---|---|---|
| Interactive startup (bare, TTY) | PASS | launches REPL (pty tests pass) [test-bin] |
| One-shot CLI subcommand | PASS | [run] |
| `--help` / `--version` | PASS | prints help / `ctforge 0.2.0` [run] |
| Non-TTY bare invocation | PASS | usage to stderr, exit 2, no block [run] |
| Invalid subcommand | PASS | exit 2 + usage hint [run] |
| Invalid arguments | PASS | exit 2 (clap) [run] |
| Quoted path with spaces | PASS | intake works [run] |
| Unicode path | PASS | intake works [run] |
| Missing workspace | PASS | exit 3, clear message [run] |
| Invalid configuration | PASS | `config validate` reports problems, exit 1 [run] |

## B. Workspace and challenge lifecycle

| Scenario | Result | Evidence |
|---|---|---|
| Init | PASS | [run] |
| Re-init | PASS (refused) | exit 1 "already initialized" [run] |
| Discovery / `-w` / switch | PASS | [run] |
| Challenge add/list/show | PASS | [run] |
| Duplicate challenge name | **FAIL** | accepted; later name commands fail "multiple challenges named" [run] |
| Duplicate bytes under new name | PASS (allowed) | spec permits explicit copies [run] |
| Artifact hash consistency | PASS | `artifact verify` matches until tampered [run] |
| Artifact immutability | **FAIL** | run does not re-hash; tamper/go missing still "completes" [run] |
| Challenge removal | PASS | refuses w/o `--purge`; `--purge` deletes [run] |
| Workspace reopening | PASS | state reloads [run] |
| Interrupted writes | PARTIAL | atomic temp+rename; JSON writes atomic [code] |
| Corrupt persisted metadata | PASS | `status` → PROBLEMS, other challenges load, restore returns OK [run] |

## C. Analysis workflow (per category)

| Category | Triage | Plan | Run | Findings | Report | Repeatable | Status |
|---|---|---|---|---|---|---|---|
| PWN | PASS | PASS | PASS | PASS | PASS | PASS | Operationally verified |
| Reverse | PASS | PASS | PASS | PASS | PASS | PASS | Operationally verified |
| Crypto | PASS | PASS | PASS | PARTIAL | PASS | PASS | Partially verified (synthetic) |
| Forensics | PASS | PASS | PASS | PASS | PASS | PASS | Operationally verified |
| Stego | PASS | PASS | PASS | PARTIAL | PASS | PASS | Partially verified (structural only) |
| Misc | PASS | PASS | PASS | PASS | PASS | PASS | Operationally verified |

Repeatability: two consecutive runs of the same profile produce identical task
statuses and finding sets (records are per-run; `run_id` differs) [run].

Real-artifact vs synthetic: PWN/Reverse/Forensics/Misc exercised on real local
files; Crypto and Stego validated on crafted/synthetic inputs only this session
(no offline real challenge for those categories was available).

## D. External tool failure handling

| Scenario | Expected | Result | Evidence |
|---|---|---|---|
| Missing executable (required) | fail run, typed | PASS `skipped_tool_missing`, run `failed` [run] |
| Missing executable (optional) | skip, continue | PASS `skipped_tool_missing` [run] |
| Non-zero exit | recorded, not crash | PASS `failed` + note "exit Some(N)" [run] |
| Malformed stdout | limitation, no fake value | PASS (exiftool/checksec parse→None) [code]/[test-bin] |
| Malformed JSON | limitation | PASS [test-bin] |
| Empty stdout | limitation | PASS [test-bin] |
| Oversized output | capped, flagged | PASS (byte caps) [test-bin] |
| Process timeout | killed, flagged | PASS (group kill) [test-bin] |
| Process termination | signal recorded | PASS `termination_signal` [code] |
| Tool crash | typed failure | PASS [test-bin] |
| Ghidra unavailable | skip gh idra, run completes | PASS [run] |
| Optional dep missing | graceful | PASS [run] |
| One optional failure doesn't destroy others | isolation | PASS [run] |

## E. Recovery and persistence

| Scenario | Result | Evidence |
|---|---|---|
| Ctrl+C during analysis | PASS (no orphan; completed or clean exit) | [run] |
| Process killed | run.json either complete or absent (new-run-only) | [run]/[code] |
| Partial output | cleaned on archive failure | [test-bin] |
| Corrupted cache | treated as miss | [code] |
| Stale findings | per-run records preserved | [run] |
| Repeated imports | allowed (no dedupe) | [run] |
| Repeated workflow runs | new run each time | [run] |
| Reopen after interruption | PASS | [run] |
| Temp artifact cleanup | archive partials removed | [test-bin] |
| Successful record referencing missing/incomplete artifact | **FAIL** (missing input → "completed") | [run] |

## Cross-cutting

| Area | Result |
|---|---|
| No shell interpolation (argument vectors only) | PASS [code]/[test-bin] |
| No challenge-binary execution | PASS [run]/[test-bin] |
| No network/telemetry by default | PASS [code] |
| Path containment (traversal/symlink) | PASS [test-bin]/[run] |
| Terminal output sanitized | PASS [test-bin] |
| Bounded memory on large input | PASS (100 MB add ~5 MB RSS; 20 MB triage ~13 MB RSS) [run] |
