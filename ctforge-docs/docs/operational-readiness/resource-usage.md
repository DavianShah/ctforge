# Resource Usage

- Date: 2026-12-04
- Binary: `target/release/ctforge` 0.2.0
- Host: 13 GiB RAM, 16 CPUs, MemAvailable 2.4–4.2 GiB during the session.

## Audit-session resource discipline

The owner's laptop must stay responsive. The audit enforced:

- ≤3 GiB aggregate test memory: prebuilt test binaries were run under
  `systemd-run --user --scope -p MemoryMax=3G -p MemorySwapMax=0`.
- ≤2 workers / serial gates: `--test-threads=2`, one test binary at a time.
- No fuzzing, no stress testing, no uncontrolled background jobs, no parallel
  full suites.
- Heavy cargo compilation (`check`/`clippy`/`test`/`build`) was **not started**
  because MemAvailable stayed below the 6 GiB gate; deferred, not skipped
  silently.

## Application resource behaviour (measured)

| Dimension | Observation |
|---|---|
| Startup RSS | ~3.6–3.8 MB |
| Peak RSS, 26 KB ELF run | ~5.2 MB |
| Peak RSS, 20 MB triage | ~12.5 MB |
| Peak RSS, 100 MB add (hash/copy) | ~5.1 MB |
| Peak RSS, 100 MB triage | ~13.3 MB |
| Memory vs input size | flat for hashing/fingerprint; ~8 MiB prefix for triage |

Evidence: `performance-benchmarks.md`.

## Limits enforced in code (verified by reading `analysis/limits.rs` and module caps)

- Native category read prefix: **8 MiB** (`MAX_CATEGORY_BYTES`).
- Strings retained: 2000, each ≤256 chars.
- Candidates: 20; repeating-XOR key ≤32; XOR sample 64 KiB.
- ZIP entries parsed: 512; ZIP extraction: per-file 32 MiB, aggregate 128 MiB,
  500 entries, depth 2, ratio 200:1, input 64 MiB.
- ELF analysis: `MAX_ELF_BYTES` 256 MiB, every count/size capped.
- PCAP: 5000 packets walked, 200 summaries retained.
- Process output: per-task stdout/stderr byte caps (16 MiB/1 MiB typical, run is
  `task.stdout_limit_bytes.max(1)`); supervisor truncates one byte past limit.
- Process timeout: per-task, profile-declared; process group killed on expiry.

## Subprocess discipline

- One spawn point (`runtime::ProcessRunner`); adapters never spawn directly.
- Per-task timeouts; process grouped (`process_group(0)`) and the group is
  `SIGKILL`ed on timeout, so a forked grandchild in the same group dies too.
- `env_clear()` + explicit env; nothing inherited from the parent.
- No orphan processes observed after a completed run, an optional-tool failure,
  or a SIGINT-interrupted run (`pgrep` after each — none of ours) [run].
- Deep profiles cap Ghidra to one at a time (`max_concurrency = 1`); Ghidra is
  absent on this host so no JVM was started.

## Temporary disk usage

- Intake copies the input into `challenges/<id>/inputs/` (bounded 2 GiB max).
- Runs write `runs/<id>/{run.json,findings.json,executions/<task>/*}`.
- Extraction writes under `exports/extract/<uuid>` (default) or the `--out`
  target inside the workspace; partial output is removed on failure.
- Scratch workspaces created during the audit were under `/tmp/ctf-audit.*` and
  `/tmp/perfws`; large scratch files (100 MB, 20 MB) were deleted after
  measurement (`df` on `/tmp` unchanged afterwards).

## Interactive REPL

- Reads lines via `rustyline`; history persisted under
  `$XDG_STATE_HOME/ctforge` or `$HOME/.local/state/ctforge/repl_history`.
- Ctrl+C abandons the line without exiting; Ctrl+D/`exit` leaves.
- No background threads or handles beyond the line editor.

## Known resource ceilings (documented, not measured as failures)

- A tool that double-forks with `setsid` into a new session escapes the
  process-group kill; documented residual (`08-security-model.md` §4).
- Very large ZIPs beyond declared limits are refused, not partially extracted.
- Ghidra JVM memory is Ghidra's own; CTFORGE caps concurrency to 1 but does not
  constrain the JVM heap.
