# Final Operational Readiness Report

- Date: 2026-12-04
- Base: `1f5a31b` + uncommitted v0.3.x working tree (**not tagged, pushed, or
  released**)
- Binary audited: `target/release/ctforge` 0.2.0 (4.7 MB)
- Auditor: independent operational pass, resource-bounded (see constraints)

## Verdict

**NOT fully operationally ready.** No P0 was found, but four P1 defects are open
(two involve documented security/integrity guarantees). CTFORGE is usable today
for daily CTF reconnaissance via challenge **ids** and explicit `--profile`
choices; it is not yet safe to trust blindly for name-based filtering, per-run
hash attribution, or per-challenge failure reporting. Do not declare release
readiness until the P1s are fixed and a fresh, gated `fmt/check/clippy/test/build`
+ `cargo audit` pass.

This verdict is deliberately *not* "pass because tests are green": the suite was
not re-run this session (resource gate), and green unit tests would not have
caught any of the four P1 defects, all of which are cross-component
(manifest→read, run→hash, list→filter, report→scope).

## What is operationally verified

- Startup, one-shot CLI, help/version, non-TTY behaviour, exit-2 usage errors.
- Workspace init/discovery/status; corrupt `challenge.json` diagnosed without
  taking down the workspace.
- Intake with spaces/Unicode; artifact list/show/verify; tamper detected by
  `artifact verify`; challenge removal with/without `--purge`.
- All six categories exercise triage→plan→run→findings→report. PWN, Reverse,
  Forensics, Misc verified on real local artifacts; Crypto and Stego partial
  (synthetic only) — stated honestly.
- Missing required tool → run `failed`; missing optional tool / Ghidra → clean
  skip and the run still completes; malformed/adversarial ELF and ZIP → typed
  errors, no panic; no challenge binary executed; process group killed on
  timeout; no orphan processes.
- Bounded memory: 100 MB intake ~5 MB RSS; 20–100 MB triage ~13 MB RSS.
- Release binary runs outside the repository directory.

## Open P1 defects (must fix)

| # | Defect | Verified | Impact |
|---|---|---|---|
| R1 | `relative_path` read containment not enforced (tampered manifest reads outside workspace; bytes surface as findings) | yes (empirical) | security boundary vs `08-security-model.md` |
| R2 | Run does not re-hash input; missing input still reports `completed` | yes (empirical) | false-success record; integrity vs `05-data-model.md` §5 |
| R3 | `findings list <CHALLENGE>` silently ignored | yes | cross-challenge misattribution |
| R4 | Per-challenge report leaks other challenges' execution failures | yes | report misattribution |

### Why they were not fixed in this session

The brief forbids starting heavy work when MemAvailable < 6 GiB, and it stayed
between 2.4 and 4.2 GiB throughout. Fixing R1/R2/R3/R4 means editing
`run.rs`, `app/mod.rs`, `app/inspect.rs`, `reporting/json.rs`,
`reporting/markdown.rs`, and `storage/findings.rs`; none of that can be
**compiled or tested** under the gate. Applying unverified edits to a
containment/integrity path would risk a broken build and a silent security
regression — worse than an accurate audit. Per project policy ("A failing check
must be re-run after the fix; never claim a test passed that was not actually
executed"), the fixes are specified but **not applied**. See
`known-operational-risks.md` for the exact per-file remediation.

## Per-category readiness (required classification)

| Category | Status |
|---|---|
| PWN (native ELF) | **Operationally verified** |
| Reverse (ELF triage) | **Operationally verified** |
| Reverse deep (Ghidra) | **Unavailable** on this host (Ghidra absent); adapter degrades cleanly |
| Crypto | **Partially verified** (synthetic/crafted only) |
| Forensics | **Operationally verified** (real PNG/ZIP + exiftool) |
| Steganography | **Partially verified** (structural only; no payload analysis) |
| Misc | **Operationally verified** |

## Cache

- Key design: correct and complete (all required components, length-prefixed
  digest, unknown tool version not cached, corrupt cache = miss).
- Wiring: **none** — the cache is inert; repeated runs re-execute everything.
  Advertised `cache` commands work but provide no speedup. Fix = wire it (small).

## Data integrity

- Findings are evidence-backed, schema-versioned, per-run, and linked to
  challenge/artifact. Historical records preserved.
- `duar` regression: **0 findings is correct** (hardened, no dangerous imports).
- Defects: R2 (hash not re-verified / missing input completes), R4 (report
  failure misattribution). See `data-integrity.md`.

## Performance

- No bottleneck demonstrated: startup/intake/triage/run/report sub-second; memory
  flat in input size (streaming/bounded). No optimisation justified. The only
  "speed" gap is the inert cache (correctness first).

## Resource discipline

- All audit work bounded: ≤3 GiB cgroup for prebuilt test binaries, serial,
  ≤2 threads, no fuzzing/stress, no uncontrolled background jobs. Large scratch
  files removed. No orphan processes left.

## Gates

| Gate | This session |
|---|---|
| `cargo fmt --check` | **deferred** (MemAvailable < 6 GiB) |
| `cargo check` | **deferred** |
| `cargo clippy -D warnings` | **deferred** |
| `cargo test --workspace` | **deferred**; prebuilt (current) test binaries run and pass except two *stale* builds (their source-level test is green in the newest build) |
| `cargo build --release` | not needed; existing fresh release binary used |
| `cargo audit` | **not run** (network + gate) |
| clean-container validation | **not performed** |

None of the deferred gates is claimed as passed.

## Release decision

Owner action. Before tagging: (1) fix R1–R4 and any P2 chosen, (2) run the full
gated gate set plus `cargo audit` with network, (3) bump the crate version to
match the release narrative, (4) re-run this simulation. Do **not** tag, push, or
publish from this audit; the working tree is uncommitted v0.3.x work on top of
`1f5a31b`.
