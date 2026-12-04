# CTFORGE v0.2.0 — Release Readiness

- Date: 2026-12-04
- Base for the milestone: `bc8e71a`; deliverables at `b94969b`.
- Scope: PWN + Reverse intelligence (native ELF analysis, rule layer, profiles,
  Ghidra deep analysis, checksec JSON).

## Verdict

**Milestone work is complete and internally verified. Not tagged or pushed** —
those are owner actions, per project policy.

## Gates

| Gate | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | pass |
| Check | `cargo check --workspace --all-targets --all-features` | pass |
| Clippy | `cargo clippy --workspace --all-targets --all-features -D warnings` | pass |
| Tests | `cargo test --workspace --all-features` | **281 passed, 0 failed** (3 Ghidra-gated ignored) |
| Release build | `cargo build --release` | pass |
| Clean checkout | `git archive HEAD` → fresh dir, `cargo test --workspace` | **281 passed** |
| Dependency audit | `cargo audit` (offline, 1597 advisories) | 0 vulnerabilities |

Note on `cargo audit`: the advisory DB refresh failed with a network reset, so the
offline cache (1597 advisories) was used. That is the documented limitation, not
a pass on an unrun check.

## What changed

Native ELF analysis, deterministic rules, a single adapter registry, four
profiles, Ghidra PyGhidra support and precise checksec parsing. Details in
`docs/development-progress.md` and `development/phase-1-architecture.md`.

## Real-data validation

Eight local binaries through `pwn.elf-triage`:

| Binary | Status | Findings | Note |
|---|---:|---:|---|
| duar | completed | 0 | correctly silent: fully hardened, no dangerous import |
| format-string-0 | completed | 7 | scanf/fgets, no canary, non-PIE, partial RELRO |
| blunder | completed | 3 | comparison logic, exports |
| chall | completed | 3 | `system` (Medium), read, non-PIE |
| chall(1) | completed | 3 | read, no canary, non-PIE |
| chall(2) | completed | 6 | scanf/fgets, no canary, partial RELRO |
| flagchecker | completed | 6 | strcpy/memcpy/scanf, no canary, no RELRO |
| lariiii | completed | 2 | comparison logic, exports |

Protections agree with `checksec v2.6.0` on all 8. Ghidra 12.1.2 deep run on
`duar` produced a validated 22-function export; Ghidra version is recorded in
evidence. Repeat runs are deterministic (see `real-challenge-validation/`).

**Provenance limit:** only `duar` has a verified competition attribution. These
results show the tool works on real binaries; they do not establish detection
rates.

## Reviews

Two independent reviews were run against the change.

- **Security (P1 ×2, P2 ×2).** All fixed and regression-tested:
  - Ghidra post-script discovered relative to CWD → arbitrary Python execution.
    Now exe-relative only.
  - ELF parser unbounded (6.6 GB measured on a crafted 3 MB file) → global
    budgets; same input now tens of ms at a few MB.
  - Debug-build overflow panics → checked arithmetic throughout.
  - Unbounded export read → 64 MiB cap.
  - Overflow regression test now drives the exact path that panicked
    (relocation → symbol table at `u64::MAX-8`); verified to fail with the fix
    reverted and pass with it applied.
  - **Independently re-verified** by the reviewer, who re-ran the original PoCs
    against the patched tree rather than trusting the fix summary (debug build):
    memory amplification 6.6 GB / 21 s → 16 MB / 92 ms; relocation spin 24.5 s →
    97 ms; both overflow panics → typed results. No new issues in the fixed
    regions.
- **Integration (3 High, 5 Medium, 5 Low).** High items fixed: symbol-lookup
  overflow, dry-run/exec argv drift for Ghidra product paths, swallowed malformed
  export. Medium/Low fixed: static-canary false positive, placeholder evidence,
  missing CLI `--profile` test, import severity overstatement, doc drift, dead
  code, weak tests. Remaining low items are noted below.

## Known limitations (not blockers)

- ROP gadget discovery is not integrated (ROPgadget/ropper absent).
- Native analysis stops at ELF metadata; no disassembly/decompilation in Rust.
- Only `bin.strings` feeds rules; checksec/readelf/file values are recorded (and
  now visible as raw refs) but not turned into findings. Native facts are the
  source of truth by design.
- `--jobs` lowers but never raises the profile's concurrency ceiling.
- Cache is implemented but not wired to the run path.
- A few low-severity review notes are deferred as cosmetic (e.g. `GhidraInstall`
  carries `python_scripts` used for launcher selection but not persisted).
- No new dependencies were added; `Cargo.lock` changed only for the version.

## Owner actions before release

1. Decide whether to tag `v0.2.0` (not done).
2. Run `cargo audit` with a live advisory DB in a network-enabled job.
3. Optionally exercise the Ghidra `#[ignore]` integration tests on a second
   Ghidra version if support beyond 11.4.2 / 12.1.2 is claimed.
