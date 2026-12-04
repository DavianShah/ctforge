# CTFORGE v0.3.0 — Release Readiness

- Date: 2026-12-04
- Base for the milestone: `1f5a31b`; work is on the working tree/branch at the
  time of writing (not tagged, not pushed — owner actions).
- Scope: add Crypto, Forensics, Steganography and Misc reconnaissance alongside
  the existing PWN/Reverse, per the revised v0.3.0 scope. Web, OSINT and Hardware
  are **deferred** and not implemented.

## Verdict

**P0 native multi-category scope is implemented, tested and validated on real
artifacts; not tagged or pushed.** Crypto/Stego/PCAP are validated on synthetic
fixtures only (no real challenge for those categories was available locally) and
are documented as such.

## Gates (run serially under `MemoryMax=3G`, `CARGO_BUILD_JOBS=2`)

| Gate | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | pass |
| Check | `cargo check --workspace --all-targets --all-features` | pass |
| Clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| Tests | `cargo test --workspace --all-features` | **318 passed, 0 failed** (3 Ghidra-gated ignored) |
| Release build | `cargo build --release` | pass (26.4 s) |
| Dependency audit | `cargo audit` | 0 vulnerabilities (1597 advisories) |

Note on `cargo audit`: an opportunistic DB refresh failed with a network error
near the end of the session; the final run used the cached DB (`--no-fetch`,
1597 advisories, 0 vulnerabilities). No dependency was added or changed by this
change (`Cargo.lock` unchanged).

Resource note: the host reached MemAvailable ≈ 3–4 GiB during this session, below
the 6 GiB policy gate for unrestricted workloads. Heavy gates were therefore run
serially with a hard `MemoryMax=3G` cgroup cap rather than refused; no fuzzing,
no parallel heavy builds, no unbounded extraction.

## What changed

Native bounded analysis for four categories (`limits`, `text`, `artifact`,
`triage`), findings through the existing evidence pipeline, four new native-only
profiles, a `ctforge triage` command, and REPL modules for crypto/forensics/
stego/misc. See `development-progress.md` (v0.3.0 entry) and ADR-018.

## Validation

Real artifacts: `duar` (PWN regression unchanged: completed, 0 findings), a real
PNG, and two real ZIPs (incl. 31 MiB) triaged and forensic-listed correctly.
Synthetic fixtures cover encoding/cipher/XOR recovery, embedded-signature
detection, PNG trailing data, and the no-execute invariant. Details:
`real-challenge-validation/v0.3.0-categories.md`.

## Competition readiness

`competition-quickstart.md` and `competition-validation-template.md` are added.

## Reviews

An independent reviewer audited the change against the task and the diff. It
verified no process spawn, network, `HashMap`, or unbounded read in the new
modules, fuzzed 2,300 adversarial artifacts through `triage` (debug + release,
no panic) and confirmed the findings schema stayed v1 (the new `FactBundle`
fields are in-memory only). Its 8 findings — four of them truthfulness
overclaims — were all fixed and regression-tested; see
`real-challenge-validation/v0.3.0-categories.md`. Test count rose from 314 to 318
with those regressions.

## Known limitations

- Crypto/Stego/PCAP validated on synthetic fixtures, not real challenges.
- No archive extraction; no external stego/forensic tools (binwalk, exiftool,
  zsteg, tshark) wired as adapters yet — native facts only in v0.3.0.
- Web/OSINT/Hardware deferred.
- `--jobs` still cannot raise a profile's safe concurrency ceiling (by design).

## Owner actions

- Review, then commit; tag and publish only with explicit owner approval.
