# Operational Readiness — Index

- Date: 2026-12-04
- Base: `1f5a31b` + uncommitted v0.3.x working tree (not tagged/pushed/released)
- Binary: `target/release/ctforge` 0.2.0

| Document | Contents |
|---|---|
| `operational-audit.md` | Method, constraints, verified-good behaviour, ranked defects (P0–P3) |
| `reliability-matrix.md` | Startup, lifecycle, per-category, tool-failure, recovery — PASS/FAIL per scenario |
| `performance-benchmarks.md` | Measured startup/intake/triage/run/report; memory; what was deferred |
| `resource-usage.md` | Limits in code, subprocess discipline, disk, REPL |
| `cache-correctness.md` | Key completeness (correct) vs wiring (inert) |
| `data-integrity.md` | Findings persistence, linkage, duar regression, integrity defects |
| `external-tool-compatibility.md` | Dependency matrix, missing-tool behaviour, caveats |
| `daily-usage-simulation.md` | Multi-challenge session: what worked, what failed |
| `known-operational-risks.md` | Actionable risk list with per-file fixes |
| `final-readiness-report.md` | Verdict, per-category classification, release decision |

## Headline

No P0. Four open P1s: (R1) `relative_path` read-containment bypass; (R2) run does
not re-hash / missing input still "completes"; (R3) `findings list <CHALLENGE>`
ignored; (R4) per-challenge report leaks other challenges' failures. Cache is
inert. Usable today via challenge ids + explicit profiles; **not** release-ready
until P1s are fixed and the deferred (resource-gated) build/test/audit checks run.

## Constraint note

`cargo fmt/check/clippy/test/build` and `cargo audit` were **deferred**: host
MemAvailable stayed below the 6 GiB gate (2.4–4.2 GiB). Prebuilt current test
binaries were run under a 3 GiB cgroup. No check is claimed as passed that was
not run.
