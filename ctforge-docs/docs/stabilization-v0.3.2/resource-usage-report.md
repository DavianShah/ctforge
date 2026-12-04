# Resource Usage Report — v0.3.2

- Date: 2026-12-04

## Enforcement

- MemAvailable at start 3.8 GiB, 3.6–4.1 GiB throughout (below the 6 GiB gate).
- All builds/tests ran serially under
  `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=1G -p CPUQuota=200%`
  with `CARGO_BUILD_JOBS=2`.
- No fuzzing engine. No stress testing. No Ghidra. No parallel full builds.
- Peak RSS not profiled with a dedicated tool; the 3 GiB cgroup cap is the
  enforced bound. No invented numbers.

## Gate runtimes

| Gate | Result | Time |
|---|---|---|
| fmt --check | pass | <1 s |
| clippy -D warnings | pass | ~3 s (warm) |
| check --all-targets --all-features | pass | ~3 s |
| test --workspace --all-features | **354 passed, 0 failed** | ~1 s exec |
| build --release | pass, 4.7 MB binary | 24.9 s |
| audit (fresh) | **failed**: network reset | — |
| audit --no-fetch | 0 vulns (1597 advisories, cache may be stale) | ~2 s |

## Cleanup

- Crafted pcap temp files and extraction temp dirs removed by exact path.
- No `ctforge`/`cargo`/`rustc`/Ghidra background processes left (checked).
- No challenge binaries, flags, or private write-ups added to the repo.
