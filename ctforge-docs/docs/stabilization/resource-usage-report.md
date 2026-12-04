# Resource Usage Report — v0.3.1

- Date: 2026-12-04

## Enforcement

- Machine: Linux x86_64, 16 cores, ~13 GiB RAM.
- MemAvailable at sprint start: **4.5 GiB**, and 3.3–4.1 GiB during work —
  below the 6 GiB gate for unrestricted workloads.
- All compilation/testing ran serially under cgroup v2 via
  `systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=1G` with
  `CARGO_BUILD_JOBS=2`. A workload exceeding 3 GiB would be OOM-killed by the
  kernel inside the scope, not the host.
- No fuzzing engines (AFL++, libFuzzer, honggfuzz, cargo-fuzz, Radamsa) were
  run. No stress tests. No parallel full builds. No Ghidra.
- Peak RSS was **not** measured with a profiler (none used); the cgroup cap is
  the enforced bound. No numbers are invented below.

## Measured gate runtimes (from cargo output)

| Gate | Result | Wall time |
|---|---|---|
| `cargo fmt --check` | pass | < 1 s |
| `cargo clippy --workspace --all-targets --all-features -D warnings` | pass | ~3 s (warm cache) |
| `cargo check --workspace --all-targets --all-features` | pass | ~3 s |
| `cargo test --workspace --all-features` | **337 passed, 0 failed** | ~1 s test execution |
| `cargo build --release` | pass | 24–26 s |
| `cargo audit --no-fetch` | 0 vulns (1597 advisories) | ~2 s |

## Process cleanup

- No `ctforge`, `triage`, `cargo`, `rustc` or Ghidra processes were left running
  (checked with `ps`/`pgrep` at several points).
- The previous review's leftover corpora `/tmp/fz` (300 files, 1.2 MiB) and
  `/tmp/fz2` (2 000 files, 7.9 MiB) were verified to be synthetic `.bin` files
  and deleted this sprint.
- Adversarial archives and extraction temp dirs created during testing were
  removed by literal path (no wildcard `/tmp` sweep).

## Audit — the previous "2,300-artifact" review

The v0.3.0 hand-back said the diff was "fuzzed with 2 300 adversarial artifacts".
Recovered the exact methodology from the reviewer subagent's transcript:

- A Python script (`random.seed(1)` and `random.seed(7)`) built **300** files in
  `/tmp/fz` (random magic prefixes + `os.urandom` bodies) and **2 000** files in
  `/tmp/fz2` (1–6 random signatures + random bytes).
- Each file was passed individually to `./target/release/ctforge triage <f> --path`
  (and the second batch to the debug build) in a shell `for` loop, checking only
  for the string `panic` in stderr.

Assessment:

- **Not a fuzzing engine.** It was seeded random-input generation fed one process
  at a time — a bounded adversarial smoke test.
- **No no-fuzz policy violation** in spirit (no continuous/mutation engine, no
  parallel floods). The word "fuzzed" in prose overstated it.
- **No peak RAM/CPU measured.** The corpora were ≤ 9 MiB total; each `triage`
  run reads an 8 MiB prefix, so per-process memory was intrinsically bounded.
- **Leftovers existed** (`/tmp/fz`, `/tmp/fz2`) and are now cleaned.
