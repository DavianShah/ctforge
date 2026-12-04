# Performance Baseline (T072)

Measured on the development machine (Linux 6.17, rustc 1.95.0, release build,
`lto = "thin"`). These are local-only measurements; no telemetry is collected
and no performance claim is made for other hardware (`10-testing-strategy.md` §9,
`03-tech-stack.md`).

## Method

```bash
cargo build --release
/usr/bin/time -f "%e s, peak RSS %M KB" <cmd>
```

## Results

| Operation | Result |
|---|---|
| Binary size (release) | ~3.6 MiB |
| Startup (`ctforge --version`) | < 0.005 s |
| Startup (`ctforge --help`) | < 0.005 s |
| `challenge add` 10 MiB file (copy + SHA-256 + fingerprint) | ~0.01 s |
| `challenge add` 100 MiB file | ~0.13 s |
| Peak RSS during 100 MiB intake | ~4 MiB |
| Streaming hash throughput | ~800 MiB/s |

## Interpretation

- **Memory is bounded.** Peak RSS stays ~4 MiB while hashing a 100 MiB file —
  evidence that streaming hash + bounded header reads work as designed
  (`02-architecture-design.md` §16); the file is never loaded into memory.
- **Intake is I/O bound.** ~800 MiB/s is near memcpy speed; no further
  optimization is warranted without a concrete need.
- **Startup is negligible.** No measurable CLI overhead; a dry-run/plan
  latency will be dominated by external tool execution, not CTFORGE.

## What is not measured

- Scheduler overhead on large DAGs (MVP DAGs are small; readiness is recomputed
  per round, which is O(tasks²)).
- Memory behavior under a tool that emits very large stdout/stderr (caps bound
  capture, but the cap × concurrency product is the true ceiling).
- Ghidra concurrency (no Ghidra in this environment).

These should be re-measured with representative fixtures before any optimization
is attempted. No unsupported performance claim appears in the README.

## Native ELF analysis (v0.2.0)

Measured on this host with `ctforge::analysis::analyze_path`, average over 20
runs, release build:

| Input | Size | Avg | Imports | Relocs | Symbols |
|---|---:|---:|---:|---:|---:|
| `duar` | 16 KB | 28 µs | 8 | 8 | 0 |
| `/usr/bin/gcc` | 1.0 MB | 446 µs | 137 | 142 | 12 |
| `libc.so.6` | 2.1 MB | 1.4 ms | 19 | 86 | 3132 |

The whole file is read once (capped at 256 MiB); parsing is a single pass with
bounded vectors. Robustness: 200,000 random inputs and 100,000 mutations of a
real ELF produced no panic; a header lying about 65535 program/section headers
was rejected in ~5 µs because counts are capped.
