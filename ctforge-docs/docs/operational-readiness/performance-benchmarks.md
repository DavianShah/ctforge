# Performance Benchmarks

- Date: 2026-12-04
- Binary: `target/release/ctforge` 0.2.0 (4.7 MB), built from this tree
- Host: Linux x86_64, 16 logical CPUs, 13 GiB RAM; **MemAvailable 2.4–4.2 GiB**
  during measurement (heavy gates deferred; these are light, bounded runs)
- Tool versions: `file` 5.45, GNU `strings`/`readelf` 2.42, `checksec` 2.6.0,
  `exiftool` 12.76
- Method: `/usr/bin/time -f '%e s %M KB'`, single run each, no cache (cache is
  inert — see audit). Numbers are wall time and peak RSS for the whole process.

## Startup and small operations

| Operation | Input | Runtime | Peak RSS |
|---|---|---|---|
| `--version` (×5) | — | ≤0.00 s each | ~3.6–3.8 MB |
| `inspect` | 20 MB random file | 0.01 s | 4.6 MB |
| `challenge add` | 26 KB ELF | 0.00 s | 5.0 MB |
| `challenge add` | 100 MB random file | 0.10 s | 5.1 MB |
| `pwn.elf-triage` run | 26 KB ELF, 4 external tasks | 0.11 s | 5.2 MB |
| `report` (md) | single challenge | 0.00 s | 5.2 MB |

Streaming behaviour confirmed: adding a **100 MB** file peaks at **~5 MB RSS**
(streaming SHA-256, bounded copy), and `inspect` on a 20 MB file stays at
~4.6 MB. Memory does not scale with input size for hashing/fingerprinting.

## Medium-input analysis

| Operation | Input | Runtime | Peak RSS |
|---|---|---|---|
| `triage --path` | 20 MB random | 0.60 s | 12.5 MB |
| `triage --path` (challenge) | 100 MB random | 0.55 s | 13.3 MB |

Triage reads an 8 MiB bounded prefix (`analysis::limits::MAX_CATEGORY_BYTES`) and
caps output, so 20 MB and 100 MB cost about the same (~0.55–0.60 s) and peak RSS
stays ~13 MB regardless of file size. This is the expected, correct behaviour.

## What was NOT measured (and why)

- **`cargo build`/`test`/`clippy` timing** — deferred: MemAvailable below the
  6 GiB gate for unrestricted cargo work. Prior docs record ~25 s release build
  and <1 s warm incremental; not re-measured here.
- **Ghidra deep profiles** — Ghidra not installed on this host; the deep task
  becomes `skipped_tool_missing`. No JVM memory measured.
- **Very large ZIP extraction / decompression bombs** — not run to keep the host
  responsive; bounded limits are unit-tested ([test-bin]) instead.
- **PCAP on large captures** — no large local capture; small real capture only.

## Observations / inefficiencies (no speculative optimisation applied)

- The **cache is inert** (`cache::lookup`/`store` have no production caller), so
  repeated runs of the same artifact re-execute every adapter. This is a
  correctness/feature gap, not a micro-optimisation target; wiring the existing
  cache is the smallest fix. See `operational-audit.md` P2 #4.
- `list_findings` and `collect_execution_failures` scan every `runs/` directory
  on each call. Fine at CTF scale (tens of runs); would need indexing only if a
  workspace accumulated thousands of runs.
- Scheduler readiness is recomputed O(tasks²) per round; profile DAGs are ≤5
  tasks, so this is irrelevant in practice (noted in T042, still accurate).

## Conclusion

No performance bottleneck is demonstrated for daily CTF use. Startup, intake,
triage, run, and report are all sub-second on representative inputs, and memory
is flat in input size thanks to streaming/bounded reads. No optimisation is
justified; the only "speed" issue is the unwired cache, which is a correctness
gap first.
