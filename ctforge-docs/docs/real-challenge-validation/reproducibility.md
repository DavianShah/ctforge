# Reproducibility

## What was tested

For each analysis path, CTFORGE was run twice under equivalent conditions and
the persisted records compared.

| Scenario | Compared | Result |
|---|---|---|
| `pwn.elf-triage` on `format-string-0` | rule ids, titles, severities, evidence types | identical |
| `reverse.elf-deep` on `duar` (real Ghidra), fresh workspace, twice | findings + task statuses + native-analysis status | identical |

Fields that legitimately differ between runs — and are documented as volatile:

- `run_id` (fresh UUID per run),
- `finding_id` and evidence ids derived from it,
- `created_at` / `started_at` / `finished_at` timestamps,
- `duration_ms` in `execution.json`,
- the Ghidra project directory name (embeds a nanosecond id).

## Determinism sources

- Rules are ordered by `(rule_id, title)`; there is no hash-map iteration in
  output and no randomness in ranking.
- Native analysis reads a fixed byte range with deterministic arithmetic.
- Sort orders use `sort_unstable` on symbol/import names, then dedup: stable for
  distinct keys.
- Findings are numbered by the rule's stable title slug, so evidence ids are
  stable modulo the per-run finding id they embed.

## Caveats

- Ghidra's own function set and names are assumed stable for a fixed binary and
  Ghidra version; this was observed on one binary (`duar`) and one version
  (12.1.2). A different Ghidra version could name or find functions differently,
  which would change the Ghidra-derived findings. That is a property of Ghidra,
  not of CTFORGE's ordering.
- Tool versions (checksec, readelf, strings) are not yet recorded per execution
  in the persisted run; reproducibility across tool upgrades is therefore not
  guaranteed by the record. Cache-key plumbing exists (`cache.rs`) but is not
  wired to the run path in v0.2.0.
