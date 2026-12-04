# Reverse Validation

Companion to `pwn-validation.md`. This covers what CTFORGE produces for
reverse-engineering work: symbol/structure inventory and decompiler-backed
function context.

## Static reverse facts (no Ghidra)

Every run produces these regardless of profile, from native analysis:

- Exported dynamic symbols with addresses (`elf.symbol.exported_functions`).
- Import inventory, including comparison routines (`elf.import.comparison_routine`).
- Section map with W/X flags.
- Linkage (static vs dynamic) and interpreter.

Observed on the corpus:

| id | exports surfaced | comparison routine | notes |
|---|---:|---|---|
| duar | 0 (none exported) | none | uses `strlen`/`puts` only |
| format-string-0 | 1 | `strcmp` | likely input validation |
| blunder | 2 | `strcmp`, `strcspn` | |
| chall | 3 | none | |
| chall(1) | 0 | none | |
| chall(2) | 0 | `strcmp` | |
| flagchecker | 0 (no symbols) | none | stripped; static facts limited |
| lariiii | 1 | `strcmp` | stripped but has a few exports |

## Ghidra deep path

Verified end-to-end on `duar` with Ghidra 12.1.2 via `pyghidraRun`:

- Program imported, analysed, post-script executed (`ctforge_export.py`).
- Export: 22 functions, 11 entry points, schema v1, validated by CTFORGE.
- Findings: one function candidate (`main`, token-matched) and one entry-point
  inventory, each with `Function`/`Address` evidence and the export path as
  `raw_ref`.

The adapter also accepts `analyzeHeadless` (Jython, Ghidra ≤ 11); a committed
fixture from a real Ghidra 11.4.2 run validates that export shape.

## What reverse users still do by hand

- Decompile and read function bodies (the export carries names/addresses, not
  pseudocode).
- Trace data flow and recover constants from disassembly.
- Solve validation logic.

This is intentional scope: CTFORGE organises and evidences; it does not replace
Ghidra's decompiler or the analyst's reasoning.

## Determinism

Two consecutive `reverse.elf-deep` runs on `duar` produced identical findings and
task statuses. Ghidra's own function naming is stable for a fixed binary and
version; this was observed, not assumed.
