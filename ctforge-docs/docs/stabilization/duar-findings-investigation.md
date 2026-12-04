# duar Findings Investigation

- Date: 2026-12-04
- Artifact: `duar` (AgriHack), SHA-256
  `33c5a107b7b9bb505f42d6d0a4e77acb8dfbd12142c889927482a964e2db98e1`,
  16 088 bytes, x86-64, PIE, not stripped.
- Question: v0.3.0 reports "duar PWN regression: completed, 0 findings —
  unchanged", but a historical record shows **4 findings** for `duar`. Which is
  correct?

## Evidence

### Historical workspace (preserved, read-only)

`~/ctf/agrihack/` holds the original workspace. It contains one challenge
(`2da96a02-…`, name `duar`, same SHA-256) and two runs, both profile
`reverse.elf-triage` version `0.1.0`:

| run | time (UTC) | checksec task | findings |
|---|---|---|---|
| `f11def36-…` | 2026-12-04T03:00:42Z | **failed** (`exit Some(1)`) | **3** |
| `9aa343f7-…` | 2026-12-04T03:53:25Z | succeeded | **4** |

The historical findings (from `runs/*/findings.json`) are:

| title | kind | category |
|---|---|---|
| `identify output (system.file)` | `observation` | reverse |
| `elf_headers output (elf.readelf)` | `observation` | reverse |
| `strings output (bin.strings)` | `observation` | reverse |
| `checksec output (elf.checksec)` | `observation` | reverse |

Each is a **verbatim tool-output dump**, one per task, `severity: info`,
`confidence: medium`, `evidence_type: tool_output_line`. None names a rule, a
protection fact, or an import. The `checksec` one is literally
`RELRO=\u001b[m \u001b[32mcanary Canary=? NX=? PIE=?` — the exact ANSI/column
misparse bug that v0.2.0 fixed (checksec now requests `--format=json`).

These are the **pre-v0.2.0 placeholder findings** described in ADR-015
("Findings were placeholder `"<task> output"` observations with no rule, no
rationale, and no typed evidence"). They were removed in commit `5078353`
(`feat(v0.2.0): PWN + reverse intelligence with native ELF analysis`), which
replaced them with the typed rule layer. The presence/absence of the 4th finding
simply tracks whether the `checksec` task happened to exit 0 in that run.

### Current behaviour (this build)

Both profiles on the same artifact (byte-identical SHA-256):

| profile | status | native analysis | findings |
|---|---|---|---|
| `reverse.elf-triage` | completed | analyzed | **0** |
| `pwn.elf-triage` | completed | analyzed | **0** |

Ground truth for `duar` protections (`checksec --format=json`, v2.6.0):

```
relro=full, canary=yes, nx=yes, pie=yes, rpath=no, fortify_source=no
```

and native analysis agrees: full RELRO, canary present, NX on, PIE. `duar` has
**no dangerous import** (no `gets`/`system`/`strcpy`/unbounded `scanf`). Its
compile-time properties are all hardened.

## Determination

- **Zero findings is correct.** `duar` is a fully hardened binary with no
  dangerous imports; every rule in the typed layer is silent, which is the
  intended outcome (a clean, hardened target yields no leads).
- **The historical 4 findings were never meaningful observations.** They were
  per-tool output echoes (`kind: observation`) that predate the rule layer, and
  one of them captured a known bug (checksec ANSI misparse). They were
  deliberately replaced, not accidentally dropped.
- **Classification:** *correctly removed false positives* / *findings that were
  never meaningful*. Not a regression, not a suppression of valid observations.

## What could have been missed (checked)

The v0.2.0 corpus notes flag `duar` as "input-validation (no stdio overflow)"
with a `duar.c`. Current native analysis would surface a dangerous import if one
existed; none does. The `strings` output contains the literal
`./duar <nonce> <respons>` usage string, which is *not* flag-shaped and does not
match any flag prefix (`flag{`, `picoCTF{`, …), so the strings rule correctly
stays silent. No valid observation is being suppressed.

## Regression tests

- `crates/ctforge/tests/categories_v03.rs` — general no-execute invariant.
- `crates/ctforge/tests/duar_regression.rs` (added in this sprint) — asserts, on
  the real `duar` when present locally, that `pwn.elf-triage` and
  `reverse.elf-triage` both complete with **0 findings** and `native_analysis ==
  analyzed`, and that the run record is persisted. The test is skipped (not
  failed) when `~/Downloads/duar` is absent, so CI without the binary stays
  green and honest.

## Data preservation

The historical workspace at `~/ctf/agrihack/` is untouched; no old findings or
run records were deleted or rewritten. Only the read-only investigation above was
performed against it.
