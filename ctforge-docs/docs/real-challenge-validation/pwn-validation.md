# Real Challenge Validation — v0.2.0

Evaluation of CTFORGE against real, locally available challenge artifacts.

## Corpus and provenance — read this first

The binaries below are present on the development host (`~/Downloads`) and were
supplied by the repository owner. **Provenance is not verified for most of
them.** Only `duar` has a stated competition attribution (AgriHack) and a local
source file (`duar.c`). For the others, the competition of origin is unknown; the
file names (`chall`, `chall(1)`, `chall(2)`) are generic download artefacts.

Consequently:

- These results demonstrate that CTFORGE works on *real, non-synthetic* ELF
  binaries of the kind used in CTFs.
- They do **not** support any claim about detection rates across a competition.
- No challenge binary, flag, or private write-up is committed to the repository.
  Reproducing a run requires the owner to place the files locally.

Hashes are SHA-256 of the exact bytes analysed. Ground truth for protections is
`checksec v2.6.0` plus `readelf`.

| id | sha256 (short) | size | arch | notes |
|---|---|---:|---|---|
| duar | `33c5a107…b98e1` | 16088 | x86-64 | AgriHack; has `duar.c`; input-validation (no stdio overflow) |
| format-string-0 | `206205a6…a76c9` | 16632 | x86-64 | format-string challenge; has `.c` |
| blunder | `9ef4804a…a545a` | 16344 | x86-64 | unknown event |
| chall | `fb91a7ae…f1ecbb` | 16192 | x86-64 | unknown event |
| chall(1) | `76bb9e6b…1d74` | 16120 | x86-64 | unknown event |
| chall(2) | `b01582fc…5243a` | 21848 | x86-64 | unknown event |
| flagchecker | `c0483e04…a11de` | 13768 | x86-64 | no symbols; likely reverse |
| lariiii | `ee107ac6…a9bdf` | 14392 | x86-64 | no symbols; likely reverse |

Environment: Linux x86_64, `rustc 1.95.0`, checksec v2.6.0, readelf (GNU
binutils), Ghidra 12.1.2 (PyGhidra 3.2.0 on Python 3.12).

## Method

For each artifact:

1. `ctforge challenge add <path>` (copies, hashes, never executes).
2. `ctforge plan <id> --profile pwn.elf-triage` — confirm the exact argv.
3. `ctforge run <id> --profile pwn.elf-triage`.
4. `ctforge findings list` — compare each finding against ground truth.
5. For `duar`: also `reverse.elf-deep` with real Ghidra, twice, for determinism.

The challenge binary is never executed at any step; only `file`, `strings`,
`readelf`, `checksec` and `analyzeHeadless`/`pyghidraRun` read it.

## Protection detection accuracy

Native `analysis::elf` output compared with `checksec v2.6.0`:

| id | RELRO (native / checksec) | Canary | NX | PIE |
|---|---|---|---|---|
| duar | full / Full | yes / found | yes | yes |
| format-string-0 | partial / Partial | no / none | yes | no |
| blunder | full / Full | yes / found | yes | yes |
| chall | full / Full | yes / found | yes | no |
| chall(1) | full / Full | no / none | yes | no |
| chall(2) | partial / Partial | no / none | yes | yes |
| flagchecker | none / No | no / none | yes | yes |
| lariiii | full / Full | yes / found | yes | yes |

**8/8 exact agreement** on all four protections, including the tricky
`chall(1)` (Full RELRO but no canary).

## Findings quality

| id | findings | notable |
|---|---:|---|
| duar | **0** | Correct: fully hardened, no dangerous imports. Honest silence, not a failure. |
| format-string-0 | 7 | scanf/fgets imports, no canary, non-PIE, partial RELRO, writable .got.plt |
| blunder | 3 | strcmp/fgets comparison logic, exports |
| chall | 3 | `system` (Medium), `read`, non-PIE |
| chall(1) | 3 | `read`, no canary, non-PIE |
| chall(2) | 6 | scanf/fgets, no canary, partial RELRO, writable .got.plt |
| flagchecker | 6 | `strcpy`/`memcpy`/scanf, no canary, no RELRO, writable .got.plt |
| lariiii | 2 | comparison logic, exports |

Spot checks against the source where available:

- `duar.c` uses `puts`/`strlen` and a 24-bit decode; there is no stack buffer
  overflow and no dangerous input call. CTFORGE reporting **zero** PWN findings
  is the correct answer, not a miss.
- `chall` imports `system`; CTFORGE flags it **Medium** — a lead, not an
  exploitability claim — with the rationale "invokes a shell with a command
  string" and an explicit note that presence is not proof of use.

## Ghidra deep (duar)

`reverse.elf-deep` completed with all six tasks succeeded, including
`ghidra [reverse.ghidra-headless]`. The export contained 22 recovered functions
and 11 entry points; CTFORGE surfaced `main` as a function candidate and listed
the entry points, each with a `Function`/`Address` evidence location and the
export path as `raw_ref`.

## Reproducibility

Two consecutive `reverse.elf-deep` runs on `duar` in a fresh workspace produced
identical findings (rule id, title, severity, confidence and evidence structure)
and identical task statuses. Run IDs and timestamps differ, as documented.

## Missed detections

- **ROP gadgets**: not evaluated — ROPgadget/ropper are not installed and are
  not integrated in v0.2.0. Recorded as a gap, not a pass.
- **Format-string exploitation primitives**: `printf` presence is only surfaced
  as input-handling when it is a direct import; CTFORGE does not analyse format
  argument usage. Deliberate scope (static, no disassembly).
- **Function-level PWN context** requires the deep profile and Ghidra; the
  triage profile has no decompiler data.

## False positives

None observed. Every finding matched an independently verifiable fact. Two
candidate over-statements were actively avoided in design and verified absent:

- Protection findings say "a property, not proof of exploitability".
- Import findings say "presence is not proof of use".

The `__libc_start_main` → `main` substring false positive was found during
development and fixed (whole-token matching, `__*` runtime helpers excluded);
the committed regression test covers it.
