# Findings Accuracy

How CTFORGE's findings on the local corpus compare with independently
established ground truth. See `pwn-validation.md` for the corpus and method.

## Metric summary

| Metric | Value | Denominator |
|---|---|---|
| Protection claims matching checksec | 8/8 binaries | all 4 protections each |
| Findings with a rule id | 100% | all generated findings |
| Findings with ≥1 evidence item | 100% | all generated findings |
| False positives observed | 0 | 30 findings |
| Unsupported (overstated) conclusions | 0 | 30 findings |
| Correct "no findings" on hardened binary | yes | `duar` |

These denominators are small and the corpus is eight binaries of unknown
provenance (except `duar`). They do not support a general precision/recall claim.

## Evidence traceability

Every finding cites evidence that names:

- the source (`native.elf`, `reverse.ghidra-headless`, `bin.strings`),
- the evidence type and a structured location (`Symbol`, `Function`, `Address`,
  `Line`, `ByteRange`),
- a detection quality (`ExactMagic` for native reads, `ToolReported` for tools).

Ghidra and strings evidence also carry a workspace-relative `raw_ref` pointing at
the export or the captured `stdout.log`. Verified by loading a persisted
`findings.json` and resolving each `raw_ref`.

## Honesty checks performed

1. **A hardened binary yields nothing.** `duar` (Full RELRO, canary, PIE, NX, no
   dangerous import) produced zero PWN findings. An eager detector would have
   emitted "no issues found ★" or invented something; CTFORGE stayed silent.
2. **Imports are not vulnerabilities.** `format-string-0` importing `scanf` is
   a `Low` "unbounded input" observation whose text says "presence is not proof
   of use"; a single import is not escalated to High.
3. **Protections are properties.** Each protection finding says it is an
   enabler, "not a vulnerability by itself".
4. **Function candidates are hints.** The Ghidra rule says the name "is a hint,
   not a conclusion".

## Known blind spots (understated, not overstated)

- Format-string *exploitation* is not detected; only the presence of formatting
  functions is surfaced.
- Control-flow hijack paths are not traced.
- ROP gadgets are not enumerated.

Understatement is deliberate and preferable to false confidence.
