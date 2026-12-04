# Missed Detections

Findings CTFORGE did **not** produce, with the reason. Listed honestly so the
gap is visible rather than implied by silence.

| Gap | Category | Why it is missed | Severity of gap |
|---|---|---|---|
| ROP gadget inventory | PWN | ROPgadget/ropper not installed or integrated | Medium — main missing PWN capability |
| Format-string primitive | PWN | Static-only; no disassembly/dataflow to see a format arg reach `printf` | Medium |
| Stack buffer overflow reachability | PWN | Requires decompilation/dataflow, not just metadata | High (by design) |
| Cyclic-pattern offsets | PWN | Needs dynamic execution, out of scope | n/a (dynamic) |
| Pseudocode / decompiled body | Reverse | Export carries names/addresses, not C | Medium |
| Cross-references / call graph | Reverse | Not exported by the current post-script | Medium |
| Suspicious-string semantics | Reverse | Flags only flag-prefixed strings; does not infer purpose | Low |
| Anti-analysis / packing detection | Reverse | Not implemented | Low (not in v0.2.0 scope) |

## Example: `format-string-0`

CTFORGE reports that `__isoc99_scanf` is imported (Medium, "no width bound") and
that `strcmp` is imported (comparison logic). It does **not** report the actual
format-string vulnerability. That requires reading the code path where a
user-controlled buffer reaches a formatting call — a decompiler/dataflow task
outside the static, metadata-only scope of this milestone. Ground truth confirms
the challenge is a format-string task (source file present locally).

## Example: ROP potential

None of the corpus binaries was evaluated for ROP gadget availability. This
means a "no findings" result on a non-PIE binary (e.g. `chall`) says nothing
about its ROP potential. The absence is a tool gap, not evidence of safety.
