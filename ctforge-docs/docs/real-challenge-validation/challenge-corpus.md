# Real Challenge Validation — Index

- `pwn-validation.md` — corpus manifest, protection accuracy, findings quality,
  determinism, missed detections and false positives for PWN triage and the
  Ghidra deep profile.

## Scope honesty

This directory records what was actually run. It has not been padded with
skipped or synthetic cases. The minimum corpora required by the v0.2.0 gate
(≥3 PWN, ≥3 reverse, plus `duar`) are met by the eight real binaries documented
in `pwn-validation.md`, **with the provenance caveat stated there**: only `duar`
has a verified competition attribution.

## Not yet covered

- ROP gadget discovery (tool absent).
- Any dynamic analysis (out of scope by design).
- A second Ghidra version (only 11.4.2 and 12.1.2 were reachable from this
  host; 12.1.2 was exercised end-to-end here, 11.4.2 was validated earlier via
  the committed export fixture).
