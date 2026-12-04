# Forensic Tool Adapters — v0.3.2

- Date: 2026-12-04

## Implemented and validated

| Adapter | Tool | argv | Output | Status |
|---|---|---|---|---|
| `forensics.exiftool` | exiftool 12.76 | `-j -q -q -- <path>` | JSON, volatile keys dropped | **validated** (real PNG + 4 contract tests) |

- Runs through the existing `ProcessRunner` (argument vector, no shell, empty
  child env, timeout 20s, 4 MiB stdout cap, static-only class).
- Missing tool → `ProgramUnavailable` → `skipped_tool_missing`; run still
  completes (optional task).
- Metadata becomes one Info finding (`forensic.metadata.exiftool`) with a
  tool-output evidence excerpt; never claims hidden content.
- Registered in the tool registry (`ctforge tools check` shows
  `forensics.exiftool: available (12.76)`).

## Investigated, NOT wired (honest)

| Tool | Installed | Why not wired |
|---|---|---|
| binwalk | yes (2.x) | plain-text columnar output, no stable structured mode; would need a bounded parser and its own validation cycle |
| zsteg | yes | extremely noisy per-bitplane dump; needs a bounded filter/parser; risk of false "found data" |
| steghide | yes | requires a passphrase; not usable non-interactively without a supplied secret |
| yara | no | not installed; adapter untestable here |
| tshark | no | not installed; pcap handled natively instead |
| pdf-parser | no | not installed |

These are **not** claimed as integrated. They remain optional future work.

## State distinction preserved

The pipeline keeps these separate: tool unavailable (`skipped_tool_missing`) vs
analysis failed (`failed`/`timed_out`) vs indicator found (a finding) vs no
indicator (no finding). A missing tool never reads as a negative result.
