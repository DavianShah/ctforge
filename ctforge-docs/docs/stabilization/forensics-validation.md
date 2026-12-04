# Forensics Validation — v0.3.1

- Date: 2026-12-04

## Real artifacts tested

| Artifact | Shape | Result | Ground truth |
|---|---|---|---|
| `chall.png` | PNG 750×271 RGBA | format `PNG image`, entropy 7.92 | matches `file` |
| `chall.zip` | ZIP, stored | `Archive lists 2 entries`, `Format: ZIP archive`; MD5 of extracted JPG matches Python | matches `unzip -l` (2 entries) |
| `chall(1).zip` | ZIP, deflate, 32 MiB | `Archive lists 2 entries`; default limits **refuse** the 87 MB entry (per-file guard) | matches `zipfile` sizes |
| `brainstorm.pdf` | PDF | format `PDF document`, entropy 7.82 | matches `file` |
| `chall(1).zip` → `foto.png.enc` | deflate payload | extracted byte-exact (831 118 B) | MD5 matches Python |

## Extraction correctness (independent verification)

- `chall.zip` stored JPG: extracted MD5 `e46a3f14…` == Python `hashlib.md5`.
- `chall(1).zip` deflate: `foto.png.enc` `c9e7a8ad…` == Python; `chall.DMP`
  `892aa96f…` == Python. This validates the in-house DEFLATE decoder against real
  compressed data, not synthetic vectors.

## Security guards exercised on real/adversarial archives

| Case | Behavior |
|---|---|
| `../escaped.txt` | skipped, nothing escaped |
| `/etc/...` absolute | skipped |
| symlink entry | refused (error, exit 3) |
| `zip -P` encrypted entry | refused (error, exit 3) |
| 87 MB entry at 32 MiB default | refused (per-file limit) |

Details: `archive-extraction-security.md`.

## AVI regression (RIFF ≠ WAV)

`2002050303.avi` is a RIFF container but **not** a WAV. An earlier build
labelled any RIFF file "RIFF/WAVE". Current build reports
`RIFF container (uncertain)` — correct. Covered by the triage restructure that
prefers confirmed structural parses (PNG/WAV/GIF/JPEG/PDF/ZIP/PCAP) and marks
short-magic containers uncertain.

## What is NOT validated

- PDF active-content (JavaScript) detection: no real PDF with `/JavaScript`
  locally; only synthetic (`pdf_flags_javascript` unit test).
- PCAP: **no real capture available** — synthetic only.
- Metadata depth (EXIF fields, PDF titles) on these specific files was not
  exhaustively cross-checked against `exiftool`; only structural facts were
  compared. ExifTool is not integrated as an adapter this sprint.
