# Stego Tool Adapters — v0.3.2

- Date: 2026-12-04
- Status: **none wired. Documented, not implemented.**

| Tool | Installed | Decision |
|---|---|---|
| zsteg | yes | Not wired. Output is a very noisy per-bitplane dump with weak signal; a naive mapping would produce false "hidden data" claims, violating the project's no-overclaim rule. Needs a bounded parser + validation cycle. |
| steghide | yes | Not wired. Requires a passphrase supplied by the analyst; not automatable safely without inventing one. |
| stegseek | no | Not installed; no adapter. |

## What stego support exists

Native structural analysis only (from `analysis::artifact`):
- PNG chunks (tEXt/zTXt/iTXt), bytes after IEND
- GIF comment blocks, bytes after trailer
- JPEG EXIF/COM segments
- WAV chunk layout

These are **leads**, never claimed hidden content. No LSB extraction, no audio
payload extraction, no spectrogram.

## Honest statement

zsteg/steghide integration is deferred. CTFORGE reports suspicious structure and
recommends the tools; it does not run them to extract stego payloads in this
build.
