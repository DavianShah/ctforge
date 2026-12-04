# Category Validation Matrix — v0.3.1

- Date: 2026-12-04
- Corpus: locally available, owner-supplied artifacts under `~/Downloads`. No
  binary, flag, or private write-up is committed. Provenance is stated where
  known; otherwise "owner-supplied, event unknown".

## Summary

| Category | Real-artifact validation | Synthetic fixtures | Verdict |
|---|---|---|---|
| PWN | `duar`, 7 other real ELF (v0.2.0) | yes | **validated** (real) |
| Reverse | real ELF corpus (v0.2.0) | yes | **validated** (real) |
| Forensics | real PNG, JPEG-in-ZIP, ZIP ×2, PDF | yes | **validated** (real, parsing) |
| Steganography | real PNG, real WAV | yes | **partial** (structure/metadata real; LSB/audio-payload not implemented) |
| Misc | real PNG/WAV/ZIP/PDF/AVI | yes | **validated** (format/entropy) |
| Crypto | **synthetic only** | yes | **UNVALIDATED on real challenge** (no offline-solvable real artifact available) |
| Offline PCAP | **synthetic only** | yes | **UNVALIDATED** (no real capture available) |

Honest bottom line: a small, mixed corpus. It shows the analyzers work on real
files of each shape; it does **not** establish detection rates.

## Artifacts used (SHA-256 short)

| file | kind | sha256 (short) | size |
|---|---|---|---|
| duar | ELF64 PIE | `33c5a107…` | 16 088 |
| chall | ELF64 (heap0) | `fb91a7ae…` | 16 192 |
| blunder | ELF64 | `9ef4804a…` | 16 344 |
| chall.png | PNG 750×271 RGBA | `c5201915…` | 21 548 |
| chall(1).png | PNG 750×271 RGBA | (same shape, diff bytes) | 21 548 |
| chall.zip | ZIP, stored | `266e0507…` | 9 836 |
| chall(1).zip | ZIP, deflate | `a8900bcb…` | 33 669 186 |
| diff.wav | WAV 16-bit mono 44.1 kHz | `e55649b7…` | 1 323 078 |

## Provenance caveat

Only `duar` has a verified competition attribution (AgriHack). `chall.c` is a
picoCTF-style "heap0" source; the rest are owner-supplied files of unknown event.
Results demonstrate shape-correctness, not coverage.

## Tool versions

`rustc 1.95.0`, checksec v2.6.0, GNU readelf, `file`. Ghidra was not exercised
this sprint (deep profiles skipped by design; no Ghidra instance run).
