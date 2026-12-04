# Misc Validation — v0.3.1

- Date: 2026-12-04

## Real artifacts tested

| Artifact | Shape | Result |
|---|---|---|
| `chall.png` | PNG | `PNG image`; misc lead via high entropy |
| `diff.wav` | WAV | `WAV audio 44100`; misc audio-container lead |
| `2002050303.avi` | AVI (RIFF) | `RIFF container (uncertain)`; correctly not WAV |
| `chall.zip` | ZIP | archive container |
| `brainstorm.pdf` | PDF | `PDF document` |

## Capabilities confirmed

- Format identification from magic + confirmed structural parse (PNG/GIF/JPEG/
  WAV/PDF/ZIP/PCAP/AVI-as-RIFF).
- Entropy profile and high-entropy flagging.
- Archive listing and (separately) bounded extraction — see
  `archive-extraction-security.md`.
- Encoding detection for text-shaped inputs (base64/hex/etc.) — synthetic
  validated; see `crypto-validation.md`.

## Not validated / not implemented

- QR codes: **not implemented** (no zbarimg integration). Do not claim it.
- Structured-data (JSON/XML) pretty-analysis: not a dedicated rule; raw bytes
  are surfaced via text facts only.
- Multi-layer transformation chains: detected as ranked per-encoder candidates,
  not automatically unwound as a chain.

## Honest limitation

Misc works as cross-shape format/entropy/encoding triage. It does not "solve"
misc challenges; it removes the guesswork of "what is this file and what is the
first thing to try".
