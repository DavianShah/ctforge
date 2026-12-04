# Steganography Validation — v0.3.1

- Date: 2026-12-04
- Status: **structure/metadata validated on real media; LSB and audio-payload
  extraction are NOT implemented.**

## Real artifacts tested

| Artifact | Shape | CTFORGE result |
|---|---|---|
| `chall.png` | PNG | format `PNG image`; stego/forensics leads; no fabricated payload |
| `chall(1).png` | PNG | same shape handling |
| `diff.wav` | WAV 16-bit mono 44.1 kHz | format `WAV audio 44100`; `WAV audio container` (+20 stego) |

## What the module does vs does not do

**Does (evidence-backed):**
- Detects PNG/GIF/JPEG/WAV structure, text chunks (tEXt/zTXt/iTXt), GIF comment
  blocks, JPEG EXIF/COM, bytes appended after PNG IEND / GIF trailer, and WAV
  chunk layout; reports them as **leads** with evidence, never "hidden content
  present".

**Does NOT do:**
- LSB bit-plane extraction or analysis (not implemented).
- Audio spectrogram generation (would need an external tool; not integrated).
- zsteg/steghide/stegseek integration (deferred P1).

## The distinction enforced

The module reports a **suspicious indicator** (a structure that *could* hide
data) separately from a **recovered payload** (bytes actually extracted). No rule
claims hidden data without the bytes; CTFORGE v0.3.1 never extracts an LSB or
audio payload. An image with no anomaly yields no stego lead.

## Honest limitation

Steganography is the least-validated category: real media are handled correctly
for structure, but there is **no real stego challenge** in the local corpus and
no LSB/audio extraction path. Treat the stego module as a structural lead
generator only. A "stego-challenge" verdict is not supported.
