# Competition Readiness — v0.3.1

- Date: 2026-12-04
- Verdict: **usable for local, offline triage across PWN/Reverse/Forensics/Misc;
  Crypto and Stego are lead generators only; PCAP is synthetic-validated.**

## Ready (validated on real artifacts)

- **PWN / Reverse triage**: native ELF analysis + rules; `duar` regression
  confirmed (0 findings, correctly silent on a hardened binary). External
  `file`/`strings`/`readelf`/`checksec` optional corroboration.
- **Forensics**: real PNG, ZIP (stored + deflate), PDF identified and structurally
  parsed; ZIP listing and extraction verified byte-exact against Python.
- **Misc**: format/entropy/encoding triage on real PNG/WAV/AVI/PDF/ZIP.
- **Safe extraction**: `ctforge extract <challenge>` with the full guard set.

## Lead-only (do not present as solving)

- **Crypto**: encoding/classical/XOR detection and ranked candidates. No real
  offline crypto artifact was available to validate end-to-end. It ranks leads;
  it does not output decrypted flags.
- **Steganography**: structural/metadata signals only; no LSB or audio-payload
  extraction.

## Not supported

- Web, OSINT, Hardware (out of scope).
- Live network / remote targets.
- TAR/GZIP extraction; ZIP64.
- QR codes; external forensic/stego tool adapters.
- Executing challenge binaries (by design).

## Pre-competition checklist

1. `CARGO_BUILD_JOBS=2 cargo build --release`; add `target/release` to PATH.
2. `ctforge tools check` — confirm which optional tools exist.
3. Confirm the event permits custom tooling.
4. Use `competition-quickstart.md`; record results with
   `competition-validation-template.md`.

## Honest caveat

This is a small, mixed corpus. Passing tests and the real-artifact checks above
show the tool works on files of each shape; they do not establish detection
rates across a competition. Validate live during the event and record it
separately from these synthetic/CI results.
