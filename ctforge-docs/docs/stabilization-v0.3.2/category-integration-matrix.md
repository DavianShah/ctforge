# Category Integration Matrix — v0.3.2

- Date: 2026-12-04
- Pipeline tested end to end: Input → fingerprint → triage → plan → run →
  findings → report. All runs on real local artifacts unless marked.

| Category | Input | Triage | Run profile | Findings | Verdict |
|---|---|---|---|---|---|
| PWN | `duar` (SHA 33c5a107) | ELF binary | `pwn.elf-triage` | 0 (correct: hardened, no dangerous import), native `analyzed` | **verified** |
| Reverse | real ELF corpus (v0.2.0) | ELF binary | `reverse.elf-triage` | structural facts | **verified** |
| Crypto | text fixtures | crypto lead | `crypto.text-triage` | synthetic KATs only | **partial** (no real artifact) |
| Forensics | `chall.png`, `chall.zip`, `brainstorm.pdf` | PNG/ZIP/PDF | `forensic.artifact-triage` | 2 / 3 findings; exiftool metadata | **verified** |
| Steganography | `diff.wav` | WAV audio 44100 | `stego.artifact-triage` | 1 (WAV container) | **verified (structure)** |
| Misc | `2002050303.avi` | RIFF container (uncertain) | `misc.artifact-triage` | format/entropy | **verified** |
| Offline PCAP | crafted classic pcap | PCAP capture | `forensic.artifact-triage` | 2 packets, tcp+udp | **verified vs tcpdump** |

## Notes

- `duar` 0 findings is the investigated-correct behavior (see
  `duar-findings-investigation.md` in v0.3.1 docs and the regression test).
- Forensics ZIP now also **verifies CRC** and cleans partial output.
- Crypto and stego *payload* remain lead-only; see their validation docs.

## Per-module coverage is not claimed from registration

Every row above was produced by an actual run, not from a module being listed.
