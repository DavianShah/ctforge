# Known Limitations — v0.3.2

- Date: 2026-12-04

## Per category

- **PWN**: ELF metadata only (protections, imports, PLT/GOT, sections). No
  disassembly/decompilation in Rust. ROP gadget discovery not integrated.
- **Reverse**: deep analysis needs Ghidra (skipped cleanly if absent); not
  exercised this sprint. No Rust-side decompiler.
- **Crypto**: triage/lead only — encoding, classical, XOR detection with ranked
  candidates. Synthetic-validated; **no real challenge validated**. Not a solver.
- **Forensics**: structural facts + exiftool metadata. binwalk/YARA/tshark not
  integrated. PDF active-content flag is tokenized-substring, not a parser.
- **Steganography**: structure/metadata only. No LSB, no audio payload, no
  spectrogram. zsteg/steghide not wired.
- **Misc**: no QR decoding (zbarimg absent). No XML/JSON semantic analysis.

## Extraction

- ZIP only (stored + deflate), CRC-32 + size verified, guarded, partial-output
  cleanup. **Not** TAR/GZIP/BZIP2/XZ/7z/RAR, not ZIP64, no recursive extraction.

## PCAP

- Classic PCAP decoded (Ethernet/raw-IP/SLL). pcapng recognized but packets not
  decoded. No DNS/HTTP extraction, no stream reassembly.

## Environment

- Fresh advisory DB fetch failed (network); audit used the 1597-advisory cache
  which may be stale.
- Clean-container build not performed (no container runtime configured).
- Only `duar` has verified provenance; other local artifacts are of unknown event.

## Not in scope

Web, OSINT, Hardware. Live network. Challenge-binary execution.
