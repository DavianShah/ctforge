# Known Limitations — v0.3.1

- Date: 2026-12-04

## Category coverage

- **Crypto**: validated on synthetic fixtures only. No real offline crypto
  challenge was available. It is a triage/lead tool, not a solver.
- **Steganography**: structure/metadata only. No LSB bit-plane analysis, no audio
  payload extraction, no spectrogram. zsteg/steghide not integrated.
- **PCAP**: classic-PCAP packet summaries parsed; **synthetic-validated only**
  (no real capture available). pcapng packet bodies are not decoded (header
  recognized, packets not parsed). No file carving from captures.
- **Forensics**: structural facts only; EXIF/PDF-metadata depth not cross-checked
  against ExifTool (not integrated). YARA/Binwalk/TShark not integrated.
- **Misc**: no QR decoding (zbarimg not integrated); no XML/JSON semantic
  analysis.

## Extraction

- ZIP only (stored + deflate). No TAR/GZIP/BZIP2/XZ/7z/RAR, no ZIP64.
- No CRC-32 verification in the reader (correctness was verified out-of-band).
- Recursive/nested extraction is not performed automatically.

## Analysis boundaries

- No challenge-binary execution (by design).
- No live network, no remote targets, no OSINT lookups.
- Deep profiles require Ghidra; not exercised this sprint (skipped when absent).
- PWN scope is ELF metadata; no disassembly/decompilation in Rust.

## Validation honesty

- Only `duar` has verified provenance (AgriHack); most local artifacts are of
  unknown event. Results demonstrate shape-correctness, not coverage.
- Detection rates are **not** established by this corpus.
- Clean-container testing was not performed (no container runtime configured).

## Resource

- Workloads are bounded (8 MiB analysis prefix; extraction caps; solver caps)
  and were run under a 3 GiB cgroup cap. Peak RSS was not profiled with a
  dedicated tool.
