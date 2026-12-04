# Tool Compatibility Matrix — v0.3.1

- Date: 2026-12-04

## Native analyzers (no external tool; always available, offline)

| Capability | Implemented in | Notes |
|---|---|---|
| ELF facts (protections, imports, PLT/GOT, sections) | `analysis/elf.rs` | ELF32/64, both endians; bounded; typed errors |
| Category triage scoring | `analysis/triage.rs` | deterministic, explainable |
| Text/encoding/classical/XOR/hash | `analysis/text.rs` | bounded search, ranked candidates |
| Container/media structure | `analysis/artifact.rs` | magic, entropy, ZIP/PNG/GIF/JPEG/WAV/PDF/PCAP |
| ZIP extraction (stored+deflate) | `analysis/{archive,inflate}.rs` | bounded, guarded; see security doc |

## External adapters (implemented)

| Adapter id | Tool | Executable | Validated |
|---|---|---|---|
| `system.file` | file(1) | `file` | real (`/usr/bin/file`) |
| `bin.strings` | strings(1) | `strings` | real |
| `elf.readelf` | readelf(1) | `readelf` | real |
| `elf.checksec` | checksec | `checksec` | real v2.6.0, `--format=json` |
| `reverse.ghidra-headless` | Ghidra | `analyzeHeadless`/`pyghidraRun` | v0.2.0 (12.1.2); **not run this sprint** |

## Tools present on this host but NOT integrated as adapters

These are installed but have **no adapter** in this build. Listing a tool here is
not a claim of integration.

| Tool | Installed? | Adapter? |
|---|---|---|
| exiftool | yes | **no** |
| binwalk | yes | **no** |
| steghide | yes | **no** |
| zsteg | yes | **no** |
| pdfinfo | yes | **no** |
| tcpdump | yes | **no** (no live capture by design) |
| jq | yes | **no** |
| identify (ImageMagick) | yes | **no** |

## Tools NOT installed (adapter would be untestable)

`foremost`, `yara`, `stegseek`, `pdf-parser`, `tshark`, `zbarimg`, `pngcheck`.

## Version probing

`ctforge tools list` reports resolution on PATH; `ctforge tools check` runs a
bounded version probe. Missing tools are a typed `not_found` state, never a
crash. Adapters that need a tool report `skipped_tool_missing` and the run
records it in `run.json`.

## Deferred

External forensics/stego adapters (ExifTool, Binwalk, YARA, TShark, zsteg,
steghide) are **P1 and deferred**. Each needs a dedicated cycle because CLI
arguments and output formats differ between versions/implementations, and this
project has already been bitten by text-parsing fragility (checksec). No such
adapter is claimed as implemented.
