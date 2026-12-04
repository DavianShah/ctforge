# External Tool Compatibility

- Date: 2026-12-04
- Host: Kali-like Linux x86_64 (Ubuntu 24.04-derived), `java` OpenJDK 21.0.13.
- Binary: `target/release/ctforge` 0.2.0

## Dependency matrix

| Tool | Adapter id | Installed | Version | Tested this session | Required? |
|---|---|---|---|---|---|
| `file` | `system.file` | yes | file-5.45 | yes (`tools check`, real ELF run) | Required for `reverse.*` profiles; optional elsewhere |
| GNU `strings` | `bin.strings` | yes | binutils 2.42 | yes | Optional (corroboration) |
| GNU `readelf` | `elf.readelf` | yes | binutils 2.42 | yes | Optional |
| `checksec` | `elf.checksec` | yes | 2.6.0 | yes (JSON parse) | Optional |
| `exiftool` | `forensics.exiftool` | yes | 12.76 | yes (metadata finding) | Optional |
| Ghidra `analyzeHeadless` | `reverse.ghidra-headless` | **no** | — | no (absent → skipped) | Optional (deep profiles only) |
| Ghidra `pyghidraRun` | `reverse.pyghidra` | **no** | — | no | Optional |
| `binwalk` | — (not wired) | present | (unreported) | no | Not integrated |
| `zsteg` | — (not wired) | present | version unknown | no | Not integrated |
| `steghide` | — (not wired) | present | 0.5.1 | no | Not integrated |
| `tcpdump` / `capinfos` | — (native PCAP only) | present | 4.99.4 / Wireshark 4.2.2 | only as cross-check reference | Not invoked by ctforge |
| `python3` | — (only for the Ghidra post-script under Ghidra) | present | 3.12.3 | n/a | Not invoked by ctforge directly |
| `java` | — (Ghidra runtime) | present | 21.0.13 | n/a (Ghidra absent) | Only if Ghidra used |

## Behaviour when tools are absent (verified)

- `tools list` / `tools check` report `available`/`missing` and a version line,
  and never crash when a tool is missing [run].
- A **required** tool missing (e.g. `file` for `reverse.elf-triage`) yields
  `skipped_tool_missing` for that task and the run reports `failed` — not a fake
  success [run]/[test-bin].
- An **optional** tool missing yields `skipped_tool_missing` and the rest of the
  run completes; native findings still appear [run].
- Ghidra absent (deep profile) → `ghidra: skipped_tool_missing`, other tasks and
  native findings unaffected [run].

## False-advertising check

- The tool registry only lists adapters that exist; `tools list` distinguishes
  `available` from `missing` honestly [run].
- binwalk/zsteg/steghide are installed on the host but are **not** advertised as
  ctforge capabilities (they are not in the registry and not wired). The docs
  (`known-limitations.md`, `stego-tool-adapters.md`) state these adapters are
  unwired, consistent with the code [code]/[docs].
- `plan` marks an unknown adapter `adapter_known: false` rather than pretending
  it will run [code].

## Compatibility caveats

- **Ghidra version sensitivity (historical).** Prior notes record that stock
  `analyzeHeadless` on Ghidra 12.x needed Jython and that the adapter prefers
  `pyghidraRun` when a Python script is configured. This host has no Ghidra, so
  deep-profile compatibility could not be exercised this session. The deep
  path is **Unavailable** here, not verified.
- **checksec implementations.** The adapter asks for `--format=json` (v2.6.0
  verified) and falls back to a narrow text parse; columnar bash `checksec.sh`
  output is reported unrecognized, not guessed [test-bin]. A host with only the
  bash tool would get raw-retained `unsupported` rather than structured
  protections.
- **`file`/`strings` on missing paths.** `file` exits 0 on a nonexistent path
  (printing "cannot open"), which is why a run over a vanished input can still
  report `identify: succeeded` — see data-integrity P1.

## Environment notes

- Works on this Kali-like host with the versions above. The release binary runs
  from outside the repository directory and needs no repository-only files for
  init/add/run/report [run].
- No network access is used by any adapter; `tcpdump`/`capinfos` are only
  reference cross-checks and are never invoked by ctforge.
