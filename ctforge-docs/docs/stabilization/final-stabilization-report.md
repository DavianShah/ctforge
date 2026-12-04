# Final Stabilization Report — v0.3.1

- Date: 2026-12-04
- Base: v0.3.0 multi-category implementation (kept uncommitted; no tag, no push,
  no release — owner actions).

## Outcome vs the brief

| Priority | Item | Result |
|---|---|---|
| P0 | duar findings discrepancy | **investigated and explained**: historical 4 findings were pre-v0.2 placeholder observations (incl. a misparsed checksec line); 0 is correct for a fully hardened binary with no dangerous imports. Regression test added. `stabilization/duar-findings-investigation.md` |
| P0 | Real category validation | **partial**: real PNG/ZIP×2/PDF/WAV/AVI validated; crypto and PCAP are **synthetic-only** (no suitable local artifact). `category-validation-matrix.md` and per-category docs |
| P0 | Safe archive extraction | **implemented for ZIP** (stored+deflate) via an in-house bounded INFLATE (no new dependency), full guard set, `ctforge extract` command, real-data MD5 verification, and 6 CLI security tests. `archive-extraction-security.md` |
| P1 | External tool adapters | **deferred** (honest, see below) |
| P1 | Crypto/stego solver quality | reviewed; bounded/ranked/cancellable confirmed; no behavioral change except the WAV-vs-RIFF overclaim fix |
| P1 | Findings/reporting polish | WAV-vs-RIFF overclaim fixed; findings schema unchanged (v1); evidence unchanged |
| — | Docs | `stabilization/` set + CLI spec + quickstart updated |

## Bugs found and fixed this sprint

- **WAV mislabelled as "RIFF container (uncertain)"** even when the WAV structure
  parsed. Triage now prefers a confirmed structural parse over a magic-only
  label. Verified on the real `diff.wav` (`WAV audio 44100`) and that a real AVI
  stays "RIFF container (uncertain)". Regression test added.
- (From prior review, already fixed in v0.3.0 and still covered: GIF GCT,
  embedded-signature overclaim, short-signature quality, PDF `/JS`, PCAP cap,
  profile doc, `read_bounded` short-read.)

## New code

- `analysis/inflate.rs` — bounded RFC 1951 decoder (stored/fixed/dynamic),
  `TooLarge` output cap, typed errors, validated on real 829 760→831 118-byte
  deflate data.
- `analysis/archive.rs` — ZIP central-directory walk + full extraction guards.
- `analysis::mod` — module wiring.
- `app::extract_command`, `cli::Command::Extract` — CLI surface.
- `tests/archive_extract.rs` — 6 end-to-end security tests.
- `crates/ctforge/tests/duar_regression.rs` — real-duar 0-findings regression
  (skips cleanly when the binary is absent).

## Gates (serial, cgroup-capped)

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --all-features -D warnings` | pass |
| `cargo check --workspace --all-targets --all-features` | pass |
| `cargo test --workspace --all-features` | **337 passed, 0 failed** |
| `cargo build --release` | pass (24–26 s) |
| `cargo audit --no-fetch` | 0 vulnerabilities (1597 cached advisories) |

Resource limits: all heavy work under `systemd-run --user --scope
-p MemoryMax=3G -p MemorySwapMax=1G`, `CARGO_BUILD_JOBS=2`, serial. No fuzzing.
MemAvailable 3.6–4.1 GiB during the sprint. See `resource-usage-report.md`.

## Deferrals (not hidden)

- External forensic/stego adapters (ExifTool, Binwalk, YARA, TShark, zsteg,
  steghide): **not implemented**. They need a dedicated cycle for
  version-specific CLI/output handling; rushing them risks the exact text-parse
  fragility this project already fixed for checksec.
- TAR/GZIP extraction; ZIP64; CRC verification.
- Network-enabled advisory refresh (used cached DB; documented).
- Clean-container test (no container runtime configured).

## Release decision

**Not tagged, not pushed, not released.** Per the brief, the owner decides. The
project remains AI-free, offline-first, local-first with no telemetry. What works
is separated from what is experimental in `competition-readiness.md` and
`known-limitations.md`.
