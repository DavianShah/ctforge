# Final Release Readiness — v0.3.2

- Date: 2026-12-04
- Binary: `target/release/ctforge`, 4.7 MB, built from this tree.
- Base: v0.3.1 work (uncommitted). **Not tagged, not pushed, not released.**

## Gates (serial, 3 GiB cgroup, CARGO_BUILD_JOBS=2)

| Gate | Result |
|---|---|
| cargo fmt --check | pass |
| cargo clippy --all-targets --all-features -D warnings | pass |
| cargo check --all-targets --all-features | pass |
| cargo test --workspace --all-features | **354 passed, 0 failed** |
| cargo build --release | pass (24.9 s) |
| cargo audit (fresh DB) | **failed** — network reset fetching advisory DB |
| cargo audit --no-fetch | 0 vulnerabilities (1597 advisories; **cache may be stale**) |

The fresh advisory check could not complete because the network failed. Per the
brief this is reported as-is, not as a pass. Re-run `cargo audit` (with network)
before public release.

## What changed this sprint

- **ZIP CRC-32 + size verification**; corruption/truncation refused; partial
  output cleaned on failure. Real archives cross-checked (CRC `0xA862FAE1` ==
  Python).
- **PCAP linktype-aware decoding** (raw-IP/SLL), cross-checked vs tcpdump.
- **exiftool forensic adapter** (JSON, volatile keys dropped), tool registry
  entry, metadata finding, real + contract tests.
- No new dependencies. No security invariant weakened.

## Capability classification

- **Verified**: PWN triage (`duar`), Forensics (PNG/ZIP/PDF + exiftool), Misc
  format/entropy, Stego structure (WAV/PNG), PCAP decoding, safe ZIP extraction
  with CRC.
- **Partial**: Crypto (synthetic only), Reverse deep (needs Ghidra, not run).
- **Experimental / not wired**: binwalk, zsteg, steghide adapters.
- **Unavailable / blocked**: Crypto real-challenge validation, fresh audit DB,
  clean-container test, TAR/GZIP extraction.

## Release decision

Owner action. Binary is built and validated; docs distinguish verified from
experimental. Do not tag/publish without the owner and a fresh-network audit.
