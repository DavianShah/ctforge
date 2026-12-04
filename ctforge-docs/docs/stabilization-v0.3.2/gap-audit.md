# Gap Audit — v0.3.2

- Date: 2026-12-04
- Baseline test run (before changes): **338 passed, 0 failed** (verified, not assumed).
- MemAvailable at start: 3.8 GiB (below 6 GiB gate → all heavy work under
  `MemoryMax=3G`, `CPUQuota=200%`, `CARGO_BUILD_JOBS=2`, serial).

## P0 gaps closed this sprint

| Issue | Before | After | Root cause | Impact | Acceptance |
|---|---|---|---|---|---|
| ZIP CRC not verified | entries written without integrity check | CRC-32 + size verified before write; mismatch → `CrcMismatch`/`SizeMismatch`, nothing written | reader ignored CRC | corrupt/truncated entry could be trusted | **done**, real ZIPs + 5 unit tests |
| Partial output on failure | valid entries remained if a later entry failed | all written files removed on any error | no cleanup | mixed valid/corrupt dir | **done**, `one_bad_entry_cleans_up_prior_good_entry` |
| PCAP raw-IP linktype | all packets "unknown" for non-Ethernet | linktype-aware (Ethernet/raw-IP/SLL) | `summarize_ipv4` assumed Ethernet | wrong protocol counts on raw captures | **done**, cross-checked vs tcpdump |
| exiftool integration | none | `forensics.exiftool` adapter + finding + tool registry | — | no metadata extraction | **done**, real PNG + fake-exe contract |

## P1 status

| Item | Status | Note |
|---|---|---|
| binwalk adapter | **experimental / not wired** | plain text, no stable structured output; deferred |
| zsteg adapter | **experimental / not wired** | very noisy per-bitplane dump; needs its own bounded parser |
| steghide adapter | **unavailable** | requires a passphrase; not useful non-interactively |
| yara / tshark | **not installed** | no adapter; `not_found` state only |
| Crypto real validation | **blocked** | no offline-solvable real crypto artifact locally |
| PCAP real validation | **done via Wireshark CLI** | `text2pcap`+`editcap`+`capinfos`+`tcpdump` cross-check |

## Archive size discrepancy (§7)

Investigated. The earlier "87 MB extracted" succeeded **only** under an explicit
override (`ctforge extract … --max-file 95000000 --max-total 120000000`). Under
**defaults (32 MiB/file) the same entry is rejected** — confirmed this sprint.
There is no unintended bypass; defaults were never raised.

## Not started (out of scope)

Web, OSINT, Hardware. TAR/GZIP extraction. ZIP64.
