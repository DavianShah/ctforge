# Stabilization Plan — v0.3.1

- Date: 2026-12-04
- Base: the v0.3.0 work (14 modified + 9 new files, uncommitted at sprint start;
  left uncommitted — tagging/publishing is an owner action).
- Mission: not a new feature cycle. Polish, validate and complete the existing
  multi-category implementation so it is dependable in a real CTF.

## Priorities (from the sprint brief)

| # | Item | Priority | Status this sprint |
|---|---|---|---|
| 1 | duar findings discrepancy investigation | P0 | **done** — `duar-findings-investigation.md` |
| 2 | Real category validation | P0 | **partial** — `category-validation-matrix.md`; limited by locally available artifacts |
| 3 | Safe archive extraction | P0 | **done (ZIP)** — bounded extractor + `ctforge extract`; see `archive-extraction-security.md` |
| 4 | External forensics/stego tool adapters | P1 | **not started** — deferred (see below) |
| 5 | Crypto/stego solver quality | P1 | reviewed; unchanged except WAV-format fix |
| 6 | Findings/reporting polish | P1 | reviewed; WAV-vs-RIFF overclaim fixed |
| 7 | Competition UX | P1 | `extract` added; quickstart updated |
| 8 | Documentation | — | this directory + updated specs |

## Resource safety

MemAvailable was 3.6–4.1 GiB throughout the sprint (below the 6 GiB gate for
unrestricted work). All heavy gates therefore ran **serially** under
`systemd-run --user --scope -p MemoryMax=3G -p MemorySwapMax=1G` with
`CARGO_BUILD_JOBS=2`. No fuzzing, no stress tests, no parallel full builds, no
Ghidra. Peak memory was not measured with a profiling tool; the 3 GiB cgroup cap
is the enforcement. See `resource-usage-report.md`.

## Audit of the previous "2,300-artifact" review

See `resource-usage-report.md` §"audit". Summary: it was a **bounded corpus
smoke test** (a deterministic seeded Python script generating 300 + 2 000 random
files, fed **one at a time** to `ctforge triage`, panic-check only). It did not
use a fuzzing engine and did not violate the no-fuzz policy; but no peak RAM/CPU
was measured, and the corpora were left in `/tmp` (now cleaned). The claim
"fuzzed" in the hand-back prose overstated a bounded corpus test.

## Deferrals (honest)

- **External tool adapters (ExifTool/Binwalk/YARA/TShark/zsteg/steghide):**
  not implemented. Each is real work with version-specific CLI differences and
  needs its own validation cycle against installed versions. Doing them rushed
  would risk misparse regressions the project has already been bitten by
  (checksec). Left for a dedicated milestone. No tool is claimed as integrated.
- **TAR/GZIP extraction:** not implemented. ZIP-only (owner-approved).
- **Clean-container testing:** not performed (no container runtime configured
  in this environment).
