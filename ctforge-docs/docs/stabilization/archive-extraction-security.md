# Safe Archive Extraction — Security Design

- Date: 2026-12-04
- Status: **ZIP supported (stored + deflate). TAR/GZIP not implemented.**
- Code: `crates/ctforge/src/analysis/inflate.rs` (DECOMPRESS),
  `crates/ctforge/src/analysis/archive.rs` (ZIP walk + guards),
  `crates/ctforge/src/app/mod.rs::extract_command` (CLI wiring),
  `crates/ctforge/tests/archive_extract.rs` (CLI security tests).

## Decision: no new dependency

The project rule is "do not add a dependency without documenting why stdlib is
insufficient." ZIP deflate needs an INFLATE decoder. Rather than pull in
`flate2`/`miniz_oxide` (a new dependency and its audit surface), this sprint
implemented a small, bounded RFC 1951 decoder in-house. It is validated against
**real deflate data** (see below), not just synthetic vectors.

This is a deliberate, bounded choice: the decoder supports stored, fixed-Huffman
and dynamic-Huffman blocks (everything ZIP method 8 needs) and nothing else. If
the format surface grows (gzip, streaming, zip64), revisit the dependency
question — hand-rolled decoders are a maintenance liability when scope grows.

## Threat model

An archive is untrusted input from a CTF organizer. Attacks considered:
path traversal (`../`, absolute paths, backslashes, drive letters), symlink
entries, decompression bombs (ratio and absolute size), entry-count floods,
encrypted entries, malformed/truncated structure, and writing outside the
destination. Nothing extracted is ever executed.

## Guards (all load-bearing)

| Guard | Where | Behavior |
|---|---|---|
| Input size cap (64 MiB default) | `extract_zip` | `InputTooLarge` |
| Strips `..`, absolute, drive-letter, backslash, control chars | `safe_relative_path` | unsafe names **skipped** (recorded, not fatal) |
| Second independent containment check | `contained_join` | any `..`/escape → `UnsafePath` |
| Symlink entry (mode `S_IFLNK`) | `extract_zip` | **refused** (`SymlinkRefused`), aborts |
| Encrypted entry (flag bit 0) | `extract_zip` | **refused** (`Encrypted`), aborts |
| Unsupported method | `extract_zip` | entry skipped + noted |
| Per-file size (32 MiB default) | `extract_zip` | `FileTooLarge`, aborts |
| Aggregate size (128 MiB default) | `extract_zip` | `TotalTooLarge`, aborts |
| Entry count (500 default) | `read_central_directory` | `TooManyEntries`, aborts |
| Compression ratio (200:1 default) | `extract_zip` | `RatioTooHigh`, aborts |
| Output cap inside INFLATE | `inflate(.., max_out)` | stops at cap, `TooLarge` |
| Destination containment | `app::extract_command` | `--out` resolved with `storage::resolve_within`; default dir is under `<ws>/exports/extract/<uuid>` |
| Bounded input read | `analysis::read_bounded` | reads at most `max_input` bytes |

Default limits are the sprint's proposed values; `--max-file` / `--max-total`
override per run. Nesting depth (`DEFAULT_MAX_DEPTH = 2`) is defined; recursive
extraction is **not** performed automatically, so no unbounded recursion exists.

## Validation (real data, not synthetic)

- `chall.zip` (real, stored entry): extracted `chall/wb4!@#@#.jpg`, 101 322 B;
  MD5 `e46a3f14…` **matches** `python zipfile` byte-for-byte. Directory entry
  `chall/` correctly skipped.
- `chall(1).zip` (real, deflate, 32 MiB): default limits **correctly refuse**
  `chall.DMP` (87 MB expanded > 32 MiB per-file). With `--max-file 95MB
  --max-total 120MB`, both entries extracted; MD5s of `foto.png.enc` (831 118 B,
  `c9e7a8ad…`) and `chall.DMP` (87 164 739 B, `892aa96f…`) **match** Python.
- INFLATE unit test `decodes_real_deflate_corpus_if_present` decodes the real
  829 760-byte deflate stream to the exact 831 118-byte original.
- Adversarial (built on the fly): `../escaped.txt` → skipped, no file escaped;
  `/etc/…` → skipped; symlink entry → refused; real `zip -P` encrypted →
  refused. All covered in `tests/archive_extract.rs`.

## What is NOT supported (do not claim otherwise)

- TAR, GZIP, BZIP2, XZ, 7z, RAR extraction.
- ZIP64 (files > 4 GiB or > 65535 entries).
- Recursive/nested extraction (depth limit exists but recursion is not run).
- CRC verification (the reader does not validate CRC-32; content correctness was
  verified out-of-band against Python above).
- Timeouts: not applicable — extraction is CPU/IO on a bounded in-memory buffer
  with a size cap; there is no external process to time out.

Extraction writes files only; it never executes anything extracted.
