# Archive Integrity Report — v0.3.2

- Date: 2026-12-04
- Code: `analysis/crc32.rs` (new), `analysis/archive.rs`.

## CRC-32 verification

- Pure-Rust table-driven CRC-32 (IEEE 0xEDB88320) — no dependency.
- Verified against standard vectors: `"123456789"` → `0xCBF43926`, `""` → 0,
  `"hello world"` → `0x0D4A1185`.
- **Real-archive cross-check**: `chall.zip` `chall/wb4!@#@#.jpg` verified CRC
  `2825059041` = `0xA862FAE1`, **exactly equal** to Python `zipfile`'s stored CRC.

## Extraction order of checks (per entry)

1. directory / unsafe-path → skipped (recorded)
2. symlink (`S_IFLNK`) → refused (abort)
3. encrypted (flag bit 0) → refused (abort)
4. unsupported method → skipped (recorded)
5. declared size > `max_file` → refused (abort)
6. ratio > `max_ratio` → refused (abort)
7. aggregate > `max_total` → refused (abort)
8. decompress (bounded by `inflate(max_out)`)
9. **declared size == actual?** → else `SizeMismatch` (abort)
10. **CRC-32 == stored?** → else `CrcMismatch` (abort)
11. write temp file, `fsync`-by-rename

## Partial-failure behavior

On **any** error, every file written earlier in this pass is removed by exact
path (`extract_zip` wraps the inner routine and cleans on `Err`). Directory
entries created are left empty and harmless. Covered by
`one_bad_entry_cleans_up_prior_good_entry` (first entry valid, second corrupt →
error and the first file is gone).

## Regression tests (all passing)

- valid CRC → extract
- CRC mismatch → `CrcMismatch`, nothing written
- declared-size mismatch → `SizeMismatch`
- corrupted stored bytes (byte flip) → `CrcMismatch`
- two entries, second corrupt → cleanup of first
- truncated/malformed → typed `Malformed`
- traversal/absolute/symlink/encrypted → skipped/refused

## Defaults (unchanged, enforced)

per-file 32 MiB · aggregate 128 MiB · entries 500 · nesting 2 · input 64 MiB ·
ratio 200:1. An 87 MB entry is refused under defaults (verified).

## Still not supported (honest)

ZIP64, TAR/GZIP/BZIP2/XZ/7z/RAR, recursive nested extraction (depth defined,
recursion not run), CRC checking of the *archive's own* bytes beyond entry CRC.
