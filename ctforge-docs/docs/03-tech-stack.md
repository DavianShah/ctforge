# Technical Stack

## 1. Baseline

The implementation should use current stable Rust and stable crate releases available when coding begins. This document is a selection baseline, not a promise that a particular latest release will remain current.

As checked for this planning package on **2026-12-04**, Rust stable was 1.100.1 and the Rust Book documents the 2024 edition. Re-check before bootstrapping, record the actually tested compiler version, and commit `Cargo.lock`.

## 2. Core language and build

| Area | Choice | Reason / policy |
|---|---|---|
| Language | Rust | Fast native CLI, strong typing, single distributable binary for core |
| Edition | 2024 | Current stable edition baseline |
| Build | Cargo workspace | Standard Rust workspace and dependency management |
| Toolchain | rustup stable | Do not require nightly features |
| Lockfile | Commit `Cargo.lock` | Reproducible application builds |
| Lint | rustfmt + Clippy | Required quality gate |

## 3. Recommended crates

Use the smallest practical dependency set. These are recommended choices; verify compatibility, license, MSRV, maintenance activity, and features before adding them.

| Need | Recommended crate | Use |
|---|---|---|
| CLI parser | `clap` with `derive` | Typed subcommands, help and argument validation |
| Async process/workflow runtime | `tokio` with only required features (`process`, `time`, `sync`, `rt-multi-thread`, `macros`, `io-util`, `fs`, `signal`) | Bounded concurrent orchestration and child process supervision |
| Serialization | `serde`, `serde_json` | Versioned persisted entities and machine-readable output |
| Configuration | `toml` or `serde`-deserialized TOML | Human-edited configuration; keep workspace manifests JSON if chosen |
| Error handling | `thiserror` for domain/library errors, `anyhow` only at application boundaries | Typed errors with contextual CLI presentation |
| Logging | `tracing`, `tracing-subscriber` | Structured events and filtering |
| Hashing | `sha2` | SHA-256 for artifacts and cache keys |
| IDs | `uuid` | Stable project/challenge/run/finding identifiers |
| Path discovery | `which` or a small tested PATH resolver | Resolve installed executables (implemented in `tools.rs`, no crate) |
| ELF parsing | none — native module `analysis::elf` | ADR-014: fixed field set, bounds-checked, no dependency |
| Temp files | `tempfile` | Safe temporary projects and test workspaces |
| TUI (later) | `ratatui` + `crossterm` | Optional interactive dashboard; not MVP-critical |
| Testing | Rust built-in tests; optionally `assert_cmd`, `predicates`, `insta` | CLI integration and golden-output tests |

Do not add every crate on day one. Add dependencies only in the task that needs them. Keep Tokio feature flags narrow. Avoid adopting a database ORM or plugin runtime for MVP.

## 4. External analysis tools

External tools are optional capabilities. CTFORGE should detect and report availability; it must not silently install or upgrade them.

### Initial Linux / ELF tools
- `file` — file type identification.
- `sha256sum` or built-in Rust SHA-256 — file hashing. Prefer built-in hashing for consistent machine-readable data.
- `strings` — printable strings extraction.
- `readelf` — ELF headers, sections, symbols and program headers.
- `checksec` — binary security feature summary when available; implementations/packaging vary, so record the detected version and parser strategy.
- `objdump` — disassembly and symbol inspection fallback.
- `Ghidra` / `analyzeHeadless` — deeper static analysis and decompilation.
- `gdb` — dynamic debugging only in explicitly authorized workflows.
- `pwntools` / ROPgadget — optional later PWN helpers, often invoked through Python executables.

### Future category tools
- Forensics: ExifTool, Binwalk, YARA, tshark, foremost/scalpel, archive utilities.
- Crypto: OpenSSL and deterministic local scripts/libraries; avoid treating encoding as encryption.
- Stego: zsteg, steghide, stegseek, image/audio inspection tools.
- Web: curl and selected scanners only for explicitly scoped CTF endpoints.
- Mobile: JADX, apktool, aapt/aapt2.
- OSINT: local metadata, DNS/WHOIS utilities; network access must be user-initiated and scoped.
- Hardware: binwalk, sigrok tools, protocol-specific parsers.

The presence of a tool in this list does not authorize its automatic execution. Each adapter must declare execution class and safe defaults.

## 5. Runtime and process model

Use Tokio to run concurrent independent tasks and manage subprocess lifecycles. The child processes will dominate resource consumption; do not optimize by removing a small Rust runtime dependency before measuring. Use bounded semaphores and per-adapter concurrency limits.

Important: `kill_on_drop` alone is not sufficient evidence that all descendants are terminated. On Linux, implement and test process-group cleanup for timeout/cancellation. Keep platform-specific process-tree behavior isolated. Do not promise hard memory/CPU limits unless an actual sandbox backend enforces them.

## 6. Persistence choices

MVP uses a versioned filesystem workspace and JSON documents. Benefits: inspectable, easy to back up, portable, and no database setup. Use atomic writes and schema versions.

Consider SQLite only after tests demonstrate a need for multi-process access, complex joins, or large result indexing. Do not add it merely because it is familiar.

## 7. Plugin strategy

MVP: built-in adapters in the Rust binary. A generic process adapter may load trusted local configuration, but must validate executable paths and argument templates.

Later: external plugin process protocol (JSON Lines or a versioned request/response protocol over stdin/stdout). Keep plugin execution out of the main process. Do not dynamically load arbitrary native libraries or execute downloaded plugins.

## 8. TUI decision

Do not let a TUI delay the functional CLI. Keep command application services independent of terminal rendering. Add Ratatui only after the command-based MVP workflows are stable. Every TUI operation must map to an equivalent command/use case.

## 9. Version and dependency policy

- Do a dependency review before adding a crate: purpose, active maintenance, license, transitive dependencies, MSRV, feature flags, security history.
- Prefer stable release channels; nightly-only features are prohibited unless approved by an ADR.
- Commit lockfile changes and explain material upgrades.
- CI should build with the toolchain recorded in `rust-toolchain.toml` or the repository's documented stable baseline.
- Run `cargo audit` or an equivalent dependency advisory check when available in the development environment; do not make it a network requirement for offline users.
- External tool versions must be discoverable and saved to each execution record.

## 10. Official references

- Rust releases: https://doc.rust-lang.org/releases.html
- Rust Book: https://doc.rust-lang.org/book/
- Clap: https://docs.rs/clap/latest/clap/
- Tokio process API: https://docs.rs/tokio/latest/tokio/process/
- Serde JSON: https://docs.rs/serde_json/latest/serde_json/
- Ratatui: https://docs.rs/ratatui/latest/ratatui/
- Ghidra Headless Analyzer README: https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md

The Rust stable version and crate versions in this package were checked on 2026-12-04. Always re-check current upstream documentation when implementation starts.
