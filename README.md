# CTFORGE

AI-free, local-first CTF reconnaissance and analysis orchestrator. Rust is the
control plane; specialist analyzers (readelf, strings, checksec, Ghidra Headless,
...) stay external and are invoked through bounded, argument-vector process runs.

**Status:** early implementation. The specification is the source of truth and
lives in [`ctforge-docs/`](ctforge-docs/README.md); current task state is in
[`ctforge-docs/docs/11-implementation-tasks.md`](ctforge-docs/docs/11-implementation-tasks.md).

## Build

Requires stable Rust (see `rust-toolchain.toml`).

```bash
cargo build --release
cargo run -- --help
```

## Documentation

Start at [`ctforge-docs/README.md`](ctforge-docs/README.md). Agent instructions:
[`AGENTS.md`](AGENTS.md).

## License

MIT
