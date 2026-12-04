# Cache Correctness

- Date: 2026-12-04
- Code: `crates/ctforge/src/cache.rs`
- Binary: `target/release/ctforge` 0.2.0

## Verdict

The cache **key design is correct and complete**; the cache **is not used by any
run path**. `cache::lookup` and `cache::store` have no production caller — only
`cache stats` and `cache clear` are wired (`app/mod.rs:359`, `:382`). A run of
any profile executes every adapter unconditionally, so `cache stats` is always 0
(observed after six runs: `Cache: 0 entries` [run]).

This is an honest gap, not a correctness bug: because nothing reads the cache,
it cannot serve stale data. It is documented in `development-progress.md` T064
("nothing yet consumes the cache"), but the `cache` command surface can mislead a
user into thinking repeated runs are cached.

## Key completeness (verified by reading `cache.rs` and its tests)

`CacheKey` includes every input the design doc (`05-data-model.md` §6) requires:

| Component | Field | In key |
|---|---|---|
| Artifact SHA-256 | `input_sha256` | yes |
| Adapter id | `adapter_id` | yes |
| Adapter version | `adapter_version` | yes |
| Tool version | `tool_version: Option<String>` | yes (unknown → not cacheable) |
| Normalized args | `args: Vec<String>` | yes (length-prefixed) |
| Config hash | `config_hash` | yes |
| Workflow version | `workflow_version` | yes |
| Parser version | `parser_version` | yes |

- `digest()` length-prefixes each field before hashing, so a value cannot contain
  a separator that collides two different keys.
- `is_cacheable()` returns false when `tool_version` is `None` or the input hash /
  adapter id is empty — matching "do not cache unknown-version or
  nondeterministic results".
- A corrupt cache file is treated as a **miss**, never a hard error
  (`lookup` returns `Ok(None)`); a wrong `schema_version` is also a miss.

These properties are covered by unit tests in `cache.rs` (key stability,
invalidation on each component change, non-cacheable keys, miss on different key,
dry-run clear) and by `tests/cli.rs` store/lookup round-trip. They pass in the
current prebuilt test build [test-bin].

## Behaviour verified this session

| Check | Observation | How |
|---|---|---|
| Cache hit | N/A — no reader | [code] |
| Cache miss | always (lookup never called) | [code] |
| Corrupt cache recovery | miss, never error | [code] |
| Invalidation on tool/param change | digest changes | [test-bin] |
| Reproducibility | runs deterministic; cache not involved | [run] |

## What a correct wiring would require (not done — out of audit scope)

1. In `run::RealExecutor::execute`, build a `CacheKey` from the artifact sha256,
   adapter id/version, probed tool version, `spec.args`, config hash, workflow
   version, and adapter `PARSER_VERSION`; call `cache::lookup` before spawning,
   and `cache::store` after a successful parse.
2. Never cache failures/timeouts/limitations (the current `CachedResult` can hold
   a `limitation`, but negative caching should stay off, per `05-data-model.md`).

Until that is done, the `cache` docs/commands should state plainly that caching
is not yet active (or the commands should be hidden), to avoid a false
expectation of speedup.

## Conclusion

Cache **correctness**: no stale-reuse risk (key is complete *and* unused).
Cache **usefulness**: zero — it is inert. Fix = wire it (small, contained) and
add a hit/miss regression; otherwise document it as inert rather than advertise
a cache.
