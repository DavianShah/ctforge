# Known Operational Risks

- Date: 2026-12-04
- Base: `1f5a31b` + uncommitted v0.3.x working tree
- Ordered by severity. Each item is actionable.

## P1 — fix before relying on it in a scored event

### R1. `relative_path` read containment is not enforced
- **Risk:** a tampered `challenge.json` (`relative_path = ../../etc/...`) makes
  `run`/`triage`/`inspect`/`extract` read files **outside** the workspace; those
  bytes can surface as findings.
- **Verified:** yes (triage classified an outside PNG; run emitted findings from
  an outside file).
- **Sites:** `run.rs:124`, `app/mod.rs:413,621,693`, `app/inspect.rs:26`.
- **Fix:** wrap each with `storage::resolve_within(ws.root(), Path::new(&relative_path))`;
  reject `..`/absolute at `challenge.json` load.

### R2. Run does not re-hash the input; missing input still "completes"
- **Risk:** `run` records the stored `sha256` without recomputing and analyzes
  whatever bytes are at `relative_path`. A tampered or vanished input yields a
  `completed` run citing a hash that no longer matches (or an absent file).
- **Verified:** yes (tamper → completed with original hash; moved file →
  completed, 0 findings).
- **Fix:** call `storage::verify_artifact` at the start of
  `run_static_workflow_in_env`; fail the run on mismatch or missing file.

### R3. `findings list <CHALLENGE>` ignores the challenge
- **Risk:** prints findings from every challenge; a name that does not exist
  returns the whole list. Encourages misattribution.
- **Verified:** yes.
- **Fix:** thread the positional into `findings_list` → `list_findings` filter by
  `challenge_id` (resolve name/id first; error if unknown).

### R4. Per-challenge report misattributes execution failures
- **Risk:** `report <ch> --format json` includes `execution_failures` from other
  challenges' runs (identified only by `run_id`); markdown shows none.
- **Verified:** yes.
- **Fix:** filter failures to runs whose `challenge_id == <ch>`; add a failure
  section to `render_challenge_markdown`.

## P2 — fix when small; otherwise document clearly

### R5. Cache is inert
- **Risk:** repeated runs re-execute every adapter; `cache stats` always 0; docs
  imply a working cache.
- **Verified:** yes.
- **Fix:** wire `cache::lookup`/`store` into the executor (complete `CacheKey` is
  already correct); or hide/annotate the `cache` commands as "not yet active".

### R6. Duplicate challenge names break name-based commands
- **Risk:** intake accepts duplicates; then every name command fails
  `multiple challenges named X` until the user switches to ids.
- **Verified:** yes.
- **Fix:** warn/reject duplicates on `challenge add`, or auto-suffix the name,
  and make the error message actionable ("use the id …").

### R7. `--json` not honoured consistently
- **Risk:** `report`, `init`, `cache clear` ignore global `--json`; a script
  assuming uniform JSON gets Markdown/plain text.
- **Verified:** yes.
- **Fix:** honour `cli.json` in those commands; single-challenge JSON should add
  the documented `ok` field.

### R8. Documented exit codes 4–7 unreachable
- **Risk:** required-task failure returns 1, not 4; cancellation not 6; scripts
  cannot distinguish. Input errors return 3, not 2.
- **Verified:** yes.
- **Fix:** map `status == "failed"` → 4, cancellation → 6, input/usage errors →
  2; or amend the spec to match behaviour (spec already calls them "proposed").

### R9. ELF symbol-name memory amplification
- **Risk:** ~2.5 MB crafted ELF can drive ~400 MB of retained symbol strings
  (count capped, total name bytes not).
- **Verified:** by reading `elf.rs` (byte cap absent).
- **Fix:** cap running total of retained name bytes (~8–16 MiB) or intern.

### R10. ProcessRunner drain not bounded by timeout
- **Risk:** a late pipe-holder (descendant without `setsid`) can block the drain
  after the direct child exits, so `spec.timeout` does not bound wall time.
- **Verified:** by reading `supervisor.rs:132,154-161` (group-kill covers the
  common case; same-group descendants tested).
- **Fix:** race the drain awaits against a deadline.

### R11. Extraction follows a pre-existing symlink inside `--out`
- **Risk:** `--out` pointing at a dir containing a symlinked subdir writes through
  it. Default destination (fresh `exports/extract/<uuid>`) is unaffected.
- **Verified:** by reading `archive.rs` (lexical-only `contained_join`).
- **Fix:** canonicalize the target parent and re-check, or refuse symlink
  components.

## P3 — cosmetic / documentation

- Version string (`0.2.0`) vs docs (`v0.3.2`): bump crate version before tagging.
- `report --output` always says "Wrote Markdown report".
- `inspect --deep`, `plan --format`, `run --yes` accepted and ignored.
- `extract --out <dir>` writes under the workspace root, not `exports/`.
- 32-bit-only integer overflow in `archive.rs` / `artifact.rs` (safe on 64-bit).
- Aggregate `findings list`/`report` do not deduplicate across runs (honest but
  noisy).

## Residual risks accepted by design (documented, not bugs)

- A tool that `setsid`s into a new session escapes the process-group kill
  (`08-security-model.md` §4).
- Terminal sanitization preserves `\n`, so hostile tool output can forge visual
  multi-line output (not an escape boundary).
- Dynamic/remote execution is absent by design; no challenge binary is executed.
- Ghidra deep analysis is unverified on this host (Ghidra absent).

## Gating checks not performed this session

Because MemAvailable was below the 6 GiB gate, the following were **deferred**,
not passed: fresh `cargo fmt --check`, `cargo check`, `cargo clippy -D warnings`,
`cargo test --workspace`, `cargo build --release`, and `cargo audit`. These must
run before any tag/release. Prebuilt (current) test binaries were run and pass
except two *stale* builds noted in the audit.
