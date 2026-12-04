# Data Integrity

- Date: 2026-12-04
- Binary: `target/release/ctforge` 0.2.0
- Verdict: **mostly sound**; two integrity defects found (both P1) — artifact
  hash not re-verified before a run, and `relative_path` read containment.

## Findings persistence

- Each run owns `runs/<id>/findings.json` (`FindingsDocument` =
  findings + evidence, schema-versioned). A finding is stored only with its
  evidence, and the domain invariant is re-validated before persistence
  (`storage/findings.rs`, `domain/finding.rs`) [code]/[test-bin].
- Every finding carries: `finding_id` (UUID), `run_id`, `challenge_id`,
  `artifact_id`, `rule_id`, `category`, `kind`, title, summary, severity,
  confidence, status, `evidence_ids`, `created_at` [run: inspected JSON].
- Evidence carries a typed location (line / byte-range / symbol / function /
  file reference), a bounded excerpt (≤4096 chars), `raw_ref` to the adapter
  log, and provenance (source + detection quality + optional tool version)
  [run: `findings show` + JSON report].
- Evidence ids are made unique across a run by combining rule id + title slug +
  index; a unit test asserts global uniqueness [test-bin].

## Finding ↔ artifact ↔ run linkage

- Findings are filtered by `challenge_id` in reports, so they do not leak across
  challenges in the JSON/markdown **challenge** sections [run]. (The
  `execution_failures` list is the exception — see below.)
- `findings show <id>` scans runs and returns the finding plus its evidence;
  unknown id → typed `FindingNotFound` [run].
- Historical records preserved: repeated runs append new `runs/<id>/` records
  and never overwrite prior findings; old evidence stays on disk [run].

## Defects

### P1 — run does not verify the artifact hash it records

- `run_static_workflow_in_env` reads `artifact.sha256` from the stored index and
  writes it into `run.json` as `input_artifact_sha256` **without recomputing**,
  then analyzes `artifact.relative_path` as-is.
- Demonstrated: tamper the stored input, then `run` — `run.json` records the
  original hash while the tampered bytes were analyzed; the run still says
  `completed` [run]. `artifact verify` detects the mismatch, but the run does
  not consume that signal.
- Consequence: a "successful" run can reference a hash that does not describe the
  bytes it analyzed — a data-integrity break relative to `05-data-model.md` §5.
- Fix: recompute the hash (or `storage::verify_artifact`) at run start; fail the
  run on mismatch or a missing file.

### P1 — vanished input still yields a successful run

- After moving the stored input away, `run` exited 0 with `status: completed`,
  `identify: succeeded` (because `file` exits 0 on a missing path) and
  `strings: failed`, 0 findings [run].
- A successful record then references a nonexistent artifact — exactly the
  failure the brief calls out ("No successful record should reference
  nonexistent or incomplete artifacts").
- Fix: same as above — refuse when the primary artifact file is absent.

### P1 — execution failures misattributed in per-challenge report

- `build_report` sets `execution_failures` from all runs; per-challenge JSON
  report therefore lists other challenges' failed tasks, with only a `run_id` to
  identify them [run]. This misattributes failures. Fix: filter failures to the
  runs of the reported challenge (or omit in single-challenge mode).

## Duplicate detection

- No cross-run dedupe: N runs of the same artifact produce N copies of identical
  findings, all listed by `findings list`/`report` [run]. This is *honest*
  (records are per-run and `run_id` differs) but noisy; not a corruption.
- No dedupe-by-hash on intake: identical bytes can be added under two names
  (permitted by `04-cli-specification.md:73`) [run].

## `duar` regression (expected zero findings)

- The `tests/duar_regression.rs` binary passes for the current prebuilt build
  [test-bin]. `duar` is a fully hardened binary with no dangerous imports; the
  historical 4 findings were pre-v0.2 placeholder per-tool observations removed
  by the rule-layer rewrite (`5078353`). **Zero findings is the correct result**
  for a hardened, no-dangerous-import binary — the rule layer correctly stays
  silent rather than inventing observations. This is unchanged by the audit.

## Report reproducibility

- Markdown/JSON reports render from persisted records only (`_Report generated
  from persisted records; no tool was re-executed._`) [run].
- Two consecutive runs of the same profile produce identical task statuses and
  finding sets (new `run_id` each) [run].

## Summary

| Property | Status |
|---|---|
| Findings cite typed evidence | PASS |
| Findings linked to correct challenge/run | PASS (challenge sections) |
| Historical records preserved | PASS |
| Duplicate detection | absent (per-run records; documented) |
| Artifact hash describes analyzed bytes | **FAIL** (no recompute) |
| Missing input ⇒ no success record | **FAIL** (still `completed`) |
| Per-challenge failures correctly scoped | **FAIL** (global failures leak) |
| `duar` zero-finding regression | PASS (correct) |
