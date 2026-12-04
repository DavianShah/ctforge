# CTFORGE v0.1.0 — Release-Readiness Audit

- Date: 2026-12-04
- Audited commit: `de2dc16` (HEAD, clean tree)
- Auditor: autonomous session (read-only; no features added, no tags, no test weakening)
- Scope: full implementation, 40 commits, security-critical paths, tests, docs, external integrations

---

## 1. Executive summary

CTFORGE is **not yet releasable as v0.1.0** without owner action. The core safety
architecture is sound and the code is clean, but three release blockers exist,
two of which are only visible outside the developer's machine:

| # | Blocker | Severity | Evidence |
|---|---|---|---|
| B1 | One test is non-hermetic and **fails in a fresh container** (`run_executes_workflow_and_persists_records` assumes `file` is installed) | High | Fresh `rust:1.95-slim` container: `test result: FAILED. 148 passed; 1 failed` |
| B2 | Ghidra Headless integration **unvalidated** — no Ghidra installed, integration tests `#[ignore]`d | Medium-High | `GHIDRA_HOME` unset; `analyzeHeadless` absent; 2 tests ignored |
| B3 | Documented CLI commands `tools` and `config` are **unimplemented** (exit 2) | Medium | `ctforge tools list`/`config show` → exit 2 |

**cargo audit: clean** — 0 vulnerabilities, 0 warnings across 105 locked crates.

Everything else (process supervision, path containment, artifact immutability,
workflow static-only enforcement, evidence invariants) passed review.

---

## 2. Method & commands executed

```bash
# 2. cargo audit (vuln DB fetched over network)
cargo install cargo-audit --locked          # v0.23.0
cargo audit                                 # exit 0
cargo audit --format json                   # {"vulnerabilities":{"count":0},"warnings":[]}

# 4. Fresh-container build (no host cargo/target cache)
git archive HEAD | tar -x -C /tmp/freshsrc
docker pull rust:1.95-slim
docker run --rm -v /tmp/freshsrc:/src -w /src rust:1.95-slim \
  bash -c 'cargo build --workspace && cargo test --workspace && cargo clippy ... && cargo fmt --check'

# Host verification
cargo build --release; cargo fmt --check; cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                      # 190 passed, 0 failed, 2 ignored
```

---

## 3. Commit review (all 40)

`git log --oneline` shows 40 commits, `ead4c86` → `de2dc16`, 66 files changed,
+10,986/−49 lines. The sequence tracks the task plan (T000–T072) in dependency
order. Notable mid-stream correctness fixes are present as their own commits
(good practice): trailing-slash path bug, timeout race, `schema_version`
persistence, big-endian ELF, ETXTBSY flake. No unrelated scope creep observed;
each commit is task-scoped.

Verdict: commit history is **coherent and reviewable**. No force-pushes, no
rewritten history.

---

## 4. Dependency audit (cargo-audit)

| Metric | Result |
|---|---|
| Locked packages | 105 |
| Vulnerabilities | **0** |
| Warnings (unmaintained/unsound/yanked) | **0** |
| Direct deps | serde, serde_json, uuid, thiserror, time, sha2, clap, tokio, tracing, tracing-subscriber, libc (unix) |

**Limitation**: the advisory DB is fetched from `github.com/RustSec/advisory-db`
over the network. Offline CI cannot run `cargo audit`; the app itself has no
runtime network dependency, but the audit step is network-bound. Recommend a
pinned/vendored advisory DB or a network-enabled audit job in release CI.

**License note (not checked by cargo-audit)**: all direct deps are
MIT/Apache-2.0-family. A `cargo deny`/`cargo-license` check is recommended before
public distribution but was not run.

---

## 5. Ghidra Headless validation (task 3) — BLOCKED

Environment inspection:

```
GHIDRA_HOME: <unset>
analyzeHeadless: not on PATH
/opt/ghidra, /usr/local/ghidra, ~/ghidra, ~/tools/ghidra: all absent
cargo test --test ghidra_integration → 1 passed; 2 ignored
```

**What is validated structurally (13 passing unit tests, no Ghidra needed):**
- Invocation is an argument vector, never a shell (`invocation_is_argument_vector_never_shell`)
- Per-execution project name uniqueness (`project_name_is_unique_per_call`)
- Long-but-finite timeout (`long_but_finite_timeout`)
- Missing/explicit-path resolution (`resolve_missing_install_is_none`, `resolve_explicit_path_when_present`)
- Export schema validates committed fixture; wrong version rejected; round-trip (`ghidra_export::tests::*`)
- Bundled script hashes and contains no network/shell calls (`ghidra_script::tests::*`)

**What is NOT validated:** an actual `analyzeHeadless` run against a real Ghidra
install — the documented `analyzeHeadless <proj_loc> <proj_name> -import <file>`
shape, the PyGhidra `ctforge_export.py` script actually executing, and the
real export JSON matching the Rust schema. This is the single largest untested
integration. **Blocker B2** until run on a machine with Ghidra.

---

## 6. Fresh-container build & test (task 4) — FINDING

Container: `rust:1.95-slim` (pulled; resolved to stable 1.100.1, matching the
docs' stated baseline). Source: `git archive HEAD` (no `target/`, no host cache).

| Step | Result |
|---|---|
| `cargo build --workspace` | **OK** (10.9s) |
| `cargo test --workspace` | **FAILED — 148 passed, 1 failed** |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo fmt --all -- --check` | clean |

Failing test: `run::tests::run_executes_workflow_and_persists_records`
(`crates/ctforge/src/run.rs:388`):

```
assertion failed: outcome.summary.tasks.iter().any(|t|
    t.key == "identify" && t.status == "succeeded")
```

**Root cause**: the slim image lacks `file` (only `strings` and `readelf` are
present; `file` and `checksec` missing). The `identify` task is `system.file`,
marked **required** in the ELF profile, so it correctly fails — and the test
hard-asserts it succeeds. The test comment even admits the assumption:
`// Required identify task ran (file is installed locally).`

This is exactly the hermeticity failure `10-testing-strategy.md` §1 warns
against: *"No CI test should require internet access or a proprietary/
unavailable external tool."* The run test bypasses the `FakeTools` harness
(T024) and invokes real PATH tools via `adapter_for` + `ProcessRunner`.

**Impact**: CI on any minimal image (or a host without `file`) fails. The host
passes only because `/usr/bin/file` happens to exist. **Blocker B1.**

Note: this is a *test* defect, not a product defect — the product correctly
degraded `identify` to failed when `file` was absent, and the run still completed
the optional branches. But the test's assertion is wrong for a tool-less host.

---

## 7. Security review (task 5)

### 7.1 Process supervision — `runtime/supervisor.rs`

| Property | Status | Evidence |
|---|---|---|
| Argument vector, never shell | **PASS** | `Command::new(&spec.program)` + `.args(&spec.args)`; the only `sh -c` sites are inside test fixtures |
| Single spawn point | **PASS** | `grep Command::new` → only `supervisor.rs:85` |
| Environment not inherited | **PASS** | `.env_clear().envs(&spec.env)` |
| Timeout mandatory | **PASS** | `deadline(spec.timeout, child.wait())`; `InvocationSpec::new` sets a default |
| Output caps | **PASS** | `read_capped(pipe, limit)` reads `limit+1` bytes, flags truncation |
| Process-group kill | **PASS** | `cmd.process_group(0)` + `kill(-pid, SIGKILL)` on timeout |
| Dynamic gated | **PASS** | `requires_authorization()` rejects non-static unless `with_authorization()`; the latter is never called in production |

Minor: `kill_on_drop(true)` plus explicit group kill is belt-and-suspenders —
good. Descendant cleanup beyond the process group (a tool that double-forks into
a new session) is **not** guaranteed; documented as a known ceiling, acceptable
for MVP.

### 7.2 Path containment — `storage/paths.rs`

| Property | Status | Evidence |
|---|---|---|
| Traversal rejected | **PASS** | `normalize` + canonicalize-of-deepest-existing-ancestor + `starts_with(canonical_root)` |
| Symlink escape rejected | **PASS** | canonicalization of existing ancestor follows symlinks; tested (`symlink_escape_is_rejected`) |
| All workspace I/O contained | **PARTIAL** | `storage` uses `resolve_within`; but see note |

**Note (low)**: `run.rs` reads execution logs and `diagnostics.rs` uses direct
`std::fs::read` on paths derived from workspace-controlled IDs (run UUIDs,
challenge UUIDs) — not attacker-controlled filenames, so low risk, but they
bypass `resolve_within`. `reporting/json.rs::collect_execution_failures` and
`storage/findings.rs` also do direct `read_dir`/`read` under `runs/`. Acceptable
because the path components are UUIDs, not user text.

**TOCTOU (low)**: `resolve_within` checks containment, then the caller opens the
path — a symlink swapped between check and open could escape. Standard for
non-`openat2` implementations; low likelihood in a single-user CTF workspace.

### 7.3 Artifact immutability — `storage/challenge.rs`

| Property | Status | Evidence |
|---|---|---|
| Original copied, never modified | **PASS** | `fs::copy(&source, &dest)`; source never opened for write |
| Existing workspace file not overwritten | **PASS** | `if dest.exists() { return Err(...) }` |
| Oversize rejected | **PASS** | 2 GiB cap before copy |
| Unsafe filenames rejected | **PASS** | `validate_filename` rejects `/ \ \0`, `.`, `..` |

Verify path (`artifact.rs::verify_artifact`) recomputes SHA-256 and reports
mismatch — tested (mutation, truncation).

### 7.4 Workflow execution — `workflow/*`, `run.rs`

| Property | Status | Evidence |
|---|---|---|
| Profile is static-only | **PASS** | `elf_triage()` all tasks `ExecutionClass::Static`; test asserts |
| No dynamic task runs by default | **PASS** | runner is `ProcessRunner::static_only()`; `with_authorization` unused |
| Dry-run executes nothing | **PASS** | `planner::build_plan` only renders; E2E test asserts "no task was executed" |
| Findings require evidence | **PASS** | `Finding::validate_with` rejects no-evidence; `run.rs` always attaches evidence; persistence re-validates |
| ELF treated as data | **PASS** | E2E test runs the synthetic ELF through the workflow; it is never exec'd (only `file`/`strings`/`readelf` read it) |

**Observation**: `TaskDef.execution_class: Option` defaults to the workflow's
class in the planner (`unwrap_or(workflow.execution_class)`), and the runner
derives class from the adapter's `plan()`, not the `TaskDef`. Since all adapters
hard-code `Static`, a `TaskDef` claiming `DynamicLocal` would still run static
via the adapter — the class field on `TaskDef` is effectively advisory. Not a
vulnerability (fails safe), but a **latent inconsistency** worth noting for
future dynamic adapters. Non-blocking.

---

## 8. Test coverage & untested critical paths (task 6)

Totals: **190 passed, 0 failed, 2 ignored** (host). Breakdown:

| Binary | Tests |
|---|---|
| lib (unit) | 149 |
| artifact_verify | 6 |
| challenge_intake | 5 |
| cli (E2E) | 20 |
| fake_process | 5 |
| ghidra_integration | 1 (+2 ignored) |
| workspace_init | 4 |

**Well-covered:** shell-injection regression (literal args through runner),
timeout, truncation, path traversal + symlink escape, artifact immutability,
hash-mismatch/truncation verify, scheduler bounding + partial failure + skip
semantics, cache key invalidation, sanitize (ANSI/OSC/control), evidence
invariants, findings persistence, report rendering/escaping.

**Untested critical paths (honest gaps):**

| Gap | Severity | Note |
|---|---|---|
| Real Ghidra run + export JSON end-to-end | High | B2; only structural tests exist |
| **Hermetic run test** (the failing one) | High | B1; needs `FakeTools` or PATH-independent fake `file` |
| Process-group kill of *descendants* (grandchild) | Medium | `timeout_kills_and_is_flagged` tests the direct child; no test spawns a grandchild that survives |
| stderr truncation flag | Low | stdout truncation tested; stderr cap not explicitly |
| `challenge remove` | Low | unimplemented (documented command) |
| Non-UTF-8 workspace paths | Low | `to_string_lossy` throughout; documented limitation |
| TOCTOU symlink swap during resolve→open | Low | inherent; no test (and hard to test) |
| `tools`/`config` commands | Medium | documented but unimplemented |

**Vacuous-assertion check**: I did not find a test that passes while the safety
property is broken — the supervisor and path tests genuinely exercise the
failure cases. The one exception is the run test's *positive* assertion on
`identify`, which is machine-dependent rather than vacuous (it fails on a
tool-less host, does not silently pass).

---

## 9. Documentation vs implementation (task 7)

| Claim | Verdict | Evidence |
|---|---|---|
| CLI command tree in `04-cli-specification.md` §2 | **DRIFT** | `tools list/check`, `config show/validate`, `challenge remove` documented but exit 2 (unimplemented) |
| Exit codes 0–7 (`04` §4) | **CONSISTENT** | `exit.rs::for_error` maps storage→3, usage/domain→2, general→1; matches doc |
| Workspace layout (`05` §1) | **CONSISTENT** | `challenges/`, `cache/`, `logs/`, `exports/`, `runs/` all created/used |
| Schema versioning (`05` §4) | **CONSISTENT** | every persisted doc carries `schema_version`; `load_versioned` probes it |
| README quick start | **CONSISTENT** | verified manually against the binary |
| `10-testing-strategy.md` §1 "no CI test requires an unavailable external tool" | **VIOLATED** | the run test does (B1) |
| `development-progress.md` T073 "clean checkout builds and tests green" | **OVERSTATED** | true on the dev host only; false in a fresh container (B1) |

**Documentation debt**: `development-progress.md` T071 correctly notes findings
come from stdout observation, but the README "Status" implies a smoother
"works end to end" than the tool-less-host behavior delivers (the required
`identify` step fails without `file`, though the run completes).

---

## 10. Prioritized findings

### Release blockers (must fix before v0.1.0)

1. **B1 — Non-hermetic run test fails in a clean environment.** `run.rs`
   test asserts `identify` succeeds, requiring `file` on PATH. Fix: drive the
   run through `FakeTools` (a fake `file` on a temp PATH) or make the assertion
   environment-aware without weakening the real safety tests. *(This is a test
   fix; do not weaken the product's required-task semantics.)*
2. **B2 — Ghidra integration unvalidated.** Run `cargo test --test
   ghidra_integration -- --ignored` on a machine with real Ghidra, or perform
   one manual `analyzeHeadless` run and confirm the export JSON against the Rust
   schema. Until then, Ghidra is "structurally correct, functionally unproven."
3. **B3 — `tools` / `config` / `challenge remove` documented but unimplemented.**
   Either implement them or remove them from `04-cli-specification.md` and the
   clap tree before release. Shipping commands that exit 2 contradicts the
   user-facing contract.

### Owner decisions

4. **Release tag.** Not created (per instruction and policy). Owner should run
   `cargo audit` in a network-enabled job, build in a clean container, then
   `git tag v0.1.0`.
5. **License/distribution check.** `cargo-license`/`cargo-deny` not run.

### Non-blocking technical debt

6. Direct `fs::read` outside `resolve_within` in `run.rs`, `diagnostics.rs`,
   `reporting/json.rs`, `storage/findings.rs` (UUID-derived paths — low risk).
7. TOCTOU between `resolve_within` and open (use `openat2`/`O_NOFOLLOW` for
   defense-in-depth).
8. `TaskDef.execution_class` is advisory, not enforced by the runner (fails
   safe; will matter when dynamic adapters land).
9. Descendant cleanup beyond the process group not guaranteed (double-fork).
10. `probe_tool` (version probing) exists but is not wired to any command —
    tool discovery is implemented-but-unused.
11. Scheduler readiness O(tasks²) — fine for MVP DAGs, measure before scaling.
12. Ghidra export schema is Rust-only; formal JSON Schema generation deferred.
13. Non-UTF-8 path handling is lossy (`to_string_lossy`).

---

## 11. Verification summary

| Check | Command | Result |
|---|---|---|
| Dependency audit | `cargo audit` | **0 vulns, 0 warnings** (105 crates) |
| Host build (release) | `cargo build --release` | OK, 3.5 MB binary |
| Host gates | fmt / clippy `-D warnings` / test | OK / OK / 190 passed, 2 ignored |
| Fresh container build | `rust:1.95-slim`, `git archive` | **OK** |
| Fresh container tests | same | **1 FAILED** (B1) |
| Fresh container clippy/fmt | same | clean |
| Ghidra real integration | `--ignored` tests | **not run** (no Ghidra — B2) |
| Security review (4 areas) | manual, read-only | 4/4 architectural PASS, 3 low-severity notes |

**Bottom line:** the safety architecture is solid and dependencies are clean;
the release is blocked by one non-hermetic test (B1), unvalidated Ghidra (B2),
and three documented-but-missing commands (B3). None require architecture
changes. All are owner-addressable without weakening tests or scope.
