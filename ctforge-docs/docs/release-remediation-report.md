# CTFORGE v0.1.0 — Release Blocker Remediation Report

- Date: 2026-12-04
- Base audited commit: `de2dc16` (audit report `ade8cc5`)
- Remediation commits: `11a4a09` (B1), `8bc5aba` (B3), `df94632` (security), `2a04b83` (B2)
- Tests: **202 passing** on host (was 190); all pass in a fresh `rust:1.95-slim` container
- `cargo audit`: **0 vulnerabilities, 0 warnings** (105 crates)
- No tags created. No history rewritten. No tests weakened.

---

## B1 — Non-hermetic run test

### Original blocker
`run::tests::run_executes_workflow_and_persists_records` failed in a fresh
`rust:1.95-slim` container (`148 passed; 1 failed`) because it asserted the
required `identify` task (`system.file`) succeeded, which requires a host
`file` binary the slim image lacks.

### Root cause
Two layers:
1. **Test design.** The test drove real PATH tools via `adapter_for` +
   `ProcessRunner` and hard-asserted `identify` succeeds (`// file is installed
   locally`), violating `10-testing-strategy.md` §1 ("no CI test should require
   an unavailable external tool"). It bypassed the `FakeTools` harness.
2. **A deeper constraint discovered empirically.** With `.env_clear()`,
   `tokio::process::Command` resolves a bare program name via the **child's**
   PATH (or libc's default `/bin:/usr/bin`), **never the parent's** PATH —
   verified with a standalone test (bare name + `env_clear` + fake on parent
   PATH → `ENOENT`; fake on child `env("PATH", ...)` → resolves). So a
   hermetic test cannot rely on mutating the parent PATH; it must set the
   child's PATH explicitly. The production spec uses an empty env, so no
   injection point existed.

### Changes implemented
- Added `run::run_static_workflow_in_env(ws, challenge_id, env)`; the public
  `run_static_workflow` delegates with an **empty** env (production unchanged).
- `RealExecutor` now carries an explicit `env: Arc<BTreeMap<OsString,OsString>>`
  applied to each `InvocationSpec` (which is `env_clear`-ed in the runner).
- Rewrote the run test to write a deterministic fake `file` (printf a fixed ELF
  description) via rename (ETXTBSY-safe) and inject `PATH=<fakedir>:/usr/bin:/bin`.
- Added `run_without_file_tool_fails_required_but_persists` (PATH with no `file`).
- Made the CLI E2E run test assert run structure + persistence rather than host
  tool success (the hermetic success path is the unit test above).
- **Real semantic fix found along the way:** the run previously reported
  `completed` when a *required* task was `skipped_tool_missing`. It now reports
  `failed`. Required/optional distinction is preserved (only required missing
  tools fail the run; optional ones still degrade to skip).

### Files modified
`crates/ctforge/src/run.rs`, `crates/ctforge/tests/cli.rs`

### Regression tests added
- `run::tests::run_executes_workflow_and_persists_records` (hermetic, fake `file`)
- `run::tests::run_without_file_tool_fails_required_but_persists`
- `run::tests::missing_optional_tool_degrades_not_fails` (fake `file` only; optional tools skip)
- CLI `run_executes_static_workflow_without_running_binary` (structure/persistence)

### Verification
- Host: passes.
- **Clean `rust:1.95-slim` container (no `file`): all tests pass** — the exact
  scenario that failed pre-remediation.

---

## B2 — Ghidra integration (validated against a real install)

### Original blocker
No Ghidra installed; integration was `#[ignore]`d and only structurally tested.

### Action taken
- Downloaded Ghidra releases. **Ghidra 12.2 requires Java 25** (only Java 21
  present) → used **Ghidra 11.4.2** (`application.java.min=21`), Java 21,
  bundled **Jython 2.7.4**.

### Root causes found by real execution (missed by structural tests)
1. **`ctforge_export.py` was PyGhidra-only.** Stock Ghidra runs `.py` scripts
   under Jython 2.7, which rejects `os.makedirs(exist_ok=...)` (Python 3 kwarg)
   and the `# @runtime PyGhidra` directive failed with "Ghidra was not started
   with PyGhidra. Python is not available." → `TypeError: makedirs() got an
   unexpected keyword argument 'exist_ok'`.
2. **The adapter's `plan()` never requested the export.** It built
   `analyzeHeadless <loc> <name> -import <file> -overwrite` but omitted
   `-postScript`, so analysis ran but no JSON was produced. It also referenced a
   project-location directory that did not exist (`analyzeHeadless` requires it).

### Changes implemented
- Rewrote `scripts/ghidra/ctforge_export.py` to run under **both** Jython 2.7 and
  PyGhidra (removed `exist_ok`, explicit `open`/`close`, tolerate-existing-dir
  helper, no Python-3-only syntax). Dropped the `@runtime PyGhidra` directive.
- `GhidraAdapter` gained `script_path` and `export_dir`; `plan()` now appends
  `-postScript <script> <export_json> <schema_version>` and creates the project
  location directory. Added `export_path()`.
- Added `GhidraExport` validation of a **real** export (`tests/fixtures/ghidra_export_real_11.4.2.json`).
- Added a gated end-to-end test that runs the adapter's exact planned invocation
  through `ProcessRunner` and validates the produced JSON against the Rust schema.

### Files modified
`scripts/ghidra/ctforge_export.py`, `crates/ctforge/src/adapters/ghidra.rs`,
`crates/ctforge/tests/ghidra_integration.rs`, `crates/ctforge/tests/real_ghidra_export.rs`,
`crates/ctforge/tests/fixtures/ghidra_export_real_11.4.2.json`

### Verification (real Ghidra 11.4.2)
```
GHIDRA_HOME=/tmp/ghidra11/ghidra_11.4.2_PUBLIC \
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 GF_TEST_ELF=/tmp/gh_target \
cargo test --test ghidra_integration -- --ignored
→ 3 passed (resolve, invocation-build, end-to-end export→schema)
```
The real analysis produced **18 functions, 12 exports**; the JSON validated
against `GhidraExport` (`schema_version=1`). Recorded Ghidra version: **11.4.2**.

**Note on completeness:** validated on Ghidra 11.4.2 / Java 21. Ghidra 12.2
(Java 25) was downloaded but not exercised — the script is runtime-agnostic and
should work, but that exact combination is unverified. The integration remains a
**gated, opt-in** capability (`#[ignore]`, requires `GHIDRA_HOME`), never part of
the default profile, and must still be treated as experimental until validated on
the target Ghidra version in the user's environment.

---

## B3 — Missing CLI commands (implemented)

### Original blocker
`tools list/check`, `config show/validate`, `challenge remove` were documented
in `04-cli-specification.md` §2 but returned exit 2 (unimplemented).

### Changes implemented (per the spec semantics)
- **Tool registry** (`tools::REGISTRY`) listing the built-in tools
  (`system.file`, `bin.strings`, `elf.readelf`, `elf.checksec`,
  `reverse.ghidra-headless`) with executable, probe args, category, capabilities.
- **`tools list`** — registry + PATH availability (no process spawn).
- **`tools check [--category]`** — bounded version probes via `probe_tool`
  (timeout + caps; never installs).
- **`tools info <TOOL_ID>`** — details + resolved path; unknown id → exit 3.
- **`config show`** — manifest defaults + resolved workspace root/ID/schema.
- **`config validate`** — reuses `diagnostics::diagnose` (manifest/layout health).
- **`challenge remove <ID> [--purge]`** — without `--purge` refuses when
  artifacts exist; with `--purge` deletes the challenge directory after
  containment checks (target must be a **direct child** of the canonical
  `challenges/` dir; `resolve_within` rejects traversal/symlink escape).
- All commands honour `--json` (valid JSON on stdout) and the documented exit codes.

### Files modified
`crates/ctforge/src/tools.rs`, `crates/ctforge/src/app/mod.rs`,
`crates/ctforge/src/storage/challenge.rs`, `crates/ctforge/src/storage/mod.rs`,
`crates/ctforge/tests/cli.rs`

### Regression tests added
`tools_list_reports_registry`, `tools_check_probes_versions`,
`tools_info_known_and_unknown`, `config_show_and_validate`,
`challenge_remove_requires_purge_when_artifacts_exist` (plus existing storage
containment tests cover the purge guard).

---

## Security findings (task 5)

### #3 `TaskDef.execution_class` advisory-only — FIXED
- **Exploitability (pre-fix):** none today (all adapters static, runner is
  `static_only`), but a latent trap: an adapter's `plan()` hard-codes `Static`,
  and the runner derived authorization from the *spec* class, so a workflow task
  declared `DynamicLocal` would still run unauthenticated once a dynamic adapter
  exists.
- **Affected code:** `runtime/supervisor.rs` (authorization check),
  `run.rs` (spec construction), `domain::ExecutionClass`.
- **Fix:** added `ExecutionClass::most_restrictive`; `run.rs` sets
  `spec.execution_class` to the stricter of the adapter plan and the task's
  declared class. The static-only runner then refuses dynamic/remote tasks.
- **Regression test:** `run::tests::dynamic_declared_task_is_not_run_without_authorization`
  (a `DynamicLocal` task must not reach `Succeeded`).

### #1 Direct `fs::read` on UUID paths / #2 TOCTOU — HARDENED (residual accepted)
- **Exploitability:** **negligible** — the paths are built from UUIDs
  (`run_id`, `challenge_id`), which cannot contain `..` or `/`; `findings.rs`
  already used `resolve_within`. TOCTOU (symlink swapped between resolve and
  open) is a real but low-severity single-user-workspace risk.
- **Affected code:** `reporting/json.rs` (`collect_execution_failures`),
  `diagnostics.rs` (`inspect_challenges`).
- **Fix:** both now resolve the `runs/` / `challenges/` directory via
  `resolve_within` and skip entries whose real path escapes the workspace
  (symlinked-dir defense).
- **Residual:** TOCTOU remains (no `openat2`/`O_NOFOLLOW`). Documented as
  defense-in-depth debt; not exploitable without a local attacker racing a
  workspace the user already controls.

### #4 Descendant cleanup beyond the process group — VERIFIED + DOCUMENTED
- **Exploitability:** a malicious *challenge file* cannot spawn processes (tools
  only read it); a hostile *tool* that `setsid()`/double-forks could escape the
  process group. Accepted residual per `08-security-model.md` §4.
- **Fix / evidence:** added `timeout_kills_descendant_in_same_group`, which
  proves a grandchild in the same group is killed on timeout. `setsid` escape is
  documented as the accepted MVP ceiling (not fixable without cgroups/PID
  namespaces, which are out of scope and not enabled).

---

## Verification commands and results

### Host
| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo check --workspace --all-targets --all-features` | OK |
| `cargo test --workspace --all-features` | **202 passed, 0 failed** (3 ghidra tests `#[ignore]`d) |
| `cargo build --release` | OK |
| `cargo audit` | **0 vulnerabilities, 0 warnings** (105 crates) |

### Clean container (`rust:1.95-slim`, resolved stable 1.100.1; **no `file`**)
| Step | Result |
|---|---|
| `cargo fmt --all -- --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo check --workspace --all-targets --all-features` | OK |
| `cargo test --workspace` | **all pass** (B1 scenario that previously failed) |
| `cargo build --release` | OK |

### Ghidra (real install)
`GHIDRA_HOME=... JAVA_HOME=... GF_TEST_ELF=... cargo test --test ghidra_integration -- --ignored`
→ 3 passed, including end-to-end export → schema validation.

---

## Remaining technical debt

1. **TOCTOU resolve→open** — use `openat2`/`O_NOFOLLOW` for defense-in-depth (low).
2. **`setsid` descendant escape** — requires cgroup/PID-namespace containment; out of MVP scope.
3. **Ghidra 12.2 / Java 25 path unverified** — script is runtime-agnostic; needs validation on the target Ghidra version. Integration stays gated/experimental.
4. **`tools check` resolves against parent PATH but runs with empty child env** — resolution and execution use different PATHs. Works because real tools are in default `/bin:/usr/bin`; a `misconfigured` (results-less) tool would report `available` from parent PATH yet fail to spawn. Low impact; worth unifying.
5. **`challenge remove` with a corrupt `challenge.json`** cannot load the index, so it refuses even with `--purge`. Acceptable (use `status` + manual removal); a `--force` path is future work.
6. **Scheduler readiness O(tasks²)**; **signed/JSON-Schema report artifacts**; **non-UTF-8 paths** — unchanged from the audit, non-blocking.
7. **`cargo audit` needs network** (advisory DB fetch); run it in a network-enabled release job.

---

## Updated release recommendation

**Every audit blocker is resolved and verified:**
- B1 fixed and proven in the clean container that previously failed.
- B2 validated end-to-end against a real Ghidra 11.4.2 install (with two real
  integration bugs found and fixed); remains an opt-in, gated capability.
- B3 implemented with tests, valid JSON, and containment safeguards.
- Security findings addressed (one fixed with a regression test, two hardened,
  one verified + documented).
- All mandated verification commands pass on host **and** in a clean container;
  `cargo audit` is clean.

**v0.1.0 is release-ready from an engineering standpoint**, with two owner
actions before tagging:
1. Run `cargo audit` in a network-enabled release CI job (or vendor the advisory DB).
2. If Ghidra support is advertised, validate `ctforge_export.py` on the target
   Ghidra version (12.2/Java 25 if that is the target); otherwise keep Ghidra
   documented as **experimental / opt-in** (it already ships gated and is not in
   the default profile).

No tag was created (per instruction). Recommend `git tag v0.1.0` only after the
two owner actions above.
