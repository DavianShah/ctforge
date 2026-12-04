# CTFORGE — Operational Readiness Audit

- Date: 2026-12-04
- Auditor: Principal Engineering Orchestrator (independent pass)
- Base commit: `1f5a31b` (working tree carries uncommitted v0.3.x work; **not
  tagged, pushed, or released**)
- Binary audited: `target/release/ctforge` (4.7 MB), 0 source files newer than it
- Goal: judge whether CTFORGE is reliable enough for repeated daily CTF use —
  not whether unit tests pass.

## Method and constraints

The audit was executed under an explicit resource budget (owner's laptop must
stay responsive): ≤3 GiB aggregate test memory, ≤2 code-executing workers, no
fuzzing/stress, `CARGO_BUILD_JOBS=2`. **MemAvailable stayed between 2.4 and
4.2 GiB during the session — below the 6 GiB gate for unrestricted work.** Per
the brief, heavy cargo gates (`check`/`clippy`/`test`/`build`) were therefore
**not run fresh**; they are reported as *deferred*, not passed. Verification used
the already-built release binary (behaviour) and the prebuilt test binaries under
`target/debug/deps/` (which were newer than all sources, so running them is
valid and cheap). Every claim below is marked with how it was verified.

Verification legend:
- **[run]** — observed by running the release binary against a scratch workspace.
- **[test-bin]** — observed by running a prebuilt integration test binary.
- **[code]** — read directly from source (no execution).
- **[deferred]** — not verified this session (resource gate).

## Baseline

| Item | Result | How |
|---|---|---|
| Binary version | `ctforge 0.2.0` | [run] |
| Crate version | `0.2.0` (`Cargo.toml`) while docs say v0.3.2 | [code] |
| Binary newer than sources | yes (0 source files newer) | [run] |
| Startup | ~0.00 s, ~3.7 MB RSS (`--version`) | [run] |
| Workspace init / status | succeed, exit 0 | [run] |
| Integration test binaries | newest of each target pass (see reliability matrix) | [test-bin] |
| Fresh `cargo fmt/check/clippy/test/build` | **deferred** (MemAvailable < 6 GiB) | [deferred] |
| `cargo audit` | not run this session (network + gate) | [deferred] |

Note: two *stale* prebuilt `cli-*` test binaries (older than current sources)
fail one test each (`unimplemented_command_exits_2`); the newest build of the
same target passes 26/26. The failures are an artifact of stale binaries, not of
current source.

## Verified-good behaviour

- **Startup/CLI**: `--help`, `--version`, subcommand help, invalid command
  (exit 2), non-TTY bare invocation (usage to stderr, exit 2, does not block),
  missing workspace (exit 3). Paths with spaces and Unicode intake correctly.
- **Workspace**: init, re-init refusal, discovery via `-w`, status, corrupt
  `challenge.json` is diagnosed (`status` → PROBLEMS, exit 1) while other
  challenges keep loading; restoring the file returns the workspace to OK.
- **Lifecycle**: add/list/show, artifact list/show/verify; `verify` detects a
  tampered file (MISMATCH, exit 1); `remove` without `--purge` refuses when
  artifacts exist, `--purge` removes; `--purge` works by id.
- **Analysis**: all six categories exercise a profile end to end on real/local
  artifacts (ELF, text, random, PNG, ZIP); `triage --path` and by challenge both
  work; profile resolution rejects unknown profiles with the known list.
- **Failure handling**: empty PATH → required `identify` becomes
  `skipped_tool_missing` and the run reports `failed` (not a false "completed");
  absent Ghidra → `ghidra` task `skipped_tool_missing` and the rest completes;
  non-ELF input → checksec/readelf `failed`, native analysis `skipped`, run
  completes; malformed/truncated/adversarial ELF and ZIP never panic (typed
  errors).
- **Safety**: ZIP traversal / absolute entry / symlink / encrypted entries are
  refused; `-o`/`--out` outside the workspace is rejected; empty extraction from
  an evil archive leaves nothing written; no challenge binary is ever executed;
  process group is killed on timeout; no orphan processes after completed or
  SIGINT-interrupted runs.
- **Data integrity**: findings carry typed evidence and rule ids; artifact hash
  recomputation detects tampering via `artifact verify`.
- **Portability**: the release binary runs from outside the repository directory
  and needs no repository-only files for init/add/run/report.

## Verified defects (ranked)

Severity per the brief: P0 = corruption/security/incorrect-success/crash;
P1 = core workflow failure / incorrect findings / unusable workflow; P2 =
inefficiency / minor usability / doc mismatch; P3 = cosmetic.

### P0

None found. No data corruption, no unauthenticated security-boundary bypass reachable
from ordinary untrusted *artifacts*, no panic on ordinary supported input, no
unrecoverable workspace corruption. (The `relative_path` containment gap below is
P1 because it requires tampering with the workspace's own metadata first.)

### P1

1. **`relative_path` from `challenge.json` is joined to the workspace root
   without `resolve_within`, so a tampered manifest makes analysis read arbitrary
   files outside the workspace.** Sites: `run.rs:124`, `app/mod.rs:413`, `:621`,
   `:693`, `app/inspect.rs:26` all do `ws.root().join(&artifact.relative_path)`
   with no containment check; `relative_path` is a plain deserialized `String`
   (`domain/challenge.rs`). **Verified empirically:** after editing a stored
   `challenge.json` to set `relative_path = ../../../../../../tmp/esc-secret.txt`,
   `ctforge triage esc` classified the *outside* PNG, and `ctforge run esc`
   produced findings (`Flag-like strings found`, an XOR candidate) from the
   outside file's bytes — i.e. data outside the workspace surfaced in findings
   ([run]). `08-security-model.md` §2 lists exactly this class and §3 requires
   containment. `add_challenge` computes `relative_path` safely, so this needs a
   tampered workspace, but the tool promises containment and does not enforce it
   on read. Fix: `resolve_within(ws.root(), Path::new(&relative_path))` before
   every use; reject `..`/absolute at load time.

2. **A run does not verify the stored artifact hash before analysis, and a
   missing input still reports `completed` (incorrect successful state).** After
   the stored `inputs/note.txt` was tampered with, `run note` completed and
   recorded `input_artifact_sha256` equal to the *original* hash while analyzing
   the tampered bytes ([run]). After moving the stored input away, `run vb`
   still exited 0 with `status: completed`, `identify: succeeded` (`file` exits 0
   on a missing path) and `strings: failed` ([run]). `artifact verify` catches
   both; the run path does not. `05-data-model.md` §5 treats inputs as immutable
   and says a changed file is a new artifact. A vanished input must not yield a
   successful run. Fix: call `storage::verify_artifact` (or refuse when the file
   is missing) at the start of `run_static_workflow_in_env`; fail the run on
   mismatch/absence.

3. **`findings list <CHALLENGE>` silently ignores the challenge argument.**
   `app/mod.rs` matches `FindingsCommand::List { challenge: _, severity }`, so the
   positional (documented in `04-cli-specification.md` as
   `findings list [CHALLENGE]`) never filters. `findings list note` and
   `findings list nosuchchallenge` both print the entire workspace-wide list
   ([run]). In a multi-challenge workspace this shows other challenges' findings
   under a name the user believes is filtered — misleading, and a script cannot
   trust the output.

4. **Per-challenge JSON report attributes other challenges' execution failures
   to it; Markdown report shows none.** `reporting::json::build_report` computes
   `execution_failures` from *all* `runs/` regardless of challenge, so
   `report note --format json` contained failure records from the unrelated `rnd`
   and earlier runs ([run]). Meanwhile `render_challenge_markdown` has no failure
   section at all, though `06-user-workflows.md` says a report includes
   "execution failures, skipped steps, and limitations" ([code]). Failures carry
   only `run_id`, unresolvable from the report, so they are misattributed.

### P2

5. **Cache is not wired into any run path.** `cache::lookup`/`store` have no
   production caller; only `cache stats`/`clear` are exposed (`app/mod.rs`
   callers are stats/clear only) ([code], [run] → stats always 0). Repeated runs
   re-execute every tool. `development-progress.md` T064 honestly notes "nothing
   yet consumes the cache", but the `cache` command surface implies otherwise.

6. **Duplicate challenge names are accepted, then break name-based commands.**
   Adding the same name twice succeeds; every subsequent name-based command
   (`run`, `plan`, `report`, `triage`, `extract`, `remove`) then fails with
   `multiple challenges named X` ([run]). Intake gives no warning and no
   dedupe-by-hash, so an easy re-add in a hurry disables the ergonomic path until
   the user switches to ids.

6. **Global `--json` is ignored by `report`.** `report` keys off `--format` only,
   so `ctforge --json report ch` emits Markdown ([run]). Every other command
   (triage/run/inspect/tools/status/challenge/artifact) honours `--json`. A
   script that assumes uniform `--json` gets non-JSON.

7. **Documented exit codes 4–7 are never produced.** `run` with a failed required
   task returns exit 1 (`ok=false` → General), not the documented `4`
   (`RequiredTaskFailed`); cancellation does not return `6`; the
   authorization/tool-unavailable codes are unused ([code]). `04-cli-specification.md`
   §4 calls them "proposed", so this is a doc-vs-behaviour gap rather than a break,
   but scripts relying on them will misclassify failures.

8. **`inspect --deep` is accepted and ignored** (`deep: _`) ([code], [run]).
   Advertised flag has no effect.

9. **Input-file errors use exit 3 (workspace) rather than an input/usage code.**
   `challenge add /nonexistent`, `triage --path /nonexistent`, and a directory
   all return exit 3 "invalid workspace path …" ([run]); `report --format bogus`,
   `run --profile nope`, `run --jobs 0` also return 3 ([run]); and
   `findings list --severity bogus` returns exit 1 via `AppError::Json`, not the
   documented usage code 2 ([run]). Input/usage failures are misclassified and
   the "invalid workspace path" prefix is misleading for a plain bad path.

10. **`extract --out <dir>` writes to the workspace root**, not under
    `exports/`; the default destination is `exports/extract/<id>` ([run]).
    Another path convention would surprise a user cleaning up.

11. **ELF symbol-name memory amplification (untrusted input).** `elf.rs` caps
    symbol *count* (`MAX_SYMBOLS = 100_000`) and per-name length
    (`MAX_NAME = 4096`) but not the *total* retained name bytes; a ~2.5 MB
    crafted file with 100k dynsym entries each naming a 4095-byte strtab string
    can drive roughly 400 MB of resident strings before the count cap, on a
    file that passes `MAX_ELF_BYTES` (256 MiB) [code]. Bounded (it terminates)
    but disproportionate; relevant on a memory-tight laptop. Fix: cap running
    total of retained name bytes (~8–16 MiB) or intern names. (Verified by
    reading the loop at `elf.rs` — count cap real, byte cap absent.)

12. **ProcessRunner timeout does not bound the output-drain phase.**
    `supervisor.rs:132` races only `child.wait()` against the deadline; the pipe
    drains (`:154-161`) are awaited without a deadline, and `read_capped` uses
    `read_to_end`. A descendant that inherits stdout/stderr and outlives the
    direct child (no `setsid`) keeps the pipe open, so the caller can block past
    `spec.timeout` after the direct child exits — the timeout then does not bound
    wall time. Group-kill on timeout handles the common case, and same-group
    descendants are killed (regression-tested [test-bin]), but a survivor that
    closes late can still stall the drain [code]. Fix: race the drain awaits
    against a deadline too.

13. **Extraction follows a pre-existing symlink *inside* the destination dir.**
    `contained_join` is purely lexical; if `--out` points at an existing
    directory containing a symlinked subdir (e.g. `sub -> /etc`), an entry
    `sub/x` is written through it. The default destination is a fresh
    `exports/extract/<uuid>` so it is unaffected; reachability requires an
    attacker-influenced `--out` [code]. Fix: canonicalize the target parent and
    re-check containment, or refuse symlink components.

### P3

14. **Version/docs drift**: binary and crate are `0.2.0`; the docs describe a
    v0.3.2 stabilization. `--version` disagrees with the release narrative.
15. `report --output` prints "Wrote Markdown report" even for `--format json`
    ([code]).
16. `plan --format` and `run --yes` are parsed and ignored (same `field: _`
    pattern as `inspect --deep`) ([code]).
17. `--json` is also ignored by `init` and `cache clear` (human text under
    `--json`) ([run]).
18. Findings are repeated verbatim across repeated runs of the same binary
    (each run is a new record — expected and honest), but the aggregate
    `findings list`/`report` do not deduplicate, so the same observation appears
    N times after N runs ([run]). Not incorrect (records are per-run) but noisy.
19. **32-bit-only integer overflow / slice panic** in `archive.rs` entry read
    (`off + 30`) and `artifact.rs` PCAP length (`pos + incl_len`); 64-bit targets
    are safe. Use checked arithmetic if a 32-bit target is ever supported
    [code].

## Per-category operational status

| Category | Status | Evidence |
|---|---|---|
| PWN (native ELF) | **Operationally verified** | real `/bin/*` ELF through `pwn.elf-triage`: protections/imports findings, no execution; `duar` regression test passes [test-bin] |
| Reverse (ELF) | **Operationally verified** | `reverse.elf-triage` on real ELF; deep profile degrades cleanly without Ghidra [run] |
| Reverse deep (Ghidra) | **Unavailable on this host** | Ghidra not installed; task becomes `skipped_tool_missing`, run still completes [run] |
| Crypto | **Partially verified** | profile + rules run; validated on synthetic/crafted text only, no real challenge artifact this session |
| Forensics | **Operationally verified** | real PNG/ZIP structure + exiftool metadata finding; ZIP extraction CRC-verified [run] |
| Steganography | **Partially verified** | structural image/audio signals run; no LSB/payload analysis (by design); no external stego tools wired |
| Misc | **Operationally verified** | format/entropy/strings/encoding triage on real artifacts [run] |

"Verified" means exercised end-to-end on a locally available real artifact and
its output checked; "Partial" means only synthetic/crafted fixtures were
available this session; "Unavailable" means the required tool is absent.

## Bottom line

No P0 issue was found: malformed and adversarial *artifacts* produce typed
errors, not panics; extraction guards hold; no challenge binary is executed; no
orphan processes survive. The tool is usable for daily CTF work today via
explicit challenge **ids** and `--profile`.

Two P1s are integrity/containment defects that require a *tampered workspace*
(not a hostile artifact) to trigger but violate documented guarantees: a
`relative_path` read-containment bypass (empirically shown to surface
outside-workspace bytes as findings) and a run path that neither re-hashes nor
refuses a vanished input, so it can report a clean `completed` run over bytes it
did not record. Two further P1s are reporting-truthfulness defects (findings
filter ignored; report failure misattribution). All four are small, contained
fixes. See `known-operational-risks.md` for the actionable list and
`final-readiness-report.md` for the verdict.

Fresh `cargo fmt/check/clippy/test/build` and `cargo audit` were **not run** this
session because MemAvailable was below the 6 GiB gate; they remain the gating
checks before any release/tag.
