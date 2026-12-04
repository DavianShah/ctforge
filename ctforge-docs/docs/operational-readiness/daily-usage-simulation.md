# Daily-Usage Simulation

- Date: 2026-12-04
- Binary: `target/release/ctforge` 0.2.0
- Scenario: a player handling several independent challenges across categories in
  one workspace, under time pressure. All artifacts are local and authorized
  (`/bin/true`, `/bin/ls`, crafted text, random bytes, real PNG text, real ZIPs).
  No confidential/future competition material was used.

Workspace: `/tmp/ctf-audit.3wbljX/ws`. Nothing here is claimed solved; this
records what CTFORGE actually did, including failures.

## Session

### 1. Open a workspace

```
ctforge init /tmp/ctf-audit.3wbljX/ws        → exit 0
ctforge -w <ws> status                        → "OK", schema 1
```
Result: clean.

### 2. Add challenges

```
challenge add "/tmp/ps/sp ace/chal with space.bin" -n spaced   → exit 0
challenge add "/tmp/ps/ünïcode/chãl.bin"           -n unicode  → exit 0
challenge add /tmp/ps/note.txt                     -n note     → exit 0
challenge add /tmp/ps/random.bin                   -n rnd      → exit 0
challenge add /tmp/ps/good.zip                     -n goodzip  → exit 0
challenge add /tmp/ps/evil.zip                     -n evilzip  → exit 0
challenge add /bin/true                            -n trueelf  → exit 0
```
Result: intake works, including spaces and Unicode. (Note: re-adding a duplicate
*name* is allowed and later breaks name-based commands — see defects.)

### 3. Identify category (`triage`)

| Challenge | Triage lead | Profiles suggested |
|---|---|---|
| trueelf / spaced / unicode | pwn + reverse (ELF magic) | pwn/reverse triage+deep |
| note.txt | misc (no magic) | misc triage |
| rnd | misc / crypto / forensics (high entropy) | misc/crypto/forensic |
| goodzip / evilzip | forensics (ZIP) | forensic triage |

Result: sensible, explainable leads; multiple categories offered intentionally.
Crypto note correctly skipped for non-text input.

### 4. Check dependencies

```
tools check → file/strings/readelf/checksec/exiftool available; gh idra missing
```
Result: availability visible before work starts.

### 5. Generate plans

```
plan note --profile pwn.elf-triage     → 4 tasks, exact argv, "no task executed"
plan trueelf                            → reverse.elf-triage, identify required
```
Result: `plan` shows precise argument arrays and runs nothing.

### 6. Execute workflows

```
run trueelf --profile pwn.elf-triage      → completed; 2 findings (imports, FORTIFY)
run trueelf --profile reverse.elf-triage  → completed; 2 findings
run note   --profile misc.artifact-triage → completed; native skip (not ELF)
run rnd    --profile crypto.text-triage   → completed
run goodzip --profile forensic.artifact-triage → completed; archive listing
```
Result: native profiles complete with no external tool needed; ELF profiles use
`file`/`strings`/`readelf`/`checksec` when present. No challenge binary executed.

### 7. Review findings

```
findings list          → 13 findings across runs (ids, titles, severity)
findings show <id>     → finding + typed evidence (line/symbol) + raw_ref
```
Result: readable and evidence-backed.

### 8. Generate reports

```
report '*'                 → markdown, all challenges, artifact hashes, findings
report note --format json  → JSON (schema_version 1, per-challenge findings)
```
Result: valid markdown and JSON from persisted records; no tool re-run.

### 9. Reopen the workspace

```
ctforge -w <ws> status        → OK after restart
```
Result: state persists.

### 10. Re-run selected challenges

```
run trueelf --profile pwn.elf-triage   (again) → completed; same findings
run note                               (again) → completed
```
Result: results reproducible; new `run_id`s.

### 11. Verify persistence and cache correctness

```
artifact verify <aid>   → OK (matches)
cache stats             → 0 entries  ← cache is inert (no re-use)
```
Result: persistence correct; **cache provides no speedup** (documented gap).

## Failures and manual work encountered

1. **Duplicate name trap.** After adding the same name twice, `run spaced`,
   `plan spaced`, `report spaced` all failed `multiple challenges named spaced`;
   the player must switch to a challenge **id**. Real friction under time
   pressure. (See audit P2.)
2. **Report JSON misattribution.** `report note --format json` listed failed
   tasks from an unrelated `rnd` run. A player reading failures per challenge
   would be misled. (P1.)
3. **`triage` on a raw path needs `--path`.** `triage /tmp/ps/note.txt` (without
   `--path`) errored "no challenge named …" with no hint to add `--path`; the
   error is not actionable. (UX; small.)
4. **No cache speedup.** Re-running re-executes every adapter (`cache stats` 0).
5. **`findings list <challenge>` does not filter.** It printed every challenge's
   findings regardless of the name given.
6. **Tampered/vanished input not caught by `run`.** (Integrity; see
   data-integrity.md.)

## Did the tool help?

Yes for reconnaissance: triage→plan→run→findings→report is a coherent, fast
workflow; native categories need no external tools; output is evidence-backed and
never claims a solve. It did **not** solve any challenge (none were real
solvable challenges with flags this session) — and it correctly does not pretend
to. The friction items above are the concrete things to fix before heavy daily
use; none block basic use via ids and explicit profiles.

## Honesty statement

No challenge was solved; only reconnaissance succeeded. No findings were
fabricated. Synthetic/crafted artifacts are distinguished from the real ones
above. This simulation is bounded and local; it does not simulate network
services, exploitation, or a live competition board.
