# CTFORGE — Competition Quickstart

Practical, time-pressured use of CTFORGE during a CTF. Everything here is
offline, AI-free, and never executes a challenge binary.

> Before competing, confirm the competition allows external tooling/custom
> automation, per its rules. CTFORGE does no telemetry and makes no network
> calls by default.

## 0. Setup (once, before the event)

```bash
# Build once with the resource-safe job count.
CARGO_BUILD_JOBS=2 cargo build --release
# Optional: make it available on PATH.
export PATH="$PWD/target/release:$PATH"
```

Check what external tools you actually have:

```bash
ctforge tools list
ctforge tools check
```

Native categories (crypto, forensics, stego, misc, pwn protections) work with no
external tool at all. `file`/`strings`/`readelf`/`checksec`/Ghidra only add
corroboration; their absence degrades gracefully, never fails a native run.

## 1. One workspace per competition

```bash
ctforge init ~/ctf/mycontests
ctforge -w ~/ctf/mycontests status
```

## 2. Intake a challenge (never executes it)

```bash
ctforge -w ~/ctf/mycontests challenge add ./give_me_flag
#  → prints challenge id + artifact sha256
```

Or in the REPL:

```text
CTFORGE> workspace use ~/ctf/mycontests
CTFORGE> challenge add ./give_me_flag
```

## 3. Triage first — what kind of challenge is this?

```bash
ctforge -w ~/ctf/mycontests triage <challenge-id-or-name>          # workspace artifact
ctforge triage ./unknown_file --path                                # raw file, no workspace
```

You get a ranked, explained list of categories (crypto/forensics/stego/misc/
pwn/reverse) with the profiles to try. Multiple categories may be suggested —
that is intentional.

## 4. Run the profile that matches

| Category | Profile | Needs external tool? |
|---|---|---|
| Crypto text | `crypto.text-triage` | No |
| Forensics | `forensic.artifact-triage` | No |
| Steganography | `stego.artifact-triage` | No |
| Misc | `misc.artifact-triage` | No |
| PWN triage | `pwn.elf-triage` | No |
| Reverse triage | `reverse.elf-triage` | `file` (required) |
| Deep (ELF) | `reverse.elf-deep` / `pwn.elf-deep` | Ghidra (optional) |

Plan (shows exact argv, runs nothing) then run:

```bash
ctforge -w ~/ctf/mycontests plan <ch> --profile crypto.text-triage
ctforge -w ~/ctf/mycontests run  <ch> --profile crypto.text-triage
```

In the REPL:

```text
CTFORGE> use crypto
CTFORGE(crypto)[mycontests]> plan give_me_flag
CTFORGE(crypto)[mycontests]> run  give_me_flag
CTFORGE(crypto)[mycontests]> findings list
CTFORGE(crypto)[mycontests]> report give_me_flag
```

## 5. Read findings

```bash
ctforge -w ~/ctf/mycontests findings list
ctforge -w ~/ctf/mycontests findings show <finding-id>
```

Every finding cites typed evidence (byte range, file/reference, symbol, line).
Candidate decodings are ranked leads, **not** asserted plaintext — verify by eye.

## 5b. Extract an archive (ZIP, safe + bounded)

For a ZIP that, say, `forensic.artifact-triage` flagged as carrying an embedded
archive:

```bash
ctforge -w ~/ctf/mycontests extract <ch>              # into <ws>/exports/extract/<id>/
ctforge -w ~/ctf/mycontests extract <ch> --out loot   # relative to the workspace
```

Guards: path traversal/absolute paths are refused, symlinks and encrypted
entries are refused, and per-file (32 MiB) / aggregate (128 MiB) / entry-count /
ratio limits apply. Raise a limit explicitly if the entry is large but expected:

```bash
ctforge -w ~/ctf/mycontests extract <ch> --max-file 95000000 --max-total 120000000
```

Every entry is **CRC-32 and size verified** against the archive's own metadata
before it is written; a corrupt or truncated entry is refused and the extraction
is rolled back (no partial files left). Only ZIP (stored + deflate) is supported.
Nothing extracted is executed.

## 5c. Metadata (optional)

If `exiftool` is installed, the `forensic.artifact-triage` profile runs it and
surfaces a "File metadata (exiftool)" finding. Absent exiftool, that task is
`skipped_tool_missing` and everything else still runs.

## Troubleshooting and known operational gotchas

These are verified behaviours of the current build (v0.3.x tree, binary reports
`0.2.0`). Know them before an event:

- **Use unique challenge names** (or the challenge id). Adding the same name
  twice currently succeeds, and then every name-based command (`run`, `plan`,
  `report`, `triage`, `extract`, `remove`) fails with `multiple challenges named
  X`. Prefer ids for scripting: `run <challenge-id>`.
- **`findings list <name>` does not yet filter by challenge** — it prints all
  findings in the workspace. Use `findings show <id>` and the per-challenge
  report to scope observations.
- **`triage` on a raw path needs `--path`**: `ctforge triage ./file --path`.
  Without `--path` the argument is treated as a workspace challenge name.
- **`report` uses `--format md|json`, not global `--json`**:
  `ctforge -w <ws> report <ch> --format json`. `report '*'` renders the whole
  workspace.
- **The cache is not yet active** (`cache stats` reports 0); every run
  re-executes its tools. Do not rely on repeated runs being cached.
- **A per-challenge JSON report may list execution failures from other
  challenges' runs.** Cross-check failure `run_id`s against `findings`/`runs/`
  if it matters; treat the failure list as workspace-wide for now.
- **Re-verify a workspace after unusual activity**: `artifact verify <id>`
  detects a mutated input, and `status` diagnoses a corrupt `challenge.json`
  without taking the workspace down.
- **Missing tools degrade, they don't crash**: an absent required tool marks the
  run `failed` with `skipped_tool_missing`; an absent optional tool or Ghidra
  skips just that task and the run still completes.

Full audit: `operational-readiness/final-readiness-report.md`.

## 6. Report

```bash
ctforge -w ~/ctf/mycontests report <ch> --format md
ctforge -w ~/ctf/mycontests report '*'  --format json --output report.json
```

## What CTFORGE will never do

- Execute the challenge binary.
- Make network connections or phone home.
- Extract unbounded archives or run unbounded brute force.
- Claim a decode is correct when it only ranked highest.
- Present a suspicious indicator as confirmed hidden data.

## Resource safety (laptop-safe)

- Artifact reads are capped at an 8 MiB prefix.
- Candidate/key/search caps are built in; searches support cancellation.
- Archive extraction is bounded (ZIP only): per-file 32 MiB, aggregate 128 MiB,
  500 entries, 200:1 ratio — all enforced before anything is written.
- Deep Ghidra profiles run one instance at a time.

If a run feels heavy, prefer the native triage profiles first.
