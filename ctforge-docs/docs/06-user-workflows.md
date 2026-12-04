# User Workflows

## 1. First-time setup

```bash
# Build from source (once implementation exists)
cargo build --release

# Create a workspace
ctforge init ~/ctf/workspace --name "CTF Workspace"
cd ~/ctf/workspace

# Check supported adapters and local tools
ctforge tools list
ctforge tools check
```

Expected behavior:
- The workspace is initialized with a schema-versioned manifest.
- No tools are installed or downloaded automatically.
- Missing optional tools are listed with clear setup guidance.
- The command works without root privileges.

## 2. Add a challenge artifact

```bash
ctforge challenge add ~/Downloads/duar --name "AgriHack - duar"
ctforge challenge list
```

Expected behavior:
- Original input is copied into workspace-managed input storage by default.
- The input is hashed and fingerprinted.
- The original file is not modified or executed.
- The user receives a challenge ID and artifact ID.

## 3. Inspect an artifact

```bash
ctforge inspect duar
```

Example conceptual output:

```text
Artifact: duar
SHA-256: <digest>
Type: ELF 64-bit
Architecture: x86-64
Detection: exact/tool-confirmed

Available capabilities:
  [available] readelf
  [available] strings
  [available] checksec
  [optional] Ghidra Headless

No challenge binary was executed.
```

Actual output must be based on detected facts; do not hard-code the example values.

## 4. Plan before running

```bash
ctforge plan duar --profile elf-triage
ctforge run duar --profile elf-triage --dry-run
```

Expected behavior:
- Plan lists task IDs, dependencies, tools, exact argument arrays, execution class, optionality, and missing tools.
- The dry-run executes no analysis command and makes no network calls.
- The user can see which tasks will run before starting them.

## 5. Run static ELF reconnaissance

```bash
ctforge run duar --profile elf-triage
```

Expected task family, if installed:
1. file identification / metadata
2. SHA-256 verification
3. strings extraction
4. ELF header/program header/section/symbol inspection
5. checksec summary
6. optional Ghidra Headless analysis and custom export script

The workflow does not execute the target binary. A missing optional tool becomes a skipped task with a reason; other independent static tasks continue.

## 5a. PWN triage and deep analysis

```bash
ctforge plan duar --profile pwn.elf-triage
ctforge run duar --profile pwn.elf-triage
ctforge run duar --profile pwn.elf-deep        # adds Ghidra, if installed
```

PWN triage needs **no external tool**: protections, imports, PLT/GOT structure
and section flags come from CTFORGE's own ELF parser. `file`, `strings`,
`checksec` and `readelf` are optional corroboration and degrade to
`skipped_tool_missing`. Deep adds Ghidra and is limited to one instance at a
time because Ghidra is memory-heavy.

What to expect (verified on real binaries):

- Protection findings state the property and explicitly say it is not proof of
  exploitability.
- Import findings name the function, give the reason, and say presence is not
  proof of use.
- A fully hardened binary with no dangerous imports correctly yields **no** PWN
  findings.

## 5b. Reverse deep analysis

```bash
ctforge run duar --profile reverse.elf-deep
```

Requires a Ghidra install. CTFORGE discovers `$GHIDRA_HOME/support/pyghidraRun`
(Ghidra ≥ 12, Python scripts) or `analyzeHeadless` (Ghidra ≤ 11, Jython). The
post-script exports a versioned JSON document; CTFORGE validates it and surfaces
function candidates and entry points with evidence pointing at the export file.
With no Ghidra the task is `skipped_tool_missing`, and the rest of the profile
still runs.

## 6. Inspect findings and evidence

```bash
ctforge findings list duar
ctforge findings show <finding-id>
```

The finding detail must show:
- What was observed.
- Why the detector surfaced it.
- Source artifact and hash.
- Tool, version, execution ID, and raw output path.
- Byte offset, address, function, line, or other specific location where available.
- Confidence/evidence strength and limitations.
- Suggested manual follow-up (rule-based, not AI-generated).

## 7. Generate report

```bash
ctforge report duar --format md --output report.md
ctforge report duar --format json --output report.json
```

The report is generated from persisted data and does not rerun tools. It includes run metadata, artifact hashes, tools/versions, findings, execution failures, skipped steps, and limitations.

## 8. Resume after interruption

```bash
ctforge status
ctforge plan duar
ctforge report duar
```

The user must be able to identify incomplete runs and inspect partial results. Re-running should either resume only safe incomplete deterministic tasks (future capability) or create a new run. MVP may choose new-run-only behavior, but must make this explicit and preserve the old run.

## 9. Add a derived artifact

When an archive is extracted or a tool creates an output:
- record the new artifact with `origin` and parent ID(s);
- hash the derived file;
- do not overwrite the original;
- apply recursion depth, file-count, and total-size limits;
- show the artifact relationship in challenge inspection.

## 10. Future dynamic local debugging flow

This is post-MVP and requires a separate explicit command/consent boundary.

```text
ctforge plan <challenge> --profile pwn-debug
ctforge run <challenge> --profile pwn-debug
  -> show target binary and exact execution/debugger command
  -> explain that the binary will be executed
  -> require explicit authorization for this one run
  -> execute inside configured isolation where available
  -> record debugger logs and target process outcome
```

`--yes` must not silently authorize this operation. If no supported sandbox/containment is available, the tool must clearly disclose that limitation or refuse automated execution according to the configured policy.

## 11. Future remote challenge flow

Remote interaction is post-MVP. The user must provide the exact competition-supplied host/port or endpoint and confirm scope. No host discovery, port scanning, or broad network enumeration should happen implicitly. The tool records the target, time, commands, and network action in the run report.

## 12. Interactive session (REPL)

Running `ctforge` with no arguments on a terminal opens an interactive session.
Every command is the same command you can run one-shot; the REPL only adds a
prompt, module/workspace context, and line editing.

```text
$ ctforge
  ______ _______ ______ _____   ____   _____ ______
 ... banner, AI-free / local-first identity, welcome ...

CTFORGE> workspace use ~/ctf/agrihack
Active workspace set to /home/you/ctf/agrihack

CTFORGE[agrihack]> modules
Modules:
  [available] reverse    Static ELF triage: identify, strings, readelf, checksec
  [planned] forensics    PCAP, YARA, binwalk, metadata (planned)
  ...

CTFORGE[agrihack]> challenge add "~/Downloads/duar" -n "AgriHack - duar"
Added challenge <id> (artifact <id>, sha256 <digest>)

CTFORGE[agrihack]> use reverse
Entered 'reverse' module (Reverse Engineering) — ...

CTFORGE(reverse)[agrihack]> plan <challenge-id>
Plan: reverse.elf-triage v0.1.0 (Static)
  ...

CTFORGE(reverse)[agrihack]> run <challenge-id>
Run <run-id>: reverse.elf-triage (completed)
  identify [system.file]: succeeded
  ...

CTFORGE(reverse)[agrihack]> findings list
CTFORGE(reverse)[agrihack]> report <challenge-id> --format md
CTFORGE(reverse)[agrihack]> back
CTFORGE[agrihack]> exit
```

Expected behavior:
- The banner, identity, welcome and `CTFORGE>` prompt appear at startup.
- `modules` shows only implemented modules as `available`; others are `planned`
  and cannot be entered (`use forensics` is refused).
- `workspace use <path>` sets the active workspace for the whole session; all
  later commands use it. `~` expands to the home directory.
- Quoted paths with spaces work (`challenge add "my file.bin"`).
- Line editing/history/arrow keys/tab completion are available; Ctrl+C clears
  the current line without quitting; Ctrl+D or `exit` leaves.
- Non-interactive use is unchanged: piping into `ctforge` with no subcommand
  prints usage and exits 2 without waiting.
