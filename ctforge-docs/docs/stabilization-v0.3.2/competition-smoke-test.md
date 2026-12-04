# Competition Smoke Test — v0.3.2

- Date: 2026-12-04
- Purpose: the exact sequence a player runs under time pressure, verified against
  this build.

```bash
# 1. Build once (resource-safe)
CARGO_BUILD_JOBS=2 cargo build --release
export PATH="$PWD/target/release:$PATH"

# 2. Workspace
ctforge init ~/ctf/tomorrow
ctforge -w ~/ctf/tomorrow status

# 3. Which tools do I have?
ctforge tools check            # exiftool: available (12.76); others not_found

# 4. Intake (never executes the file)
ctforge -w ~/ctf/tomorrow challenge add ./artifact -n chal1

# 5. What is it?
ctforge -w ~/ctf/tomorrow triage chal1

# 6. Run the suggested profile
ctforge -w ~/ctf/tomorrow run chal1 --profile forensic.artifact-triage

# 7. Findings
ctforge -w ~/ctf/tomorrow findings list
ctforge -w ~/ctf/tomorrow findings show <id>

# 8. Archive? extract safely (CRC-verified)
ctforge -w ~/ctf/tomorrow extract chal1

# 9. Report
ctforge -w ~/ctf/tomorrow report chal1 --format md
```

## Verified in this sprint

- `init`, `status`, `tools check`, `triage`, `run` (pwn/forensic/stego/misc),
  `findings list/show`, `extract`, `report` — all exercised on real artifacts.
- REPL: `use <module>`, `triage`, `run`, `findings`, `report` share the CLI path.
- Errors are typed and readable; a missing tool is `skipped_tool_missing`, not a
  crash or a false negative.

## REPL quick path

```text
CTFORGE> workspace use ~/ctf/tomorrow
CTFORGE> challenge add ./artifact
CTFORGE> triage chal1
CTFORGE> use forensics
CTFORGE(forensics)[tomorrow]> run chal1
CTFORGE(forensics)[tomorrow]> findings list
```
