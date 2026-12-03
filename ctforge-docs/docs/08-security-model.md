# Security Model

## 1. Security posture

CTFORGE processes untrusted challenge artifacts and invokes third-party tools. Those tools and file parsers may contain vulnerabilities. The product must be safe by default and must clearly distinguish static parsing from executing a target or contacting a remote service.

This framework is intended for CTF competitions, educational labs, and systems where the user has authorization. The user is responsible for respecting each competition's rules and scope.

## 2. Threat model

Potential threats:
- A malformed challenge file exploits a bug in an external parser/decompiler.
- A malicious archive causes path traversal, symlink escape, or decompression bomb.
- A filename/argument is interpreted as shell syntax.
- A challenge binary is accidentally executed.
- An adapter invokes a remote service or scans beyond competition scope.
- Tool output contains terminal escape sequences or forged log lines.
- A plugin/manifest attempts to execute arbitrary code or access files outside its scope.
- A subprocess spawns descendants that survive timeout/cancellation.
- A workspace file is replaced with a symlink to overwrite data outside the workspace.
- Secrets in environment variables or challenge endpoints leak into logs/reports.

## 3. Safe defaults (mandatory)

1. Static analysis is the default execution class.
2. Never execute the challenge file as a program during `inspect`, `plan`, or default `run`.
3. Never make network connections during local artifact workflows.
4. Never run port scans or host discovery implicitly.
5. No shell invocation or command-string interpolation.
6. Copy original inputs into the workspace by default and treat them as immutable.
7. Use unique per-task output directories.
8. Enforce timeouts, output caps, and bounded concurrency.
9. Escape terminal control sequences from tool output.
10. Do not automatically install tools, scripts, rules, or plugins.
11. Do not load arbitrary plugins into the main process.
12. Redact credentials and sensitive environment values.

## 4. Process invocation safety

- Use `std::process::Command` or `tokio::process::Command` with program and args separately.
- Never build a shell command string.
- Do not pass user-controlled text to `sh -c`, `bash -c`, PowerShell `-Command`, or similar.
- Resolve executables through explicit config or PATH and record the resolved path.
- Prefer an environment allowlist. Do not inherit or log every environment variable by default.
- Run with workspace execution directory and minimal required permissions.
- Apply timeouts and capture limits.
- On Linux, use process groups so timeout/cancellation can terminate descendants. Test this behavior.
- Do not claim hard CPU/memory isolation without an enforced OS/container backend.

## 5. Artifact and archive safety

- Do not follow symlinks outside the workspace when copying/recursing.
- Define maximum recursion depth, file count, total uncompressed bytes, per-file bytes, and path length.
- Detect path traversal entries (`../`, absolute paths, drive prefixes) before extraction.
- Avoid extracting by default in the initial MVP unless a safe extraction adapter exists.
- Write derived artifacts to a new controlled directory.
- Preserve original input hash and never overwrite input artifacts.
- Large files should be processed with streaming reads and bounded memory.

## 6. Dynamic execution authorization

Dynamic local execution (running an ELF, launching GDB against a target, fuzzing a local executable) is outside the default MVP profile.

When introduced:
- Display the exact binary path and command/arguments before execution.
- Require an explicit per-run confirmation separate from generic `--yes`.
- Provide a clear warning that the program may alter files or consume resources.
- Prefer a supported sandbox/container/process namespace.
- Restrict working directory, environment, file visibility, and network access where practical.
- Apply CPU/time/memory/process/file-size limits only through actual OS mechanisms and record what was enforced.
- If isolation is unavailable, refuse the automated mode or require a separate explicit unsafe mode with prominent disclosure (owner decision via ADR).

## 7. Remote/network execution authorization

Remote challenge interaction is post-MVP.
- Require the user to enter the exact competition-provided endpoint and port.
- Require explicit confirmation that the endpoint is in scope.
- Do not perform DNS enumeration, port scanning, subnet discovery, or retries across hosts.
- Limit connection count, duration, and request rate.
- Show the exact destination in dry-run and reports.
- Do not save credentials/tokens in plaintext logs.

## 8. Tool and plugin trust

- External tool binaries are user-installed; CTFORGE does not redistribute them unless licensing permits.
- Display the executable path and version.
- Plugin support is deferred. Future plugins must run as subprocesses, not in-process dynamic libraries.
- Plugin manifests are data, not code. Validate all fields and enforce protocol/version/size/time limits.
- Do not auto-download plugin code or rule packs.

## 9. Terminal and report safety

- Treat stdout/stderr from external tools as untrusted bytes.
- Sanitize ANSI escape/control sequences in normal terminal rendering, while preserving raw logs on disk.
- Escape Markdown/HTML-sensitive content in reports where relevant.
- Cap excerpts; link to raw output rather than embedding huge output blocks.
- Avoid log injection by escaping newlines/control characters in structured fields.

## 10. Data and privacy

- No telemetry, crash upload, or cloud calls by default.
- Keep workspaces local unless a user explicitly copies them elsewhere.
- Do not log environment variable values, passwords, API keys, SSH keys, session cookies, or private tokens.
- Redact endpoint credentials in reports.
- Do not include full home paths in exported reports by default; preserve relative workspace paths.

## 11. Competition compliance

CTFORGE does not decide what a competition permits. A competition may prohibit automation, specific tools, scripting, network automation, or even external assistance. The player must review rules and select allowed workflows. Provide a configuration/profile mechanism to disable categories or capabilities prohibited by a competition. The AI-free design does not itself guarantee that every automated action is permitted.

## 12. Security release gate

Before release, verify:
- no shell interpolation;
- no implicit target execution;
- no implicit network activity;
- path traversal/symlink tests pass;
- output and timeout limits are enforced;
- subprocess descendants are cleaned up on supported Linux targets;
- terminal output is sanitized;
- logs redact secrets;
- dynamic capabilities remain disabled unless explicit policy allows them.
