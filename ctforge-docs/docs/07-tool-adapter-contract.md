# Tool Adapter Contract

## 1. Purpose

Adapters provide a stable interface between CTFORGE workflows and external specialist tools. Rust owns orchestration and lifecycle; the adapter owns tool-specific capability metadata, command construction, output parsing, and error interpretation.

## 2. Adapter responsibilities

Each adapter must define:
- stable adapter ID and display name;
- category and capabilities;
- executable discovery strategy;
- version probe and version compatibility policy;
- execution class (`static`, `dynamic_local`, `remote_scoped`);
- supported operating systems/architectures;
- command argument construction;
- required/optional outputs;
- timeout/output/resource defaults;
- parser version and output schema;
- known limitations and documentation links.

Adapters must not:
- invoke a shell;
- install or update external programs;
- execute binaries unless the workflow is explicitly dynamic and authorized;
- initiate network access unless explicitly remote-scoped and authorized;
- mutate original challenge inputs;
- write outside their assigned execution directory;
- emit a success finding without evidence.

## 3. Adapter lifecycle

1. **Discover** executable candidates from explicit config, environment variable, or PATH.
2. **Validate** that the path resolves to an executable file and is not an unexpected directory/symlink target.
3. **Probe** version with a short timeout and bounded output.
4. **Plan** invocation as typed executable + argument array + execution metadata.
5. **Review** plan in dry-run.
6. **Execute** through central process runtime.
7. **Capture** stdout, stderr, exit status, duration and generated files.
8. **Parse** structured output or a carefully versioned human-output parser.
9. **Normalize** facts/findings/evidence.
10. **Persist** execution and parsed results separately so parsing failure does not erase raw evidence.

## 4. Planned invocation model

Conceptual shape:

```rust
struct PlannedInvocation {
    adapter_id: String,
    executable: PathBuf,
    args: Vec<OsString>,
    cwd: PathBuf,
    env: BTreeMap<OsString, OsString>,
    timeout: Duration,
    stdout_limit_bytes: u64,
    stderr_limit_bytes: u64,
    execution_class: ExecutionClass,
    authorization: AuthorizationRequirement,
    expected_outputs: Vec<ExpectedOutput>,
}
```

Use `OsString`/`PathBuf` internally where appropriate to avoid invalid Unicode assumptions in filesystem paths. Persist a display-safe representation for reports.

## 5. Adapter manifest (future external plugins)

Future plugin manifests should be declarative and versioned. Example:

```toml
manifest_version = 1
id = "example.static-checker"
name = "Example Static Checker"
version = "0.1.0"
protocol = "ctforge-plugin-v1"
execution_class = "static"

[executable]
name = "example-checker"
config_key = "tools.example_checker.path"

[[capabilities]]
id = "file.static_triage"
input_kinds = ["file"]
output_kinds = ["json"]
```

Manifest fields are untrusted input. Validate names, paths, types, and limits. Never treat manifest text as code. The plugin process runs out-of-process with restricted input/output directories and timeouts.

## 6. Structured plugin protocol (future)

Prefer newline-delimited JSON messages with:
- protocol version;
- request ID;
- operation (`capabilities`, `plan`, `parse`);
- bounded input payload;
- typed response or typed error.

Do not allow plugin output to control arbitrary executable paths or bypass the central authorization check. The core owns execution policy.

## 7. Initial adapter specifications

### `file`
- Class: static.
- Purpose: identify file type.
- Input: artifact path.
- Parse: reported format/architecture text if known.
- Limitations: human-readable output may vary across OS and versions; pair with native magic-byte checks.

### `strings`
- Class: static.
- Purpose: extract printable strings.
- Input: artifact path and minimum length.
- Parse: line-based text output; cap file/output size.
- Limitations: strings are leads, not proof of program logic.

### `readelf`
- Class: static.
- Purpose: ELF headers, program headers, sections, symbols, dynamic tags.
- Prefer stable machine-readable flags when available; record binutils version.

### `checksec`
- Class: static.
- Purpose: summarize binary protections.
- Caveat: multiple implementations and output formats exist. Adapter must identify implementation/version and parse only known formats. Unknown format means raw output retained, parser marked unsupported.

### `Ghidra Headless`
- Class: static.
- Executable: configured `analyzeHeadless` path.
- Inputs: binary path, unique project directory, analysis options, script path and script args.
- Must use per-run temporary Ghidra project directory to avoid concurrent project lock collisions.
- Must use analysis timeout and bounded concurrency.
- Custom post-script exports a versioned JSON file with program metadata, functions, entry points, symbols where available, references, and optional decompiler output.
- Ghidra script version/hash and Ghidra version are persisted.
- If headless analysis fails, preserve its log and mark adapter failure; other workflow tasks continue.

### `gdb` / `pwntools` (post-MVP dynamic)
- Dynamic local execution class.
- Requires explicit user authorization and configured containment policy.
- Never included in default static profile.
- Do not build auto-exploit behavior into the core.

## 8. Output parsing policy

- Prefer JSON/XML/CSV or other documented machine output.
- When parsing text, identify tool version and support a bounded set of known formats.
- Parser must reject malformed/truncated outputs gracefully.
- Store raw output even when parser cannot handle a version.
- No regular expression should silently infer a critical fact from an ambiguous match.
- Include parser version in findings and cache keys.

## 9. Adapter testing

For each adapter, test:
- tool missing;
- version command timeout;
- known version output;
- unknown version output;
- successful process and expected output;
- non-zero exit;
- malformed/truncated output;
- oversized stdout/stderr;
- path with spaces and non-ASCII characters;
- malicious argument values (prove no shell interpretation);
- input file not modified;
- timeout and cancellation cleanup.

Use fake executables in tests so CI does not require every external tool. Keep optional smoke tests for environments with actual tools installed.
