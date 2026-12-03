# Data Model & Workspace Layout

## 1. Workspace layout

Proposed layout:

```text
<workspace>/
├── ctforge.json                 # workspace manifest, schema-versioned
├── config.toml                  # optional user/workspace configuration
├── challenges/
│   └── <challenge-id>/
│       ├── challenge.json       # challenge metadata
│       ├── inputs/              # immutable copies of original inputs
│       ├── artifacts/           # derived artifacts
│       ├── runs/
│       │   └── <run-id>/
│       │       ├── run.json
│       │       ├── executions/
│       │       │   └── <execution-id>/
│       │       │       ├── execution.json
│       │       │       ├── stdout.log
│       │       │       ├── stderr.log
│       │       │       └── outputs/
│       │       ├── findings.json
│       │       └── report.md
│       └── notes.md
├── cache/                       # deterministic cache only
├── logs/                        # application logs
└── exports/                     # user-requested exports
```

The exact file partition may evolve, but persisted objects must have schema versions and atomic-write behavior. Keep source inputs separate from tool outputs and derived artifacts.

## 2. Core entities

### Workspace
- `schema_version`
- `workspace_id`
- `name`
- `created_at`
- `ctforge_version_created`
- `default_config`

### Challenge
- `challenge_id`
- `name`
- `category` (optional user hint; not an authoritative detector result)
- `description` (optional)
- `created_at`
- `source_label` (optional event/competition name)
- `tags`

### Artifact
- `artifact_id`
- `challenge_id`
- `relative_path`
- `original_name`
- `sha256`
- `size_bytes`
- `detected_format`
- `architecture` (optional)
- `parent_artifact_id` (nullable)
- `origin` (`user_input`, `extracted`, `generated`, `tool_output`)
- `created_at`
- `is_original`

### Tool
- `tool_id`
- `display_name`
- `executable_path`
- `availability_status`
- `version`
- `capabilities`
- `adapter_version`
- `last_checked_at`

### WorkflowRun
- `run_id`
- `challenge_id`
- `workflow_id`
- `workflow_version`
- `profile`
- `status`
- `started_at`, `finished_at`
- `input_artifact_hashes`
- `ctforge_version`
- `config_hash`

### ExecutionRecord
- `execution_id`
- `run_id`
- `task_key`
- `adapter_id`
- `tool_version`
- `adapter_version`
- `executable_path` (redact home paths in public exports when configured)
- `args` (array, secrets redacted)
- `cwd` (workspace-relative when possible)
- `started_at`, `finished_at`, `duration_ms`
- `exit_code` / `termination_signal`
- `status`
- `timed_out`, `cancelled`, `stdout_truncated`, `stderr_truncated`
- `stdout_ref`, `stderr_ref`
- `input_hashes`
- `error_code`, `error_message`

### Finding
- `finding_id`
- `run_id`
- `challenge_id`
- `artifact_id` (nullable where cross-artifact)
- `rule_id` (nullable for direct tool observations)
- `category` (e.g. `elf`, `crypto`, `forensics`, `network`, `general`)
- `kind` (e.g. `security_feature`, `interesting_string`, `embedded_file`, `function_candidate`)
- `title`
- `summary`
- `severity` (`info`, `low`, `medium`, `high`, `critical`, `unknown`)
- `confidence` (`low`, `medium`, `high`, `confirmed`) describing evidence strength, not probability of exploitability
- `status` (`new`, `reviewed`, `dismissed`, `resolved`)
- `evidence_ids`
- `created_at`

### Evidence
- `evidence_id`
- `finding_id`
- `source_artifact_id`
- `execution_id` (nullable)
- `evidence_type` (`byte_range`, `text_match`, `tool_output_line`, `symbol`, `function`, `file_reference`, `rule_match`)
- `location` (typed structured data: offset, length, line, address, function name, or relative path)
- `excerpt` (bounded and escaped; never huge raw output)
- `raw_ref` (relative path to full output/record)
- `provenance` (tool/rule/source identifier)

## 3. Example finding JSON

```json
{
  "schema_version": 1,
  "finding_id": "finding-uuid",
  "run_id": "run-uuid",
  "challenge_id": "challenge-uuid",
  "artifact_id": "artifact-uuid",
  "rule_id": "elf.import.strcmp_candidate",
  "category": "reverse",
  "kind": "function_candidate",
  "title": "Function references string comparison",
  "summary": "A function references a comparison routine and may be worth manual inspection.",
  "severity": "info",
  "confidence": "medium",
  "status": "new",
  "evidence_ids": ["evidence-uuid"],
  "created_at": "2026-12-04T10:00:00Z"
}
```

This is an illustrative schema, not a claim that a detector already exists. The wording deliberately says `candidate` and `may be worth inspection`; a `strcmp` reference alone does not prove a password check or vulnerability.

## 4. JSON schema versioning

- Every persisted top-level document includes `schema_version`.
- Start at version `1` for the first actual persisted format.
- Add optional fields compatibly where possible.
- A breaking field rename/type change requires a version bump and migration function.
- Keep one or more representative fixtures from every released schema version.
- A migration must preserve unknown user notes and raw artifacts.
- Never silently rewrite source input files.

## 5. Provenance and immutability

- Inputs copied into `inputs/` should be treated as immutable.
- Each derived artifact stores its parent artifact(s), generating execution, and content hash.
- A changed file is a new artifact, not an in-place mutation of an old artifact record.
- Findings are tied to one run. New runs may produce updated findings but should not erase old evidence.
- Raw stdout/stderr remain accessible even if parsing fails.

## 6. Cache key

A cache key for static deterministic work should include:
- input artifact SHA-256;
- adapter ID and adapter version;
- external tool version;
- normalized argument array;
- relevant configuration hash;
- workflow/task version;
- parser version where parsing result is cached.

Do not cache:
- dynamic execution results;
- remote service results;
- results with unknown tool version;
- time-dependent or nondeterministic operations;
- incomplete/failed outputs unless a specific negative-cache policy is designed and tested.

## 7. Storage safety

- Write JSON to a temporary sibling file, flush, then atomically rename.
- Validate all relative paths before reading/writing.
- Reject `..` traversal and symlinks escaping the workspace root.
- Use explicit file permissions where possible.
- Do not trust a workspace manifest as executable code.
