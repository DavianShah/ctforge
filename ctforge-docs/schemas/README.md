# Schemas

The first implementation should define schemas in Rust types with serde and validate representative JSON fixtures. JSON Schema files may be generated/added after the persisted model stabilizes. Do not manually maintain two conflicting sources of truth.

Current planning examples:
- `../docs/05-data-model.md` — entity field definitions and example finding.
- `../examples/elf-triage.workflow.example.json` — illustrative workflow data shape, not yet an implemented parser contract.

Before a public release, create formal schemas for workspace manifest, challenge, artifact, workflow, run, execution, finding, evidence and report. Every persisted schema must include a version and tests.
