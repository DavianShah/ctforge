# Glossary

| Term | Meaning |
|---|---|
| Artifact | An input or derived file associated with a challenge |
| Adapter | CTFORGE component that integrates one external tool |
| Analysis engine | Specialist external program such as Ghidra, GDB or Binwalk |
| Challenge | A CTF task/work unit that owns artifacts, runs, notes and findings |
| Control plane | Rust application responsible for orchestration and lifecycle |
| Dynamic execution | Running the challenge program or interacting with a live target |
| Evidence | Traceable source detail supporting a finding |
| Finding | Normalized observation surfaced by a tool or deterministic rule |
| Fingerprint | Facts used to identify file type and characteristics |
| Workflow | Versioned DAG of analysis tasks and dependencies |
| Plan | A validated workflow graph before any analysis task is executed |
| Run | One actual execution of a planned workflow |
| Static analysis | Inspection without executing the target program |
| Tool availability | Whether an adapter's executable and compatible version are usable |
| Tool registry | Collection of adapter capabilities and local tool availability |
| TUI | Terminal user interface, planned after MVP |
| Provenance | Record of where an artifact/finding came from and how it was produced |
| Rule pack | Versioned data-only deterministic detection/recommendation rules |
| Confidence | Strength/completeness of evidence for an observation, not probability of exploitability |
| Severity | Potential impact category where meaningful; many CTF observations are informational |
| AI-free | No LLM, generative AI, inference service or AI-backed product feature |
