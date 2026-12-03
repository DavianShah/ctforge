//! Reporting: renders persisted workspace records (`09-development-rules.md`).
//!
//! Reports are generated from already-persisted data. They **never** rerun tools
//! (`02-architecture-design.md` §4 forbidden list). Tool output is treated as
//! untrusted: it is escaped / capped before entering Markdown.

pub mod json;
pub mod markdown;

pub use json::{JsonReport, build_report, render_json};
pub use markdown::{render_challenge_markdown, render_report_markdown};
