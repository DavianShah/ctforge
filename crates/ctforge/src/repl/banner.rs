//! Interactive banner and welcome text.

/// Print the CTFORGE ASCII banner and identity blurb.
pub fn print_banner() {
    // Keep the banner static (no ANSI) so it renders in any terminal and tests
    // can assert on it. Color is a presentation concern handled elsewhere.
    println!(
        r#"
  ______ _______ ______ _____   ____   _____ ______
 / ____//__  __// ____// ___/  / __ \ / ___// ____/
/ /      / /  / /_   / /     / / / // /__ / /_
/ /___  / /  / __/  / /___  / /_/ // ___// __/
\____/ /_/  /_/     \____/  \____//_/   /_/

CTFORGE — AI-free, local-first CTF reconnaissance orchestrator
Rust control plane for external tools. No AI, no telemetry, no network by default.
"#
    );
}

/// The one-line welcome shown after the banner.
pub fn welcome_text() -> &'static str {
    "Welcome. Type 'help' for commands, 'modules' to list modules, 'exit' to quit."
}
