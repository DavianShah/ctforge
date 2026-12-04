//! Interactive REPL (`ctforge` with no subcommand on a TTY).
//!
//! Design: the REPL is a thin front-end. It tokenizes a line (with quote
//! handling), parses the tokens into the **same** [`Cli`] the one-shot binary
//! uses, and calls the **same** [`app::run`] dispatcher. No business logic lives
//! here. The REPL adds three things a shell would otherwise provide: line
//! editing/history, a prompt that shows module + workspace context, and a small
//! set of meta-commands (`modules`, `use`, `back`, `workspace`, `clear`, `exit`).
//!
//! Security: input is never passed to a shell. Tokens become a Clap parse and
//! then an argument vector in the existing process runner. Challenge binaries
//! are never executed; every dispatched command keeps its existing safety
//! checks.

mod banner;
mod session;

pub use banner::print_banner;
pub use session::{Handled, ReplState, handle_line};

use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::validate::{ValidationContext, ValidationResult, Validator};
use rustyline::{Editor, Helper};

use crate::app;
use std::path::PathBuf;

/// Outcome of feeding one line to the REPL state machine (no I/O).
#[derive(Debug, PartialEq, Eq)]
pub enum LineOutcome {
    /// Nothing to print (blank line).
    Noop,
    /// Continue the loop; show this text.
    Continue(String),
    /// Leave the REPL.
    Exit,
}

/// Who produced a printed line — lets the caller route errors to stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

/// Tokenize a command line the way a shell would split words, but **without**
/// interpreting anything: quotes group spaces, backslash escapes the next char.
/// No variable expansion, no globbing, no command substitution, no operators.
///
/// Returns `Err` on an unterminated quote so the REPL can report it rather than
/// silently mangling input.
pub fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_current = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if has_current {
                    tokens.push(std::mem::take(&mut current));
                    has_current = false;
                }
            }
            '\'' => {
                // Single quotes: literal until the closing quote.
                has_current = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => current.push(ch),
                        None => return Err("unterminated single quote".into()),
                    }
                }
            }
            '"' => {
                // Double quotes: literal until the closing quote; \" and \\ are
                // the only escapes honored (kept minimal on purpose).
                has_current = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('"') => current.push('"'),
                            Some('\\') => current.push('\\'),
                            Some(other) => {
                                current.push('\\');
                                current.push(other);
                            }
                            None => return Err("unterminated escape in double quote".into()),
                        },
                        Some(ch) => current.push(ch),
                        None => return Err("unterminated double quote".into()),
                    }
                }
            }
            '\\' => {
                // Backslash outside quotes escapes the next character literally.
                has_current = true;
                match chars.next() {
                    Some(ch) => current.push(ch),
                    None => current.push('\\'),
                }
            }
            _ => {
                has_current = true;
                current.push(c);
            }
        }
    }
    if has_current {
        tokens.push(current);
    }
    Ok(tokens)
}

/// A selectable module context. Only modules with real implementations are
/// advertised as usable; others are shown as planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleDef {
    pub id: &'static str,
    pub title: &'static str,
    /// Whether the module currently has working commands/profiles.
    pub available: bool,
    pub description: &'static str,
}

/// The module registry. `reverse` is implemented (ELF triage); the rest are
/// roadmap placeholders and are never presented as usable.
pub const MODULES: &[ModuleDef] = &[
    ModuleDef {
        id: "reverse",
        title: "Reverse Engineering",
        available: true,
        description: "ELF triage/deep: strings, readelf, checksec, Ghidra inventory",
    },
    ModuleDef {
        id: "forensics",
        title: "Forensics",
        available: true,
        description: "Format, metadata, archive, embedded and PCAP triage",
    },
    ModuleDef {
        id: "crypto",
        title: "Cryptography",
        available: true,
        description: "Encodings, classical ciphers, XOR, frequency, hash format",
    },
    ModuleDef {
        id: "stego",
        title: "Steganography",
        available: true,
        description: "Image/audio structure, metadata and appended-data signals",
    },
    ModuleDef {
        id: "pwn",
        title: "Binary Exploitation",
        available: true,
        description: "PWN triage/deep: protections, imports, PLT/GOT, structure",
    },
    ModuleDef {
        id: "misc",
        title: "Misc",
        available: true,
        description: "Format, entropy, strings, encoding and compression triage",
    },
    ModuleDef {
        id: "web",
        title: "Web",
        available: false,
        description: "Deferred to a later milestone",
    },
];

/// Resolve a module id (case-insensitive).
pub fn resolve_module(id: &str) -> Option<&'static ModuleDef> {
    MODULES.iter().find(|m| m.id.eq_ignore_ascii_case(id))
}

/// Parse a line as a full CTFORGE invocation. Returns the [`Cli`] the existing
/// dispatcher understands, or a human error string.
///
/// `workspace` is injected as a global `-w` when set and the user did not pass
/// their own, so every dispatched command targets the active workspace.
pub fn parse_invocation(
    tokens: &[String],
    workspace: Option<&std::path::Path>,
) -> Result<crate::cli::Cli, String> {
    use clap::Parser;

    let user_has_ws = tokens
        .iter()
        .any(|t| t == "-w" || t == "--workspace" || t.starts_with("--workspace="));

    let mut argv: Vec<String> = Vec::with_capacity(tokens.len() + 3);
    argv.push("ctforge".to_string());
    if let Some(ws) = workspace
        && !user_has_ws
    {
        argv.push("-w".to_string());
        argv.push(ws.to_string_lossy().to_string());
    }
    argv.extend(tokens.iter().cloned());

    crate::cli::Cli::try_parse_from(&argv).map_err(|e| e.to_string())
}

/// rustyline helper: tab-completion for command words + module ids, plus
/// no-op hint/validate/highlight implementations.
struct ReplHelper;

impl Helper for ReplHelper {}
impl Hinter for ReplHelper {
    type Hint = String;
}
impl Highlighter for ReplHelper {}
impl Validator for ReplHelper {
    fn validate(&self, _ctx: &mut ValidationContext) -> rustyline::Result<ValidationResult> {
        Ok(ValidationResult::Valid(None))
    }
}

impl Completer for ReplHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        // Only complete the first word (top-level command / module id).
        let prefix_start = line[..pos].rfind(' ').map(|i| i + 1).unwrap_or(0);
        if prefix_start != 0 {
            return Ok((pos, Vec::new()));
        }
        let prefix = &line[..pos];
        let mut candidates: Vec<Pair> = TOP_LEVEL_COMMANDS
            .iter()
            .filter(|c| c.starts_with(prefix))
            .map(|c| Pair {
                display: (*c).to_string(),
                replacement: (*c).to_string(),
            })
            .collect();
        candidates.extend(
            MODULES
                .iter()
                .map(|m| m.id)
                .filter(|id| id.starts_with(prefix))
                .map(|id| Pair {
                    display: id.to_string(),
                    replacement: id.to_string(),
                }),
        );
        Ok((0, candidates))
    }
}

/// Top-level interactive commands (for `help` and completion). Kept in sync with
/// the meta-command handling in `session`.
pub const TOP_LEVEL_COMMANDS: &[&str] = &[
    "help",
    "modules",
    "use",
    "back",
    "status",
    "workspace",
    "tools",
    "challenge",
    "artifact",
    "inspect",
    "triage",
    "plan",
    "run",
    "findings",
    "report",
    "config",
    "clear",
    "exit",
    "quit",
];

/// Run the interactive loop on the current terminal.
///
/// Returns the process exit code to use. Never panics on I/O; readline errors
/// are reported and end the loop cleanly.
pub fn run(initial_workspace: Option<PathBuf>) -> i32 {
    let mut rl = match Editor::<ReplHelper, rustyline::history::DefaultHistory>::new() {
        Ok(rl) => rl,
        Err(e) => {
            eprintln!("error: cannot start interactive mode: {e}");
            return crate::exit::ExitCode::General.as_i32();
        }
    };
    rl.set_helper(Some(ReplHelper));

    // Persistent history next to the user's config, best-effort.
    let hist = history_path();
    let _ = rl.load_history(&hist);

    let mut state = ReplState::new(initial_workspace);
    banner::print_banner();
    println!("{}", banner::welcome_text());

    loop {
        let prompt = state.prompt();
        match rl.readline(&prompt) {
            Ok(line) => {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let _ = rl.add_history_entry(trimmed);
                }
                match session::handle_line(&mut state, trimmed) {
                    session::Handled::Noop => {}
                    session::Handled::Print(stream, text) => match stream {
                        Stream::Out => {
                            println!("{}", crate::sanitize::sanitize_terminal(&text))
                        }
                        Stream::Err => {
                            eprintln!("{}", crate::sanitize::sanitize_terminal(&text))
                        }
                    },
                    session::Handled::Exit => break,
                }
            }
            Err(ReadlineError::Interrupted) => {
                // Ctrl+C: abandon the current line, keep the session alive.
                println!("^C (type 'exit' to quit)");
            }
            Err(ReadlineError::Eof) => break, // Ctrl+D
            Err(err) => {
                eprintln!("error: {err}");
                break;
            }
        }
    }

    let _ = rl.save_history(&hist);
    0
}

/// Where to persist REPL history, if any.
fn history_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(dir).join("ctforge").join("repl_history")
    } else if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/state/ctforge/repl_history")
    } else {
        PathBuf::from(".ctforge_repl_history")
    }
}

/// Execute a parsed invocation and render its result as `(stream, text)`.
///
/// Shared by the REPL for every non-meta command, so behavior is identical to
/// the one-shot CLI.
pub(crate) fn execute(cli: &crate::cli::Cli) -> (Stream, String) {
    match app::run(cli) {
        Ok(out) => (Stream::Out, out.text),
        Err(err) => (Stream::Err, format!("error: {err}")),
    }
}
