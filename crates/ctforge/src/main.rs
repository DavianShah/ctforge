//! CTFORGE binary entry point.
//!
//! Two modes:
//! - **Interactive**: `ctforge` with no subcommand on a TTY launches the REPL.
//! - **One-shot**: any subcommand parses via Clap and dispatches once.
//!
//! Non-TTY with no subcommand prints help/usage and exits non-zero (never blocks
//! waiting on a pipe).

mod repl_entry;

use clap::{CommandFactory, Parser};
use std::process::ExitCode as ProcExit;

use ctforge::app;
use ctforge::cli::Cli;
use ctforge::exit;

fn main() -> ProcExit {
    let raw: Vec<std::ffi::OsString> = std::env::args_os().collect();

    // Interactive mode: bare `ctforge` on an interactive terminal.
    if repl_entry::should_launch(&raw) {
        return ProcExit::from(repl_entry::launch(&raw) as u8);
    }

    if repl_entry::no_subcommand(&raw) && !repl_entry::wants_help_or_version(&raw) {
        // Non-TTY (or non-interactive) with no subcommand: print usage to stderr,
        // do not block for input. Exit 2 (usage), matching clap's behavior.
        eprintln!("{}", Cli::command().render_usage());
        return ProcExit::from(exit::ExitCode::Usage.as_i32() as u8);
    }

    let cli = Cli::parse();
    ctforge::logging::init(cli.verbose, cli.quiet);

    match app::run(&cli) {
        Ok(output) => {
            if cli.json {
                // JSON stdout is valid JSON only; its escaping handles content.
                println!("{}", output.text);
            } else {
                // Human terminal output: sanitize untrusted tool-derived text.
                println!("{}", ctforge::sanitize::sanitize_terminal(&output.text));
            }
            if output.ok {
                ProcExit::from(exit::ExitCode::Success.as_i32() as u8)
            } else {
                ProcExit::from(exit::ExitCode::General.as_i32() as u8)
            }
        }
        Err(err) => {
            eprintln!(
                "error: {}",
                ctforge::sanitize::sanitize_terminal(&err.to_string())
            );
            ProcExit::from(exit::for_error(&err).as_i32() as u8)
        }
    }
}
