//! CTFORGE binary entry point.

use clap::Parser;
use std::process::ExitCode as ProcExit;

use ctforge::app;
use ctforge::cli::Cli;
use ctforge::exit;

fn main() -> ProcExit {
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
