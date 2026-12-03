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
            println!("{}", output.text);
            if output.ok {
                ProcExit::from(exit::ExitCode::Success.as_i32() as u8)
            } else {
                ProcExit::from(exit::ExitCode::General.as_i32() as u8)
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ProcExit::from(exit::for_error(&err).as_i32() as u8)
        }
    }
}
