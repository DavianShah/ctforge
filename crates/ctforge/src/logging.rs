//! Structured logging setup (`04-cli-specification.md` §1, `02-architecture-design.md` §15).
//!
//! All log output goes to **stderr**, never stdout, so `--json` stdout stays
//! machine-parseable. Verbose mode widens the filter; quiet mode narrows it.

use tracing_subscriber::EnvFilter;

/// Install the global tracing subscriber writing to stderr.
///
/// `RUST_LOG` overrides the level when set; otherwise verbose → debug, quiet →
/// error, default → info.
pub fn init(verbose: bool, quiet: bool) {
    let default_level = if verbose {
        "debug"
    } else if quiet {
        "error"
    } else {
        "info"
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    // A no-op init if a subscriber is already installed (e.g. in tests); the
    // subscriber is process-global so installing twice would panic.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent_in_process() {
        // Installing twice must not panic (try_init returns Err, ignored).
        init(true, false);
        init(false, true);
    }
}
