//! Entry-point helpers deciding between interactive and one-shot mode.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;

/// Args that are not a subcommand: the program name plus global flags that take
/// no positional subcommand. Used only to detect "bare invocation".
pub fn no_subcommand(args: &[OsString]) -> bool {
    // Skip argv[0]; treat an invocation as "no subcommand" if every remaining
    // arg is a recognized global flag (or a value for `-w`/`--workspace`).
    let mut it = args.iter().skip(1).peekable();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        match s.as_ref() {
            "-v" | "--verbose" | "-q" | "--quiet" | "--json" | "--no-color" | "-h" | "--help"
            | "-V" | "--version" => {}
            "-w" | "--workspace" => {
                // Consume the path value.
                let _ = it.next();
            }
            other if other.starts_with("--workspace=") => {}
            _ => return false,
        }
    }
    true
}

/// Should we launch the REPL? Only for a bare invocation on an interactive stdin.
pub fn should_launch(args: &[OsString]) -> bool {
    no_subcommand(args) && !wants_help_or_version(args) && std::io::stdin().is_terminal()
}

/// Whether the invocation asks for help or version (let Clap handle those, not
/// the REPL and not the bare-usage path).
pub fn wants_help_or_version(args: &[OsString]) -> bool {
    args.iter().skip(1).any(|a| {
        let s = a.to_string_lossy();
        s == "-h" || s == "--help" || s == "-V" || s == "--version"
    })
}

/// Launch the REPL, honoring a `-w/--workspace` passed on the command line.
pub fn launch(args: &[OsString]) -> i32 {
    let initial_workspace = extract_workspace(args);
    ctforge::repl::run(initial_workspace)
}

/// Pull `-w/--workspace` out of the raw args, if present.
fn extract_workspace(args: &[OsString]) -> Option<PathBuf> {
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        match s.as_ref() {
            "-w" | "--workspace" => return it.next().map(PathBuf::from),
            other if other.starts_with("--workspace=") => {
                return Some(PathBuf::from(&other["--workspace=".len()..]));
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn args(v: &[&str]) -> Vec<OsString> {
        std::iter::once("ctforge")
            .chain(v.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn bare_invocation_has_no_subcommand() {
        assert!(no_subcommand(&args(&[])));
        assert!(no_subcommand(&args(&["-v"])));
        assert!(no_subcommand(&args(&["--json"])));
        assert!(no_subcommand(&args(&["-w", "/tmp/ws"])));
        assert!(no_subcommand(&args(&["--workspace=/tmp/ws"])));
        assert!(no_subcommand(&args(&["--no-color", "-q"])));
    }

    #[test]
    fn real_subcommand_is_detected() {
        assert!(!no_subcommand(&args(&["status"])));
        assert!(!no_subcommand(&args(&["-v", "run", "abc"])));
        assert!(!no_subcommand(&args(&["challenge", "list"])));
        // `--help` alone is still a bare invocation (routed to clap help).
        assert!(no_subcommand(&args(&["--help"])));
    }

    #[test]
    fn workspace_is_extracted() {
        assert_eq!(
            extract_workspace(&args(&["-w", "/tmp/ws"])),
            Some(PathBuf::from("/tmp/ws"))
        );
        assert_eq!(
            extract_workspace(&args(&["--workspace=/x/y"])),
            Some(PathBuf::from("/x/y"))
        );
        assert_eq!(extract_workspace(&args(&["status"])), None);
    }
}
