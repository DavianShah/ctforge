//! Clap command tree and global output conventions (`04-cli-specification.md`).
//!
//! The full documented tree is declared here so `--help` and exit codes match
//! the spec, but only commands backed by implemented behavior are runnable.
//! Unimplemented commands return `AppError::NotImplemented` rather than
//! pretending to work.

use clap::{Parser, Subcommand};

/// Global options available on every command.
#[derive(Debug, Parser)]
#[command(
    name = "ctforge",
    version,
    about = "AI-free, local-first CTF reconnaissance orchestrator",
    after_help = "See https://github.com/DavianShah/ctforge for documentation."
)]
pub struct Cli {
    /// Override workspace discovery.
    #[arg(short, long, global = true)]
    pub workspace: Option<std::path::PathBuf>,

    /// Verbose logs to stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress nonessential human output.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Disable terminal colors.
    #[arg(long, global = true)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a workspace at the given path.
    Init {
        path: std::path::PathBuf,
        #[arg(short, long)]
        name: Option<String>,
    },
    /// Show workspace status.
    Status,
    Challenge {
        #[command(subcommand)]
        command: ChallengeCommand,
    },
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Static fingerprinting of an input.
    Inspect {
        path_or_id: String,
        #[arg(long)]
        deep: bool,
    },
    /// Score an artifact's category fit (crypto/forensics/stego/misc/pwn/reverse).
    Triage {
        /// Challenge id or name (default) or a filesystem path with --path.
        target: String,
        /// Treat `target` as a filesystem path instead of a workspace challenge.
        #[arg(long)]
        path: bool,
    },
    /// Safe, bounded extraction of a ZIP challenge artifact (no execution).
    #[command(
        long_about = "Safely extract a ZIP challenge artifact into a bounded\n\
directory inside the workspace.\n\n\
Guards: path traversal and absolute paths are rejected, symlink entries are\n\
refused, encryption is refused, per-file / aggregate / entry-count /\n\
compression-ratio limits apply, and only stored and deflate entries are\n\
supported. Extracted files are written to disk; nothing is executed."
    )]
    Extract {
        /// Challenge id or name whose original artifact is a ZIP.
        challenge: String,
        /// Optional destination directory (must be inside the workspace).
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
        /// Maximum uncompressed bytes for a single entry (default 33554432).
        #[arg(long)]
        max_file: Option<u64>,
        /// Maximum total uncompressed bytes (default 134217728).
        #[arg(long)]
        max_total: Option<u64>,
    },
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// Produce a deterministic workflow plan; shows the exact argv.
    Plan {
        challenge: String,
        #[arg(short, long)]
        profile: Option<String>,
        #[arg(short, long)]
        format: Option<String>,
    },
    /// Run a static workflow profile.
    #[command(long_about = "Run a static workflow profile.\n\n\
Profiles: reverse.elf-triage (default), reverse.elf-deep, pwn.elf-triage,\n\
pwn.elf-deep, crypto.text-triage, forensic.artifact-triage,\n\
stego.artifact-triage, misc.artifact-triage. PWN and the crypto/forensic/\n\
stego/misc profiles need no external tool (native analysis does the work).\n\
Deep profiles use Ghidra when GHIDRA_HOME is set and skip it otherwise.\n\n\
The challenge binary is never executed.")]
    Run {
        challenge: String,
        /// Profile id (e.g. pwn.elf-triage). Defaults to reverse.elf-triage.
        #[arg(short, long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Requested parallel task count (validated; never exceeds profile safety).
        #[arg(short, long)]
        jobs: Option<usize>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
    },
    Findings {
        #[command(subcommand)]
        command: FindingsCommand,
    },
    /// Render a report from persisted records.
    Report {
        challenge: String,
        #[arg(short, long)]
        format: Option<String>,
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
    },
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum ChallengeCommand {
    Add {
        path: std::path::PathBuf,
        #[arg(short, long)]
        name: Option<String>,
    },
    List,
    Show {
        challenge_id_or_name: String,
    },
    Remove {
        challenge_id: String,
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ArtifactCommand {
    List { challenge: Option<String> },
    Show { artifact_id: String },
    Verify { artifact_id: String },
}

#[derive(Debug, Subcommand)]
pub enum ToolsCommand {
    List,
    Check {
        #[arg(long)]
        category: Option<String>,
    },
    Info {
        tool_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum FindingsCommand {
    List {
        challenge: Option<String>,
        #[arg(long)]
        severity: Option<String>,
    },
    Show {
        finding_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    Stats,
    Clear {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    Show,
    Validate,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_parses_and_has_valid_metadata() {
        Cli::command().debug_assert();
    }

    #[test]
    fn global_options_are_present() {
        let cli =
            Cli::try_parse_from(["ctforge", "--json", "-v", "init", "/tmp/ws", "--name", "X"])
                .unwrap();
        assert!(cli.json);
        assert!(cli.verbose);
        assert_eq!(cli.workspace, None);
        let Command::Init { path, name } = &cli.command else {
            panic!("expected init");
        };
        assert_eq!(path, &std::path::PathBuf::from("/tmp/ws"));
        assert_eq!(name.as_deref(), Some("X"));
    }

    #[test]
    fn challenge_and_artifact_subcommands_parse() {
        let a =
            Cli::try_parse_from(["ctforge", "challenge", "add", "file.bin", "-n", "N"]).unwrap();
        assert!(matches!(a.command, Command::Challenge { .. }));

        let b = Cli::try_parse_from(["ctforge", "artifact", "verify", "abc"]).unwrap();
        assert!(matches!(b.command, Command::Artifact { .. }));

        let c = Cli::try_parse_from(["ctforge", "run", "ch", "--dry-run"]).unwrap();
        assert!(matches!(c.command, Command::Run { dry_run: true, .. }));
    }
}
