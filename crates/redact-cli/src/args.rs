//! Command-line arguments.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use redact_core::{Action, Format, Level};

/// Detect and replace secrets and personal data before text reaches AI tools.
///
/// With no command, `redact [FILE]` writes a cleaned copy of FILE (or stdin)
/// to stdout and a masked summary of what was found to stderr. Raw values
/// are never printed.
#[derive(Debug, Parser)]
#[command(
    name = "redact",
    version,
    after_help = "Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage error, \
                  3 config/rule error or unknown placeholders with --strict, \
                  4 I/O error, 5 vault or key unavailable."
)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,

    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub redact: RedactArgs,
}

#[derive(Debug, Args)]
pub struct Global {
    /// Extra config file, applied after the user and project config.
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Ignore ~/.config/redact/config.toml.
    #[arg(long, global = true)]
    pub no_user_config: bool,

    /// Inspection level: strict, balanced or relaxed (overrides config).
    #[arg(long, global = true, value_name = "LEVEL")]
    pub level: Option<Level>,

    /// Which client's level applies.
    #[arg(long, global = true, value_enum, default_value_t = ClientArg::Cli)]
    pub client: ClientArg,

    /// Path to match path rules against when reading stdin.
    #[arg(long, global = true, value_name = "PATH")]
    pub path_hint: Option<String>,

    /// Input format hint: text, env, json, yaml, http or url.
    #[arg(long, global = true, value_name = "FORMAT")]
    pub format: Option<Format>,

    /// Vault to store placeholders in (default: this project's, or "global").
    #[arg(long, global = true, value_name = "NAME", conflicts_with = "no_vault")]
    pub vault: Option<String>,

    /// Keep placeholders for this run only (output cannot be unredacted).
    #[arg(long, global = true)]
    pub no_vault: bool,

    /// Never use the OS keychain for the vault key (use the key file).
    #[arg(
        long,
        global = true,
        env = "REDACT_NO_KEYCHAIN",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    pub no_keychain: bool,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// No summary on stderr.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// More detail on stderr (masked, like everything else).
    #[arg(short, long, global = true)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClientArg {
    Cli,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StreamMode {
    /// Stream stdin and files over 8 MiB.
    Auto,
    Always,
    Never,
}

impl RedactArgs {
    /// Whether any redact-only option was given (they make no sense with a
    /// subcommand).
    pub fn any_set(&self) -> bool {
        self.file.is_some()
            || self.output.is_some()
            || self.clipboard
            || self.diff
            || self.stream != StreamMode::Auto
            || self.fail_on.is_some()
    }
}

#[derive(Debug, Args)]
pub struct RedactArgs {
    /// Input file ("-" or omitted: stdin).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Write the cleaned text here instead of stdout.
    #[arg(short, long, value_name = "FILE", conflicts_with = "clipboard")]
    pub output: Option<PathBuf>,

    /// Clean the clipboard in place.
    #[arg(long, conflicts_with = "file")]
    pub clipboard: bool,

    /// Show what would change (masked preview → placeholder) instead of the
    /// cleaned text.
    #[arg(long, conflicts_with = "json")]
    pub diff: bool,

    /// Streaming: line by line with constant memory, output flushed as it goes.
    #[arg(long, value_enum, default_value_t = StreamMode::Auto)]
    pub stream: StreamMode,

    /// Exit with 1 if any finding's action is at least this strong
    /// (allow, warn, redact, ask, block).
    #[arg(long, value_name = "ACTION")]
    pub fail_on: Option<Action>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Report findings without changing anything.
    Scan(ScanArgs),
    /// Put the original values back in place of known placeholders.
    Unredact(UnredactArgs),
    /// Show why each value was (or was not) reported.
    Explain(ExplainArgs),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files to scan (none or "-": stdin).
    #[arg(value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Exit with 1 if any finding's action is at least this strong.
    #[arg(long, value_name = "ACTION", default_value = "redact")]
    pub fail_on: Action,
}

#[derive(Debug, Args)]
pub struct UnredactArgs {
    /// Input file ("-" or omitted: stdin).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Write the result here instead of stdout.
    #[arg(short, long, value_name = "FILE", conflicts_with = "clipboard")]
    pub output: Option<PathBuf>,

    /// Restore the clipboard in place.
    #[arg(long, conflicts_with = "file")]
    pub clipboard: bool,

    /// Exit with 3 if any placeholder is unknown to the vault.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Text to explain. Prefer --file or stdin for real secrets: arguments
    /// end up in shell history.
    #[arg(value_name = "TEXT", conflicts_with = "file")]
    pub text: Option<String>,

    /// Read the text from a file ("-": stdin).
    #[arg(long, value_name = "FILE")]
    pub file: Option<PathBuf>,
}
