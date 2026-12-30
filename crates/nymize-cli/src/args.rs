//! Command-line arguments.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use nymize_core::{Action, Format, Level};

/// Detect and replace secrets and personal data before text reaches AI tools.
///
/// With no command, `nymize [FILE]` writes a cleaned copy of FILE (or stdin)
/// to stdout and a masked summary of what was found to stderr. Raw values
/// are never printed.
#[derive(Debug, Parser)]
#[command(
    name = "nymize",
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

    /// Ignore ~/.config/nymize/config.toml.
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
        env = "NYMIZE_NO_KEYCHAIN",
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

    /// Threads for scanning streamed input (0: one per CPU, up to 4). The
    /// output is the same for any number; each extra thread uses about
    /// 5 MiB more memory.
    #[arg(long, global = true, value_name = "N", default_value_t = 0)]
    pub threads: usize,
}

impl Global {
    /// `--threads`, with 0 resolved.
    pub fn threads(&self) -> usize {
        match self.threads {
            0 => std::thread::available_parallelism().map_or(1, |n| n.get().min(4)),
            n => n,
        }
    }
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
            || self.extra_terms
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

    /// Hide more values in this run only: the first line of stdin is a JSON
    /// list of them ("value" or {"value": …, "label" or "replace": …}), the
    /// text follows.
    #[arg(long, conflicts_with_all = ["file", "clipboard"])]
    pub extra_terms: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Report findings without changing anything.
    Scan(ScanArgs),
    /// Put the original values back in place of known placeholders.
    Unredact(UnredactArgs),
    /// Show why each value was (or was not) reported.
    Explain(ExplainArgs),
    /// Find sensitive values for another program: JSON lines on stdin and stdout.
    Serve(ServeArgs),
    /// List, test and add detection rules.
    #[command(subcommand)]
    Rules(RulesCommand),
    /// Allow this project's .nymize.toml to weaken protection.
    Trust(TrustArgs),
    /// Values that are never reported (stored as SHA-256 hashes).
    #[command(subcommand)]
    Safe(ListCommand),
    /// Literal values that are always hidden ([terms] values).
    #[command(subcommand)]
    Terms(TermsCommand),
    /// Show the effective configuration or its JSON schema.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Inspect or clear the placeholder vault.
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Configure an AI tool to work with nymize.
    #[command(subcommand)]
    Setup(SetupCommand),
    /// Hook entry points for AI tools, called by their plugins.
    #[command(subcommand, hide = true)]
    Hook(HookCommand),
}

#[derive(Debug, Subcommand)]
pub enum HookCommand {
    /// Claude Code: reads the hook's JSON on stdin and prints the response.
    ClaudeCode(HookClaudeArgs),
}

#[derive(Debug, Args)]
pub struct HookClaudeArgs {
    /// SessionStart, UserPromptSubmit, UserPromptExpansion, PreToolUse,
    /// PostToolUse or PostToolBatch.
    #[arg(value_parser = |s: &str| s.parse::<nymize_agent::claude_code::Event>())]
    pub event: nymize_agent::claude_code::Event,
}

/// Where a command writes config.
#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct Scope {
    /// This project's .nymize.toml (default inside a project).
    #[arg(long)]
    pub project: bool,
    /// Your user config (default outside a project).
    #[arg(long)]
    pub user: bool,
}

#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// List the rules in effect.
    List(RulesListArgs),
    /// Run the inline tests of the rules in effect (or of one file).
    Test(RulesTestArgs),
    /// Create a rule from a sample value (interactive).
    Add(RulesAddArgs),
    /// Turn rules off (adds them to `disable`).
    Disable(RulesToggleArgs),
    /// Turn rules back on (removes them from `disable`).
    Enable(RulesToggleArgs),
}

#[derive(Debug, Args)]
pub struct RulesToggleArgs {
    /// Rule ids (`nymize rules list`).
    #[arg(value_name = "ID", required = true)]
    pub ids: Vec<String>,

    #[command(flatten)]
    pub scope: Scope,
}

/// `nymize safe`.
#[derive(Debug, Subcommand)]
pub enum ListCommand {
    /// Add values, read from stdin (one per line) or typed hidden on a terminal.
    Add(ListValuesArgs),
    /// Remove values, read like `add`.
    Remove(ListValuesArgs),
}

#[derive(Debug, Subcommand)]
pub enum TermsCommand {
    /// Add values, read from stdin (one per line) or typed hidden on a terminal.
    Add(TermsAddArgs),
    /// Remove values, read like `add`.
    Remove(ListValuesArgs),
}

#[derive(Debug, Args)]
pub struct TermsAddArgs {
    /// Placeholder name for these values: PROJECT gives <PROJECT_1>
    /// (default: `[terms] label`).
    #[arg(long, value_name = "NAME", value_parser = label)]
    pub label: Option<String>,

    /// Use this text as it is instead of a placeholder. `nymize unredact`
    /// cannot bring the values back.
    #[arg(long, value_name = "TEXT", conflicts_with = "label")]
    pub replace: Option<String>,

    #[command(flatten)]
    pub values: ListValuesArgs,
}

fn label(s: &str) -> Result<String, String> {
    nymize_core::config::check_label(s).map(|()| s.to_owned())
}

#[derive(Debug, Args)]
pub struct ListValuesArgs {
    /// Values on stdin are separated by NUL bytes instead of newlines (for
    /// values that contain line breaks).
    #[arg(long, short = '0')]
    pub null: bool,

    /// Your user config (the default) or this project's .nymize.toml.
    #[command(flatten)]
    pub scope: Scope,
}

#[derive(Debug, Args)]
pub struct RulesListArgs {
    /// Only rules from this built-in pack.
    #[arg(long, value_name = "PACK")]
    pub pack: Option<String>,
}

#[derive(Debug, Args)]
pub struct RulesTestArgs {
    /// Only this rule.
    #[arg(long, value_name = "ID")]
    pub rule: Option<String>,

    /// Only test the rules defined in this config file (applied on top of
    /// the current config).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RulesAddArgs {
    #[command(flatten)]
    pub scope: Scope,

    /// Write the rule without asking for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct TrustArgs {
    /// Only show the settings that need trust and whether they are trusted.
    #[arg(long)]
    pub show: bool,
    /// Stop trusting this project's file.
    #[arg(long)]
    pub revoke: bool,
    /// Trust without asking for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Effective settings and the file each one comes from.
    Show,
    /// JSON schema for config files (for editor completion).
    Schema,
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Which vault is used, how many entries it has, where the key is.
    Status,
    /// Delete the vault: placeholders already handed out can no longer be
    /// unredacted.
    Clear(VaultClearArgs),
    /// Show or set how long unused entries are kept (e.g. 7d, 12h, 30m; 0 = forever).
    Ttl(VaultTtlArgs),
}

#[derive(Debug, Args)]
pub struct VaultClearArgs {
    /// Delete every vault, not just this project's.
    #[arg(long)]
    pub all: bool,
    /// Do not ask for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct VaultTtlArgs {
    /// New lifetime; omit to show the current one.
    #[arg(value_name = "DURATION")]
    pub ttl: Option<String>,

    #[command(flatten)]
    pub scope: Scope,
}

#[derive(Debug, Subcommand)]
pub enum SetupCommand {
    /// Add recommended deny rules (secret files) to Claude Code settings.
    ClaudeCode(SetupClaudeArgs),
}

#[derive(Debug, Args)]
pub struct SetupClaudeArgs {
    #[command(flatten)]
    pub scope: Scope,

    /// Write without asking for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Only print the settings that would be written.
    #[arg(long, conflicts_with = "yes")]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Read requests from stdin and write replies to stdout, one JSON
    /// object per line, until stdin closes.
    #[arg(long, required = true)]
    pub stdio: bool,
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
