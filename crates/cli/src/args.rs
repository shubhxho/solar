use clap::{Parser, Subcommand};
use solar_config::CompileOpts;
#[cfg(feature = "lsp")]
use solar_config::LspArgs;

/// Blazingly fast Solidity compiler.
#[derive(Parser)]
#[command(
    name = "solar",
    version = crate::version::short_version(),
    long_version = crate::version::version(),
    arg_required_else_help = true,
)]
#[allow(clippy::manual_non_exhaustive)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) commands: Option<Subcommands>,
    #[command(flatten)]
    pub(crate) compile: CompileOpts,
}

#[derive(Subcommand)]
pub(crate) enum Subcommands {
    /// Start the language server.
    #[cfg(feature = "lsp")]
    Lsp(LspArgs),
    /// Report code that trusts quantum-vulnerable signatures (experimental).
    PqLint(Box<PqLintArgs>),
}

/// Arguments for `solar pq-lint`.
#[derive(clap::Args)]
pub(crate) struct PqLintArgs {
    /// Disable a lint by ID. Can be repeated.
    #[arg(long = "disable", value_name = "ID")]
    pub(crate) disable: Vec<String>,
    /// Exit with an error if any lint fires.
    #[arg(long)]
    pub(crate) deny_warnings: bool,
    #[command(flatten)]
    pub(crate) compile: CompileOpts,
}
