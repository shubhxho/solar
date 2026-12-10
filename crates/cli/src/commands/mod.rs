//! CLI command runners.

use crate::args::{Args, Subcommands};
use std::process::ExitCode;

pub mod compile;
#[cfg(feature = "lsp")]
mod lsp;
mod pq_lint;

pub(crate) fn run(args: Args) -> ExitCode {
    let Args { commands, compile } = args;
    match commands {
        #[cfg(feature = "lsp")]
        Some(Subcommands::Lsp(args)) => lsp::run(args),
        Some(Subcommands::PqLint(args)) => pq_lint::run(*args),
        None => compile::run(compile),
    }
}
