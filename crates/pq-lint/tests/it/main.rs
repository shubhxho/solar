mod classical_precompile;
mod draft_precompile;
mod ecrecover;
mod examples;
mod policy;
mod sarif;
mod signature_library;

use solar_interface::{ColorChoice, Session};
use solar_lint::{LintRunContext, run_lints};
use solar_pq_lint::PqLintSuite;
use solar_sema::Compiler;
use std::{ops::ControlFlow, path::PathBuf};

/// Compiles `source` as `Test.sol`, runs `suite` on it, and returns the rendered diagnostics.
pub(crate) fn lint_with(suite: &PqLintSuite, source: &str) -> String {
    let sess = Session::builder().with_buffer_emitter(ColorChoice::Never).build();
    let mut compiler = Compiler::new(sess);
    compiler.enter_mut(|compiler| {
        let mut parser = compiler.parse();
        let file = compiler
            .sess()
            .source_map()
            .new_source_file(PathBuf::from("Test.sol"), source)
            .unwrap();
        parser.add_file(file);
        parser.parse();
        assert_eq!(compiler.lower_asts(), Ok(ControlFlow::Continue(())));
        assert_eq!(compiler.analysis(), Ok(ControlFlow::Continue(())));
    });
    let before = compiler.dcx().emitted_diagnostics().unwrap().to_string();
    assert!(before.is_empty(), "source has compile diagnostics:\n{before}");
    let targets = [PathBuf::from("Test.sol")];
    compiler
        .enter(|compiler| {
            run_lints(
                suite,
                LintRunContext {
                    gcx: compiler.gcx(),
                    targets: &targets,
                    with_description: true,
                    with_ansi_help: false,
                },
            )
        })
        .unwrap();
    compiler.dcx().emitted_diagnostics().unwrap().to_string()
}

/// Runs the default suite and returns the rendered diagnostics.
pub(crate) fn lint(source: &str) -> String {
    lint_with(&PqLintSuite::new(), source)
}

/// Returns the lint IDs found in rendered diagnostics, in order.
pub(crate) fn ids(diagnostics: &str) -> Vec<&str> {
    diagnostics
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("warning[").or_else(|| line.strip_prefix("note["))?;
            Some(&rest[..rest.find(']')?])
        })
        .collect()
}
