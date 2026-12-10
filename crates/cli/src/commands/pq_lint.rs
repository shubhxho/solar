//! `solar pq-lint`: run the experimental post-quantum lints over the given files.

use super::compile::{load_inputs, run_compiler_with, run_pipeline};
use crate::args::{PqLintArgs, PqLintFormat};
use solar_interface::{
    SourceMap,
    diagnostics::{Diag, DiagCtxt, DynEmitter, Emitter},
};
use solar_lint::{LintRunContext, run_lints};
use solar_pq_lint::{
    ALL_LINT_IDS, PqLintConfig, PqLintSuite,
    sarif::{Finding, to_sarif},
};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex},
};

pub(super) fn run(args: PqLintArgs) -> ExitCode {
    let PqLintArgs { disable, deny_warnings, format, mut compile } = args;
    let mut config = PqLintConfig::new();
    for id in &disable {
        if let Err(e) = config.disable(id) {
            DiagCtxt::new_early().err(e.to_string()).emit();
            return ExitCode::FAILURE;
        }
    }
    let suite = PqLintSuite::with_config(config);

    // The lint runner needs the ASTs after analysis.
    compile.unstable.keep_asts = true;
    // Only the files named on the command line are linted; their imports are analyzed but not
    // reported on. Standard input is not linted.
    let inputs: Vec<PathBuf> =
        compile.input.iter().filter(|a| *a != "-" && !a.contains('=')).map(PathBuf::from).collect();

    let result = run_compiler_with(compile, |compiler| {
        if run_pipeline(compiler, load_inputs, |_| {})?.is_break() {
            return Ok(());
        }
        let gcx = compiler.gcx();
        let captured = Arc::new(Mutex::new(Vec::new()));
        if format == PqLintFormat::Sarif {
            let sink = captured.clone();
            gcx.dcx().wrap_emitter(|inner| Box::new(CaptureEmitter { inner, sink }));
        }
        let loader = gcx.sess.source_map().file_loader();
        let inputs: Vec<PathBuf> =
            inputs.iter().filter_map(|path| loader.canonicalize_path(path).ok()).collect();
        let targets: Vec<PathBuf> = gcx
            .sources
            .iter()
            .filter_map(|source| source.file.name.as_real())
            .filter(|path| loader.canonicalize_path(path).is_ok_and(|path| inputs.contains(&path)))
            .map(Path::to_path_buf)
            .collect();
        let warnings_before = gcx.dcx().warn_count();
        run_lints(
            &suite,
            LintRunContext {
                gcx,
                targets: &targets,
                with_description: true,
                with_ansi_help: false,
            },
        )
        .map_err(|e| gcx.dcx().err(e.to_string()).emit())?;
        if format == PqLintFormat::Sarif {
            let source_map = gcx.sess.source_map();
            let findings: Vec<Finding> = captured
                .lock()
                .unwrap()
                .iter()
                .filter_map(|diag| Finding::from_diag(diag, source_map))
                .collect();
            println!("{:#}", to_sarif(&findings));
        }
        if deny_warnings && gcx.dcx().warn_count() > warnings_before {
            return Err(gcx.dcx().err("post-quantum lints reported findings").emit());
        }
        Ok(())
    });
    if result.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Keeps post-quantum lint diagnostics for the SARIF report and forwards everything else.
struct CaptureEmitter {
    inner: Box<DynEmitter>,
    sink: Arc<Mutex<Vec<Diag>>>,
}

impl Emitter for CaptureEmitter {
    fn emit_diagnostic(&mut self, diagnostic: &mut Diag) {
        if diagnostic.id().is_some_and(|id| ALL_LINT_IDS.contains(&id)) {
            self.sink.lock().unwrap().push(diagnostic.clone());
        } else {
            self.inner.emit_diagnostic(diagnostic);
        }
    }

    fn source_map(&self) -> Option<&Arc<SourceMap>> {
        self.inner.source_map()
    }

    fn supports_color(&self) -> bool {
        self.inner.supports_color()
    }
}
