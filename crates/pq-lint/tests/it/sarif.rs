use solar_interface::{
    Session,
    diagnostics::{DiagCtxt, InMemoryEmitter},
};
use solar_lint::{LintRunContext, run_lints};
use solar_pq_lint::{
    ALL_LINTS, PqLintSuite,
    sarif::{Finding, to_sarif},
};
use solar_sema::Compiler;
use std::{ops::ControlFlow, path::PathBuf};

#[test]
fn findings_carry_one_based_locations() {
    let (emitter, diags) = InMemoryEmitter::new();
    let sess = Session::builder().dcx(DiagCtxt::new(Box::new(emitter))).build();
    let mut compiler = Compiler::new(sess);
    let src = "contract C {\n    function f(bytes32 h) external pure returns (address) {\n        \
               return ecrecover(h, 27, h, h);\n    }\n}\n";
    compiler.enter_mut(|c| {
        let mut parser = c.parse();
        let file = c.sess().source_map().new_source_file(PathBuf::from("C.sol"), src).unwrap();
        parser.add_file(file);
        parser.parse();
        assert_eq!(c.lower_asts(), Ok(ControlFlow::Continue(())));
        assert_eq!(c.analysis(), Ok(ControlFlow::Continue(())));
    });
    let targets = [PathBuf::from("C.sol")];
    compiler
        .enter(|c| {
            run_lints(
                &PqLintSuite::new(),
                LintRunContext {
                    gcx: c.gcx(),
                    targets: &targets,
                    with_description: true,
                    with_ansi_help: false,
                },
            )
        })
        .unwrap();

    let source_map = compiler.sess().source_map();
    let findings: Vec<Finding> =
        diags.read().iter().filter_map(|d| Finding::from_diag(d, source_map)).collect();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.rule_id, "pq-ecrecover");
    assert_eq!(f.file, "C.sol");
    assert_eq!((f.start_line, f.start_column, f.end_line, f.end_column), (3, 16, 3, 25));

    let log = to_sarif(&findings);
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), ALL_LINTS.len());
    assert_eq!(run["results"][0]["ruleIndex"], 0);
    assert_eq!(run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
}
