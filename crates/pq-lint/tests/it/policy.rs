use crate::{ids, lint, lint_with};
use solar_pq_lint::{PqLintConfig, PqLintSuite, UnknownLint};

const SRC: &str = r#"
contract C {
    function f(bytes32 h, uint8 v, bytes32 r, bytes32 s, bytes calldata input)
        external view returns (address a, bool ok)
    {
        // pq-lint: disable-next-line(pq-ecrecover)
        a = ecrecover(h, v, r, s);
        a = ecrecover(h, v, r, s); // pq-lint: disable-line
        // pq-lint: disable-next-line(pq-classical-precompile)
        a = ecrecover(h, v, r, s);
        (ok, ) = address(0x08).staticcall(input);
    }
}
"#;

#[test]
fn inline_comments_suppress_matching_lines() {
    let out = lint(SRC);
    // The last comment names a different lint, so the ecrecover under it is still reported.
    assert_eq!(ids(&out), ["pq-ecrecover", "pq-classical-precompile"], "{out}");
    assert!(out.contains("Test.sol:10:"), "{out}");
}

#[test]
fn config_disables_by_id() {
    let mut config = PqLintConfig::new();
    config.disable("pq-classical-precompile").unwrap();
    let out = lint_with(&PqLintSuite::with_config(config), SRC);
    assert_eq!(ids(&out), ["pq-ecrecover"], "{out}");
}

#[test]
fn unknown_ids_are_rejected() {
    let err = PqLintConfig::new().disable("pq-ecrecvoer").unwrap_err();
    assert_eq!(err, UnknownLint("pq-ecrecvoer".into()));
    assert!(err.to_string().contains("pq-ecrecover"));
}
