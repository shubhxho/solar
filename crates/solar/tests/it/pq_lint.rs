//! `solar pq-lint`.

use std::{
    path::Path,
    process::{Command, Output},
};

const SOLAR: &str = env!("CARGO_BIN_EXE_solar");

const WALLET: &str = r#"
import "./lib/Sig.sol";
contract Wallet {
    address owner;
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        return ecrecover(h, v, r, s) == owner;
    }
}
"#;

// An imported file is analyzed but not linted.
const SIG: &str = r#"
library Sig {
    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"#;

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("lib")).unwrap();
    std::fs::write(dir.path().join("Wallet.sol"), WALLET).unwrap();
    std::fs::write(dir.path().join("lib/Sig.sol"), SIG).unwrap();
    dir
}

fn pq_lint(dir: &Path, args: &[&str]) -> (Output, String) {
    let output = Command::new(SOLAR).current_dir(dir).arg("pq-lint").args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output, stderr)
}

#[test]
fn reports_findings_in_targets_only() {
    let dir = project();
    let (output, stderr) = pq_lint(dir.path(), &["Wallet.sol"]);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stderr.matches("warning[pq-ecrecover]").count(), 1, "{stderr}");
    assert!(stderr.contains("Wallet.sol:6:16"), "{stderr}");
    assert!(!stderr.contains("Sig.sol"), "{stderr}");
}

#[test]
fn deny_warnings_fails_on_findings() {
    let dir = project();
    let (output, stderr) = pq_lint(dir.path(), &["--deny-warnings", "Wallet.sol"]);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("post-quantum lints reported findings"), "{stderr}");

    let (output, stderr) = pq_lint(dir.path(), &["--deny-warnings", "lib/Sig.sol"]);
    assert!(!output.status.success(), "{stderr}");
}

#[test]
fn disable_turns_lints_off() {
    let dir = project();
    let (output, stderr) =
        pq_lint(dir.path(), &["--deny-warnings", "--disable", "pq-ecrecover", "Wallet.sol"]);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("pq-ecrecover]"), "{stderr}");
}

#[test]
fn unknown_lint_is_an_error() {
    let dir = project();
    let (output, stderr) = pq_lint(dir.path(), &["--disable", "pq-nope", "Wallet.sol"]);
    assert!(!output.status.success());
    assert!(stderr.contains("unknown post-quantum lint `pq-nope`"), "{stderr}");
}
