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

#[test]
fn sarif_report_on_stdout() {
    let dir = project();
    let output = Command::new(SOLAR)
        .current_dir(dir.path())
        .args(["pq-lint", "--format", "sarif", "Wallet.sol"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    // The finding moves to the report instead of stderr.
    assert!(!stderr.contains("warning[pq-ecrecover]"), "{stderr}");

    let log: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "solar-pq-lint");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["id"] == "pq-draft-precompile"));

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{results:#?}");
    let result = &results[0];
    assert_eq!(result["ruleId"], "pq-ecrecover");
    assert_eq!(rules[result["ruleIndex"].as_u64().unwrap() as usize]["id"], "pq-ecrecover");
    assert_eq!(result["level"], "warning");
    let location = &result["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "Wallet.sol");
    assert_eq!(location["region"]["startLine"], 6);
    assert_eq!(location["region"]["startColumn"], 16);
    assert_eq!(location["region"]["endColumn"], 25);
}

#[test]
fn sarif_report_with_no_findings() {
    let dir = project();
    let output = Command::new(SOLAR)
        .current_dir(dir.path())
        .args(["pq-lint", "--format", "sarif", "--disable", "pq-ecrecover", "Wallet.sol"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let log: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(log["runs"][0]["results"].as_array().unwrap().len(), 0);
}
