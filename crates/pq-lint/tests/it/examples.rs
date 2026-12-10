use crate::{ids, lint};

/// The hash-based example verifier is also a run-call codegen test; see the file header.
const LAMPORT: &str = include_str!("../../../../tests/ui/codegen/run-call/pq/lamport_keccak.sol");

#[test]
fn hash_based_example_is_clean() {
    let out = lint(LAMPORT);
    assert!(ids(&out).is_empty(), "{out}");
}
