use crate::{ids, lint};
use solar_pq_lint::precompiles::{CLASSICAL_PRECOMPILES, classical_precompile};

#[test]
fn flags_literal_and_constant_addresses() {
    let out = lint(
        r#"
contract Verifier {
    address constant PAIRING = address(0x08);
    function f(bytes calldata input) external view returns (bool ok, bytes memory ret) {
        (ok, ret) = address(0x01).staticcall(input);
        (ok, ret) = PAIRING.staticcall(input);
        (ok, ret) = address(uint160(0x100)).staticcall{gas: 10000}(input);
    }
}
"#,
    );
    assert_eq!(ids(&out), ["pq-classical-precompile"; 3], "{out}");
    assert!(out.contains("0x01 (ECRECOVER, Frontier)"), "{out}");
    assert!(out.contains("0x08 (ECPAIRING, EIP-197)"), "{out}");
    assert!(out.contains("0x100 (P256VERIFY, EIP-7951)"), "{out}");
}

#[test]
fn ignores_hash_precompiles_and_unknown_targets() {
    let out = lint(
        r#"
contract C {
    function f(address target, bytes calldata input) external view returns (bool ok) {
        (ok, ) = address(0x02).staticcall(input); // SHA-256
        (ok, ) = address(0x05).staticcall(input); // MODEXP
        (ok, ) = address(0x09).staticcall(input); // BLAKE2F
        (ok, ) = target.staticcall(input);
    }
}
"#,
    );
    assert!(ids(&out).is_empty(), "{out}");
}

#[test]
fn table_is_sorted_and_unique() {
    for pair in CLASSICAL_PRECOMPILES.windows(2) {
        assert!(pair[0].address < pair[1].address, "{pair:?}");
    }
    assert_eq!(classical_precompile(0x0f).unwrap().name, "BLS12_PAIRING_CHECK");
    assert!(classical_precompile(0x02).is_none());
}

#[test]
fn flags_inline_assembly_calls() {
    let out = lint(
        r#"
contract Groth16 {
    function pair(bytes memory input) internal view returns (bool ok) {
        assembly {
            ok := staticcall(gas(), 0x08, add(input, 0x20), mload(input), 0x00, 0x20)
            ok := and(ok, staticcall(gas(), 7, 0, 0x60, 0, 0x40))
        }
    }
    function bls(bytes memory input) internal returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(gas(), 0x0f, 0, add(input, 0x20), mload(input), 0, 0x20)
        }
    }
}
"#,
    );
    assert_eq!(ids(&out), ["pq-classical-precompile"; 3], "{out}");
    assert!(out.contains("0x08 (ECPAIRING"), "{out}");
    assert!(out.contains("0x07 (ECMUL"), "{out}");
    assert!(out.contains("0x0f (BLS12_PAIRING_CHECK"), "{out}");
}

#[test]
fn ignores_assembly_hash_calls_and_dynamic_targets() {
    let out = lint(
        r#"
contract C {
    function f(address target) internal view returns (bool ok) {
        assembly {
            ok := staticcall(gas(), 0x02, 0, 0x40, 0, 0x20)
            ok := staticcall(gas(), target, 0, 0, 0, 0)
            ok := staticcall(gas(), sload(0), 0, 0, 0, 0)
        }
    }
}
"#,
    );
    assert!(ids(&out).is_empty(), "{out}");
}
