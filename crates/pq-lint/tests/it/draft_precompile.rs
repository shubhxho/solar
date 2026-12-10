use crate::{ids, lint};
use solar_pq_lint::precompiles::{classical_precompile, draft_pq_precompile};

#[test]
fn flags_draft_mldsa_addresses() {
    let out = lint(
        r#"
contract MlDsaVerifier {
    address constant VERIFY_MLDSA65 = address(0x13);
    function f(bytes calldata input) external view returns (bool ok) {
        (ok, ) = address(0x12).staticcall(input);
        (ok, ) = VERIFY_MLDSA65.staticcall(input);
        assembly {
            ok := staticcall(gas(), 0x14, 0, 0, 0, 0x20)
        }
    }
}
"#,
    );
    assert_eq!(ids(&out), ["pq-draft-precompile"; 3], "{out}");
    assert!(out.contains("EIP-8051 (draft)"), "{out}");
    assert!(out.contains("EIP-8355 (draft) proposes for VERIFY_MLDSA87"), "{out}");
    assert!(out.contains("succeeds with empty return data"), "{out}");
}

#[test]
fn draft_and_classical_tables_do_not_overlap() {
    for address in 0..=0x200 {
        assert!(
            !(draft_pq_precompile(address).is_some() && classical_precompile(address).is_some()),
            "{address:#x} is in both tables"
        );
    }
    assert!(draft_pq_precompile(0x11).is_none());
    assert!(draft_pq_precompile(0x15).is_none());
}
