use crate::{ids, lint};

#[test]
fn flags_direct_ecrecover() {
    let out = lint(
        r#"
contract Wallet {
    address owner;
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        return ecrecover(h, v, r, s) == owner;
    }
}
"#,
    );
    assert_eq!(ids(&out), ["pq-ecrecover"], "{out}");
    assert!(out.contains("secp256k1"), "{out}");
}

#[test]
fn flags_each_call_site() {
    let out = lint(
        r#"
library L {
    function a(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(h, v, r, s);
    }
    function b(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        address x = (ecrecover)(h, v, r, s);
        return x;
    }
}
"#,
    );
    assert_eq!(ids(&out), ["pq-ecrecover", "pq-ecrecover"], "{out}");
}

#[test]
fn ignores_shadowed_name_and_hashes() {
    let out = lint(
        r#"
contract C {
    function ecrecover2(bytes32 h) internal pure returns (bytes32) {
        return keccak256(abi.encode(h));
    }
    function f(bytes32 h) external pure returns (bytes32) {
        return sha256(abi.encode(ecrecover2(h)));
    }
}
"#,
    );
    assert!(ids(&out).is_empty(), "{out}");
}
