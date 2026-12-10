use crate::{ids, lint};

// Trimmed-down stand-ins with the same names and signatures as the OpenZeppelin libraries.
const LIBS: &str = r#"
library ECDSA {
    function recover(bytes32 h, bytes memory sig) internal pure returns (address) {
        h; sig;
        return address(0);
    }
    function tryRecover(bytes32 h, bytes memory sig) internal pure returns (address, uint8) {
        h; sig;
        return (address(0), 0);
    }
    function toEthSignedMessageHash(bytes32 h) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
    }
}
library SignatureChecker {
    function isValidSignatureNow(address s, bytes32 h, bytes memory sig) internal view returns (bool) {
        h; sig;
        return s.code.length == 0;
    }
}
library P256 {
    function verify(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) internal view returns (bool) {
        h; r; s; qx; qy;
        return gasleft() > 0;
    }
}
library RSA {
    function pkcs1Sha256(bytes32 d, bytes memory s, bytes memory e, bytes memory n) internal view returns (bool) {
        d; s; e; n;
        return gasleft() > 0;
    }
}
"#;

fn with_libs(body: &str) -> String {
    format!("{LIBS}\n{body}")
}

#[test]
fn flags_qualified_calls() {
    let out = lint(&with_libs(
        r#"
contract C {
    address owner;
    function f(bytes32 h, bytes memory sig) external view returns (bool) {
        return ECDSA.recover(h, sig) == owner
            && SignatureChecker.isValidSignatureNow(owner, h, sig);
    }
}
"#,
    ));
    assert_eq!(ids(&out), ["pq-signature-library", "pq-signature-library"], "{out}");
    assert!(out.contains("`ECDSA.recover` checks a secp256k1 ECDSA signature"), "{out}");
    assert!(out.contains("`SignatureChecker.isValidSignatureNow`"), "{out}");
}

#[test]
fn flags_using_for_calls() {
    let out = lint(&with_libs(
        r#"
contract C {
    using ECDSA for bytes32;
    function f(bytes32 h, bytes memory sig) external pure returns (address a) {
        (a, ) = h.tryRecover(sig);
    }
}
"#,
    ));
    assert_eq!(ids(&out), ["pq-signature-library"], "{out}");
    assert!(out.contains("`ECDSA.tryRecover`"), "{out}");
}

#[test]
fn flags_p256_and_rsa() {
    let out = lint(&with_libs(
        r#"
contract C {
    function f(bytes32 h, bytes32 r, bytes32 s) external view returns (bool) {
        return P256.verify(h, r, s, 0, 0) && RSA.pkcs1Sha256(h, "", "", "");
    }
}
"#,
    ));
    assert_eq!(ids(&out), ["pq-signature-library", "pq-signature-library"], "{out}");
    assert!(out.contains("P-256"), "{out}");
    assert!(out.contains("RSA PKCS#1"), "{out}");
}

#[test]
fn ignores_hash_helpers_and_lookalikes() {
    let out = lint(&with_libs(
        r#"
contract ECDSAUser {
    function recover(bytes32 h) public pure returns (bytes32) { return h; }
    function f(bytes32 h) external pure returns (bytes32) {
        return recover(ECDSA.toEthSignedMessageHash(h));
    }
}
"#,
    ));
    assert!(ids(&out).is_empty(), "{out}");
}
