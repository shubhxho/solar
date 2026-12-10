# solar-pq-lint

Experimental lints that point at Solidity code which trusts a signature scheme a large quantum
computer could break.

This is a migration aid, not a security guarantee. A clean run does not make a contract
post-quantum, and Ethereum itself is not post-quantum today: transaction signatures are
secp256k1 ECDSA and validators sign with BLS12-381. What the lints do is make it easy to find
every place a contract's own authorization logic depends on elliptic-curve signatures, so you
know what has to change if you move to a hash-based or lattice-based scheme.

## Lints

| ID | Level | Flags |
| --- | --- | --- |
| `pq-ecrecover` | warning | calls to the `ecrecover` builtin (secp256k1 ECDSA) |
| `pq-signature-library` | warning | calls into OpenZeppelin/Solady `ECDSA`, `SignatureChecker(Lib)`, `P256`, `WebAuthn` and `RSA` verify functions |

## Notes

`pq-signature-library` matches on library and function names. A vendored copy that keeps the
upstream names is caught; a renamed one is not. Hash helpers like `toEthSignedMessageHash` are
left alone because hashing is fine.

## Use

```rust,ignore
use solar_lint::{LintRunContext, run_lints};
use solar_pq_lint::PqLintSuite;

let suite = PqLintSuite::new();
compiler.enter(|c| {
    run_lints(&suite, LintRunContext {
        gcx: c.gcx(),
        targets: &targets,
        with_description: true,
        with_ansi_help: false,
    })
})?;
```
