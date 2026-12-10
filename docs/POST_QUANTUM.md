# Post-quantum lints (experimental)

This fork carries an experimental lint suite, `solar-pq-lint`, and a `solar pq-lint` subcommand.
They answer one question about a Solidity codebase: where does it trust a signature or proof
system that a large quantum computer could break?

It is a migration aid. It does not make anything post-quantum.

## What is and isn't at risk

Shor's algorithm solves discrete logs on elliptic curves and factors RSA moduli. That covers:

- secp256k1 ECDSA: `ecrecover`, every EOA, OpenZeppelin and Solady `ECDSA`
- secp256r1 / P-256: the EIP-7951 `P256VERIFY` precompile, passkeys and WebAuthn
- BN254 and BLS12-381 pairings: most on-chain Groth16 and PLONK verifiers, KZG point
  evaluation (EIP-4844), BLS signature checks via EIP-2537
- RSA: OpenZeppelin `RSA.pkcs1Sha256` (on top of MODEXP)

Hashes are a different story. Grover's algorithm gives at most a square-root speedup on
preimage search, so keccak256 and SHA-256 keep a comfortable margin. That is why hash-based
signatures (Lamport, WOTS+, XMSS, SPHINCS+/SLH-DSA) are the usual answer for contracts today.

Ethereum itself is not post-quantum. Transactions are signed with secp256k1, validators sign with
BLS12-381, and there is no post-quantum signature precompile on mainnet. A contract that passes
every lint here still lives on a chain whose accounts and consensus would need their own
migration.

## The lints

| ID | Flags |
| --- | --- |
| `pq-ecrecover` | the `ecrecover` builtin |
| `pq-signature-library` | calls into `ECDSA`, `SignatureChecker`, `SignatureCheckerLib`, `P256`, `WebAuthn`, `RSA` verify functions |
| `pq-classical-precompile` | `call`/`staticcall`/`delegatecall` to ECRECOVER, BN254, KZG, BLS12-381 or P256VERIFY, in Solidity or inline assembly |
| `pq-draft-precompile` | calls to 0x12–0x14, which only draft ML-DSA precompile EIPs (8051, 8355) use |

Details, configuration and suppression comments are in
[`crates/pq-lint/README.md`](../crates/pq-lint/README.md).

## Running it

```console
$ cargo build -p solar-compiler --bin solar
$ ./target/debug/solar pq-lint src/MyWallet.sol
$ ./target/debug/solar pq-lint --format sarif src/*.sol > pq.sarif
```

## What it finds on the vendored test data

These are from running a debug build on `testdata/` in this repo. Only the two files that
compile cleanly are listed; `Optimism.sol` and `UniswapV3.sol` have pre-existing compile errors
in this checkout, so their numbers would not mean much.

| File | Findings | Breakdown |
| --- | --- | --- |
| `testdata/Solady.sol` | 24 | 17 assembly `staticcall`s to ECRECOVER (0x01), 3 to P256VERIFY (0x100), 2 `SignatureCheckerLib.isValidSignatureNowCalldata`, 1 `P256.verifySignature`, 1 `WebAuthn.verify` |
| `testdata/Seaport.sol` | 1 | the assembly `staticcall` to ECRECOVER in its signature verification |

Every one of these is a real elliptic-curve check, which is the point: Solady's ECDSA and P-256
code never calls `ecrecover` by name, so a grep would miss most of them.

## Known gaps

- Library matching is by name. A renamed copy of `ECDSA` is not caught.
- Addresses only known at runtime (from storage, calldata or an immutable set in the
  constructor) are not tracked.
- Only files named on the command line are reported. Imports are analyzed but stay quiet.
- The draft precompile table reflects the EIPs as of December 2026 and will need updating when a
  fork actually schedules one.
