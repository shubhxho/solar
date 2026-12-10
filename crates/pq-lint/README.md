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
| `pq-classical-precompile` | warning | low-level calls to ECRECOVER, BN254, KZG, BLS12-381 and P-256 precompiles |
| `pq-draft-precompile` | warning | calls to 0x12–0x14, which only draft ML-DSA precompile EIPs assign |

## What a fix can look like

There is no post-quantum signature precompile on mainnet, so today the options are hash-based
schemes verified in plain EVM code, or keeping ECDSA and planning a key-rotation path.
[`tests/ui/codegen/run-call/pq/lamport_keccak.sol`](../../tests/ui/codegen/run-call/pq/lamport_keccak.sol)
is a small Lamport one-time signature verifier over keccak256. It passes these lints, and it runs
as a codegen test, so Solar actually executes sign/verify round trips and forgery checks on it.
Lamport keys are single use and the signature is 16 KiB of calldata, so treat it as a teaching
example rather than something to deploy; real designs use WOTS+, XMSS or SPHINCS+ style trees.

## Turning lints off

Per project, disable an ID in the config:

```rust,ignore
let mut config = PqLintConfig::new();
config.disable("pq-classical-precompile")?; // unknown IDs are an error
let suite = PqLintSuite::with_config(config);
```

Per call site, use a comment. With no list, every pq lint is silenced on that line.

```solidity
// pq-lint: disable-next-line(pq-ecrecover)
address signer = ecrecover(digest, v, r, s);
(bool ok, ) = address(0x08).staticcall(input); // pq-lint: disable-line
```

## Command line

```console
$ solar pq-lint src/Wallet.sol
$ solar pq-lint --disable pq-classical-precompile --deny-warnings src/*.sol
```

`pq-lint` takes the same options as a normal compile (remappings, `--base-path`,
`--include-path`, ...). Only files named on the command line are reported on; their imports are
analyzed but stay quiet. `--deny-warnings` makes the command exit non-zero when anything fires,
for CI.

`--format sarif` prints a SARIF 2.1.0 log to stdout instead of the usual warnings, which GitHub
code scanning (and most other dashboards) can ingest. Compile errors still go to stderr.

```console
$ solar pq-lint --format sarif src/*.sol > pq.sarif
```

## Library use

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

`pq-signature-library` matches on library and function names. A vendored copy that keeps the
upstream names is caught; a renamed one is not. Hash helpers like `toEthSignedMessageHash` are
left alone because hashing is fine.

`pq-classical-precompile` flags `call`, `staticcall` and `delegatecall` on an address that
constant-folds to one of these precompiles. It covers both Solidity member calls and the Yul
`call`/`staticcall`/`delegatecall`/`callcode` builtins inside `assembly` blocks, which is how
most gas-optimized verifiers reach them. An address that only exists at runtime (loaded from
storage or calldata) is not tracked.

The table:

| Address | Name | Introduced by |
| --- | --- | --- |
| `0x01` | ECRECOVER | Frontier |
| `0x06`–`0x08` | ECADD, ECMUL, ECPAIRING (BN254) | EIP-196, EIP-197 |
| `0x0a` | POINT_EVALUATION (KZG) | EIP-4844 |
| `0x0b`–`0x11` | BLS12-381 operations | EIP-2537 |
| `0x100` | P256VERIFY | EIP-7951 |

The BN254 pairing is what most on-chain Groth16 and PLONK verifiers use, so those show up too.
That is intended: the soundness of those proofs rests on discrete logs as well.

`pq-draft-precompile` exists because of how the EVM treats empty accounts. EIP-8051 and
EIP-8355 are drafts that want to put ML-DSA verifiers at 0x12–0x14, and they do not agree on
which parameter set goes where. Nothing is deployed there on mainnet, and neither EIP is in
Glamsterdam. A `staticcall` to an address with no code succeeds and returns nothing, so a
verifier written against a draft that only checks the success flag accepts every signature.
If your target chain does ship one of these, check `returndatasize()` anyway and allow the lint
for that call.
